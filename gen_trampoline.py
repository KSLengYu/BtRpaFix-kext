#!/usr/bin/env python3
# Copyright 2026 KSLengYu
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
"""Assemble trampoline.S into a position-independent template + relocation table
for BtRpaFix runtime relocation (no hardcoded bluetoothd virtual addresses)."""
import os
import struct
import subprocess
import tempfile

CAVE_MAX = 0x440
HOOK_NAMES = [
    "_hook1_save_rpa",
    "_hook2_add_fal",
    "_hook3_rem_fal",
    "_hook4_clr_fal",
]

HERE = os.path.dirname(os.path.abspath(__file__))
obj_path = os.path.join(HERE, "out", "trampoline.o")
os.makedirs(os.path.dirname(obj_path), exist_ok=True)
subprocess.check_call(["clang", "-arch", "x86_64", "-c", os.path.join(HERE, "trampoline.S"), "-o", obj_path])

with open(obj_path, "rb") as f:
    raw = f.read()

magic, cputype, cpusub, filetype, ncmds, scmds, flags, res = struct.unpack_from("<IIIIIIII", raw, 0)
assert magic == 0xFEEDFACF

pos = 32
text_sec = None
symtab_cmd = None
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", raw, pos)
    if cmd == 0x19:  # LC_SEGMENT_64
        nsects = struct.unpack_from("<I", raw, pos + 64)[0]
        spos = pos + 72
        for _ in range(nsects):
            sname, segname, addr, size, offset, align, reloff, nreloc, sflags = struct.unpack_from("<16s16sQQIIIII", raw, spos)
            if sname.rstrip(b"\0") == b"__text":
                text_sec = (addr, size, offset, reloff, nreloc)
            spos += 80
    elif cmd == 0x2:  # LC_SYMTAB
        symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", raw, pos + 8)
        symtab_cmd = (symoff, nsyms, stroff, strsize)
    pos += cmdsize

assert text_sec is not None and symtab_cmd is not None
taddr, tsize, toff, treloff, tnreloc = text_sec
assert tsize <= CAVE_MAX, f"Trampoline too large: {tsize} > {CAVE_MAX}"

symoff, nsyms, stroff, strsize = symtab_cmd
syms = {}
hook_offsets = {}
for idx in range(nsyms):
    n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from("<IBBHQ", raw, symoff + idx * 16)
    end = raw.find(b"\0", stroff + n_strx)
    name = raw[stroff + n_strx:end].decode("utf-8")
    syms[idx] = (name, n_type, n_value)
    if name in HOOK_NAMES:
        hook_offsets[name] = n_value - taddr

assert set(hook_offsets.keys()) == set(HOOK_NAMES), f"Missing hooks: {hook_offsets}"

code = bytearray(raw[toff:toff + tsize])
EXT_TARGETS = {
    "_btrpa_table": 0,
    "_btrpa_cursor": 1,
}
ext_relocs = []

for i in range(tnreloc):
    r_addr, r_val = struct.unpack_from("<iI", raw, treloff + i * 8)
    r_sym = r_val & 0xFFFFFF
    r_pcrel = (r_val >> 24) & 1
    r_len = (r_val >> 25) & 3
    r_extern = (r_val >> 27) & 1
    assert r_pcrel == 1 and r_len == 2, f"Unexpected reloc at 0x{r_addr:x}: pcrel={r_pcrel} len={r_len}"
    assert r_extern == 1, f"Non-extern reloc at 0x{r_addr:x} (sym={r_sym})"
    name, n_type, n_value = syms[r_sym]
    addend = struct.unpack_from("<i", code, r_addr)[0]
    if name in EXT_TARGETS:
        ext_relocs.append((r_addr, EXT_TARGETS[name], addend))
        struct.pack_into("<i", code, r_addr, 0)
    elif (n_type & 0x0E) == 0x0E:  # N_SECT (defined in __text) -> position-independent rel32
        disp = (n_value - taddr) + addend - (r_addr + 4)
        struct.pack_into("<i", code, r_addr, disp)
    else:
        raise AssertionError(f"Unknown external symbol {name} (type=0x{n_type:x})")

# Sanity check disassembly at an arbitrary test VA
TEST_CAVE = 0x100AA2B00
TEST_DATA = 0x100B52E40
test_code = bytearray(code)
for off, target_id, addend in ext_relocs:
    target_va = TEST_DATA if target_id == 0 else (TEST_DATA + 384)
    disp = target_va + addend - (TEST_CAVE + off + 4)
    struct.pack_into("<i", test_code, off, disp)

hdr_size = 32 + 72 + 80
mach_hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 1, 1, 72 + 80, 0, 0)
seg = struct.pack("<II16sQQQQIIII", 0x19, 72 + 80, b"", TEST_CAVE, len(test_code), hdr_size, len(test_code), 7, 5, 1, 0)
sec = struct.pack("<16s16sQQIIIIIIII", b"__text", b"__TEXT", TEST_CAVE, len(test_code), hdr_size, 0, 0, 0, 0x80000400, 0, 0, 0)
with tempfile.NamedTemporaryFile(suffix=".o", delete=False) as tf:
    tf.write(mach_hdr + seg + sec + test_code)
    tmp_o = tf.name
try:
    subprocess.check_output(["otool", "-tV", tmp_o])
finally:
    os.unlink(tmp_o)

print(f"=== Generated PIC cave template ({len(code)} bytes, {len(ext_relocs)} ext relocs) ===")
for name in HOOK_NAMES:
    print(f"  {name}: +0x{hook_offsets[name]:x}")
for off, tid, addend in ext_relocs:
    print(f"  reloc @ +0x{off:x}: target={tid} addend={addend}")

out_h = os.path.join(HERE, "trampoline_blob.h")
with open(out_h, "w") as f:
    f.write("// Copyright 2026 KSLengYu\n")
    f.write("// SPDX-License-Identifier: Apache-2.0\n//\n")
    f.write("// Licensed under the Apache License, Version 2.0 (the \"License\");\n")
    f.write("// you may not use this file except in compliance with the License.\n")
    f.write("// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0\n\n")
    f.write("// Auto-generated by gen_trampoline.py (position-independent template + reloc table)\n")
    f.write("#pragma once\n#include <stddef.h>\n#include <stdint.h>\n\n")
    for name in HOOK_NAMES:
        f.write(f"static constexpr uint32_t kOff{name} = 0x{hook_offsets[name]:x}U;\n")
    f.write("\nstruct BtRpaCaveReloc {\n    uint16_t off;\n    uint8_t target;\n    int32_t addend;\n};\n\n")
    f.write(f"static constexpr size_t kCaveRelocCount = {len(ext_relocs)};\n")
    f.write("static const BtRpaCaveReloc kCaveRelocs[] = {\n")
    for off, tid, addend in ext_relocs:
        f.write(f"    {{ 0x{off:04x}, {tid}, {addend} }},\n")
    f.write("};\n\n")
    f.write(f"static const uint8_t kCaveTemplate[{len(code)}] = {{\n")
    for i in range(0, len(code), 16):
        chunk = ", ".join(f"0x{b:02x}" for b in code[i:i+16])
        f.write(f"    {chunk},\n")
    f.write("};\n")
print("Wrote", out_h)
