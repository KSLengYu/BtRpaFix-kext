#!/bin/bash
# Copyright 2026 KSLengYu
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

set -euo pipefail
cd "$(dirname "$0")"

python3 gen_trampoline.py

SDK=$(xcrun --sdk macosx --show-sdk-path)
K=$SDK/System/Library/Frameworks/Kernel.framework/Headers
RES=$(clang -print-resource-dir)

FLAGS="-arch x86_64 -mmacosx-version-min=10.15 -mkernel -nostdinc -fno-builtin -fno-common -fno-stack-protector
 -DKERNEL -DKERNEL_PRIVATE -DDRIVER_PRIVATE -DAPPLE -DNeXT -isystem $RES/include -I$K -O2 -Wall -Wno-unused-parameter"
CXXFLAGS="$FLAGS -fapple-kext -std=gnu++17 -nostdinc++ -fno-exceptions -fno-rtti -fno-use-cxa-atexit
 -fno-register-global-dtors-with-atexit -Wno-inconsistent-missing-override"

rm -rf out/BtRpaFix.kext out/obj
mkdir -p out/obj out/BtRpaFix.kext/Contents/MacOS

clang $FLAGS -std=gnu11 -DKEXT_ID="org.local.BtRpaFix" -DKEXT_VERSION="\"0.2.0\"" -c kmod_info.c -o out/obj/kmod_info.o
clang++ $CXXFLAGS -c BtRpaFix.cpp -o out/obj/BtRpaFix.o
clang++ -arch x86_64 -mmacosx-version-min=10.15 -nostdlib -Xlinker -kext -Xlinker -export_dynamic \
    out/obj/BtRpaFix.o out/obj/kmod_info.o \
    -L"$SDK/usr/lib" -lkmodc++ -lkmod "$RES/lib/darwin/libclang_rt.cc_kext.a" \
    -Wl,-undefined,dynamic_lookup \
    -o out/BtRpaFix.kext/Contents/MacOS/BtRpaFix 2>&1 | grep -v 'was built for newer' >&2 || true

cp Info.plist out/BtRpaFix.kext/Contents/Info.plist
otool -hv out/BtRpaFix.kext/Contents/MacOS/BtRpaFix | grep -q KEXTBUNDLE
echo "=== Undefined symbols ==="
nm -u out/BtRpaFix.kext/Contents/MacOS/BtRpaFix | sort
