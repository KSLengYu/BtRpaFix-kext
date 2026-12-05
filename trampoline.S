// Copyright 2026 KSLengYu
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

// BtRpaFix x86_64 position-independent trampolines relocated at runtime into
// bluetoothd's __TEXT tail zero cave. Data lives in bluetoothd's __DATA tail zero cave:
//   _btrpa_table  (16 slots * 24 bytes = 384 bytes)
//   _btrpa_cursor (4 bytes)
//
// Slot layout (24 bytes):
//   +0x00: uint8_t id[7]          (identity address: type + 6 bytes)
//   +0x07: uint8_t last_rpa[7]    (latest scanned RPA: type + 6 bytes)
//   +0x0e: uint8_t active_rpa[7]  (RPA actually programmed into controller FAL via 0x2011)
//   +0x15: uint8_t flags          (bit 0: has_last_rpa, bit 1: has_active_rpa)
//   +0x16: uint8_t pad[2]

.text
.align 4

// Internal helper: find slot matching 7-byte address at (%rdi).
// Clobbers: rcx, rdx, rsi. Returns slot pointer in %rax, or NULL if not found.
find_slot:
    leaq _btrpa_table(%rip), %rax
    movl (%rdi), %edx
    movl 3(%rdi), %esi
    movl $16, %ecx
1:
    testb $3, 21(%rax)
    jz 2f
    cmpl %edx, (%rax)
    jne 2f
    cmpl %esi, 3(%rax)
    je 3f
2:
    addq $24, %rax
    decl %ecx
    jnz 1b
    xorl %eax, %eax
3:
    ret

// Hook 1: RPA resolution write-back site (15 bytes -> call rel32 + 10 nops)
// On entry: -0x48(%rbp) = 7-byte resolved identity addr, (%r12) = 7-byte scanned live RPA.
// Preserves all non-overwritten registers and executes original 4 instructions at exit.
.globl _hook1_save_rpa
_hook1_save_rpa:
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi

    leaq -0x48(%rbp), %rdi
    call find_slot
    testq %rax, %rax
    jnz 1f

    // Allocate slot round-robin
    movl $1, %eax
    lock xaddl %eax, _btrpa_cursor(%rip)
    andl $15, %eax
    imull $24, %eax, %eax
    leaq _btrpa_table(%rip), %rcx
    addq %rcx, %rax

    // Copy 7-byte identity addr from -0x48(%rbp) to slot+0, clear flags
    movl -0x48(%rbp), %edx
    movl %edx, (%rax)
    movl -0x45(%rbp), %edx
    movl %edx, 3(%rax)
    movb $0, 21(%rax)
1:
    // Copy 7-byte live RPA from (%r12) to slot+7, set bit 0 (has_last_rpa)
    movl (%r12), %edx
    movl %edx, 7(%rax)
    movl 3(%r12), %edx
    movl %edx, 10(%rax)
    orb $1, 21(%rax)

    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rax

    // Hook 1 exit: execute the original 4 instructions replaced at the hook site
    movl -0x48(%rbp), %eax
    movl -0x45(%rbp), %ecx
    movl %ecx, 3(%r12)
    movl %eax, (%r12)
    ret

// Hook 2: LE_Add_Device_To_Filter_Accept_List (0x2011) site (8 bytes -> call rel32 + 3 nops)
// On entry: (%r15) = 7-byte peer address being added to Filter Accept List (0x2011).
// Output: %edx = addrType, %rcx = 6-byte addr pointer. All other registers preserved except %rax.
.globl _hook2_add_fal
_hook2_add_fal:
    pushq %rsi
    pushq %rdi

    movq %r15, %rdi
    call find_slot
    testq %rax, %rax
    jz 1f
    testb $1, 21(%rax)
    jz 1f

    // Copy last_rpa (slot+7) -> active_rpa (slot+14) and mark bit 1 (has_active_rpa)
    movl 7(%rax), %edx
    movl %edx, 14(%rax)
    movl 10(%rax), %edx
    movl %edx, 17(%rax)
    orb $2, 21(%rax)

    movzbl 14(%rax), %edx
    leaq 15(%rax), %rcx
    jmp 2f
1:
    movzbl (%r15), %edx
    leaq 1(%r15), %rcx
2:
    popq %rdi
    popq %rsi
    ret

// Hook 3: LE_Remove_Device_From_Filter_Accept_List (0x2012) site (8 bytes -> call rel32 + 3 nops)
// On entry: (%r15) = 7-byte peer address being removed from Filter Accept List (0x2012).
// Output: %edx = addrType, %rcx = 6-byte addr pointer. All other registers preserved except %rax.
.globl _hook3_rem_fal
_hook3_rem_fal:
    pushq %rsi
    pushq %rdi

    movq %r15, %rdi
    call find_slot
    testq %rax, %rax
    jz 1f
    testb $2, 21(%rax)
    jz 1f

    andb $0xfd, 21(%rax)
    movzbl 14(%rax), %edx
    leaq 15(%rax), %rcx
    jmp 2f
1:
    movzbl (%r15), %edx
    leaq 1(%r15), %rcx
2:
    popq %rdi
    popq %rsi
    ret

// Hook 4: LE_Clear_Filter_Accept_List (0x2010) site (5 bytes -> call rel32)
// Clears active_rpa flag (bit 1) across all 16 slots on LE_Clear_Filter_Accept_List (0x2010),
// then performs original `movl $0xb0, %edi`. Preserves all registers except %edi.
.globl _hook4_clr_fal
_hook4_clr_fal:
    pushq %rax
    pushq %rcx
    leaq _btrpa_table(%rip), %rax
    movl $16, %ecx
1:
    andb $0xfd, 21(%rax)
    addq $24, %rax
    decl %ecx
    jnz 1b
    popq %rcx
    popq %rax
    movl $0xb0, %edi
    ret
