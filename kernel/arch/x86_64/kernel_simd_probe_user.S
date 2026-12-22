/*
 * DuetOS - ring-3 payload of kernel_simd_probe.cpp (cmdline `simd_probe=1`).
 * Copied into one user code page, never executed in ring 0.
 *
 * Keeps a pattern in xmm0-15 (ymm0-15 when the kernel set the AVX flag) and
 * compares it with the copy in the data page until the stop flag is set.
 * Only the first instructions load the registers, so a value the kernel
 * destroys once stays wrong. Data page (user RW, shared with the probe):
 *
 *     0  stop flag          8  1 = use ymm         16  comparisons done
 *    24  wrong qwords      32  index of the last wrong qword, plus 1
 *   256  16 patterns of 32 bytes                 1024  16 dumps of 32 bytes
 *
 * Linux ABI: sched_yield every 8th round, exit_group(0) at the end. No stack.
 */

.intel_syntax noprefix

.set DATA_VA, 0x00600000

.section .rodata
.balign 16
.global kernel_simd_probe_user_start
kernel_simd_probe_user_start:
    mov     rbx, DATA_VA
    cmp     qword ptr [rbx + 8], 0
    je      2f
    .irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    vmovdqu ymm\n, ymmword ptr [rbx + 256 + \n * 32]
    .endr
    jmp     3f
2:
    .irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    movdqu  xmm\n, xmmword ptr [rbx + 256 + \n * 32]
    .endr
3:
    mov     r12d, 2000                      /* a window for the timer */
4:
    dec     r12d
    jnz     4b
    cmp     qword ptr [rbx + 8], 0
    je      5f
    .irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    vmovdqu ymmword ptr [rbx + 1024 + \n * 32], ymm\n
    .endr
    jmp     6f
5:
    .irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    movdqu  xmmword ptr [rbx + 1024 + \n * 32], xmm\n
    .endr
6:
    mov     r13d, 64                        /* 16 registers, 4 qwords each */
7:
    mov     rax, qword ptr [rbx + 256 + r13 * 8 - 8]
    cmp     rax, qword ptr [rbx + 1024 + r13 * 8 - 8]
    je      8f
    inc     qword ptr [rbx + 24]
    mov     qword ptr [rbx + 32], r13
8:
    dec     r13d
    jnz     7b
    inc     qword ptr [rbx + 16]
    test    byte ptr [rbx + 16], 7
    jnz     9f
    mov     eax, 24                         /* sched_yield */
    syscall
9:
    cmp     qword ptr [rbx], 0
    je      3b
    mov     eax, 231                        /* exit_group */
    xor     edi, edi
    syscall
    ud2
.global kernel_simd_probe_user_end
kernel_simd_probe_user_end:

.section .note.GNU-stack, "", @progbits
