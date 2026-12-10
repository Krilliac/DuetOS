/*
 * kernel/arch/aarch64/hw/user/init/start.S
 *
 * Entry and syscall stub of the freestanding EL0 /init ELF (init.c).
 *
 * _start: the kernel (user.cpp ProcessCreateElf) enters here at EL0 with
 * SP -> argc, argv[0..argc-1], NULL, envp NULL, auxv AT_NULL (SysV
 * layout, 16-byte aligned). init_main(sp) never returns (exit_group).
 *
 * duet_syscall(n, a0, a1, a2, a3): x8 = n, x0..x3 = a0..a3, SVC #0,
 * result in x0 (the DuetOS aarch64 syscall ABI, hw/user.h).
 */

    .section .text._start, "ax", %progbits
    .globl  _start
    .type   _start, %function
_start:
    mov     x29, #0
    mov     x30, #0
    mov     x0, sp
    bl      init_main
1:
    b       1b
    .size   _start, . - _start

    .section .text, "ax", %progbits
    .globl  duet_syscall
    .type   duet_syscall, %function
duet_syscall:
    mov     x8, x0
    mov     x0, x1
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    svc     #0
    ret
    .size   duet_syscall, . - duet_syscall
