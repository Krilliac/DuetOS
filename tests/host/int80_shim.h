/* int80_shim.h - run an unmodified Win32 DLL source on the host with a fake kernel.
 *
 * The freestanding DLLs issue `int $0x80` from inline asm, some in a helper
 * and most (user32.c, comctl32.c) at the call site. This header defines an
 * assembler macro named `int`, which wins over the instruction of the same
 * name, so every such site in this translation unit calls
 * duet_fake_int80_c() instead of entering the host kernel.
 *
 * Include it BEFORE the DLL source and define duet_fake_int80_c() after it.
 * Build with -mno-red-zone (the macro pushes a return address); GCC also
 * needs -fno-toplevel-reorder. x86-64 GNU-style assemblers only. */
#pragma once

struct duet_int80_regs
{
    unsigned long long rax; /* syscall number */
    unsigned long long rdi;
    unsigned long long rsi;
    unsigned long long rdx;
    unsigned long long r10;
    unsigned long long r8;
    unsigned long long r9;
};

/* The fake kernel. The return value lands in RAX; every other register is
 * preserved, as the real gate does. */
long long duet_fake_int80_c(const struct duet_int80_regs* regs);

__asm__(".macro int vec\n"
        "    call duet_fake_int80_entry\n"
        ".endm\n"
        ".pushsection .text\n"
        ".type duet_fake_int80_entry, @function\n"
        "duet_fake_int80_entry:\n"
        "    push %rbp\n"
        "    mov %rsp, %rbp\n"
        "    push %r11\n"
        "    push %rcx\n"
        "    push %r9\n"
        "    push %r8\n"
        "    push %r10\n"
        "    push %rdx\n"
        "    push %rsi\n"
        "    push %rdi\n"
        "    push %rax\n"
        "    mov %rsp, %rdi\n"
        "    sub $512, %rsp\n"
        "    and $-64, %rsp\n"
        "    fxsave64 (%rsp)\n"
        "    cld\n"
        "    call duet_fake_int80_c\n"
        "    fxrstor64 (%rsp)\n"
        "    lea -64(%rbp), %rsp\n" /* skip the saved RAX: it holds the result now */
        "    pop %rdi\n"
        "    pop %rsi\n"
        "    pop %rdx\n"
        "    pop %r10\n"
        "    pop %r8\n"
        "    pop %r9\n"
        "    pop %rcx\n"
        "    pop %r11\n"
        "    pop %rbp\n"
        "    ret\n"
        ".size duet_fake_int80_entry, . - duet_fake_int80_entry\n"
        ".popsection\n");

/* The DLL sources mark every export; on the host they are plain functions. */
#define __declspec(x)
#define __stdcall
