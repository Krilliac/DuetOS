/*
 * DuetOS — Win32 NT-style `int 0x2E` syscall entry.
 *
 * Mirror of the int-0x80 entry but tagged with vector 0x2E so the
 * dispatcher routes to the NT translation table instead of the
 * native dispatcher. ntdll built by DuetOS issues `int 0x80` with
 * DuetOS-native syscall numbers and so never reaches this stub;
 * the stub exists for unmodified third-party binaries (real
 * Windows ntdll, malware corpora, the WINE test suite) that issue
 * the legacy NT gate.
 *
 * The IDT does NOT route vector 0x2E here, by design: 0x2E is
 * also the remapped legacy IRQ14 vector (isr_46), it stays DPL=0
 * (IdtVectorIsUserAbiGate in arch/x86_64/idt.h allows DPL=3 only
 * on 0x80), and NtSyscallEntryDispatch translates the NT number
 * but not the NT argument registers. See Design-Decisions "IDT
 * vector 0x2E stays DPL0". The stub stays anchored for that work.
 *
 * Frame shape: identical to int-0x80 (and to the Linux SYSCALL
 * fast path), so `NtSyscallEntryDispatch` can introspect the same
 * `arch::TrapFrame` the other dispatchers consume.
 */

.intel_syntax noprefix

/* .entry.text: mapped in the KPTI user root (see kpti.h). */
.section .entry.text, "ax", @progbits
.align 16
.global nt_syscall_entry
nt_syscall_entry:
    endbr64

    /* `int N` from ring 3 already triggered the CPU's DPL=3 gate
     * dance: stack swap to TSS.RSP0, push of SS, RSP, RFLAGS, CS,
     * RIP. No error code is pushed for software interrupts. */
    push    0                   /* fake error_code */
    push    0x2E                /* vector marker */

    /* KPTI: switch to the kernel root and move the frame onto the task's
     * kernel stack before any kernel data access (kpti_entry.S). */
    cmp     byte ptr [rip + g_kpti_active], 0
    je      5f
    call    kpti_idt_entry
5:

    /* Same swapgs gate as isr_common: ring-3 entry needs swapgs
     * to recover the kernel's per-CPU pointer. RPL test on the
     * pushed CS at [rsp+24] (vec, err, rip, cs). */
    test    qword ptr [rsp + 24], 3
    jz      1f
    swapgs
1:
    lfence                      /* Spectre-v1 swapgs: both legs merge here */
    push    rax
    push    rbx
    push    rcx
    push    rdx
    push    rsi
    push    rdi
    push    rbp
    push    r8
    push    r9
    push    r10
    push    r11
    push    r12
    push    r13
    push    r14
    push    r15

    mov     rdi, rsp
    cld
    call    NtSyscallEntryDispatch

    /* Ring-3 return gate (ring-3 returns only). A 64-bit iretq to a
     * non-canonical RIP raises #GP at CPL0 after the swapgs below: a
     * kernel crash any user could trigger (an `int 0x2E` ending at 2^47
     * saves RIP = 0x800000000000). The user VA ceiling
     * (mm/uaccess_bounds.h) keeps the saved RIP canonical; re-check
     * frame->rip anyway (bits 63..47 must be clear) so no later frame
     * writer can reopen the hole. rax is free scratch: the pop sequence
     * reloads it from the frame. The slow path delivers SIGSEGV or
     * cancels the task and returns only with a canonical RIP; the stack
     * is aligned exactly as for the dispatcher call. */
    test    qword ptr [rsp + 144], 3    /* frame->cs RPL */
    jz      4f
3:
    mov     rax, [rsp + 136]            /* frame->rip: 15 GPRs + vector + error_code */
    shr     rax, 47
    jz      4f
    mov     rdi, rsp
    call    UserReturnNonCanonicalRip
    jmp     3b
4:

    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     r11
    pop     r10
    pop     r9
    pop     r8
    pop     rbp
    pop     rdi
    pop     rsi
    pop     rdx
    pop     rcx
    pop     rbx
    pop     rax
    add     rsp, 16             /* discard vec + err */

    test    qword ptr [rsp + 8], 3
    jz      2f
    cmp     byte ptr [rip + g_kpti_active], 0
    jne     kpti_return_to_user         /* swaps the user root + GS, iretq */
    swapgs
2:
    iretq

.size nt_syscall_entry, . - nt_syscall_entry

.section .note.GNU-stack, "", @progbits
