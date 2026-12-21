/*
 * DuetOS - ring-3 return-RIP gate fault injection (x86_64), opt-in boot probe.
 *
 * Companion of va_ceiling_probe.cpp (cmdline `va_probe=top-page`). No
 * unprivileged frame writer can hand a return stub a non-canonical RIP, so
 * the stubs' slow path (UserReturnNonCanonicalRip) never runs on a normal
 * boot. These entries build the TrapFrame a ring-3 `syscall` or `int 0x80`
 * would have left on the task's kernel stack, with frame->rip = 2^47, and
 * jump straight to the real return gate of the Linux syscall stub
 * (`linux_syscall_return_gate`) or the shared IDT/native return gate
 * (`isr_user_return_gate` in `exceptions.S`). Expected: the gate refuses
 * the RIP and calls UserReturnNonCanonicalRip; iretq never sees it.
 *
 * VaProbeEnterLinuxReturnGate / VaProbeEnterNativeReturnGate
 *   (user_rip = rdi, user_rsp = rsi, kernel_stack_top = rdx) - [[noreturn]].
 *   Ordinary .text, CPL0, kernel root, kernel GS live (the probe task's
 *   ring-0 entry). IF is cleared first, as on the syscall return path. The
 *   frame is built at the published kernel stack top, exactly where the
 *   stubs build it (PERCPU_KERNEL_RSP), so the gate sees the same layout:
 *   15 GPRs (zero), vector 0x80, error_code 0, then rip, cs, rflags, rsp, ss.
 *   Direct jumps only (no indirect branch, no retpoline).
 */

.intel_syntax noprefix

.set USER_CS, 0x2B
.set USER_DS, 0x33

.macro VA_PROBE_BUILD_SYSCALL_FRAME
    cli
    mov     rsp, rdx
    and     rsp, -16
    push    USER_DS                         /* ss */
    push    rsi                             /* user rsp */
    push    0x202                           /* rflags: IF=1, reserved bit 1 */
    push    USER_CS                         /* cs */
    push    rdi                             /* rip: the value under test */
    push    0                               /* error_code */
    push    0x80                            /* vector: the stubs' syscall tag */
    .rept 15
    push    0                               /* rax .. r15 */
    .endr
    xor     eax, eax
    xor     ecx, ecx
    xor     edx, edx
    xor     esi, esi
    xor     edi, edi
.endm

.section .text
.global VaProbeEnterLinuxReturnGate
.type VaProbeEnterLinuxReturnGate, @function
VaProbeEnterLinuxReturnGate:
    VA_PROBE_BUILD_SYSCALL_FRAME
    jmp     linux_syscall_return_gate
.size VaProbeEnterLinuxReturnGate, . - VaProbeEnterLinuxReturnGate

.global VaProbeEnterNativeReturnGate
.type VaProbeEnterNativeReturnGate, @function
VaProbeEnterNativeReturnGate:
    VA_PROBE_BUILD_SYSCALL_FRAME
    jmp     isr_user_return_gate
.size VaProbeEnterNativeReturnGate, . - VaProbeEnterNativeReturnGate

/* -------------------------------------------------------------------------
 * Ring-3 code for the Linux leg, copied into the probe's user code page
 * (never executed in the kernel). The SIGSEGV handler (SA_SIGINFO: rdi =
 * signo, rsi = siginfo, rdx = ucontext) checks that the gate's slow path
 * delivered SIGSEGV with si_code SI_KERNEL (0x80) and that the interrupted
 * RIP in uc_mcontext (ucontext byte 168) is the injected 2^47, prints one
 * line with write(2) and calls exit_group(0). "] FAIL " in the failure line
 * is a forbidden boot-verdict signature. The restorer is never reached.
 * Position independent (RIP-relative data only).
 * ------------------------------------------------------------------------- */
.section .rodata
.balign 16
.global va_probe_gate_user_code_start
va_probe_gate_user_code_start:
    cmp     edi, 11                         /* SIGSEGV */
    jne     .Lva_probe_bad_frame
    cmp     dword ptr [rsi + 8], 0x80       /* si_code == SI_KERNEL */
    jne     .Lva_probe_bad_frame
    mov     rax, 1
    shl     rax, 47                         /* the injected RIP */
    cmp     qword ptr [rdx + 168], rax      /* uc_mcontext.rip */
    jne     .Lva_probe_bad_frame
    lea     rsi, [rip + .Lva_probe_ok_msg]
    lea     rdx, [rip + .Lva_probe_ok_end]
    sub     rdx, rsi                        /* length */
    jmp     .Lva_probe_report
.Lva_probe_bad_frame:
    lea     rsi, [rip + .Lva_probe_fail_msg]
    lea     rdx, [rip + .Lva_probe_fail_end]
    sub     rdx, rsi                        /* length */
.Lva_probe_report:
    mov     edi, 1                          /* fd 1 */
    mov     eax, 1                          /* write */
    syscall
    mov     eax, 231                        /* exit_group */
    xor     edi, edi
    syscall
    ud2
.global va_probe_gate_user_restorer
va_probe_gate_user_restorer:
    mov     eax, 15                         /* rt_sigreturn */
    syscall
    ud2
.Lva_probe_ok_msg:
    .ascii  "[va-probe] rip-gate linux leg OK: SIGSEGV si_code=SI_KERNEL uc_rip=2^47, handler ran in ring 3\n"
.Lva_probe_ok_end:
.Lva_probe_fail_msg:
    .ascii  "[va-probe] FAIL rip-gate linux leg: unexpected signal frame\n"
.Lva_probe_fail_end:
.global va_probe_gate_user_code_end
va_probe_gate_user_code_end:

.section .note.GNU-stack, "", @progbits
