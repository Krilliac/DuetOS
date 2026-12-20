/*
 * DuetOS — native-ABI syscall entry stub.
 *
 * Counterpart of kernel/subsystems/linux/syscall_entry.S. Same shape:
 * the stub is the target of MSR_LSTAR for tasks whose
 * `Process::abi_flavor` is the native DuetOS ABI. It builds a
 * TrapFrame in the layout `arch::TrapFrame` describes, hands it to
 * `NativeSyscallEntry` (a small extern "C" shim that forwards to
 * `duetos::core::SyscallDispatch`), and returns to user mode via
 * `iretq`.
 *
 * We could re-use `linux_syscall_entry` and branch on a per-CPU
 * "current ABI" cell inside the entry; that would buy a single LSTAR
 * write at boot. The trade-off is a runtime test on every syscall.
 * Splitting the stub keeps each entry path single-purpose and lets
 * the LSTAR target be retargeted on context switch (one wrmsr per
 * switch, ~80 cycles) only on switches that cross an ABI boundary.
 *
 * Selectors and per-CPU offsets are kept in sync with
 * subsystems/linux/syscall_entry.S — both stubs read kernel_rsp /
 * user_rsp_scratch from the same fixed PerCpu offsets, and both
 * iretq to user mode through the GDT entries the SyscallInit
 * MSR_STAR write established.
 */

.intel_syntax noprefix

.set KERNEL_DS, 0x10
.set USER_CS,   0x2B
.set USER_DS,   0x33

.set PERCPU_KERNEL_RSP,       32
.set PERCPU_USER_RSP_SCRATCH, 40

/* KPTI (kpti.h): entry-area slots below the kernel GS base. */
.set KPTI_GS_SCRATCH,     -48
.set KPTI_GS_CNT_SYSCALL, -24
.set CR3_ROOT_PCID_CLEAR, -6145     /* ~(1 << 12 | 1 << 11), keeps bit 63 */

/* .entry.text: mapped in the KPTI user root. */
.section .entry.text, "ax", @progbits
.align 16
.global native_syscall_entry
native_syscall_entry:
    /* Reach the kernel's per-CPU pointer. CPU entered with user GS
     * loaded; swapgs swaps in the kernel pcpu pointer that
     * KERNEL_GS_BASE held. */
    swapgs

    /* KPTI: still on the user root. Park the user RSP in the entry-area
     * scratch slot (mapped in both roots), use RSP as the scratch for the
     * CR3 switch, then rejoin the KPTI-off path on the kernel root. Flags
     * are free here (user RFLAGS is in r11). */
    cmp     byte ptr [rip + g_kpti_active], 0
    jne     .Lnative_kpti_enter
.Lnative_kernel_cr3:
    mov gs:[PERCPU_USER_RSP_SCRATCH], rsp
    mov rsp, gs:[PERCPU_KERNEL_RSP]

    /* Build the iretq portion of the TrapFrame. iretq pops in this
     * order from low to high address: rip, cs, rflags, rsp, ss. We
     * push them in reverse so the resulting layout matches. */
    push    USER_DS
    push    gs:[PERCPU_USER_RSP_SCRATCH]
    push    r11                         /* user rflags (CPU saved) */
    push    USER_CS
    push    rcx                         /* user rip (CPU saved) */

    /* Per-vector portion: error_code = 0, vector = 0x80 so any
     * trace tooling that introspects the frame sees the same tag
     * the int-0x80 path uses. */
    push    0
    push    0x80

    /* GP registers in the TrapFrame order. Mirrors exceptions.S
     * isr_common's GPR push sequence. */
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

    /* SysV ABI: TrapFrame* in rdi. cld per ABI before any C call. */
    mov     rdi, rsp
    cld
    call    NativeSyscallEntry

    /* Ring-3 return gate. A 64-bit iretq to a non-canonical RIP raises
     * #GP at CPL0 after the swapgs below: a kernel crash any user could
     * trigger (a `syscall` ending at 2^47 leaves RCX = 0x800000000000).
     * The user VA ceiling (mm/uaccess_bounds.h) keeps the saved RIP
     * canonical; re-check frame->rip anyway (bits 63..47 must be clear)
     * so no later frame writer can reopen the hole. rax is free scratch:
     * the pop sequence reloads it from the frame. The slow path delivers
     * SIGSEGV or cancels the task and returns only with a canonical RIP;
     * the stack is aligned exactly as for the dispatcher call. */
.Lnative_return_gate:
    /* Global alias for va_ceiling_probe.S, the opt-in boot probe that
     * enters here with an injected non-canonical frame->rip. */
.global native_syscall_return_gate
native_syscall_return_gate:
    mov     rax, [rsp + 136]            /* frame->rip: 15 GPRs + vector + error_code */
    shr     rax, 47
    jnz     .Lnative_return_bad_rip

    /* Frame->rax now carries the return value (or the syscall is
     * one that never returns and SchedExit was called from inside
     * the dispatcher). Pop the frame and iretq back to user. */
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
    add     rsp, 16                     /* discard vector + error_code */

    /* Restore user GS right before iretq. */
    cmp     byte ptr [rip + g_kpti_active], 0
    jne     kpti_return_to_user         /* swaps the user root + GS, iretq */
    swapgs
    iretq

.Lnative_kpti_enter:
    mov     gs:[KPTI_GS_SCRATCH], rsp
    mov     rsp, cr3
    bt      rsp, 11                     /* user PCID => PCID mode */
    jnc     1f
    bts     rsp, 63                     /* keep the kernel PCID's TLB */
1:
    and     rsp, CR3_ROOT_PCID_CLEAR
    mov     cr3, rsp
    mov     rsp, gs:[KPTI_GS_SCRATCH]
    inc     qword ptr gs:[KPTI_GS_CNT_SYSCALL]
    jmp     .Lnative_kernel_cr3

.Lnative_return_bad_rip:
    mov     rdi, rsp
    call    UserReturnNonCanonicalRip
    jmp     .Lnative_return_gate

.size native_syscall_entry, . - native_syscall_entry

.section .note.GNU-stack, "", @progbits
