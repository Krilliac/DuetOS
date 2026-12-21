/*
 * DuetOS — Linux-ABI syscall entry stub.
 *
 * Target of MSR_LSTAR on every CPU (never retargeted). Entered by
 * the `syscall` instruction from ring 3. Only a task whose
 * Process::abi_flavor is kAbiLinux gets a handler: LinuxSyscallDispatch
 * returns -ENOSYS to everyone else (arch::SyscallInstrAbiPermitted).
 * On entry:
 *   - CS/SS have been swapped to kernel selectors.
 *   - RFLAGS has been saved to R11 (with SFMASK bits cleared).
 *   - User RIP has been saved to RCX.
 *   - All other GP registers carry user values.
 *   - RSP is still the user RSP. SS is kernel-data already.
 *
 * We cannot `sysret` to return on DuetOS: its GDT places user
 * code and user data in an order incompatible with SYSRET's
 * STAR[63:48] + {8,16} selector arithmetic. We use `iretq`
 * instead — which works with any GDT as long as the iret frame
 * on the stack is well-formed.
 *
 * TrapFrame layout consumed by the C dispatcher (kernel/arch/
 * x86_64/traps.h): from low to high address:
 *   r15, r14, r13, r12, r11, r10, r9, r8,
 *   rbp, rdi, rsi, rdx, rcx, rbx, rax,
 *   vector, error_code,
 *   rip, cs, rflags, rsp, ss
 * — identical to the int-0x80 path so LinuxSyscallDispatch can
 * reuse the TrapFrame shape.
 */

.intel_syntax noprefix

/* Selectors — keep in sync with arch/x86_64/gdt.h. */
.set KERNEL_DS, 0x10
.set USER_CS,   0x2B
.set USER_DS,   0x33

/* PerCpu offsets — keep in sync with cpu/percpu.h's
 * kPerCpuKernelRsp / kPerCpuUserRspScratch constants. */
.set PERCPU_KERNEL_RSP,       32
.set PERCPU_USER_RSP_SCRATCH, 40

/* KPTI (kpti.h): entry-area slots below the kernel GS base. */
.set KPTI_GS_SCRATCH,     -48
.set KPTI_GS_CNT_SYSCALL, -24
.set CR3_ROOT_PCID_CLEAR, -6145     /* ~(1 << 12 | 1 << 11), keeps bit 63 */

/* .entry.text: mapped in the KPTI user root. */
.section .entry.text, "ax", @progbits
.align 16
.global linux_syscall_entry
linux_syscall_entry:
    /* IBT landing pad. SYSCALL is a far transfer into ring 0: with
     * IA32_S_CET.ENDBR_EN set the CPU requires ENDBR64 at the LSTAR
     * target, like at every IDT stub. A 4-byte NOP without CET.
     * CetAuditKernelEntryLandingPads (arch/x86_64/cet.cpp) checks it. */
    endbr64
    /* Swap to kernel GS so we can reach PerCpu. CPU entered with
     * user GS still loaded. */
    swapgs

    /* KPTI: still on the user root. Park the user RSP in the entry-area
     * scratch slot (mapped in both roots), use RSP as the scratch for the
     * CR3 switch, then rejoin the KPTI-off path on the kernel root. Flags
     * are free here (user RFLAGS is in r11). */
    cmp     byte ptr [rip + g_kpti_active], 0
    jne     .Llinux_kpti_enter
.Llinux_kernel_cr3:
    mov gs:[PERCPU_USER_RSP_SCRATCH], rsp
    mov rsp, gs:[PERCPU_KERNEL_RSP]

    /* Build the CPU portion of a TrapFrame (ss, rsp, rflags, cs,
     * rip) in the order the dispatcher + iretq expect. */
    push    USER_DS
    push    gs:[PERCPU_USER_RSP_SCRATCH]
    push    r11                         /* user rflags */
    push    USER_CS
    push    rcx                         /* user rip */

    /* Per-vector stub portion: fake error_code + vector marker.
     * vector = 0x80 so any debug tooling that inspects frames
     * sees the same "syscall-y" tag the int-0x80 path uses. */
    push    0                           /* error_code */
    push    0x80                        /* vector */

    /* GP registers in the TrapFrame order. */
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

    /* Pass TrapFrame* to the C dispatcher. cld per SysV ABI. */
    mov     rdi, rsp
    cld
    call    LinuxSyscallDispatch

    /* Ring-3 return gate. A 64-bit iretq to a non-canonical RIP raises
     * #GP at CPL0 after the swapgs below: a kernel crash any user could
     * trigger (a `syscall` ending at 2^47 leaves RCX = 0x800000000000).
     * The user VA ceiling (mm/uaccess_bounds.h) keeps the saved RIP
     * canonical; re-check frame->rip anyway (bits 63..47 must be clear)
     * so no later frame writer can reopen the hole. rax is free scratch:
     * the pop sequence reloads it from the frame. The slow path delivers
     * SIGSEGV or cancels the task and returns only with a canonical RIP;
     * the stack is aligned exactly as for the dispatcher call. */
.Llinux_return_gate:
    /* Global alias for va_ceiling_probe.S, the opt-in boot probe that
     * enters here with an injected non-canonical frame->rip. */
.global linux_syscall_return_gate
linux_syscall_return_gate:
    mov     rax, [rsp + 136]            /* frame->rip: 15 GPRs + vector + error_code */
    shr     rax, 47
    jnz     .Llinux_return_bad_rip

    /* If the dispatcher returned (i.e. did NOT call SchedExit
     * or similar), frame->rax now carries the syscall's return
     * value. Pop the TrapFrame back into registers, then iretq. */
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
    add     rsp, 16                     /* skip vector + error_code */

    /* Restore user GS right before iretq. */
    cmp     byte ptr [rip + g_kpti_active], 0
    jne     kpti_return_to_user         /* swaps the user root + GS, iretq */
    swapgs
    iretq

.Llinux_kpti_enter:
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
    jmp     .Llinux_kernel_cr3

.Llinux_return_bad_rip:
    mov     rdi, rsp
    call    UserReturnNonCanonicalRip
    jmp     .Llinux_return_gate

.size linux_syscall_entry, . - linux_syscall_entry

/* The stack this code grows is a normal kernel stack — no
 * execute-from-it scenario — but being explicit about
 * no-exec-stack keeps ELF linker warnings quiet on hosts
 * that check it. */
.section .note.GNU-stack, "", @progbits
