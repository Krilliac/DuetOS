/*
 * DuetOS - KPTI entry / exit trampolines (x86_64).
 *
 * Lives in `.entry.text`, which the user page-table root maps (read-only,
 * executable) together with `.kpti_entry_data` and each CPU's entry area.
 * Only reached when g_kpti_active != 0; the KPTI-off paths never call in.
 * See kpti.h for the per-CPU entry-area layout and mm/kpti_roots.h for
 * the CR3 encoding (bit 12 = user root, bit 11 = user PCID, bit 63 =
 * NOFLUSH).
 *
 * Slot offsets mirror kpti.h (static_asserted in kpti.cpp).
 */

.intel_syntax noprefix

.set KPTI_GS_FLUSH,       -56
.set KPTI_GS_TRAMP_TOP,   -40
.set KPTI_GS_CNT_EXIT,    -16
.set KPTI_SLOT_RSP0,       0       /* from tramp_top */
.set KPTI_SLOT_CNT_IDT,    32
.set KPTI_SLOT_CNT_EXC,    56
.set CR3_ROOT_PCID_CLEAR, -6145    /* ~(1 << 12 | 1 << 11), sign-extended: keeps bit 63 */

.section .entry.text, "ax", @progbits

/* -------------------------------------------------------------------------
 * kpti_idt_entry - first thing every IDT stub (isr_common, nt_syscall_entry)
 * calls under KPTI, after pushing vector + error code and before touching
 * any kernel data.
 *
 * On entry:  [rsp+0]  return address
 *            [rsp+8]  vector         [rsp+16] error code
 *            [rsp+24] rip  [rsp+32] cs  [rsp+40] rflags  [rsp+48] rsp  [rsp+56] ss
 *
 * Ring-3 entry: the user root is live and the CPU delivered the frame onto
 * this CPU's trampoline stack (TSS.rsp0 = tramp_top, 16-aligned, so the
 * frame above sits exactly at tramp_top - 64). Switch CR3 to the kernel
 * root (NOFLUSH when PCID is on), then move the 10 qwords (saved rbx/rax,
 * return address, vector, error code, iret frame) onto the task's kernel
 * stack (real RSP0 from the entry-area slot) so the TrapFrame layout is
 * identical to a KPTI-off entry. IST vectors (2 NMI, 8 #DF, 18 #MC, per
 * boot_bringup's IdtSetIst calls; asserted by the KPTI self-test) keep
 * their IST frame: the IST stacks are mapped in both roots.
 *
 * Ring-0 entry (paranoid): a CPL0 interrupt may arrive while a user root
 * is live (NMI/#MC/#DB or a fault inside an entry/exit window). If CR3
 * bit 12 is set, switch to the kernel root and return CF=1 so isr_common
 * restores the user root before its iretq. Otherwise CF=0.
 *
 * Bad iret (Linux fixup_bad_iret): #NP/#SS/#GP raised BY the iretq in
 * kpti_return_to_user arrives at CPL0 on the ~8 KiB trampoline stack, with
 * the user GS base already swapped in and the user iretq frame at the
 * interrupted RSP (= tramp_top - 40). The kernel cannot finish that return,
 * and the trap path's dump code needs more stack than the trampoline has.
 * Rebuild the entry as a ring-3 fault instead: the same 10-qword frame the
 * ring-3 path builds, on the task's kernel stack, but with the USER iretq
 * frame (rip, cs, rflags, rsp, ss) in place of the CPL0 one. isr_common
 * then sees a ring-3 frame, swaps GS back to the kernel's, and TrapDispatch
 * handles a user-mode fault at the user RIP (the task is signalled or
 * killed, never the kernel). CF=0: the return goes out through
 * kpti_return_to_user like any ring-3 entry.
 *
 * Preserves every GPR. Clobbers arithmetic flags (the interrupted RFLAGS
 * is in the hardware frame). IF is 0 (interrupt gates only).
 * ------------------------------------------------------------------------- */
.align 16
.global kpti_idt_entry
.type kpti_idt_entry, @function
kpti_idt_entry:
    test    qword ptr [rsp + 32], 3
    jz      .Lkie_ring0

    push    rax
    push    rbx
    mov     rax, cr3
    bt      rax, 11                         /* user PCID => PCID mode */
    jnc     1f
    bts     rax, 63                         /* keep the kernel PCID's TLB */
1:
    and     rax, CR3_ROOT_PCID_CLEAR
    mov     cr3, rax

    /* Frame offsets now +16 (rbx, rax pushed): vector at [rsp+24]. */
    mov     rax, [rsp + 24]
    cmp     rax, 2
    je      .Lkie_done
    cmp     rax, 8
    je      .Lkie_done
    cmp     rax, 18
    je      .Lkie_done

    /* On the trampoline stack: tramp_top = rsp + 80. */
    inc     qword ptr [rsp + 80 + KPTI_SLOT_CNT_IDT]
    cmp     rax, 32
    jae     2f
    inc     qword ptr [rsp + 80 + KPTI_SLOT_CNT_EXC]
2:
    mov     rax, [rsp + 80 + KPTI_SLOT_RSP0]
    test    rax, rax
    jz      .Lkie_no_rsp0
    sub     rax, 80
    mov     rbx, [rsp + 0]
    mov     [rax + 0], rbx
    mov     rbx, [rsp + 8]
    mov     [rax + 8], rbx
    mov     rbx, [rsp + 16]
    mov     [rax + 16], rbx
    mov     rbx, [rsp + 24]
    mov     [rax + 24], rbx
    mov     rbx, [rsp + 32]
    mov     [rax + 32], rbx
    mov     rbx, [rsp + 40]
    mov     [rax + 40], rbx
    mov     rbx, [rsp + 48]
    mov     [rax + 48], rbx
    mov     rbx, [rsp + 56]
    mov     [rax + 56], rbx
    mov     rbx, [rsp + 64]
    mov     [rax + 64], rbx
    mov     rbx, [rsp + 72]
    mov     [rax + 72], rbx
    mov     rsp, rax
.Lkie_done:
    pop     rbx
    pop     rax
    clc
    ret

.Lkie_no_rsp0:
    /* A ring-3 entry with no task kernel stack published: a scheduler bug.
     * Stop here (kernel root live) instead of writing below address 0. The
     * #UD panics; it must not run on this CPU's trampoline stack (under 8 KiB,
     * with an unrelated direct-map frame below it), and the kernel GS is not
     * live to find a per-CPU stack, so the first CPU here takes a dedicated
     * kernel-only panic stack. A second CPU arriving concurrently halts with
     * IF=0 rather than share it. */
    lock bts dword ptr [rip + kpti_no_rsp0_taken], 0
    jc      6f
    lea     rsp, [rip + kpti_no_rsp0_stack_top]
    ud2
6:
    hlt
    jmp     6b

.Lkie_ring0:
    push    rax
    mov     rax, cr3
    bt      rax, 12
    jnc     3f                              /* kernel root: CF = 0 */
    bt      rax, 11
    jnc     4f
    bts     rax, 63
4:
    and     rax, CR3_ROOT_PCID_CLEAR
    mov     cr3, rax

    /* Frame offsets now +8 (rax pushed): vector [rsp+16], rip [rsp+32]. */
    lea     rax, [rip + .Lkpti_iretq]
    cmp     rax, [rsp + 32]
    jne     5f
    mov     rax, [rsp + 16]
    cmp     rax, 11                         /* #NP */
    je      .Lkie_bad_iret
    cmp     rax, 12                         /* #SS */
    je      .Lkie_bad_iret
    cmp     rax, 13                         /* #GP */
    je      .Lkie_bad_iret
5:
    lock inc qword ptr [rip + g_kpti_paranoid_entries]
    pop     rax
    stc
    ret
3:
    pop     rax
    ret

.Lkie_bad_iret:
    push    rbx
    push    rcx
    /* [rsp+0] rcx  [rsp+8] rbx  [rsp+16] rax  [rsp+24] ret  [rsp+32] vector
     * [rsp+40] error  [rsp+48..80] CPL0 frame (rip cs rflags rsp ss).
     * The CPL0 frame's rsp is the user iretq frame; tramp_top = it + 40. */
    mov     rbx, [rsp + 72]
    mov     rax, [rbx + 40 + KPTI_SLOT_RSP0]
    test    rax, rax
    jz      .Lkie_no_rsp0
    inc     qword ptr [rbx + 40 + KPTI_SLOT_CNT_IDT]
    inc     qword ptr [rbx + 40 + KPTI_SLOT_CNT_EXC]
    lock inc qword ptr [rip + g_kpti_bad_iret_entries]
    sub     rax, 80
    mov     rcx, [rsp + 8]                  /* saved rbx */
    mov     [rax + 0], rcx
    mov     rcx, [rsp + 16]                 /* saved rax */
    mov     [rax + 8], rcx
    mov     rcx, [rsp + 24]                 /* return into the IDT stub */
    mov     [rax + 16], rcx
    mov     rcx, [rsp + 32]                 /* vector */
    mov     [rax + 24], rcx
    mov     rcx, [rsp + 40]                 /* error code */
    mov     [rax + 32], rcx
    mov     rcx, [rbx + 0]                  /* user rip */
    mov     [rax + 40], rcx
    mov     rcx, [rbx + 8]                  /* user cs */
    mov     [rax + 48], rcx
    mov     rcx, [rbx + 16]                 /* user rflags */
    mov     [rax + 56], rcx
    mov     rcx, [rbx + 24]                 /* user rsp */
    mov     [rax + 64], rcx
    mov     rcx, [rbx + 32]                 /* user ss */
    mov     [rax + 72], rcx
    pop     rcx
    mov     rsp, rax
    pop     rbx
    pop     rax
    clc
    ret
.size kpti_idt_entry, . - kpti_idt_entry

/* -------------------------------------------------------------------------
 * kpti_return_to_user - common tail of every return to ring 3 under KPTI.
 * Jumped to (not called) with:
 *   IF = 0, kernel GS base live, kernel root in CR3,
 *   [rsp] = iretq frame (rip, cs, rflags, rsp, ss) for a CPL3 target,
 *   every GPR already holding its final user value.
 *
 * Copies the iretq frame (plus two scratch registers) onto this CPU's
 * trampoline stack, loads the user root (NOFLUSH unless the entry area's
 * flush-pending slot asks for a user-PCID flush), restores the scratch
 * registers, swapgs, iretq. Nothing after the CR3 write touches memory
 * outside the trampoline stack.
 * ------------------------------------------------------------------------- */
.align 16
.global kpti_return_to_user
.type kpti_return_to_user, @function
kpti_return_to_user:
    /* Every caller reaches here past a conditional on g_kpti_active, some
     * just after a swapgs. Fence so a mispredicted KPTI-off path cannot run
     * the GS-relative loads below with the user GS base (Spectre-v1
     * swapgs). Negligible next to the CR3 write. */
    lfence
    push    rax
    push    rbx
    mov     rax, gs:[KPTI_GS_TRAMP_TOP]
    sub     rax, 56
    mov     rbx, [rsp + 0]
    mov     [rax + 0], rbx
    mov     rbx, [rsp + 8]
    mov     [rax + 8], rbx
    mov     rbx, [rsp + 16]
    mov     [rax + 16], rbx
    mov     rbx, [rsp + 24]
    mov     [rax + 24], rbx
    mov     rbx, [rsp + 32]
    mov     [rax + 32], rbx
    mov     rbx, [rsp + 40]
    mov     [rax + 40], rbx
    mov     rbx, [rsp + 48]
    mov     [rax + 48], rbx
    mov     rsp, rax
    inc     qword ptr gs:[KPTI_GS_CNT_EXIT]

    mov     rax, cr3
    or      rax, 0x1000                     /* user root */
    cmp     byte ptr [rip + g_kpti_pcid], 0
    je      2f
    or      rax, 0x800                      /* user PCID */
    cmp     qword ptr gs:[KPTI_GS_FLUSH], 0
    jne     1f
    bts     rax, 63                         /* keep the user PCID's TLB */
    jmp     2f
1:
    mov     qword ptr gs:[KPTI_GS_FLUSH], 0 /* this load drops the user PCID */
2:
    mov     cr3, rax
    pop     rbx
    pop     rax
    swapgs
.Lkpti_iretq:                               /* bad-iret fixup target, see kpti_idt_entry */
    iretq
.size kpti_return_to_user, . - kpti_return_to_user

/* -------------------------------------------------------------------------
 * KptiBadIretProbeEnter(user_rip = rdi, user_rsp = rsi) - [[noreturn]].
 * Boot fault injection for the bad-iret conversion (kpti_bad_iret_probe.cpp).
 * Ordinary .text: runs at CPL0 under the kernel root with the kernel GS
 * live, and jumps into kpti_return_to_user with an iretq frame whose SS is
 * the null selector. iretq to CPL3 with SS = 0 raises #GP(0) at CPL0 on
 * kpti_return_to_user's iretq, which kpti_idt_entry re-delivers as a ring-3
 * #GP on this task's kernel stack.
 * ------------------------------------------------------------------------- */
.section .text
.global KptiBadIretProbeEnter
.type KptiBadIretProbeEnter, @function
KptiBadIretProbeEnter:
    cli
    push    0                               /* SS: null selector -> #GP(0) */
    push    rsi                             /* user RSP */
    push    0x202                           /* RFLAGS: IF=1, reserved=1 */
    push    0x2B                            /* CS = kUserCodeSelector */
    push    rdi                             /* user RIP */
    xor     eax, eax
    xor     ebx, ebx
    xor     ecx, ecx
    xor     edx, edx
    xor     ebp, ebp
    xor     esi, esi
    xor     edi, edi
    xor     r8d,  r8d
    xor     r9d,  r9d
    xor     r10d, r10d
    xor     r11d, r11d
    xor     r12d, r12d
    xor     r13d, r13d
    xor     r14d, r14d
    xor     r15d, r15d
    jmp     kpti_return_to_user
.size KptiBadIretProbeEnter, . - KptiBadIretProbeEnter

/* Panic stack for .Lkie_no_rsp0 (kernel root only; never in the entry set). */
.section .bss
.align 16
kpti_no_rsp0_taken:
    .skip 16
kpti_no_rsp0_stack:
    .skip 16384
kpti_no_rsp0_stack_top:

.section .note.GNU-stack, "", @progbits
