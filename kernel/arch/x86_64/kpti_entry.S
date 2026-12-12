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
     * Stop here (kernel root live) instead of writing below address 0. */
    ud2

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
    lock inc qword ptr [rip + g_kpti_paranoid_entries]
    pop     rax
    stc
    ret
3:
    pop     rax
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
    iretq
.size kpti_return_to_user, . - kpti_return_to_user

.section .note.GNU-stack, "", @progbits
