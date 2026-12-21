/*
 * DuetOS — compat-mode SYSCALL refuse stub (IA32_CSTAR, 0xC0000083).
 *
 * On AMD CPUs (including KVM on AMD hosts), a ring-3 task in 32-bit
 * compatibility mode (CS = kUserCode32Selector, 0x3B) that executes
 * `syscall` enters ring 0 at IA32_CSTAR with user RSP, user GS, and
 * (under KPTI) the user CR3 root still live. Intel raises #UD for
 * compat-mode SYSCALL.
 *
 * DuetOS exposes SYSCALL only as a 64-bit Linux-ABI gate (IA32_LSTAR).
 * This stub refuses every compat-mode SYSCALL with -ENOSYS (-38) without
 * trusting caller RSP or GS: it swaps GS, transitions to the kernel CR3
 * root when KPTI is active (using only entry-area slots mapped in both
 * roots), switches to PerCpu::kernel_rsp, builds an iretq frame returning
 * to USER_CS32 (0x3B) / USER_DS32 (0x43) with a zero-extended 32-bit
 * EIP, and returns via kpti_return_to_user (KPTI on) or swapgs; iretq
 * (KPTI off). SYSRET cannot be used because DuetOS's GDT order does not
 * match STAR[63:48] selector arithmetic.
 *
 * Ownership/context: CPU ring-3 -> ring-0 transition only, IF/DF/TF/AC
 * cleared by IA32_SFMASK. No allocation, no locks, no C calls. All GPRs
 * except RAX (-ENOSYS) and upper 32 bits of RCX (already 0 from hardware)
 * are preserved.
 */

.intel_syntax noprefix

/* Selectors — keep in sync with arch/x86_64/gdt.h. */
.set USER_CS32, 0x3B
.set USER_DS32, 0x43

/* PerCpu offsets — keep in sync with cpu/percpu.h. */
.set PERCPU_KERNEL_RSP,       32
.set PERCPU_USER_RSP_SCRATCH, 40

/* KPTI (kpti.h): entry-area slots below the kernel GS base. */
.set KPTI_GS_SCRATCH,     -48
.set KPTI_GS_CNT_SYSCALL, -24
.set CR3_ROOT_PCID_CLEAR, -6145     /* ~(1 << 12 | 1 << 11), keeps bit 63 */

/* .entry.text: mapped in the KPTI user root. */
.section .entry.text, "ax", @progbits
.align 16
.global cstar_compat_syscall_entry
.type cstar_compat_syscall_entry, @function
cstar_compat_syscall_entry:
    /* IBT landing pad: audited by CetAuditKernelEntryLandingPads. */
    endbr64
    swapgs
    cmp     byte ptr [rip + g_kpti_active], 0
    jne     .Lcstar_kpti_enter
.Lcstar_kernel_cr3:
    /* Fence speculative execution past the KPTI branch before gs: accesses. */
    lfence
    mov     gs:[PERCPU_USER_RSP_SCRATCH], rsp
    mov     rsp, gs:[PERCPU_KERNEL_RSP]

    push    USER_DS32
    push    gs:[PERCPU_USER_RSP_SCRATCH]
    btr     r11, 14                     /* never return RFLAGS.NT=1 */
    push    r11                         /* user RFLAGS saved by SYSCALL */
    push    USER_CS32
    mov     ecx, ecx                    /* zero-extend 32-bit compat EIP */
    push    rcx
    mov     rax, -38                    /* -ENOSYS */

    cmp     byte ptr [rip + g_kpti_active], 0
    jne     kpti_return_to_user         /* swaps user root + GS, iretq */
    swapgs
    iretq

.Lcstar_kpti_enter:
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
    jmp     .Lcstar_kernel_cr3
.size cstar_compat_syscall_entry, . - cstar_compat_syscall_entry

.section .note.GNU-stack, "", @progbits
