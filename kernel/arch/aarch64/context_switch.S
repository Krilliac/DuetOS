/*
 * kernel/arch/aarch64/context_switch.S
 *
 * AArch64 kernel-thread context switch (the scheduler's switch, called
 * from hw/sched.cpp): save the outgoing thread's callee-saved GPRs + SP +
 * return address into its context block, load the incoming thread's, and
 * return on the incoming thread's stack.
 *
 *   void AArch64ContextSwitch(ThreadContext* save,
 *                             ThreadContext* load);
 *
 *   AAPCS64: x0 = save, x1 = load. Only x19-x30 and SP are saved;
 *   the caller-saved registers are already dead across this call.
 *   d8-d15 (AAPCS64 callee-saved FP) are not saved: the kernel is
 *   built -mgeneral-regs-only and never holds a value in an FP/SIMD
 *   register. EL0 FP/SIMD state is switched lazily by hw/fpsimd.cpp:
 *   FpSwitchOut saves Q0-Q31/FPCR/FPSR (hw/fpsimd.S) at switch-out
 *   and clears CPACR_EL1.FPEN; the thread's next FP access traps
 *   (EC 0x07) into FpTrapEl0, which restores it.
 *
 * Context block layout (ThreadContext in hw/sched.h must use the
 * same offsets; this file is the source of truth):
 *
 *   [+0x00] x19
 *   [+0x08] x20
 *   [+0x10] x21
 *   [+0x18] x22
 *   [+0x20] x23
 *   [+0x28] x24
 *   [+0x30] x25
 *   [+0x38] x26
 *   [+0x40] x27
 *   [+0x48] x28
 *   [+0x50] x29 (fp)
 *   [+0x58] x30 (lr)
 *   [+0x60] sp
 *   [+0x68] (reserved - alignment)
 *
 * 112 bytes total, 16-byte aligned.
 *
 * TPIDR_EL1 holds this CPU's CpuLocal pointer (hw/percpu.h), which is
 * per-CPU, not per-thread state, so it is deliberately not swapped.
 *
 * GAP: TPIDR_EL0 (EL0 thread pointer / TLS) is not saved or restored
 *   per thread - revisit with Roadmap "aarch64: per-thread TPIDR_EL0
 *   (EL0 TLS)".
 * GAP: SVE/SME register state is not handled - revisit when EL0 may
 *   use SVE/SME on FEAT_SVE/FEAT_SME cores (lazy FP covers V0-V31 only).
 */

    .section .text, "ax", %progbits

    .globl  AArch64ContextSwitch
    .type   AArch64ContextSwitch, %function
AArch64ContextSwitch:
    /* Save outgoing into [x0]. stp encodes (reg-pair, base+imm). */
    stp     x19, x20, [x0, #0x00]
    stp     x21, x22, [x0, #0x10]
    stp     x23, x24, [x0, #0x20]
    stp     x25, x26, [x0, #0x30]
    stp     x27, x28, [x0, #0x40]
    stp     x29, x30, [x0, #0x50]
    mov     x9, sp
    str     x9, [x0, #0x60]

    /* Load incoming from [x1]. */
    ldp     x19, x20, [x1, #0x00]
    ldp     x21, x22, [x1, #0x10]
    ldp     x23, x24, [x1, #0x20]
    ldp     x25, x26, [x1, #0x30]
    ldp     x27, x28, [x1, #0x40]
    ldp     x29, x30, [x1, #0x50]
    ldr     x9, [x1, #0x60]
    mov     sp, x9

    /* Resume on the loaded thread. x30 = the saved LR, so this
     * ret returns into whoever previously called us on that
     * thread's stack - i.e. the kernel scheduler's call site. */
    ret
    .size   AArch64ContextSwitch, . - AArch64ContextSwitch
