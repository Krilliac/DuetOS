/*
 * kernel/arch/aarch64/hw/secondary.S
 *
 * Secondary-CPU entry for PSCI CPU_ON (hw/smp.cpp).
 *
 *   PSCI starts the CPU at the physical address of Aarch64SecondaryEntry
 *   with the MMU and caches off, at EL2 or EL1 (EL3 handled too), and
 *   x0 = context_id = physical address of a SecondaryBootBlock (smp.h):
 *
 *     +0x00 mair     +0x08 tcr (EPD0 clear)  +0x10 ttbr0 (identity root PA)
 *     +0x18 ttbr1    +0x20 sctlr             +0x28 stack_top (VA)
 *     +0x30 cpu_local (VA)  +0x38 entry (VA)  +0x40 vbar (VA)
 *
 * Sequence: drop to EL1 exactly like boot.S (same SCR_EL3 / HCR_EL2 /
 * CNTHCTL_EL2 / CPTR_EL2 / ICC_SRE_ELx setup), read the whole block while
 * the MMU is still off (the block may lie outside the identity windows),
 * program MAIR/TCR/TTBR0 (boot.S's early identity tables, still intact in
 * .pgtbl)/TTBR1 (the final kernel tables), enable the MMU, then jump to
 * the high-VA C entry with SP, VBAR_EL1 and TPIDR_EL1 set:
 *   SecondaryMainC(CpuLocal* cpu)  - never returns.
 *
 * The block was cleaned to the point of coherency by the boot CPU, so the
 * non-cacheable MMU-off loads see it. Everything here is PC-relative until
 * the final `br`, so it runs at the physical alias of the kernel image.
 */

#define SCTLR_EL1_RES1   0x30D00800
#define SCTLR_EL2_RES1   0x30C50830
#define HCR_EL2_RW       (1 << 31)
#define SPSR_EL1H_MASKED 0x3C5
#define SPSR_EL2H_MASKED 0x3C9
#define SCR_EL3_VALUE    0x531

    .section .text, "ax", %progbits
    .balign 8
    .globl  Aarch64SecondaryEntry
    .type   Aarch64SecondaryEntry, %function
Aarch64SecondaryEntry:
    msr     daifset, #0xf
    mov     x19, x0                        /* boot block PA */
    mrs     x1, CurrentEL
    ubfx    x1, x1, #2, #2
    mov     x20, x1                        /* entry EL, handed to SecondaryMainC */
    cmp     x1, #3
    b.eq    .Lsec_from_el3
    cmp     x1, #2
    b.eq    .Lsec_from_el2
    b       .Lsec_in_el1

.Lsec_from_el3:
    ldr     x0, =SCR_EL3_VALUE
    msr     scr_el3, x0
    msr     cptr_el3, xzr
    mrs     x0, id_aa64pfr0_el1
    ubfx    x1, x0, #24, #4
    cbz     x1, 1f
    mov     x1, #0xF
    msr     icc_sre_el3, x1
    isb
1:
    ubfx    x1, x0, #8, #4
    cbz     x1, 2f
    ldr     x1, =SCTLR_EL2_RES1
    msr     sctlr_el2, x1
    mov     x1, #SPSR_EL2H_MASKED
    msr     spsr_el3, x1
    adr     x1, .Lsec_from_el2
    msr     elr_el3, x1
    eret
2:
    ldr     x1, =SCTLR_EL1_RES1
    msr     sctlr_el1, x1
    mov     x1, #SPSR_EL1H_MASKED
    msr     spsr_el3, x1
    adr     x1, .Lsec_in_el1
    msr     elr_el3, x1
    eret

.Lsec_from_el2:
    ldr     x0, =HCR_EL2_RW
    msr     hcr_el2, x0
    mrs     x0, cnthctl_el2
    orr     x0, x0, #3
    msr     cnthctl_el2, x0
    msr     cntvoff_el2, xzr
    mrs     x0, midr_el1
    msr     vpidr_el2, x0
    mrs     x0, mpidr_el1
    msr     vmpidr_el2, x0
    mov     x0, #0x33FF
    msr     cptr_el2, x0
    msr     hstr_el2, xzr
    mrs     x0, id_aa64pfr0_el1
    ubfx    x0, x0, #24, #4
    cbz     x0, 3f
    mrs     x0, icc_sre_el2
    mov     x1, #0x9
    orr     x0, x0, x1
    msr     icc_sre_el2, x0
    isb
3:
    ldr     x0, =SCTLR_EL1_RES1
    msr     sctlr_el1, x0
    mov     x0, #SPSR_EL1H_MASKED
    msr     spsr_el2, x0
    adr     x0, .Lsec_in_el1
    msr     elr_el2, x0
    eret

.Lsec_in_el1:
    msr     daifset, #0xf
    msr     spsel, #1
    ldr     x0, =SCTLR_EL1_RES1
    msr     sctlr_el1, x0
    msr     cpacr_el1, xzr                 /* same FP/SIMD trap policy as the boot CPU */
    isb

    ldp     x1, x2, [x19, #0x00]           /* mair, tcr */
    ldp     x3, x4, [x19, #0x10]           /* ttbr0 (identity), ttbr1 (final) */
    ldp     x5, x6, [x19, #0x20]           /* sctlr, stack_top */
    ldp     x7, x8, [x19, #0x30]           /* cpu_local, entry */
    ldr     x9, [x19, #0x40]               /* vbar */

    msr     mair_el1, x1
    msr     tcr_el1, x2
    msr     ttbr0_el1, x3
    msr     ttbr1_el1, x4
    isb
    tlbi    vmalle1
    ic      iallu
    dsb     nsh
    isb
    msr     sctlr_el1, x5
    isb

    mov     sp, x6
    msr     vbar_el1, x9
    msr     tpidr_el1, x7
    isb
    mov     x0, x7
    mov     x1, x20
    mov     x29, xzr
    mov     x30, xzr
    br      x8

    .ltorg
    .size   Aarch64SecondaryEntry, . - Aarch64SecondaryEntry
