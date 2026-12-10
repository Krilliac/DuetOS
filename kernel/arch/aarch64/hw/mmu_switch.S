/*
 * kernel/arch/aarch64/hw/mmu_switch.S
 *
 * void Aarch64ReplaceTtbr1(u64 new_ttbr1_pa, u64 kimage_voffset);
 *
 * Swap the live TTBR1_EL1 root for a new one whose kernel-image mappings
 * are equivalent (same VA -> same PA) but whose block/page shape differs
 * (the early 2 MiB blocks vs the final 4 KiB W^X pages). Changing a live
 * mapping's size without break-before-make risks TLB conflict aborts on
 * real cores, so the swap runs from the TTBR0 identity alias of this code:
 *
 *   1. branch to the identity (PA) alias of label 1 (VA - kimage_voffset)
 *   2. TCR_EL1.EPD1 = 1 (no TTBR1 walks), TLBI VMALLE1  - "break"
 *   3. TTBR1_EL1 = new root, EPD1 = 0, TLBI VMALLE1     - "make"
 *   4. return to the caller's high VA (now served by the new tables)
 *
 * Preconditions: DAIF masked (VBAR and SP are high VAs and are unusable
 * during step 2), TTBR0 still maps this code's PA executable, the new
 * tables are visible to the walker (caller issued DSB ISHST).
 * Clobbers x2-x4. Does not touch the stack.
 */

    .section .text, "ax", %progbits
    .globl  Aarch64ReplaceTtbr1
    .type   Aarch64ReplaceTtbr1, %function
Aarch64ReplaceTtbr1:
    adr     x2, 1f
    sub     x2, x2, x1
    br      x2
1:
    mrs     x3, tcr_el1
    orr     x4, x3, #(1 << 23)             /* EPD1 */
    msr     tcr_el1, x4
    isb
    tlbi    vmalle1
    dsb     ish
    isb
    msr     ttbr1_el1, x0
    isb
    msr     tcr_el1, x3
    isb
    tlbi    vmalle1
    dsb     ish
    isb
    ret
    .size   Aarch64ReplaceTtbr1, . - Aarch64ReplaceTtbr1
