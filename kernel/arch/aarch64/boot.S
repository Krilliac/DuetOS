/*
 * kernel/arch/aarch64/boot.S
 *
 * AArch64 boot entry - QEMU `virt` bring-up tier (x86_64 is primary).
 *
 * Entry contract (Linux arm64 Image boot protocol, which QEMU `-kernel`
 * uses for a flat Image): MMU off, D-cache off, x0 = physical address of
 * the DTB, primary CPU only, at EL3, EL2 or EL1. For an ELF passed to
 * `-kernel` QEMU uses the bare-metal convention instead: x0 = 0 and the
 * DTB sits at the base of RAM - KernelMainAArch64 handles both.
 *
 * Sequence:
 *   1. Park any CPU whose MPIDR.Aff0 != 0 (SMP bring-up is PSCI CPU_ON,
 *      a later pass).
 *   2. Record the entry EL (x19), DTB PA (x20) and the runtime physical
 *      load base of the image (x21, must be 2 MiB aligned - the Image
 *      header requests text_offset 0).
 *   3. EL3 -> EL2 (when implemented) -> EL1, configuring SCR_EL3 /
 *      HCR_EL2 / CNTHCTL_EL2 / CPTR_EL2 / ICC_SRE_EL2 so EL1 owns the
 *      generic timer, FP traps and the GICv3 system-register interface.
 *   4. Build five early 4 KiB-granule tables in .pgtbl (PA, MMU off):
 *        TTBR0 L0[0] -> L1lo           identity
 *        TTBR1 L0[0] -> L1lo           direct map (0xFFFF000000000000+PA)
 *        L1lo[0]      1 GiB device-nGnRnE block  (virt MMIO: GIC, PL011)
 *        L1lo[pa>>30] 1 GiB normal WB block for the kernel's and the
 *                     DTB's 1 GiB windows
 *        TTBR1 L0[511] -> L1k[0] -> L2k[i] 2 MiB normal blocks mapping
 *                     the image at KERNEL_VBASE
 *      The C++ side replaces all of this with exact 4 KiB W^X tables
 *      (hw/mmu.cpp) and drops the identity map once it runs high.
 *   5. MAIR/TCR/TTBRx, TLB + I-cache invalidate, SCTLR_EL1.{M,C,I,SA}.
 *   6. Jump to the high VA, set SP + VBAR_EL1, zero .bss, call
 *      KernelMainAArch64(dtb_pa, entry_el, kernel_phys_base).
 *
 * Context: primary CPU, IRQ/FIQ/SError/Debug masked throughout.
 */

#define SCTLR_EL1_RES1   0x30D00800      /* v8.0 RES1: 29,28,23,22,20,11 */
#define SCTLR_EL1_MMU_ON (SCTLR_EL1_RES1 | (1 << 12) | (1 << 3) | (1 << 2) | (1 << 0)) /* I, SA, C, M */
#define SCTLR_EL2_RES1   0x30C50830
#define HCR_EL2_RW       (1 << 31)
#define SPSR_EL1H_MASKED 0x3C5           /* DAIF masked, M = EL1h */
#define SPSR_EL2H_MASKED 0x3C9           /* DAIF masked, M = EL2h */
#define SCR_EL3_VALUE    0x531           /* NS | RES1(4,5) | HCE | RW */

/* Early block descriptors (4 KiB granule, level 1 = 1 GiB, level 2 = 2 MiB).
 * AttrIndx follows hw/mmu.cpp + mmu_arm64.h MairConfig:
 *   0 = Device-nGnRnE, 1 = Normal NC, 2 = Normal WB RA/WA, 3 = Device-nGnRE. */
#define DESC_BLOCK       0x1
#define DESC_TABLE       0x3
#define BLOCK_NORMAL     (DESC_BLOCK | (2 << 2) | (3 << 8) | (1 << 10)) /* AttrIdx2, ISH, AF */
#define BLOCK_DEVICE_LO  (DESC_BLOCK | (0 << 2) | (1 << 10))           /* AttrIdx0, AF */
#define BLOCK_XN_HI      0x0060000000000000                            /* PXN | UXN */

#define MAIR_VALUE       0x04FF4400
/* T0SZ=T1SZ=16, IRGN/ORGN = WB RA/WA, SH = inner, TG0 = 4K, TG1 = 4K. IPS
 * is filled from ID_AA64MMFR0_EL1.PARange at runtime. */
#define TCR_VALUE_LO     0xB5103510

    .section .text.head, "ax", %progbits
    .globl  _head
    .type   _head, %function
_head:
    /* Linux arm64 Image header (Documentation/arch/arm64/booting.rst). */
    b       _start                         /* code0 */
    .long   0                              /* code1 */
    .quad   0                              /* text_offset: 2 MiB-aligned base + 0 */
    .quad   __kernel_image_size            /* image_size (includes NOBITS) */
    .quad   0xA                            /* flags: LE, 4K pages, place anywhere */
    .quad   0                              /* res2 */
    .quad   0                              /* res3 */
    .quad   0                              /* res4 */
    .long   0x644d5241                     /* magic "ARM\x64" */
    .long   0                              /* res5 (no PE/COFF stub) */
    .size   _head, . - _head

    .section .text.boot, "ax", %progbits
    .globl  _start
    .type   _start, %function
_start:
    msr     daifset, #0xf
    mov     x20, x0                        /* DTB PA (0 when booted as bare-metal ELF) */

    /* Step 1: park secondaries. */
    mrs     x0, mpidr_el1
    and     x0, x0, #0xFF
    cbz     x0, .Lboot_cpu
.Lparked:
    wfe
    b       .Lparked

.Lboot_cpu:
    /* Step 2: runtime physical load base (MMU off: ADRP yields the PA). */
    adrp    x21, _head
    add     x21, x21, #:lo12:_head
    ldr     x0, =0x1FFFFF
    tst     x21, x0
    b.ne    .Lbad_load_address

    mrs     x19, CurrentEL
    ubfx    x19, x19, #2, #2               /* x19 = entry EL (1, 2 or 3) */

    /* Step 3: drop to EL1. */
    cmp     x19, #3
    b.eq    .Lfrom_el3
    cmp     x19, #2
    b.eq    .Lfrom_el2
    b       .Lin_el1

.Lfrom_el3:
    ldr     x0, =SCR_EL3_VALUE
    msr     scr_el3, x0
    msr     cptr_el3, xzr                  /* no FP/SIMD trap to EL3 */
    mrs     x0, id_aa64pfr0_el1
    ubfx    x1, x0, #24, #4                /* GIC system registers implemented? */
    cbz     x1, 1f
    mov     x1, #0xF                       /* ICC_SRE_EL3: SRE | DFB | DIB | Enable */
    msr     icc_sre_el3, x1
    isb
1:
    ubfx    x1, x0, #8, #4                 /* EL2 implemented? */
    cbz     x1, 2f
    ldr     x1, =SCTLR_EL2_RES1
    msr     sctlr_el2, x1
    mov     x1, #SPSR_EL2H_MASKED
    msr     spsr_el3, x1
    adr     x1, .Lfrom_el2
    msr     elr_el3, x1
    eret
2:
    ldr     x1, =SCTLR_EL1_RES1
    msr     sctlr_el1, x1
    mov     x1, #SPSR_EL1H_MASKED
    msr     spsr_el3, x1
    adr     x1, .Lin_el1
    msr     elr_el3, x1
    eret

.Lfrom_el2:
    ldr     x0, =HCR_EL2_RW                /* EL1 is AArch64, no stage-2, E2H = 0 */
    msr     hcr_el2, x0
    mrs     x0, cnthctl_el2
    orr     x0, x0, #3                     /* EL1PCTEN | EL1PCEN */
    msr     cnthctl_el2, x0
    msr     cntvoff_el2, xzr
    mrs     x0, midr_el1
    msr     vpidr_el2, x0
    mrs     x0, mpidr_el1
    msr     vmpidr_el2, x0
    mov     x0, #0x33FF                    /* CPTR_EL2 RES1, TFP = 0 */
    msr     cptr_el2, x0
    msr     hstr_el2, xzr
    mrs     x0, id_aa64pfr0_el1
    ubfx    x0, x0, #24, #4
    cbz     x0, 3f
    mrs     x0, icc_sre_el2
    mov     x1, #0x9                       /* SRE | Enable (EL1 may use ICC_*_EL1) */
    orr     x0, x0, x1
    msr     icc_sre_el2, x0
    isb
3:
    ldr     x0, =SCTLR_EL1_RES1
    msr     sctlr_el1, x0
    mov     x0, #SPSR_EL1H_MASKED
    msr     spsr_el2, x0
    adr     x0, .Lin_el1
    msr     elr_el2, x0
    eret

.Lin_el1:
    msr     daifset, #0xf
    msr     spsel, #1                      /* EL1h: kernel runs on SP_EL1 (vectors 0x200-0x380) */
    ldr     x0, =SCTLR_EL1_RES1            /* known baseline: MMU/caches off */
    msr     sctlr_el1, x0
    msr     cpacr_el1, xzr                 /* trap FP/SIMD at EL1+EL0: tripwire for FP codegen */
    isb

    /* Step 4: early page tables. */
    adrp    x8, __early_pgtbl_start
    add     x8, x8, #:lo12:__early_pgtbl_start
    adrp    x1, __early_pgtbl_end
    add     x1, x1, #:lo12:__early_pgtbl_end

    /* Invalidate the table range BEFORE writing it as well (Linux head.S
     * does the same for init_pg_dir): our stores below bypass the D-cache
     * (SCTLR_EL1.C = 0), but a dirty line for this range left behind by
     * firmware / the bootloader could still be evicted after we write and
     * overwrite the fresh tables. `dc ivac` drops such lines without
     * writing them back. x3 = line size, x4 = line mask (scratch). */
    mrs     x3, ctr_el0
    ubfx    x3, x3, #16, #4                /* DminLine: log2(words) */
    mov     x4, #4
    lsl     x3, x4, x3                     /* bytes per D-cache line */
    sub     x4, x3, #1
    bic     x0, x8, x4
.Linval_pgtbl_pre:
    dc      ivac, x0
    add     x0, x0, x3
    cmp     x0, x1
    b.lo    .Linval_pgtbl_pre
    dsb     sy

    mov     x0, x8
.Lzero_pgtbl:
    stp     xzr, xzr, [x0], #16
    cmp     x0, x1
    b.lo    .Lzero_pgtbl

    add     x9,  x8, #0x1000               /* L1lo  */
    add     x10, x8, #0x2000               /* L0 hi (TTBR1) */
    add     x11, x8, #0x3000               /* L1k   */
    add     x12, x8, #0x4000               /* L2k   */

    orr     x0, x9, #DESC_TABLE
    str     x0, [x8]                       /* TTBR0 L0[0]  -> L1lo (identity) */
    str     x0, [x10]                      /* TTBR1 L0[0]  -> L1lo (direct map) */

    ldr     x0, =(BLOCK_DEVICE_LO | BLOCK_XN_HI)
    str     x0, [x9]                       /* L1lo[0] = PA 0..1 GiB device */

    ldr     x2, =BLOCK_NORMAL
    lsr     x3, x21, #30                   /* kernel's 1 GiB window */
    cmp     x3, #512
    b.hs    .Lbad_load_address
    lsl     x0, x3, #30
    orr     x0, x0, x2
    str     x0, [x9, x3, lsl #3]

    cbz     x20, 4f                        /* DTB's 1 GiB window (if passed) */
    lsr     x3, x20, #30
    cmp     x3, #512
    b.hs    4f
    cbz     x3, 4f                         /* never turn the MMIO GiB into normal memory */
    lsl     x0, x3, #30
    orr     x0, x0, x2
    str     x0, [x9, x3, lsl #3]
4:
    orr     x0, x11, #DESC_TABLE
    str     x0, [x10, #(511 * 8)]          /* TTBR1 L0[511] -> L1k */
    orr     x0, x12, #DESC_TABLE
    str     x0, [x11]                      /* L1k[0] -> L2k */

    ldr     x3, =__kernel_image_size       /* multiple of 2 MiB (linker.ld) */
    lsr     x3, x3, #21                    /* number of 2 MiB blocks */
    mov     x4, x21
    mov     x5, x12
.Lmap_kernel:
    orr     x0, x4, x2
    str     x0, [x5], #8
    add     x4, x4, #0x200000
    subs    x3, x3, #1
    b.ne    .Lmap_kernel

    /* The tables were written with the D-cache off (non-cacheable); drop
     * any stale lines so the cacheable table walk sees memory. */
    mrs     x3, ctr_el0
    ubfx    x3, x3, #16, #4                /* DminLine: log2(words) */
    mov     x4, #4
    lsl     x3, x4, x3                     /* bytes per D-cache line */
    sub     x4, x3, #1
    bic     x0, x8, x4
.Linval_pgtbl:
    dc      ivac, x0
    add     x0, x0, x3
    cmp     x0, x1
    b.lo    .Linval_pgtbl
    dsb     sy

    /* Step 5: translation regime. */
    ldr     x0, =MAIR_VALUE
    msr     mair_el1, x0
    ldr     x0, =TCR_VALUE_LO
    mrs     x1, id_aa64mmfr0_el1
    and     x1, x1, #0xF                   /* PARange */
    cmp     x1, #5
    b.ls    5f
    mov     x1, #5                         /* cap IPS at 48 bits (no 52-bit LPA) */
5:
    bfi     x0, x1, #32, #3                /* TCR_EL1.IPS */
    msr     tcr_el1, x0
    msr     ttbr0_el1, x8
    msr     ttbr1_el1, x10
    isb
    tlbi    vmalle1
    ic      iallu
    dsb     nsh
    isb
    ldr     x0, =SCTLR_EL1_MMU_ON
    msr     sctlr_el1, x0
    isb

    /* Step 6: continue at the linked (high) VA. */
    ldr     x0, =.Lhigh
    br      x0

.Lhigh:
    ldr     x0, =__boot_stack_top
    mov     sp, x0
    ldr     x0, =vectors
    msr     vbar_el1, x0
    isb

    ldr     x0, =__bss_start
    ldr     x1, =__bss_end
.Lzero_bss:
    cmp     x0, x1
    b.hs    .Lbss_done
    stp     xzr, xzr, [x0], #16
    b       .Lzero_bss
.Lbss_done:

    mov     x29, xzr                       /* terminate frame-pointer chain */
    mov     x30, xzr
    mov     x0, x20                        /* dtb_pa */
    mov     x1, x19                        /* entry EL */
    mov     x2, x21                        /* kernel_phys_base */
    bl      KernelMainAArch64

.Lkernel_returned:
    wfe
    b       .Lkernel_returned

.Lbad_load_address:
    /* MMU off: poke QEMU virt's PL011 data register directly so a
     * misplaced image is not a silent hang, then park. */
    ldr     x0, =0x09000000
    adr     x1, .Lbad_load_msg
6:
    ldrb    w2, [x1], #1
    cbz     w2, .Lparked
    str     w2, [x0]
    b       6b

.Lbad_load_msg:
    .asciz  "\r\nDuetOS aarch64: image not at a 2 MiB-aligned PA below 512 GiB; halting\r\n"
    .balign 4
    .ltorg
    .size   _start, . - _start
