/*
 * kernel/arch/aarch64/hw/user/el0_fp.S
 *
 * Embedded EL0 lazy-FP test program [__el0_fp_start, __el0_fp_end),
 * loaded like el0_init.S (one page, PC-relative only) with:
 *   x0 = seed (1 or 2), x1 = pid
 *
 * It makes the FP/SIMD state its own, then yields between checks so a
 * second instance on the same CPU runs in between:
 *   FPCR      = seed << 22 (RMode: 1 = +inf, 2 = -inf)
 *   FPSR.IXC  = set by an inexact FDIV for seed 1 only (cumulative flag)
 *   V1..V30   = lo (seed << 32 | n), hi ~lo
 *   D31       = increment (seed 1: 0.25, seed 2: 0.5), D0 = accumulator
 * 2 warm-up yields, then 40 rounds of: D0 += D31; yield; check FPCR and
 * all of V1..V30.
 * At the end D0 must be 10.0 (seed 1) or 20.0 (seed 2) and FPSR.IXC as
 * set up. Exit code 0 = pass; 10 FPCR lost, 11 a V register lost, 12 bad
 * sum, 13 bad FPSR.
 */

#define SYS_YIELD  1
#define SYS_EXIT   2
#define ROUNDS     40

    .section .rodata.el0_fp_image, "a", %progbits
    .balign 16
    .globl  __el0_fp_start
    .globl  __el0_fp_end
__el0_fp_start:
    mov     x19, x0                        /* seed */
    mov     x8, #SYS_YIELD                 /* 2 warm-up yields: let the */
    svc     #0                             /* partner instance get queued */
    mov     x8, #SYS_YIELD                 /* on this CPU before any FP */
    svc     #0
    lsl     x20, x19, #22                  /* expected FPCR */
    msr     fpcr, x20

    cmp     x19, #1
    b.ne    1f
    fmov    d1, #1.0
    fmov    d2, #3.0
    fdiv    d3, d1, d2                     /* 1/3: inexact -> FPSR.IXC */
1:
    .irp n, 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30
    orr     x10, xzr, x19, lsl #32
    add     x10, x10, #\n
    mvn     x11, x10
    fmov    d\n, x10
    mov     v\n\().d[1], x11
    .endr
    fmov    d31, #0.25
    cmp     x19, #1
    b.eq    2f
    fmov    d31, #0.5
2:
    fmov    d0, xzr
    mov     x21, #ROUNDS

.Lround:
    fadd    d0, d0, d31
    mov     x8, #SYS_YIELD
    svc     #0
    mrs     x9, fpcr
    cmp     x9, x20
    b.ne    .Lbad_fpcr
    .irp n, 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30
    orr     x10, xzr, x19, lsl #32
    add     x10, x10, #\n
    fmov    x12, d\n
    cmp     x12, x10
    b.ne    .Lbad_v
    mvn     x11, x10
    mov     x12, v\n\().d[1]
    cmp     x12, x11
    b.ne    .Lbad_v
    .endr
    subs    x21, x21, #1
    b.ne    .Lround

    movz    x10, #0x4024, lsl #48          /* 10.0 */
    cmp     x19, #1
    b.eq    3f
    movz    x10, #0x4034, lsl #48          /* 20.0 */
3:
    fmov    x12, d0
    cmp     x12, x10
    b.ne    .Lbad_sum

    mrs     x9, fpsr
    and     x9, x9, #0x10                  /* IXC */
    mov     x10, #0x10
    cmp     x19, #1
    b.eq    4f
    mov     x10, #0
4:
    cmp     x9, x10
    b.ne    .Lbad_fpsr

    mov     x0, #0
    b       .Lexit
.Lbad_fpcr:
    mov     x0, #10
    b       .Lexit
.Lbad_v:
    mov     x0, #11
    b       .Lexit
.Lbad_sum:
    mov     x0, #12
    b       .Lexit
.Lbad_fpsr:
    mov     x0, #13
.Lexit:
    mov     x8, #SYS_EXIT
    svc     #0
.Lspin:
    b       .Lspin
    .balign 4
__el0_fp_end:
