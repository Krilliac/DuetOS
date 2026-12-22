/*
 * DuetOS - vector row kernels of the compositor (x86_64).
 *
 * Contract and prototypes: kernel_simd.h. The caller is inside a
 * KernelSimdBegin / KernelSimdEnd section, so every vector register is free
 * to use here. Why assembly: the kernel is compiled with -mgeneral-regs-only,
 * and lifting that for one C++ file would let the compiler use vector
 * registers outside the section.
 *
 * Arithmetic, per 16-bit lane, for the blends:
 *   t = src * a + dst * (255 - a) + 127        (<= 65152, no overflow)
 *   t / 255 = (t * 0x8081 >> 16) >> 7          (exact for every 16-bit t)
 * which is BlendOver() in drivers/video/blend_math.h. At a = 0 it yields dst
 * and at a = 255 it yields src, so no pixel needs a special case.
 *
 * Pixels are loaded and stored in blocks of the vector width, then singly
 * with movd, so nothing outside the given pixels is read or written.
 *
 * Calling convention: SysV AMD64. No stack use, no callee-saved register.
 */

.intel_syntax noprefix

.section .text

.macro SIMD_FUNC name
.balign 32
.global \name
.type \name, @function
\name:
    endbr64
.endm

.macro SIMD_END name
.size \name, . - \name
.endm

/* Fill every dword of \reg with a constant or a GPR (eax is scratch). */
.macro SSE_CONST reg, value
    mov     eax, \value
    movd    \reg, eax
    pshufd  \reg, \reg, 0
.endm

.macro AVX_CONST xreg, yreg, value
    mov     eax, \value
    vmovd   \xreg, eax
    vpbroadcastd \yreg, \xreg
.endm

/* -------------------------------------------------------------------------
 * KernelSimdBlendFill*(rdi dst, rsi count, edx rgb, ecx alpha)
 *
 * mm11 = 0x00FFFFFF, mm12 = 255 - a, mm13 = src * a + 127, mm14 = 0x8081,
 * mm15 = 0.
 * ------------------------------------------------------------------------- */
SIMD_FUNC KernelSimdBlendFillSse2
    pxor    xmm15, xmm15
    SSE_CONST xmm14, 0x80818081
    SSE_CONST xmm11, 0x00FFFFFF
    SSE_CONST xmm2, 0x007F007F
    imul    ecx, ecx, 0x00010001
    movd    xmm1, ecx
    pshufd  xmm1, xmm1, 0
    SSE_CONST xmm12, 0x00FF00FF
    psubw   xmm12, xmm1
    movd    xmm13, edx
    pshufd  xmm13, xmm13, 0
    punpcklbw xmm13, xmm15
    pmullw  xmm13, xmm1
    paddw   xmm13, xmm2
    jmp     2f
    .balign 16
9:
    movdqu  xmm0, xmmword ptr [rdi]
    movdqa  xmm1, xmm0
    punpcklbw xmm0, xmm15
    punpckhbw xmm1, xmm15
    pmullw  xmm0, xmm12
    pmullw  xmm1, xmm12
    paddw   xmm0, xmm13
    paddw   xmm1, xmm13
    pmulhuw xmm0, xmm14
    pmulhuw xmm1, xmm14
    psrlw   xmm0, 7
    psrlw   xmm1, 7
    packuswb xmm0, xmm1
    pand    xmm0, xmm11
    movdqu  xmmword ptr [rdi], xmm0
    add     rdi, 16
2:
    sub     rsi, 4
    jae     9b
    add     rsi, 4
    jz      4f
3:
    movd    xmm0, dword ptr [rdi]
    punpcklbw xmm0, xmm15
    pmullw  xmm0, xmm12
    paddw   xmm0, xmm13
    pmulhuw xmm0, xmm14
    psrlw   xmm0, 7
    packuswb xmm0, xmm0
    pand    xmm0, xmm11
    movd    dword ptr [rdi], xmm0
    add     rdi, 4
    dec     rsi
    jnz     3b
4:
    ret
SIMD_END KernelSimdBlendFillSse2

SIMD_FUNC KernelSimdBlendFillAvx2
    vpxor   xmm15, xmm15, xmm15
    AVX_CONST xmm14, ymm14, 0x80818081
    AVX_CONST xmm11, ymm11, 0x00FFFFFF
    AVX_CONST xmm2, ymm2, 0x007F007F
    imul    ecx, ecx, 0x00010001
    vmovd   xmm1, ecx
    vpbroadcastd ymm1, xmm1
    AVX_CONST xmm12, ymm12, 0x00FF00FF
    vpsubw  ymm12, ymm12, ymm1
    vmovd   xmm13, edx
    vpbroadcastd ymm13, xmm13
    vpunpcklbw ymm13, ymm13, ymm15
    vpmullw ymm13, ymm13, ymm1
    vpaddw  ymm13, ymm13, ymm2
    jmp     2f
    .balign 16
9:
    vmovdqu ymm0, ymmword ptr [rdi]
    vpunpckhbw ymm1, ymm0, ymm15
    vpunpcklbw ymm0, ymm0, ymm15
    vpmullw ymm0, ymm0, ymm12
    vpmullw ymm1, ymm1, ymm12
    vpaddw  ymm0, ymm0, ymm13
    vpaddw  ymm1, ymm1, ymm13
    vpmulhuw ymm0, ymm0, ymm14
    vpmulhuw ymm1, ymm1, ymm14
    vpsrlw  ymm0, ymm0, 7
    vpsrlw  ymm1, ymm1, 7
    vpackuswb ymm0, ymm0, ymm1
    vpand   ymm0, ymm0, ymm11
    vmovdqu ymmword ptr [rdi], ymm0
    add     rdi, 32
2:
    sub     rsi, 8
    jae     9b
    add     rsi, 8
    jz      4f
3:
    vmovd   xmm0, dword ptr [rdi]
    vpunpcklbw xmm0, xmm0, xmm15
    vpmullw xmm0, xmm0, xmm12
    vpaddw  xmm0, xmm0, xmm13
    vpmulhuw xmm0, xmm0, xmm14
    vpsrlw  xmm0, xmm0, 7
    vpackuswb xmm0, xmm0, xmm0
    vpand   xmm0, xmm0, xmm11
    vmovd   dword ptr [rdi], xmm0
    add     rdi, 4
    dec     rsi
    jnz     3b
4:
    vzeroupper
    ret
SIMD_END KernelSimdBlendFillAvx2

/* -------------------------------------------------------------------------
 * KernelSimdBlendRgba*(rdi dst, rsi src, rdx count) -> rax pixels with a != 0
 *
 * mm9 = 0x00FF, mm11 = 0x00FFFFFF, mm13 = 127, mm14 = 0x8081, mm15 = 0.
 * mm4 marks the pixels with alpha 0: they are counted in r9 and keep dst.
 * r8 = original count, rcx = the scratch of the zero count.
 * ------------------------------------------------------------------------- */
SIMD_FUNC KernelSimdBlendRgbaSse2
    pxor    xmm15, xmm15
    SSE_CONST xmm14, 0x80818081
    SSE_CONST xmm13, 0x007F007F
    SSE_CONST xmm11, 0x00FFFFFF
    SSE_CONST xmm9, 0x00FF00FF
    pxor    xmm10, xmm10                    /* zero-alpha pixels, 4 lanes */
    xor     r9d, r9d
    mov     r8, rdx
    jmp     2f
    .balign 16
9:
    movdqu  xmm2, xmmword ptr [rsi]
    movdqa  xmm4, xmm2
    psrld   xmm4, 24
    pcmpeqd xmm4, xmm15
    psubd   xmm10, xmm4
    movmskps eax, xmm4
    cmp     eax, 0x0F
    je      5f                              /* fully transparent: no store */
    movdqu  xmm6, xmmword ptr [rdi]
    movdqa  xmm0, xmm2
    punpcklbw xmm0, xmm15                   /* src, pixels 0-1 */
    pshuflw xmm1, xmm0, 0xFF
    pshufhw xmm1, xmm1, 0xFF                /* their alpha in every lane */
    pmullw  xmm0, xmm1
    pxor    xmm1, xmm9                      /* 255 - a */
    movdqa  xmm3, xmm6
    punpcklbw xmm3, xmm15
    pmullw  xmm3, xmm1
    paddw   xmm0, xmm3
    paddw   xmm0, xmm13
    pmulhuw xmm0, xmm14
    psrlw   xmm0, 7
    punpckhbw xmm2, xmm15                   /* src, pixels 2-3 */
    pshuflw xmm1, xmm2, 0xFF
    pshufhw xmm1, xmm1, 0xFF
    pmullw  xmm2, xmm1
    pxor    xmm1, xmm9
    movdqa  xmm3, xmm6
    punpckhbw xmm3, xmm15
    pmullw  xmm3, xmm1
    paddw   xmm2, xmm3
    paddw   xmm2, xmm13
    pmulhuw xmm2, xmm14
    psrlw   xmm2, 7
    packuswb xmm0, xmm2
    pand    xmm0, xmm11
    pand    xmm6, xmm4                      /* alpha 0 keeps dst's top byte */
    por     xmm0, xmm6
    movdqu  xmmword ptr [rdi], xmm0
5:
    add     rdi, 16
    add     rsi, 16
2:
    sub     rdx, 4
    jae     9b
    add     rdx, 4
    jz      4f
3:
    mov     eax, dword ptr [rsi]
    shr     eax, 24
    jz      6f
    movd    xmm0, dword ptr [rsi]
    punpcklbw xmm0, xmm15
    pshuflw xmm1, xmm0, 0xFF
    pmullw  xmm0, xmm1
    pxor    xmm1, xmm9
    movd    xmm3, dword ptr [rdi]
    punpcklbw xmm3, xmm15
    pmullw  xmm3, xmm1
    paddw   xmm0, xmm3
    paddw   xmm0, xmm13
    pmulhuw xmm0, xmm14
    psrlw   xmm0, 7
    packuswb xmm0, xmm0
    pand    xmm0, xmm11
    movd    dword ptr [rdi], xmm0
    jmp     7f
6:
    inc     r9
7:
    add     rdi, 4
    add     rsi, 4
    dec     rdx
    jnz     3b
4:
    /* Sum the four lane counters. A row has fewer than 2^32 pixels. */
    movdqa  xmm0, xmm10
    psrldq  xmm0, 8
    paddd   xmm10, xmm0
    movdqa  xmm0, xmm10
    psrldq  xmm0, 4
    paddd   xmm10, xmm0
    movd    ecx, xmm10
    mov     rax, r8
    sub     rax, rcx
    sub     rax, r9
    ret
SIMD_END KernelSimdBlendRgbaSse2

SIMD_FUNC KernelSimdBlendRgbaAvx2
    vpxor   xmm15, xmm15, xmm15
    AVX_CONST xmm14, ymm14, 0x80818081
    AVX_CONST xmm13, ymm13, 0x007F007F
    AVX_CONST xmm11, ymm11, 0x00FFFFFF
    AVX_CONST xmm9, ymm9, 0x00FF00FF
    vpxor   xmm10, xmm10, xmm10
    xor     r9d, r9d
    mov     r8, rdx
    jmp     2f
    .balign 16
9:
    vmovdqu ymm2, ymmword ptr [rsi]
    vpsrld  ymm4, ymm2, 24
    vpcmpeqd ymm4, ymm4, ymm15
    vpsubd  ymm10, ymm10, ymm4
    vmovmskps eax, ymm4
    cmp     eax, 0xFF
    je      5f
    vmovdqu ymm6, ymmword ptr [rdi]
    vpunpcklbw ymm0, ymm2, ymm15
    vpshuflw ymm1, ymm0, 0xFF
    vpshufhw ymm1, ymm1, 0xFF
    vpmullw ymm0, ymm0, ymm1
    vpxor   ymm1, ymm1, ymm9
    vpunpcklbw ymm3, ymm6, ymm15
    vpmullw ymm3, ymm3, ymm1
    vpaddw  ymm0, ymm0, ymm3
    vpaddw  ymm0, ymm0, ymm13
    vpmulhuw ymm0, ymm0, ymm14
    vpsrlw  ymm0, ymm0, 7
    vpunpckhbw ymm2, ymm2, ymm15
    vpshuflw ymm1, ymm2, 0xFF
    vpshufhw ymm1, ymm1, 0xFF
    vpmullw ymm2, ymm2, ymm1
    vpxor   ymm1, ymm1, ymm9
    vpunpckhbw ymm3, ymm6, ymm15
    vpmullw ymm3, ymm3, ymm1
    vpaddw  ymm2, ymm2, ymm3
    vpaddw  ymm2, ymm2, ymm13
    vpmulhuw ymm2, ymm2, ymm14
    vpsrlw  ymm2, ymm2, 7
    vpackuswb ymm0, ymm0, ymm2
    vpand   ymm0, ymm0, ymm11
    vpand   ymm6, ymm6, ymm4
    vpor    ymm0, ymm0, ymm6
    vmovdqu ymmword ptr [rdi], ymm0
5:
    add     rdi, 32
    add     rsi, 32
2:
    sub     rdx, 8
    jae     9b
    add     rdx, 8
    jz      4f
3:
    mov     eax, dword ptr [rsi]
    shr     eax, 24
    jz      6f
    vmovd   xmm0, dword ptr [rsi]
    vpunpcklbw xmm0, xmm0, xmm15
    vpshuflw xmm1, xmm0, 0xFF
    vpmullw xmm0, xmm0, xmm1
    vpxor   xmm1, xmm1, xmm9
    vmovd   xmm3, dword ptr [rdi]
    vpunpcklbw xmm3, xmm3, xmm15
    vpmullw xmm3, xmm3, xmm1
    vpaddw  xmm0, xmm0, xmm3
    vpaddw  xmm0, xmm0, xmm13
    vpmulhuw xmm0, xmm0, xmm14
    vpsrlw  xmm0, xmm0, 7
    vpackuswb xmm0, xmm0, xmm0
    vpand   xmm0, xmm0, xmm11
    vmovd   dword ptr [rdi], xmm0
    jmp     7f
6:
    inc     r9
7:
    add     rdi, 4
    add     rsi, 4
    dec     rdx
    jnz     3b
4:
    vextracti128 xmm0, ymm10, 1
    vpaddd  xmm0, xmm0, xmm10
    vpsrldq xmm1, xmm0, 8
    vpaddd  xmm0, xmm0, xmm1
    vpsrldq xmm1, xmm0, 4
    vpaddd  xmm0, xmm0, xmm1
    vmovd   ecx, xmm0
    mov     rax, r8
    sub     rax, rcx
    sub     rax, r9
    vzeroupper
    ret
SIMD_END KernelSimdBlendRgbaAvx2

/* -------------------------------------------------------------------------
 * KernelSimdCopy*(rdi dst, rsi src, rdx count)
 *
 * Plain stores, not non-temporal ones: the snapshot is compared with the
 * shadow on the next frame and should stay in the cache.
 * ------------------------------------------------------------------------- */
SIMD_FUNC KernelSimdCopySse2
    jmp     2f
    .balign 16
9:
    movdqu  xmm0, xmmword ptr [rsi]
    movdqu  xmm1, xmmword ptr [rsi + 16]
    movdqu  xmm2, xmmword ptr [rsi + 32]
    movdqu  xmm3, xmmword ptr [rsi + 48]
    movdqu  xmmword ptr [rdi], xmm0
    movdqu  xmmword ptr [rdi + 16], xmm1
    movdqu  xmmword ptr [rdi + 32], xmm2
    movdqu  xmmword ptr [rdi + 48], xmm3
    add     rsi, 64
    add     rdi, 64
2:
    sub     rdx, 16
    jae     9b
    add     rdx, 16
    jz      4f
3:
    mov     eax, dword ptr [rsi]
    mov     dword ptr [rdi], eax
    add     rsi, 4
    add     rdi, 4
    dec     rdx
    jnz     3b
4:
    ret
SIMD_END KernelSimdCopySse2

SIMD_FUNC KernelSimdCopyAvx2
    jmp     2f
    .balign 16
9:
    vmovdqu ymm0, ymmword ptr [rsi]
    vmovdqu ymm1, ymmword ptr [rsi + 32]
    vmovdqu ymmword ptr [rdi], ymm0
    vmovdqu ymmword ptr [rdi + 32], ymm1
    add     rsi, 64
    add     rdi, 64
2:
    sub     rdx, 16
    jae     9b
    add     rdx, 16
    jz      4f
3:
    mov     eax, dword ptr [rsi]
    mov     dword ptr [rdi], eax
    add     rsi, 4
    add     rdi, 4
    dec     rdx
    jnz     3b
4:
    vzeroupper
    ret
SIMD_END KernelSimdCopyAvx2

/* -------------------------------------------------------------------------
 * KernelSimdBlurRowSse2(rdi out, rsi row, rdx count, rcx radius,
 *                       r8d recip, r9d shift)
 *
 * One pixel per step: xmm8 holds the window sum of the four channels, and
 * each output is (sum + radius) / (2 * radius + 1). Wider vectors do not
 * help, because every sum depends on the one before it.
 * ------------------------------------------------------------------------- */
SIMD_FUNC KernelSimdBlurRowSse2
    pxor    xmm15, xmm15
    SSE_CONST xmm13, 0x00FFFFFF
    imul    r8d, r8d, 0x00010001
    movd    xmm10, r8d
    pshufd  xmm10, xmm10, 0                 /* reciprocal */
    movd    xmm11, r9d                      /* shift count */
    imul    eax, ecx, 0x00010001
    movd    xmm12, eax
    pshufd  xmm12, xmm12, 0                 /* radius = half the window */
    lea     r9, [rdx - 1]                   /* last index */

    /* First window: pixel 0 counts radius + 1 times, then 1..radius. */
    movd    xmm0, dword ptr [rsi]
    punpcklbw xmm0, xmm15
    movdqa  xmm8, xmm0
    pmullw  xmm8, xmm12
    paddw   xmm8, xmm0
    xor     r10d, r10d
9:
    cmp     r10, r9
    adc     r10, 0                          /* min(k, last) */
    movd    xmm0, dword ptr [rsi + r10 * 4]
    punpcklbw xmm0, xmm15
    paddw   xmm8, xmm0
    dec     ecx
    jnz     9b

    /* rcx = index to add, kept at min(x + radius + 1, last) below.
     * r8 = index to remove = max(x - radius, 0), as a signed count. */
    mov     rcx, r10
    movd    r8d, xmm12
    movzx   r8d, r8w
    neg     r8
    xor     r10d, r10d
    .balign 16
2:
    movdqa  xmm1, xmm8
    paddw   xmm1, xmm12
    pmulhuw xmm1, xmm10
    psrlw   xmm1, xmm11
    packuswb xmm1, xmm1
    pand    xmm1, xmm13
    movd    dword ptr [rdi + r10 * 4], xmm1

    cmp     rcx, r9
    adc     rcx, 0
    xor     eax, eax
    test    r8, r8
    cmovns  rax, r8
    movd    xmm0, dword ptr [rsi + rcx * 4]
    punpcklbw xmm0, xmm15
    paddw   xmm8, xmm0
    movd    xmm0, dword ptr [rsi + rax * 4]
    punpcklbw xmm0, xmm15
    psubw   xmm8, xmm0
    inc     r8
    inc     r10
    dec     rdx
    jnz     2b
    ret
SIMD_END KernelSimdBlurRowSse2

/* -------------------------------------------------------------------------
 * KernelSimdBlurColumns*(rdi top, rsi stride, rdx rows, rcx radius,
 *                        r8d recip | shift << 16, r9 ring)
 *
 * The same sum per column, for a whole vector of columns at once. The blur
 * is in place, so each row is saved to the ring before it is overwritten;
 * radius + 1 slots are enough, because the row that leaves the window is
 * radius rows up. Rows above the top repeat row 0 (mm7).
 *
 *   rax = row to add next       r10 = steps until rax reaches the last row
 *   r11 = ring offset           r8  = ring size in bytes
 *   rcx = rows that still remove row 0
 * mm8/mm9 = window sums, mm10 = reciprocal, mm11 = shift, mm12 = radius,
 * mm13 = 0x00FFFFFF, mm15 = 0.
 * ------------------------------------------------------------------------- */
SIMD_FUNC KernelSimdBlurColumnsSse2
    pxor    xmm15, xmm15
    SSE_CONST xmm13, 0x00FFFFFF
    movzx   eax, r8w
    imul    eax, eax, 0x00010001
    movd    xmm10, eax
    pshufd  xmm10, xmm10, 0
    shr     r8d, 16
    movd    xmm11, r8d
    imul    eax, ecx, 0x00010001
    movd    xmm12, eax
    pshufd  xmm12, xmm12, 0
    lea     r8, [rcx + 1]
    shl     r8, 4
    lea     r10, [rdx - 1]

    movdqu  xmm7, xmmword ptr [rdi]
    movdqa  xmm0, xmm7
    movdqa  xmm1, xmm7
    punpcklbw xmm0, xmm15
    punpckhbw xmm1, xmm15
    movdqa  xmm8, xmm0
    movdqa  xmm9, xmm1
    pmullw  xmm8, xmm12
    pmullw  xmm9, xmm12
    paddw   xmm8, xmm0
    paddw   xmm9, xmm1
    mov     rax, rdi
    mov     r11, rcx
9:
    test    r10, r10
    jz      2f
    dec     r10
    add     rax, rsi
2:
    movdqu  xmm0, xmmword ptr [rax]
    movdqa  xmm1, xmm0
    punpcklbw xmm0, xmm15
    punpckhbw xmm1, xmm15
    paddw   xmm8, xmm0
    paddw   xmm9, xmm1
    dec     r11
    jnz     9b                              /* leaves r11 = 0 */
    .balign 16
3:
    movdqu  xmm0, xmmword ptr [rdi]
    movdqu  xmmword ptr [r9 + r11], xmm0
    movdqa  xmm1, xmm8
    movdqa  xmm2, xmm9
    paddw   xmm1, xmm12
    paddw   xmm2, xmm12
    pmulhuw xmm1, xmm10
    pmulhuw xmm2, xmm10
    psrlw   xmm1, xmm11
    psrlw   xmm2, xmm11
    packuswb xmm1, xmm2
    pand    xmm1, xmm13
    movdqu  xmmword ptr [rdi], xmm1
    dec     rdx
    jz      7f

    add     r11, 16
    cmp     r11, r8
    jne     4f
    xor     r11d, r11d
4:
    movdqa  xmm3, xmm7
    test    rcx, rcx
    jz      5f
    dec     rcx
    jmp     6f
5:
    movdqu  xmm3, xmmword ptr [r9 + r11]    /* the oldest slot: radius rows up */
6:
    test    r10, r10
    jz      8f
    dec     r10
    add     rax, rsi
8:
    movdqu  xmm4, xmmword ptr [rax]
    movdqa  xmm5, xmm4
    punpcklbw xmm4, xmm15
    punpckhbw xmm5, xmm15
    paddw   xmm8, xmm4
    paddw   xmm9, xmm5
    movdqa  xmm5, xmm3
    punpcklbw xmm3, xmm15
    punpckhbw xmm5, xmm15
    psubw   xmm8, xmm3
    psubw   xmm9, xmm5
    add     rdi, rsi
    jmp     3b
7:
    ret
SIMD_END KernelSimdBlurColumnsSse2

SIMD_FUNC KernelSimdBlurColumnsAvx2
    vpxor   xmm15, xmm15, xmm15
    AVX_CONST xmm13, ymm13, 0x00FFFFFF
    movzx   eax, r8w
    imul    eax, eax, 0x00010001
    vmovd   xmm10, eax
    vpbroadcastd ymm10, xmm10
    shr     r8d, 16
    vmovd   xmm11, r8d
    imul    eax, ecx, 0x00010001
    vmovd   xmm12, eax
    vpbroadcastd ymm12, xmm12
    lea     r8, [rcx + 1]
    shl     r8, 5
    lea     r10, [rdx - 1]

    vmovdqu ymm7, ymmword ptr [rdi]
    vpunpcklbw ymm0, ymm7, ymm15
    vpunpckhbw ymm1, ymm7, ymm15
    vpmullw ymm8, ymm0, ymm12
    vpmullw ymm9, ymm1, ymm12
    vpaddw  ymm8, ymm8, ymm0
    vpaddw  ymm9, ymm9, ymm1
    mov     rax, rdi
    mov     r11, rcx
9:
    test    r10, r10
    jz      2f
    dec     r10
    add     rax, rsi
2:
    vmovdqu ymm0, ymmword ptr [rax]
    vpunpckhbw ymm1, ymm0, ymm15
    vpunpcklbw ymm0, ymm0, ymm15
    vpaddw  ymm8, ymm8, ymm0
    vpaddw  ymm9, ymm9, ymm1
    dec     r11
    jnz     9b
    .balign 16
3:
    vmovdqu ymm0, ymmword ptr [rdi]
    vmovdqu ymmword ptr [r9 + r11], ymm0
    vpaddw  ymm1, ymm8, ymm12
    vpaddw  ymm2, ymm9, ymm12
    vpmulhuw ymm1, ymm1, ymm10
    vpmulhuw ymm2, ymm2, ymm10
    vpsrlw  ymm1, ymm1, xmm11
    vpsrlw  ymm2, ymm2, xmm11
    vpackuswb ymm1, ymm1, ymm2
    vpand   ymm1, ymm1, ymm13
    vmovdqu ymmword ptr [rdi], ymm1
    dec     rdx
    jz      7f

    add     r11, 32
    cmp     r11, r8
    jne     4f
    xor     r11d, r11d
4:
    vmovdqa ymm3, ymm7
    test    rcx, rcx
    jz      5f
    dec     rcx
    jmp     6f
5:
    vmovdqu ymm3, ymmword ptr [r9 + r11]
6:
    test    r10, r10
    jz      8f
    dec     r10
    add     rax, rsi
8:
    vmovdqu ymm4, ymmword ptr [rax]
    vpunpckhbw ymm5, ymm4, ymm15
    vpunpcklbw ymm4, ymm4, ymm15
    vpaddw  ymm8, ymm8, ymm4
    vpaddw  ymm9, ymm9, ymm5
    vpunpckhbw ymm5, ymm3, ymm15
    vpunpcklbw ymm3, ymm3, ymm15
    vpsubw  ymm8, ymm8, ymm3
    vpsubw  ymm9, ymm9, ymm5
    add     rdi, rsi
    jmp     3b
7:
    vzeroupper
    ret
SIMD_END KernelSimdBlurColumnsAvx2

.section .note.GNU-stack, "", @progbits
