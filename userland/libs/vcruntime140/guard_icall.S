/*
 * userland/libs/vcruntime140/guard_icall.S
 *
 * Control Flow Guard (CFG) and eXtended Flow Guard (XFG) indirect-
 * call dispatchers — exported by vcruntime140.dll. MSVC's
 * `/guard:cf` and `/guard:xfg` codegen turns every indirect call
 * site into a tuple:
 *
 *   mov  rax, <target>
 *   call _guard_dispatch_icall          ; or _guard_xfg_dispatch_icall
 *
 * Validation contract:
 *   1. Always reject NULL, the low-64 KiB guard band (`< 0x10000`), and
 *      non-canonical / kernel-half VAs (`rax >> 47 != 0`).
 *   2. When a per-process CFG bitmap is configured (`__duetos_cfg_bitmap != 0`),
 *      verify `rax < __duetos_cfg_bitmap_limit` and check the Windows-layout
 *      CFG bitmap (1 bit per 8-byte slot; bit `(rax >> 3)` for 16-byte-aligned
 *      targets, bit `(rax >> 3) | 1` for unaligned targets). When no bitmap is
 *      configured (`__duetos_cfg_bitmap == 0`, default), existing PE images
 *      continue running without false positives.
 *   3. In `_guard_xfg_dispatch_icall`, when `__duetos_xfg_enforce != 0` and
 *      the call site supplies a non-zero type hash in `r10`, verify that the
 *      8-byte hash immediately preceding the target (`-8(%rax)`) matches `r10`
 *      (with bit 0 masked off per MSVC XFG convention).
 *   4. On any violation, raise a fast-fail trap (`STATUS_STACK_BUFFER_OVERRUN`
 *      in `%ecx`, followed by `ud2`) rather than transferring control.
 *
 * Register discipline: preserves all Win64 argument registers (`rcx`, `rdx`,
 * `r8`, `r9`, `xmm0..xmm3`), `r10` (XFG hash), all callee-saved registers,
 * `rsp`, and `rax` (the call target). Only `r11` is clobbered on the fast path.
 */

    .data
    .balign 8
    .globl  __duetos_cfg_bitmap
__duetos_cfg_bitmap:
    .quad   0

    .globl  __duetos_cfg_bitmap_limit
__duetos_cfg_bitmap_limit:
    .quad   0

    .globl  __duetos_xfg_enforce
__duetos_xfg_enforce:
    .quad   0

    .text

    .globl  _guard_dispatch_icall
    .def    _guard_dispatch_icall; .scl 2; .type 32; .endef
_guard_dispatch_icall:
    /* Reject NULL and the low-64 KiB unmapped/guard band. */
    cmpq    $0x10000, %rax
    jb      .Lcfg_fail

    /* Reject non-canonical and kernel-half addresses (bits 47..63 must be 0). */
    movq    %rax, %r11
    shrq    $47, %r11
    testq   %r11, %r11
    jnz     .Lcfg_fail

    /* Optional CFG bitmap check when configured by the loader/runtime. */
    movq    __duetos_cfg_bitmap(%rip), %r11
    testq   %r11, %r11
    jz      .Lcfg_dispatch

    cmpq    __duetos_cfg_bitmap_limit(%rip), %rax
    jae     .Lcfg_fail

    pushq   %rcx
    movq    %rax, %rcx
    shrq    $3, %rcx                    /* 1 bit per 8-byte granule */
    testq   $0xF, %rax
    jz      .Lcfg_bit_test
    orq     $1, %rcx                    /* unaligned target requires odd bit */
.Lcfg_bit_test:
    btq     %rcx, (%r11)
    popq    %rcx
    jnc     .Lcfg_fail

.Lcfg_dispatch:
    jmpq    *%rax                       /* tail-jump; rax = validated target */

    .globl  _guard_xfg_dispatch_icall
    .def    _guard_xfg_dispatch_icall; .scl 2; .type 32; .endef
_guard_xfg_dispatch_icall:
    /* Same canonical user-range and optional CFG bitmap validation. */
    cmpq    $0x10000, %rax
    jb      .Lcfg_fail

    movq    %rax, %r11
    shrq    $47, %r11
    testq   %r11, %r11
    jnz     .Lcfg_fail

    movq    __duetos_cfg_bitmap(%rip), %r11
    testq   %r11, %r11
    jz      .Lxfg_hash_check

    cmpq    __duetos_cfg_bitmap_limit(%rip), %rax
    jae     .Lcfg_fail

    pushq   %rcx
    movq    %rax, %rcx
    shrq    $3, %rcx
    testq   $0xF, %rax
    jz      .Lxfg_bit_test
    orq     $1, %rcx
.Lxfg_bit_test:
    btq     %rcx, (%r11)
    popq    %rcx
    jnc     .Lcfg_fail

.Lxfg_hash_check:
    /* Enforce XFG type hash at -8(%rax) only when explicitly enabled and
     * the call site passed a non-zero hash in r10. */
    cmpq    $0, __duetos_xfg_enforce(%rip)
    je      .Lcfg_dispatch
    testq   %r10, %r10
    jz      .Lcfg_dispatch
    movq    -8(%rax), %r11
    xorq    %r10, %r11
    andq    $-2, %r11                   /* ignore bit 0 per MSVC XFG mask */
    jnz     .Lcfg_fail
    jmpq    *%rax

.Lcfg_fail:
    movl    $0xC0000409, %ecx           /* STATUS_STACK_BUFFER_OVERRUN (CFG fast-fail) */
    ud2
