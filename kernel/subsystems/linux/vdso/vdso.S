/*
 * kernel/subsystems/linux/vdso/vdso.S
 *
 * DuetOS Linux-ABI vDSO — v2: a real ELF shared object.
 *
 * tools/build/build-linux-vdso.sh assembles this file with
 * -DDUETOS_VDSO_BUILD, links it with vdso.lds into a one-PT_LOAD
 * ET_DYN image (linux-vdso.so.1, symbol version LINUX_2.6, DT_HASH +
 * DT_GNU_HASH, no dynamic relocations), strips it and embeds the
 * WHOLE ELF file (<= 4096 bytes). The kernel maps it read+exec at
 * kLinuxVdsoBaseVa and passes that address to the process as
 * AT_SYSINFO_EHDR, so glibc / musl resolve __vdso_* through the
 * dynamic symbol table. The image is linked at base 0 and its one
 * PT_LOAD starts at file offset 0, so file offset == vaddr ==
 * offset from the mapping base; the generated kOffLinuxVdso*
 * constants keep their old meaning (byte offset from the base).
 *
 * The kernel's CMake glob also compiles this file into the kernel
 * image; without DUETOS_VDSO_BUILD it assembles to nothing.
 *
 * Exports (all version LINUX_2.6, plus plain-name aliases):
 *
 *   __kernel_rt_sigreturn   — signal return trampoline (SYS_rt_sigreturn).
 *   __vdso_clock_gettime    — fast path for CLOCK_REALTIME(_COARSE) and
 *                             CLOCK_MONOTONIC(_RAW/_COARSE); CLOCK_BOOTTIME
 *                             (MONOTONIC + S3 sleep) and every other clock
 *                             -> SYS_clock_gettime.
 *   __vdso_gettimeofday     — fast path when tz == NULL.
 *   __vdso_time             — fast path.
 *   __vdso_getcpu           — always SYS_getcpu (the kernel publishes no
 *                             IA32_TSC_AUX / RDPID cpu number).
 *
 * Fast path: the vvar page one page BELOW the image (see
 * kernel/mm/vdso_vvar.h for the layout and the seqlock protocol):
 *     ns = base + ((rdtsc - tsc_base) * mult) >> shift
 * When vvar.mode == 0 (TSC not invariant / not calibrated / not yet
 * enabled) every entry issues the real syscall with its original
 * arguments.
 *
 * Register use: SysV; only caller-saved registers (rax, rcx, rdx,
 * r8-r11) are clobbered; rdi/rsi are preserved for the fallback.
 */

#ifdef DUETOS_VDSO_BUILD

#define VVAR_SEQ        0
#define VVAR_MODE       4
#define VVAR_TSC_BASE   8
#define VVAR_MONO_BASE  16
#define VVAR_REAL_BASE  24
#define VVAR_MULT       32
#define VVAR_SHIFT      40

#define NSEC_PER_SEC    1000000000

    .text

    /* ---------------- __kernel_rt_sigreturn ---------------- */
    .globl  __kernel_rt_sigreturn
    .type   __kernel_rt_sigreturn, @function
    .balign 16
__kernel_rt_sigreturn:
    movq    $15, %rax           /* Linux SYS_rt_sigreturn */
    syscall
    ud2                         /* unreachable on success */
    .size   __kernel_rt_sigreturn, . - __kernel_rt_sigreturn

    /* ---------------- read_ns (internal) ----------------
     * In:  %r8 = VVAR_MONO_BASE or VVAR_REAL_BASE.
     * Out: CF clear -> %rax = nanoseconds of that clock.
     *      CF set   -> fast path unavailable (mode == 0).
     * Clobbers rax, rcx, rdx, r9, r10, r11. */
    .balign 16
.Lread_ns:
    leaq    __ehdr_start(%rip), %r9
    subq    $4096, %r9          /* vvar page sits right below the image */
1:
    movl    VVAR_SEQ(%r9), %r10d
    testl   $1, %r10d
    jnz     4f                  /* writer active: spin */
    movl    VVAR_MODE(%r9), %eax
    testl   %eax, %eax
    jz      5f
    lfence                      /* rdtsc must not run ahead of the seq load */
    rdtsc
    shlq    $32, %rdx
    orq     %rdx, %rax
    subq    VVAR_TSC_BASE(%r9), %rax
    jae     2f
    xorl    %eax, %eax          /* TSC below base (cross-CPU skew): clamp */
2:
    mulq    VVAR_MULT(%r9)      /* rdx:rax = delta * mult */
    movl    VVAR_SHIFT(%r9), %ecx
    shrdq   %cl, %rdx, %rax
    addq    (%r9,%r8), %rax
    /* x86 TSO: the loads above complete before this re-load of seq. */
    movl    VVAR_SEQ(%r9), %r11d
    cmpl    %r10d, %r11d
    jne     1b
    clc
    ret
4:
    pause
    jmp     1b
5:
    stc
    ret

    /* ---------------- __vdso_clock_gettime ----------------
     * int clock_gettime(clockid_t clk (rdi), struct timespec* ts (rsi)) */
    .globl  __vdso_clock_gettime
    .type   __vdso_clock_gettime, @function
    .balign 16
__vdso_clock_gettime:
    cmpq    $7, %rdi
    ja      .Lcgt_sys           /* CPU-time / dynamic / unknown clocks */
    testq   %rsi, %rsi
    jz      .Lcgt_sys           /* let the kernel report EFAULT */
    movl    $0x21, %eax         /* REALTIME (0), REALTIME_COARSE (5) */
    btl     %edi, %eax
    jc      .Lcgt_real
    // GAP: no CLOCK_BOOTTIME fast path (the vvar page carries no S3 sleep offset) -- revisit if a BOOTTIME-heavy workload shows the syscall cost.
    movl    $0x52, %eax         /* MONOTONIC 1, _RAW 4, _COARSE 6 (BOOTTIME 7 -> syscall) */
    btl     %edi, %eax
    jnc     .Lcgt_sys
    movl    $VVAR_MONO_BASE, %r8d
    jmp     .Lcgt_read
.Lcgt_real:
    movl    $VVAR_REAL_BASE, %r8d
.Lcgt_read:
    call    .Lread_ns
    jc      .Lcgt_sys
    xorl    %edx, %edx
    movl    $NSEC_PER_SEC, %ecx
    divq    %rcx                /* rax = sec, rdx = nsec */
    movq    %rax, 0(%rsi)
    movq    %rdx, 8(%rsi)
    xorl    %eax, %eax
    ret
.Lcgt_sys:
    movq    $228, %rax          /* Linux SYS_clock_gettime */
    syscall
    ret
    .size   __vdso_clock_gettime, . - __vdso_clock_gettime

    /* ---------------- __vdso_gettimeofday ----------------
     * int gettimeofday(struct timeval* tv (rdi), struct timezone* tz (rsi)) */
    .globl  __vdso_gettimeofday
    .type   __vdso_gettimeofday, @function
    .balign 16
__vdso_gettimeofday:
    testq   %rsi, %rsi
    jnz     .Lgtod_sys          /* timezone requested: the kernel fills it */
    testq   %rdi, %rdi
    jz      .Lgtod_none
    movl    $VVAR_REAL_BASE, %r8d
    call    .Lread_ns
    jc      .Lgtod_sys
    xorl    %edx, %edx
    movl    $NSEC_PER_SEC, %ecx
    divq    %rcx                /* rax = sec, rdx = nsec */
    movq    %rax, 0(%rdi)
    movq    %rdx, %rax
    xorl    %edx, %edx
    movl    $1000, %ecx
    divq    %rcx                /* rax = usec */
    movq    %rax, 8(%rdi)
.Lgtod_none:
    xorl    %eax, %eax
    ret
.Lgtod_sys:
    movq    $96, %rax           /* Linux SYS_gettimeofday */
    syscall
    ret
    .size   __vdso_gettimeofday, . - __vdso_gettimeofday

    /* ---------------- __vdso_time ----------------
     * time_t time(time_t* t (rdi)) */
    .globl  __vdso_time
    .type   __vdso_time, @function
    .balign 16
__vdso_time:
    movl    $VVAR_REAL_BASE, %r8d
    call    .Lread_ns
    jc      .Ltime_sys
    xorl    %edx, %edx
    movl    $NSEC_PER_SEC, %ecx
    divq    %rcx                /* rax = seconds */
    testq   %rdi, %rdi
    jz      1f
    movq    %rax, (%rdi)
1:
    ret
.Ltime_sys:
    movq    $201, %rax          /* Linux SYS_time */
    syscall
    ret
    .size   __vdso_time, . - __vdso_time

    /* ---------------- __vdso_getcpu ----------------
     * int getcpu(unsigned* cpu, unsigned* node, void* unused) */
    .globl  __vdso_getcpu
    .type   __vdso_getcpu, @function
    .balign 16
__vdso_getcpu:
    movq    $309, %rax          /* Linux SYS_getcpu */
    syscall
    ret
    .size   __vdso_getcpu, . - __vdso_getcpu

    /* Plain-name aliases, as exported by Linux's x86_64 vDSO. */
    .weak   clock_gettime
    .set    clock_gettime, __vdso_clock_gettime
    .weak   gettimeofday
    .set    gettimeofday, __vdso_gettimeofday
    .weak   time
    .set    time, __vdso_time
    .weak   getcpu
    .set    getcpu, __vdso_getcpu

#endif /* DUETOS_VDSO_BUILD */
