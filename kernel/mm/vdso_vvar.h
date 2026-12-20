#pragma once

#include "mm/frame_allocator.h"
#include "util/types.h"

/*
 * DuetOS — vDSO data page ("vvar") for the Linux ABI.
 *
 * One kernel-global physical page, mapped read-only into every Linux
 * process one page below the vDSO image (kernel/subsystems/linux/vdso/
 * vdso.S reads it at `__ehdr_start - 4096`). It publishes a TSC -> ns
 * conversion so __vdso_clock_gettime / gettimeofday / time run without a
 * syscall:
 *
 *     ns(clock) = base(clock) + ((rdtsc - tsc_base) * mult) >> shift
 *
 * Concurrency: a seqlock. The single writer (VvarPublish, serialized by a
 * kernel spinlock) makes `seq` odd, stores the fields, then makes it even;
 * readers retry while `seq` is odd or changed across their reads. x86 TSO
 * keeps loads ordered with loads and stores with stores, so compiler
 * barriers plus the atomic seq stores are sufficient on the writer side.
 *
 * `mode == 0` means "no fast path" (TSC not invariant, frequency unknown,
 * or not yet initialised); every vDSO entry then issues the real syscall.
 * The layout below is ABI between this file and vdso.S: change both or
 * neither (static_asserts pin the offsets).
 */

namespace duetos::mm
{

struct VvarData
{
    u32 seq;          // 0: seqlock sequence (odd = write in progress)
    u32 mode;         // 4: 0 = use the syscall, 1 = TSC fast path
    u64 tsc_base;     // 8
    u64 mono_ns_base; // 16: CLOCK_MONOTONIC / _RAW / _COARSE / BOOTTIME at tsc_base
    u64 real_ns_base; // 24: CLOCK_REALTIME / _COARSE at tsc_base
    u64 mult;         // 32
    u32 shift;        // 40: < 64
    u32 reserved;     // 44
};

inline constexpr u64 kVvarSeqOffset = 0;
inline constexpr u64 kVvarModeOffset = 4;
inline constexpr u64 kVvarTscBaseOffset = 8;
inline constexpr u64 kVvarMonoBaseOffset = 16;
inline constexpr u64 kVvarRealBaseOffset = 24;
inline constexpr u64 kVvarMultOffset = 32;
inline constexpr u64 kVvarShiftOffset = 40;
inline constexpr u32 kVvarModeSyscall = 0;
inline constexpr u32 kVvarModeTsc = 1;

static_assert(__builtin_offsetof(VvarData, seq) == kVvarSeqOffset, "vvar ABI drift");
static_assert(__builtin_offsetof(VvarData, mode) == kVvarModeOffset, "vvar ABI drift");
static_assert(__builtin_offsetof(VvarData, tsc_base) == kVvarTscBaseOffset, "vvar ABI drift");
static_assert(__builtin_offsetof(VvarData, mono_ns_base) == kVvarMonoBaseOffset, "vvar ABI drift");
static_assert(__builtin_offsetof(VvarData, real_ns_base) == kVvarRealBaseOffset, "vvar ABI drift");
static_assert(__builtin_offsetof(VvarData, mult) == kVvarMultOffset, "vvar ABI drift");
static_assert(__builtin_offsetof(VvarData, shift) == kVvarShiftOffset, "vvar ABI drift");
static_assert(sizeof(VvarData) == 48, "vvar ABI drift");

namespace vvar_detail
{

/// (a * b) >> shift for shift < 64, using the full 128-bit product, built
/// from 32-bit halves so it is portable (no __int128 on MSVC). Returns the
/// low 64 bits of the shifted product, exactly what the vDSO's
/// `mul; shrd` computes.
constexpr u64 MulShift(u64 a, u64 b, u32 shift)
{
    const u64 a_lo = a & 0xFFFFFFFFu;
    const u64 a_hi = a >> 32;
    const u64 b_lo = b & 0xFFFFFFFFu;
    const u64 b_hi = b >> 32;
    const u64 p0 = a_lo * b_lo;
    const u64 p1 = a_lo * b_hi;
    const u64 p2 = a_hi * b_lo;
    const u64 p3 = a_hi * b_hi;
    const u64 mid = (p0 >> 32) + (p1 & 0xFFFFFFFFu) + (p2 & 0xFFFFFFFFu);
    const u64 lo = (p0 & 0xFFFFFFFFu) | (mid << 32);
    const u64 hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
    if (shift == 0)
    {
        return lo;
    }
    return (lo >> shift) | (hi << (64u - shift));
}

/// Choose (mult, shift) with ns = (cycles * mult) >> shift. shift is fixed at
/// 32: mult = floor(1e9 * 2^32 / hz) fits in u64 for any hz >= 1 and keeps
/// sub-ppb rounding error for GHz-class clocks. False for hz == 0 or a
/// frequency so high that mult would be 0.
constexpr bool ComputeMultShift(u64 tsc_hz, u64* mult, u32* shift)
{
    if (tsc_hz == 0 || mult == nullptr || shift == nullptr)
    {
        return false;
    }
    constexpr u64 kNsPerSecShifted = 1'000'000'000ULL << 32; // < 2^62
    const u64 m = kNsPerSecShifted / tsc_hz;
    if (m == 0)
    {
        return false;
    }
    *mult = m;
    *shift = 32;
    return true;
}

/// Nanoseconds for one clock at `tsc`, given a consistent snapshot. A TSC
/// reading below the base (cross-CPU skew) clamps to the base.
constexpr u64 NsAt(const VvarData& v, u64 tsc, bool realtime)
{
    const u64 delta = (tsc > v.tsc_base) ? (tsc - v.tsc_base) : 0;
    return (realtime ? v.real_ns_base : v.mono_ns_base) + MulShift(delta, v.mult, v.shift);
}

/// The vvar page re-anchored after an S3 resume. The TSC restarted, so the
/// old `tsc_base` sits above every new TSC reading and NsAt() would clamp
/// both clocks at their bases forever. The new page: `tsc_base` = the current
/// TSC, the monotonic base continues at the larger of `mono_now_ns` (the
/// rebased kernel clock) and `vvar_mono_at_suspend_ns` (the last vvar
/// MONOTONIC value before the sleep, 0 if none was sampled), and the realtime
/// base keeps the old real-minus-monotonic pairing (which carries the
/// settimeofday offset) plus the time asleep. The vvar rate
/// (arch::TimerTscFrequencyHz) and the kernel clock's rate are calibrated
/// separately, so the vvar axis drifts from MonotonicNs by their ppm
/// difference over uptime; taking the larger base means that drift can only
/// step vDSO MONOTONIC forwards across S3, never back. Rate fields are
/// unchanged. Saturating; a real base below the mono base counts as a zero
/// offset.
constexpr VvarData RebaseAfterResume(const VvarData& v, u64 new_tsc_base, u64 mono_now_ns, u64 vvar_mono_at_suspend_ns,
                                     u64 slept_ns)
{
    constexpr u64 kMax = ~u64{0};
    VvarData next = v;
    const u64 mono = (vvar_mono_at_suspend_ns > mono_now_ns) ? vvar_mono_at_suspend_ns : mono_now_ns;
    const u64 real_minus_mono = (v.real_ns_base >= v.mono_ns_base) ? v.real_ns_base - v.mono_ns_base : 0;
    u64 real = (real_minus_mono > kMax - mono) ? kMax : mono + real_minus_mono;
    real = (slept_ns > kMax - real) ? kMax : real + slept_ns;
    next.tsc_base = new_tsc_base;
    next.mono_ns_base = mono;
    next.real_ns_base = real;
    return next;
}

/// Seqlock reader shared by the kernel and the host test. `load_seq`,
/// `snapshot` and `read_tsc` are callables so the test can interleave a
/// writer between the reads. Returns false when mode is "syscall".
template <typename LoadSeq, typename Snapshot, typename ReadTsc>
constexpr bool SeqRead(LoadSeq load_seq, Snapshot snapshot, ReadTsc read_tsc, bool realtime, u64* out_ns,
                       u32* out_retries)
{
    u32 retries = 0;
    for (;;)
    {
        const u32 begin = load_seq();
        if ((begin & 1u) != 0)
        {
            ++retries;
            continue;
        }
        const VvarData v = snapshot();
        const u64 tsc = read_tsc();
        if (load_seq() != begin)
        {
            ++retries;
            continue;
        }
        if (out_retries != nullptr)
        {
            *out_retries = retries;
        }
        if (v.mode != kVvarModeTsc)
        {
            return false;
        }
        *out_ns = NsAt(v, tsc, realtime);
        return true;
    }
}

} // namespace vvar_detail

/// [any context] The vvar frame, allocated (zeroed, mode = syscall) on first
/// use. kNullFrame if the allocator is dry. Never freed; mapped with
/// AddressSpaceMapSharedUserFrame so each mapping holds a reference.
PhysAddr VvarFrame();

/// [task context] Enable the TSC fast path once, anchoring both clocks at the
/// current TSC: `mono_now_ns` / `real_now_ns` are the kernel's readings at
/// the time of the call. No-op (returns false) when the TSC is not invariant
/// or its frequency is unknown; true once the fast path is live.
bool VvarEnableOnce(u64 mono_now_ns, u64 real_now_ns);

/// Re-anchor CLOCK_REALTIME (settimeofday / clock_settime / adjtime) so the
/// vDSO and the syscall agree on the new wall clock. No-op while disabled.
void VvarSetRealtimeNow(u64 real_now_ns);

/// S3 entry [BSP, IRQs off, APs parked, after the last user-visible read]:
/// record the vvar MONOTONIC reading at the current TSC so VvarResumeRebase
/// never re-anchors below it. No-op while the fast path is disabled.
void VvarSuspendSample();

/// S3 resume [BSP, IRQs off, APs parked]: re-anchor both clocks at the
/// restarted TSC (vvar_detail::RebaseAfterResume). `mono_now_ns` is the
/// kernel MonotonicNs() after TimekeeperResume, `slept_ns` the time asleep
/// (time::BoottimeLastSleepNs). Consumes the VvarSuspendSample reading.
/// No-op while the fast path is disabled.
void VvarResumeRebase(u64 mono_now_ns, u64 slept_ns);

/// Read a clock through the published conversion (kernel side, so the
/// syscall fallback returns exactly what the vDSO would). False while the
/// fast path is disabled.
bool VvarReadNs(bool realtime, u64* out_ns);

} // namespace duetos::mm
