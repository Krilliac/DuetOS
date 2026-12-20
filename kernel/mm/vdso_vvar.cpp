/*
 * DuetOS — vDSO data page ("vvar"): kernel writer side.
 *
 * Ownership: g_vvar_frame is allocated once (CAS-published) and never
 * freed; every Linux AS mapping holds a page_ref reference on it on top of
 * this module's permanent ownership. All writes go through Publish() under
 * g_vvar_lock (IRQ-saving spinlock, leaf lock: nothing else is taken under
 * it). Readers (vDSO, VvarReadNs) are lock-free seqlock readers.
 */

#include "mm/vdso_vvar.h"

#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/timer.h"
#include "mm/page.h"
#include "sync/spinlock.h"
#include "util/string.h"

namespace duetos::mm
{

namespace
{

constinit PhysAddr g_vvar_frame = kNullFrame;
constinit sync::SpinLock g_vvar_lock = {};
constinit bool g_vvar_enabled = false; // under g_vvar_lock
// vvar MONOTONIC at the last S3 entry (VvarSuspendSample), consumed by
// VvarResumeRebase; 0 = none. Under g_vvar_lock.
constinit u64 g_vvar_suspend_mono_ns = 0;

VvarData* VvarPage()
{
    const PhysAddr frame = VvarFrame();
    return (frame == kNullFrame) ? nullptr : static_cast<VvarData*>(PhysToVirt(frame));
}

// Seqlock write. Caller holds g_vvar_lock. The seq stores are release
// atomics; x86 keeps the plain field stores between them in program order
// and the compiler barriers stop the compiler from moving them out.
void PublishLocked(VvarData* page, const VvarData& next)
{
    const u32 seq = __atomic_load_n(&page->seq, __ATOMIC_RELAXED);
    __atomic_store_n(&page->seq, seq + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    asm volatile("" ::: "memory");
    page->mode = next.mode;
    page->tsc_base = next.tsc_base;
    page->mono_ns_base = next.mono_ns_base;
    page->real_ns_base = next.real_ns_base;
    page->mult = next.mult;
    page->shift = next.shift;
    page->reserved = 0;
    asm volatile("" ::: "memory");
    __atomic_store_n(&page->seq, seq + 2u, __ATOMIC_RELEASE);
}

VvarData SnapshotUnlocked(const VvarData* page)
{
    VvarData v{};
    v.seq = 0;
    v.mode = page->mode;
    v.tsc_base = page->tsc_base;
    v.mono_ns_base = page->mono_ns_base;
    v.real_ns_base = page->real_ns_base;
    v.mult = page->mult;
    v.shift = page->shift;
    return v;
}

} // namespace

PhysAddr VvarFrame()
{
    PhysAddr frame = __atomic_load_n(&g_vvar_frame, __ATOMIC_ACQUIRE);
    if (frame != kNullFrame)
    {
        return frame;
    }
    auto frame_r = AllocateFrame();
    if (!frame_r)
    {
        return kNullFrame;
    }
    const PhysAddr fresh = frame_r.value();
    memset(PhysToVirt(fresh), 0, kPageSize); // mode 0: syscall fallback
    PhysAddr expected = kNullFrame;
    if (!__atomic_compare_exchange_n(&g_vvar_frame, &expected, fresh, /*weak=*/false, __ATOMIC_ACQ_REL,
                                     __ATOMIC_ACQUIRE))
    {
        FreeFrame(fresh);
        return expected;
    }
    return fresh;
}

bool VvarEnableOnce(u64 mono_now_ns, u64 real_now_ns)
{
    VvarData* page = VvarPage();
    if (page == nullptr)
    {
        return false;
    }
    if (!arch::CpuHasInvariantTsc())
    {
        return false;
    }
    VvarData next{};
    if (!vvar_detail::ComputeMultShift(arch::TimerTscFrequencyHz(), &next.mult, &next.shift))
    {
        return false;
    }
    sync::SpinLockGuard guard(g_vvar_lock);
    if (g_vvar_enabled)
    {
        return true;
    }
    next.mode = kVvarModeTsc;
    next.tsc_base = arch::TscRead();
    next.mono_ns_base = mono_now_ns;
    next.real_ns_base = real_now_ns;
    PublishLocked(page, next);
    g_vvar_enabled = true;
    return true;
}

void VvarSetRealtimeNow(u64 real_now_ns)
{
    VvarData* page = VvarPage();
    if (page == nullptr)
    {
        return;
    }
    sync::SpinLockGuard guard(g_vvar_lock);
    if (!g_vvar_enabled)
    {
        return;
    }
    // Re-anchor both clocks at a fresh TSC base: monotonic continues from
    // its current value, realtime jumps to the new wall clock.
    VvarData next = SnapshotUnlocked(page);
    const u64 tsc = arch::TscRead();
    next.mono_ns_base = vvar_detail::NsAt(next, tsc, /*realtime=*/false);
    next.real_ns_base = real_now_ns;
    next.tsc_base = tsc;
    PublishLocked(page, next);
}

void VvarSuspendSample()
{
    VvarData* page = VvarPage();
    if (page == nullptr)
    {
        return;
    }
    sync::SpinLockGuard guard(g_vvar_lock);
    if (!g_vvar_enabled)
    {
        return;
    }
    g_vvar_suspend_mono_ns = vvar_detail::NsAt(SnapshotUnlocked(page), arch::TscRead(), /*realtime=*/false);
}

void VvarResumeRebase(u64 mono_now_ns, u64 slept_ns)
{
    VvarData* page = VvarPage();
    if (page == nullptr)
    {
        return;
    }
    sync::SpinLockGuard guard(g_vvar_lock);
    if (!g_vvar_enabled)
    {
        return;
    }
    // The vvar axis runs at its own calibrated rate, so at the suspend it
    // may be ahead of the kernel clock by the accumulated ppm drift (ms to
    // s over long uptimes): continue from the larger of the two readings so
    // vDSO MONOTONIC never steps back across S3.
    const u64 at_suspend = g_vvar_suspend_mono_ns;
    g_vvar_suspend_mono_ns = 0;
    const VvarData next =
        vvar_detail::RebaseAfterResume(SnapshotUnlocked(page), arch::TscRead(), mono_now_ns, at_suspend, slept_ns);
    PublishLocked(page, next);
}

bool VvarReadNs(bool realtime, u64* out_ns)
{
    if (out_ns == nullptr)
    {
        return false;
    }
    const PhysAddr frame = __atomic_load_n(&g_vvar_frame, __ATOMIC_ACQUIRE);
    if (frame == kNullFrame)
    {
        return false;
    }
    const auto* page = static_cast<const VvarData*>(PhysToVirt(frame));
    return vvar_detail::SeqRead([page]() { return __atomic_load_n(&page->seq, __ATOMIC_ACQUIRE); },
                                [page]()
                                {
                                    VvarData v = SnapshotUnlocked(page);
                                    __atomic_thread_fence(__ATOMIC_ACQUIRE);
                                    return v;
                                },
                                []() { return arch::TscRead(); }, realtime, out_ns, nullptr);
}

} // namespace duetos::mm
