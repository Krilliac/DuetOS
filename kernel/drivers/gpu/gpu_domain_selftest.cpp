/*
 * DuetOS -- drivers/gpu domain lock: boot self-test and the opt-in restart
 * stress. Kernel-only (the host tests cover the same entry points against a
 * fake device in tests/host/test_virtio_gpu_scanout_lifetime.cpp).
 */

#include "drivers/gpu/gpu_domain.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "core/boot_cmdline.h"
#include "cpu/percpu.h"
#include "debug/probes.h"
#include "drivers/gpu/dpms.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/modeset.h"
#include "drivers/gpu/svga2.h"
#include "drivers/gpu/virtio_gpu.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/widget.h"
#include "sched/sched.h"
#include "security/driver_domain.h"

namespace duetos::drivers::gpu
{

namespace
{

// Token no task can have: task tokens are `task id + 1`, the boot token is
// bit 63 alone.
constexpr u64 kSelfTestForeignOwner = (1ull << 63) | 0x6744ull; // 'gD'

} // namespace

void GpuDomainSelfTest()
{
    // Snapshot scanout BEFORE taking the foreign lock so we never read
    // g_scanout unsynchronized across a foreign holder.
    VirtioScanoutInfo sc{};
    (void)VirtioGpuScanoutSnapshot(&sc);

    GpuDomainLockCore& lock = GpuDomainLockForTest();
    if (!lock.TryAcquire(kSelfTestForeignOwner))
    {
        // Something really owns the domain right now; nothing to prove.
        arch::SerialWrite("[gpu-domain-selftest] SKIP (domain in use)\n");
        return;
    }
    // 1 ms per refused entry point instead of each full wait budget.
    GpuDomainTestSetBudgetCap(1000ull * 1000ull);

    bool ok = true;
    GpuInfo snap{};
    u64 count = 1;
    ok = ok && !GpuSnapshot(0, &snap, &count) && count == 0;
    if (sc.ready)
    {
        ok = ok && !VirtioGpuFlushScanout(0, 0, 1, 1);
        // Same geometry: without the guard this is the "already there" true.
        ok = ok && !DisplaySetMode(sc.width, sc.height);
        ok = ok && !VirtioGpuGetDisplayInfo().valid;
    }

    GpuDomainTestSetBudgetCap(0);
    ok = lock.Release(kSelfTestForeignOwner) && ok;

    // Released: readers and the flush work again, and the refused flush's
    // queued full redraw goes out with this one.
    ok = ok && (GpuSnapshot(0, &snap, &count) || count == 0);
    if (sc.ready)
        ok = ok && VirtioGpuFlushScanout(0, 0, 1, 1);
    ok = ok && !lock.Held();

    // DPMS replay on the live backend: with the bookkeeper Off, a restart
    // or a modeset re-creates the scanout enabled; DpmsReapply must detach
    // it again and leave the state alone. Needs the backend hook, which
    // the Drivers initcall phase registered before GPU detection.
    bool dpms_leg = false;
    if (sc.ready && DpmsGet() == DpmsState::On)
    {
        dpms_leg = true;
        ok = ok && DpmsSetState(DpmsState::Off) && !VirtioGpuScanoutEnabled();
        const u64 before = DpmsTransitionCount();
        ok = ok && VirtioGpuSetScanoutEnabled(true) && VirtioGpuScanoutEnabled();
        ok = ok && DpmsReapply() && DpmsGet() == DpmsState::Off && !VirtioGpuScanoutEnabled();
        ok = ok && DpmsTransitionCount() == before;
        ok = DpmsSetState(DpmsState::On) && VirtioGpuScanoutEnabled() && ok;
    }

    if (ok)
    {
        // One write per line, so another CPU's output cannot split it.
        if (dpms_leg)
            arch::SerialWrite("[gpu-domain-selftest] PASS (snapshot, flush, modeset fail closed under a foreign owner; "
                              "DPMS replayed onto a re-enabled scanout)\n");
        else if (sc.ready)
            arch::SerialWrite(
                "[gpu-domain-selftest] PASS (snapshot, flush, modeset fail closed under a foreign owner)\n");
        else
            arch::SerialWrite(
                "[gpu-domain-selftest] PASS (snapshot fails closed under a foreign owner; no virtio scanout)\n");
        return;
    }
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x6744u /* 'gD' */);
    arch::SerialWrite("[gpu-domain-selftest] FAIL (an entry point ignored the GPU domain lock)\n");
}

// -------------------------------------------------------------------
// Restart stress (`gpu-restart-stress=1`). One task restarts the
// drivers/gpu domain through the same API as the shell's `domain restart`
// and the heartbeat's fault-domain tick; a second flushes under
// CompositorLock like the compositor; a third switches mode and DPMS
// state. Every waiter is bounded, so the run always ends; it passes when
// every restart completed and the display came back consistent.
// -------------------------------------------------------------------

namespace
{

constexpr u32 kStressRestartRounds = 16;
constexpr u64 kStressSettleTicks = 300;      // ~3 s: let the desktop start composing
constexpr u64 kStressScanoutWaitTicks = 100; // 1 s per look for the boot's scanout
constexpr u32 kStressScanoutWaitLooks = 240; // up to 4 min (slow under emulation)

constinit u32 g_stress_stop = 0;
constinit u32 g_stress_helpers_ready = 0;
constinit u32 g_stress_helpers_done = 0;
constinit u32 g_stress_flush_ok = 0;
constinit u32 g_stress_modesets = 0;
constinit u32 g_stress_dpms_ok = 0;

bool StressStopped()
{
    return __atomic_load_n(&g_stress_stop, __ATOMIC_ACQUIRE) != 0;
}

void StressLineAppend(char* buf, u32 cap, u32* len, const char* text)
{
    for (u32 i = 0; text[i] != '\0' && *len + 1u < cap; ++i)
        buf[(*len)++] = text[i];
    buf[*len] = '\0';
}

void StressLineAppendHex(char* buf, u32 cap, u32* len, u64 v)
{
    StressLineAppend(buf, cap, len, "0x");
    char tmp[16];
    u32 n = 0;
    if (v == 0)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (v != 0 && n < 16u)
        {
            tmp[n++] = "0123456789abcdef"[v & 0xFu];
            v >>= 4u;
        }
    }
    while (n != 0 && *len + 1u < cap)
        buf[(*len)++] = tmp[--n];
    buf[*len] = '\0';
}

// The display under stress: a virtio-gpu scanout, or an SVGA II adapter
// (`-vga vmware`, tools/test/svga2-smoke.sh).
struct StressDisplay
{
    bool ready;
    bool svga2;
    bool enabled;
    u32 width;
    u32 height;
    void* backing_va; // virtio only; SVGA II draws into its own aperture
};

bool StressDisplaySnapshot(StressDisplay* out)
{
    *out = StressDisplay{};
    VirtioScanoutInfo sc{};
    if (!VirtioGpuScanoutSnapshot(&sc))
        return false;
    if (sc.ready)
    {
        *out = StressDisplay{true, false, VirtioGpuScanoutEnabled(), sc.width, sc.height, sc.backing_va};
        return true;
    }
    Svga2Info sv{};
    if (!Svga2Snapshot(&sv))
        return false;
    if (sv.ready)
        *out = StressDisplay{true, true, sv.enabled, sv.width, sv.height, nullptr};
    return true;
}

// Send the whole screen; true only when the backend took it. The caller
// holds CompositorLock, or is alone.
bool StressFlush(const StressDisplay& d)
{
    if (!d.svga2)
    {
        const u64 before = VirtioGpuCompletedFlushes();
        return VirtioGpuFlushScanout(0, 0, d.width, d.height) && VirtioGpuCompletedFlushes() > before;
    }
    Svga2Info before{};
    Svga2Info after{};
    if (!Svga2Snapshot(&before) || !before.ready)
        return false;
    ::duetos::drivers::video::FramebufferPresentRect(0, 0, d.width, d.height);
    return Svga2Snapshot(&after) && after.ready && after.updates > before.updates;
}

void StressFlushTask(void*)
{
    __atomic_fetch_add(&g_stress_helpers_ready, 1u, __ATOMIC_RELEASE);
    while (!StressStopped())
    {
        ::duetos::drivers::video::CompositorLock();
        StressDisplay sc{};
        if (StressDisplaySnapshot(&sc) && sc.ready && StressFlush(sc))
            __atomic_fetch_add(&g_stress_flush_ok, 1u, __ATOMIC_RELAXED);
        ::duetos::drivers::video::CompositorUnlock();
        GpuInfo snap{};
        (void)GpuSnapshot(0, &snap);
        ::duetos::sched::SchedYield();
    }
    __atomic_fetch_add(&g_stress_helpers_done, 1u, __ATOMIC_RELEASE);
}

void StressModeTask(void*)
{
    // Two listed modes; DisplaySetMode is the Settings path and runs under
    // CompositorLock there. Only count actual geometry changes and real DPMS
    // transitions so detached no-ops and unchanged-mode calls never pad counts.
    const DisplayMode a = DisplayModeAt(0);
    const DisplayMode b = DisplayModeAt(1);
    __atomic_fetch_add(&g_stress_helpers_ready, 1u, __ATOMIC_RELEASE);
    while (!StressStopped())
    {
        ::duetos::drivers::video::CompositorLock();
        StressDisplay before_sc{};
        const bool had_before = StressDisplaySnapshot(&before_sc) && before_sc.ready;
        const DisplayMode& m = (had_before && before_sc.width == a.width && before_sc.height == a.height) ? b : a;
        if (DisplaySetMode(m.width, m.height))
        {
            StressDisplay after_sc{};
            if (had_before && StressDisplaySnapshot(&after_sc) && after_sc.ready &&
                (after_sc.width != before_sc.width || after_sc.height != before_sc.height))
            {
                __atomic_fetch_add(&g_stress_modesets, 1u, __ATOMIC_RELAXED);
            }
        }
        ::duetos::drivers::video::CompositorUnlock();
        const u64 dpms_before_off = DpmsTransitionCount();
        if (DpmsSetState(DpmsState::Off) && DpmsTransitionCount() > dpms_before_off)
            __atomic_fetch_add(&g_stress_dpms_ok, 1u, __ATOMIC_RELAXED);
        ::duetos::sched::SchedYield();
        const u64 dpms_before_on = DpmsTransitionCount();
        if (DpmsSetState(DpmsState::On) && DpmsTransitionCount() > dpms_before_on)
            __atomic_fetch_add(&g_stress_dpms_ok, 1u, __ATOMIC_RELAXED);
        ::duetos::sched::SchedSleepTicks(1);
    }
    __atomic_fetch_add(&g_stress_helpers_done, 1u, __ATOMIC_RELEASE);
}

void StressRestartTask(void*)
{
    // Never restart the domain before the boot's own GPU detection has
    // run: GpuInit is once per (re)start, so an early restart would use up
    // the boot's init against an empty PCI table. Wait for its scanout.
    StressDisplay initial_sc{};
    for (u32 look = 0; look < kStressScanoutWaitLooks; ++look)
    {
        if (StressDisplaySnapshot(&initial_sc) && initial_sc.ready)
            break;
        ::duetos::sched::SchedSleepTicks(kStressScanoutWaitTicks);
    }
    if (!initial_sc.ready)
    {
        arch::SerialWrite("[gpu-restart-stress] SKIP no virtio-gpu or svga2 display came up; nothing restarted\n");
        return;
    }
    ::duetos::sched::SchedSleepTicks(kStressSettleTicks);
    // Require SMP online (>= 2 CPUs) before claiming SMP stress coverage; the
    // stress task is armed post-SmpStartAps in main.cpp alongside StressDriverArm.
    u32 online_cpus = 0u;
    const u32 cpu_limit = ::duetos::arch::SmpCpuIdLimit();
    for (u32 id = 0u; id < cpu_limit; ++id)
    {
        const auto* pc = ::duetos::arch::SmpGetPercpu(id);
        if (pc != nullptr && pc->online)
            ++online_cpus;
    }

    const bool had_scanout = true;
    const bool spawned = ::duetos::sched::SchedCreate(StressFlushTask, nullptr, "gpu-stress-flush").created &&
                         ::duetos::sched::SchedCreate(StressModeTask, nullptr, "gpu-stress-mode").created;
    for (u32 i = 0; spawned && i < 200 && __atomic_load_n(&g_stress_helpers_ready, __ATOMIC_ACQUIRE) < 2u; ++i)
        ::duetos::sched::SchedSleepTicks(1);

    u32 rounds = 0;
    u32 refused = 0;
    bool hard_error = false;
    for (u32 attempt = 0;
         spawned && attempt < kStressRestartRounds * 4 &&
         (rounds < kStressRestartRounds || __atomic_load_n(&g_stress_flush_ok, __ATOMIC_RELAXED) == 0u ||
          __atomic_load_n(&g_stress_modesets, __ATOMIC_RELAXED) == 0u ||
          __atomic_load_n(&g_stress_dpms_ok, __ATOMIC_RELAXED) == 0u);
         ++attempt)
    {
        // Busy (a flush or modeset held the domain past the restart budget)
        // is a legal, retryable outcome; any other restart error fails at once.
        const auto rr = ::duetos::security::RestartDriverDomain("drivers/gpu");
        if (rr.has_value())
        {
            ++rounds;
        }
        else if (rr.error() == ::duetos::core::ErrorCode::Busy)
        {
            ++refused;
        }
        else
        {
            hard_error = true;
            break;
        }
        ::duetos::sched::SchedSleepTicks(2);
    }
    __atomic_store_n(&g_stress_stop, 1u, __ATOMIC_RELEASE);
    for (u32 i = 0; spawned && i < 1000 && __atomic_load_n(&g_stress_helpers_done, __ATOMIC_ACQUIRE) < 2; ++i)
        ::duetos::sched::SchedSleepTicks(1);
    const bool wake_ok = DpmsSetState(DpmsState::On);

    // Consistency after the storm: SMP was live (>= 2 online CPUs), zero hard
    // restart errors, the scanout is back, DPMS is On, the framebuffer draws
    // into its backing at its geometry, the controlq is healthy, and a final
    // flush actually completes on the host.
    StressDisplay sc{};
    const bool sc_ok = StressDisplaySnapshot(&sc);
    const auto fb = ::duetos::drivers::video::FramebufferGet();
    bool ok = spawned && online_cpus >= 2u && !hard_error && rounds >= kStressRestartRounds &&
              __atomic_load_n(&g_stress_helpers_done, __ATOMIC_ACQUIRE) == 2 && !GpuDomainLockForTest().Held() &&
              wake_ok && DpmsGet() == DpmsState::On && sc.enabled && (sc.svga2 || VirtioGpuControlqHealthy());
    if (had_scanout)
    {
        ok = ok && sc_ok && sc.ready && (sc.svga2 || fb.virt == sc.backing_va) && fb.width == sc.width &&
             fb.height == sc.height && sc.svga2 == initial_sc.svga2;
        ok = ok && StressFlush(sc);
        // A storm in which no acknowledged transfer, no real geometry change,
        // or no DPMS transition succeeded proves nothing about overlap.
        ok = ok && __atomic_load_n(&g_stress_flush_ok, __ATOMIC_RELAXED) != 0 &&
             __atomic_load_n(&g_stress_modesets, __ATOMIC_RELAXED) != 0 &&
             __atomic_load_n(&g_stress_dpms_ok, __ATOMIC_RELAXED) != 0;
    }

    // Format the full summary into one buffer and emit with a single
    // SerialWrite so peer CPUs cannot interleave inside the sentinel line.
    char line[192];
    u32 len = 0;
    line[0] = '\0';
    StressLineAppend(line, sizeof(line), &len, ok ? "[gpu-restart-stress] PASS" : "[gpu-restart-stress] FAIL");
    StressLineAppend(line, sizeof(line), &len, " restarts=");
    StressLineAppendHex(line, sizeof(line), &len, rounds);
    StressLineAppend(line, sizeof(line), &len, " refused=");
    StressLineAppendHex(line, sizeof(line), &len, refused);
    StressLineAppend(line, sizeof(line), &len, " flushes=");
    StressLineAppendHex(line, sizeof(line), &len, __atomic_load_n(&g_stress_flush_ok, __ATOMIC_RELAXED));
    StressLineAppend(line, sizeof(line), &len, " modesets=");
    StressLineAppendHex(line, sizeof(line), &len, __atomic_load_n(&g_stress_modesets, __ATOMIC_RELAXED));
    StressLineAppend(line, sizeof(line), &len, " dpms=");
    StressLineAppendHex(line, sizeof(line), &len, __atomic_load_n(&g_stress_dpms_ok, __ATOMIC_RELAXED));
    StressLineAppend(line, sizeof(line), &len,
                     !had_scanout ? " scanout=none\n" : (sc.svga2 ? " scanout=svga2\n" : " scanout=virtio\n"));
    arch::SerialWrite(line);
    if (!ok)
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x6752u /* 'gR' */);
}

} // namespace

void GpuRestartStressStartIfRequested()
{
    const char* cmdline = ::duetos::core::FindBootCmdline(0);
    if (cmdline == nullptr || !::duetos::core::CmdlineMatches(cmdline, "gpu-restart-stress", "1"))
        return;
    arch::SerialWrite("[gpu-restart-stress] armed (gpu-restart-stress=1)\n");
    if (!::duetos::sched::SchedCreate(StressRestartTask, nullptr, "gpu-restart-stress").created)
        arch::SerialWrite("[gpu-restart-stress] FAIL could not start the stress task\n");
}

} // namespace duetos::drivers::gpu
