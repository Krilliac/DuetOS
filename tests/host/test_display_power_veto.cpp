// test_display_power_veto.cpp -- hosted regression test for the DPMS backend
// hook (kernel/drivers/gpu/display_power.cpp, triage U30).
//
// The hook drives Bochs VBE and virtio-gpu through each DPMS transition.
// It used to fold "controller absent" and "controller refused the toggle"
// into the same false, then commit the transition regardless, so a
// virtio-gpu SET_SCANOUT that failed left DpmsGet() reporting Off while the
// screen stayed on. Now a live backend that fails vetoes the transition
// (DpmsSetState returns false, state unchanged) and a backend that already
// switched is rolled back; an absent backend still commits.
//
// Linked production kernel TUs:
//   - kernel/drivers/gpu/display_power.cpp
//   - kernel/drivers/gpu/dpms.cpp

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "core/init.h"
#include "debug/probes.h"
#include "drivers/gpu/bochs_vbe.h"
#include "drivers/gpu/display_power.h"
#include "drivers/gpu/dpms.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/gpu_domain.h"
#include "drivers/gpu/virtio_gpu.h"
#include "drivers/video/display_info.h"
#include "drivers/video/framebuffer.h"
#include "log/klog.h"

#include <cstdlib>
#include <vector>

using namespace duetos_host_test;
using duetos::u32;
using duetos::u64;
using duetos::drivers::gpu::DpmsGet;
using duetos::drivers::gpu::DpmsSetState;
using duetos::drivers::gpu::DpmsState;

namespace
{

// Fake backends.
bool g_vbe_present = false;
bool g_vbe_ok = true;
bool g_vbe_rollback_ok = true;
bool g_vbe_enabled = true;
bool g_virtio_ready = false;
bool g_virtio_ok = true;
bool g_virtio_rollback_ok = true;
bool g_virtio_set_uncertain_on_fail = false;
u32 g_virtio_bound_mirrors = 0u;
bool g_virtio_uncertain = false;
bool g_fb_available = true;
std::vector<bool> g_vbe_calls;    // enable argument of each VbeSetEnabled
std::vector<bool> g_virtio_calls; // enable argument of each VirtioGpuSetScanoutEnabled
bool g_virtio_enabled = true;     // what the fake scanout is actually doing
duetos::drivers::gpu::VirtioScanoutInfo g_scanout{};

void Reset(bool vbe_present, bool vbe_ok, bool virtio_ready, bool virtio_ok)
{
    // The production hook is registered once (DpmsRegisterBackendHook is
    // idempotent); return the bookkeeper to On with every backend absent,
    // which the hook commits without touching a controller.
    duetos::drivers::gpu::DpmsRegisterBackendHook();
    g_vbe_present = false;
    g_virtio_ready = false;
    g_virtio_bound_mirrors = 0u;
    g_virtio_uncertain = false;
    g_virtio_set_uncertain_on_fail = false;
    g_vbe_rollback_ok = true;
    g_virtio_rollback_ok = true;
    EXPECT_TRUE(DpmsSetState(DpmsState::On));
    g_vbe_present = vbe_present;
    g_vbe_ok = vbe_ok;
    g_vbe_enabled = true;
    g_virtio_ready = virtio_ready;
    g_virtio_ok = virtio_ok;
    g_vbe_calls.clear();
    g_virtio_calls.clear();
    g_virtio_enabled = true;
    g_fb_available = true;
}

// virtio-gpu is live but refuses the detach: the screen is still on, so the
// bookkeeper must not say Off.
void TestLiveBackendFailureVetoes()
{
    Reset(/*vbe*/ false, true, /*virtio*/ true, /*ok*/ false);
    const u64 before = duetos::drivers::gpu::DpmsTransitionCount();
    EXPECT_FALSE(DpmsSetState(DpmsState::Off));
    EXPECT_TRUE(DpmsGet() == DpmsState::On);
    EXPECT_EQ(duetos::drivers::gpu::DpmsTransitionCount(), before);
    EXPECT_EQ(g_virtio_calls.size(), size_t(1));
}

// VBE switched off, virtio refused: veto AND switch VBE back on so both
// displays match the state the bookkeeper keeps.
void TestPartialFailureRollsBack()
{
    Reset(/*vbe*/ true, true, /*virtio*/ true, /*ok*/ false);
    EXPECT_FALSE(DpmsSetState(DpmsState::Off));
    EXPECT_TRUE(DpmsGet() == DpmsState::On);
    EXPECT_EQ(g_vbe_calls.size(), size_t(2));
    if (g_vbe_calls.size() == 2)
    {
        EXPECT_FALSE(g_vbe_calls[0]); // off
        EXPECT_TRUE(g_vbe_calls[1]);  // rolled back on
    }
    EXPECT_EQ(g_virtio_calls.size(), size_t(1)); // the failed backend is not retried
}

// Between two low-power states every backend stays "off": nothing to roll back.
void TestLowPowerToLowPowerNoRollback()
{
    Reset(/*vbe*/ true, true, /*virtio*/ true, /*ok*/ true);
    EXPECT_TRUE(DpmsSetState(DpmsState::Standby));
    g_virtio_ok = false;
    g_vbe_calls.clear();
    EXPECT_FALSE(DpmsSetState(DpmsState::Off));
    EXPECT_TRUE(DpmsGet() == DpmsState::Standby);
    EXPECT_EQ(g_vbe_calls.size(), size_t(1));
}

// No live backend (headless): the request is still recorded.
void TestNoBackendCommits()
{
    Reset(false, true, false, true);
    EXPECT_TRUE(DpmsSetState(DpmsState::Off));
    EXPECT_TRUE(DpmsGet() == DpmsState::Off);
    EXPECT_TRUE(g_vbe_calls.empty());
    EXPECT_TRUE(g_virtio_calls.empty());
}

// Every live backend accepts: commit.
void TestAllBackendsAcceptCommits()
{
    Reset(true, true, true, true);
    EXPECT_TRUE(DpmsSetState(DpmsState::Off));
    EXPECT_TRUE(DpmsGet() == DpmsState::Off);
    EXPECT_TRUE(DpmsSetState(DpmsState::On));
    EXPECT_TRUE(DpmsGet() == DpmsState::On);
    EXPECT_EQ(g_vbe_calls.size(), size_t(2));
    EXPECT_EQ(g_virtio_calls.size(), size_t(2));
}

// A driver-domain restart (or a modeset) re-creates the scanout enabled
// while the bookkeeper says Off. DpmsReapply must push Off back into the
// live backend through the production hook, without moving the state.
void TestReapplyAfterRestartDetachesAgain()
{
    using duetos::drivers::gpu::DpmsReapply;
    using duetos::drivers::gpu::DpmsTransitionCount;
    Reset(/*vbe*/ true, true, /*virtio*/ true, /*ok*/ true);

    // On: nothing to replay, no backend touched.
    EXPECT_TRUE(DpmsReapply());
    EXPECT_TRUE(g_virtio_calls.empty());

    EXPECT_TRUE(DpmsSetState(DpmsState::Off));
    EXPECT_FALSE(g_virtio_enabled);
    g_virtio_enabled = true; // the restart: scanout re-created enabled
    g_virtio_calls.clear();
    g_vbe_calls.clear();

    // The pre-fix path: asking for Off again is an idempotent no-op that
    // never reaches a backend, so the screen stays lit under "Off".
    EXPECT_TRUE(DpmsSetState(DpmsState::Off));
    EXPECT_TRUE(g_virtio_calls.empty());
    EXPECT_TRUE(g_virtio_enabled);

    const u64 before = DpmsTransitionCount();
    EXPECT_TRUE(DpmsReapply());
    EXPECT_FALSE(g_virtio_enabled);
    EXPECT_EQ(g_virtio_calls.size(), size_t(1));
    EXPECT_EQ(g_vbe_calls.size(), size_t(1));
    EXPECT_TRUE(DpmsGet() == DpmsState::Off);
    EXPECT_EQ(DpmsTransitionCount(), before);
}

// The live backend refuses the replay: the screen is lit, so the bookkeeper
// must say On (counted), and the other backend is rolled back on.
void TestReapplyVetoFallsBackToOn()
{
    using duetos::drivers::gpu::DpmsReapply;
    using duetos::drivers::gpu::DpmsTransitionCount;
    Reset(/*vbe*/ true, true, /*virtio*/ true, /*ok*/ true);
    EXPECT_TRUE(DpmsSetState(DpmsState::Suspend));
    g_virtio_enabled = true;
    g_virtio_ok = false;
    g_vbe_calls.clear();
    const u64 before = DpmsTransitionCount();
    EXPECT_FALSE(DpmsReapply());
    EXPECT_TRUE(DpmsGet() == DpmsState::On);
    EXPECT_EQ(DpmsTransitionCount(), before + 1u);
    EXPECT_EQ(g_vbe_calls.size(), size_t(2));
    if (g_vbe_calls.size() == 2)
        EXPECT_TRUE(g_vbe_calls[1]); // rolled back on
    EXPECT_TRUE(g_virtio_enabled);
}

// While another owner (a restart) holds the drivers/gpu domain a transition
// is refused, not applied half-way; the state does not move.
void TestTransitionRefusedWhileDomainBusy()
{
    using namespace duetos::drivers::gpu;
    Reset(/*vbe*/ false, true, /*virtio*/ true, /*ok*/ true);
    GpuDomainLockCore& lock = GpuDomainLockForTest();
    constexpr u64 kForeign = 0x7E57ull;
    EXPECT_TRUE(lock.TryAcquire(kForeign));
    GpuDomainTestSetBudgetCap(2'000'000ull);
    EXPECT_FALSE(DpmsSetState(DpmsState::Off));
    EXPECT_TRUE(DpmsGet() == DpmsState::On);
    EXPECT_TRUE(g_virtio_calls.empty());
    GpuDomainTestSetBudgetCap(0);
    EXPECT_TRUE(lock.Release(kForeign));
    EXPECT_TRUE(DpmsSetState(DpmsState::Off));
    EXPECT_FALSE(g_virtio_enabled);
}

// While another owner holds the drivers/gpu domain, DpmsReapply must fail
// closed before touching guarded DPMS state: no backend call, and neither
// g_state nor the transition counter moves (whether currently Off or On).
void TestReapplyRefusedWhileDomainBusy()
{
    using namespace duetos::drivers::gpu;
    Reset(/*vbe*/ false, true, /*virtio*/ true, /*ok*/ true);
    GpuDomainLockCore& lock = GpuDomainLockForTest();
    constexpr u64 kForeign = 0x7E58ull;

    // Off state: busy domain must NOT clobber g_state to On or bump transitions.
    EXPECT_TRUE(DpmsSetState(DpmsState::Off));
    g_virtio_calls.clear();
    const u64 count_off = DpmsTransitionCount();
    EXPECT_TRUE(lock.TryAcquire(kForeign));
    GpuDomainTestSetBudgetCap(2'000'000ull);
    EXPECT_FALSE(DpmsReapply());
    EXPECT_TRUE(DpmsGet() == DpmsState::Off);
    EXPECT_EQ(DpmsTransitionCount(), count_off);
    EXPECT_TRUE(g_virtio_calls.empty());
    GpuDomainTestSetBudgetCap(0);
    EXPECT_TRUE(lock.Release(kForeign));

    // On state: busy domain must still fail closed (false) without reading g_state unlocked.
    EXPECT_TRUE(DpmsSetState(DpmsState::On));
    g_virtio_calls.clear();
    const u64 count_on = DpmsTransitionCount();
    EXPECT_TRUE(lock.TryAcquire(kForeign));
    GpuDomainTestSetBudgetCap(2'000'000ull);
    EXPECT_FALSE(DpmsReapply());
    EXPECT_TRUE(DpmsGet() == DpmsState::On);
    EXPECT_EQ(DpmsTransitionCount(), count_on);
    EXPECT_TRUE(g_virtio_calls.empty());
    GpuDomainTestSetBudgetCap(0);
    EXPECT_TRUE(lock.Release(kForeign));
}

// L17 r3 (B2): An abandoned primary (`!sc.ready`) with live bound mirrors or
// uncertain host scanout state must NOT be treated as Absent by ApplyVirtio:
// DPMS Off must reach VirtioGpuSetScanoutEnabled and veto when it fails.
void TestAbandonedPrimaryWithLiveMirrorsOrUncertainVetoesOff()
{
    Reset(/*vbe*/ false, true, /*virtio*/ false, /*ok*/ false);
    g_virtio_bound_mirrors = 0b10u;
    EXPECT_FALSE(DpmsSetState(DpmsState::Off));
    EXPECT_TRUE(DpmsGet() == DpmsState::On);
    EXPECT_EQ(g_virtio_calls.size(), size_t(1));
    EXPECT_FALSE(g_virtio_calls[0]);

    // Same when primary host state is uncertain after a mid-detach fault.
    Reset(/*vbe*/ false, true, /*virtio*/ false, /*ok*/ false);
    g_virtio_uncertain = true;
    EXPECT_FALSE(DpmsSetState(DpmsState::Off));
    EXPECT_TRUE(DpmsGet() == DpmsState::On);
    EXPECT_EQ(g_virtio_calls.size(), size_t(1));
}

// L17 r3/r4 (B1 + N3): Waking from Off when one backend turns on, the other
// fails, and rollback back to Off ALSO fails must commit On in BOTH backend
// orderings (VirtIO lit + VBE failed, AND VBE lit + VirtIO failed).
void TestWakeFailedRollbackCommitsOn()
{
    // Direction 1: VBE fails wake, VirtIO succeeds wake, VirtIO rollback fails.
    Reset(/*vbe*/ true, true, /*virtio*/ true, /*ok*/ true);
    EXPECT_TRUE(DpmsSetState(DpmsState::Off));
    EXPECT_TRUE(DpmsGet() == DpmsState::Off);
    g_vbe_ok = false;
    g_virtio_ok = true;
    g_virtio_rollback_ok = false;
    g_virtio_calls.clear();
    EXPECT_TRUE(DpmsSetState(DpmsState::On));
    EXPECT_TRUE(DpmsGet() == DpmsState::On);
    EXPECT_TRUE(g_virtio_enabled);
    EXPECT_EQ(g_virtio_calls.size(), size_t(2)); // enable succeeded, rollback failed

    // Direction 2 (N3): VBE succeeds wake, VirtIO fails wake (device error,
    // not uncertain), and VBE rollback back to Off fails -> must commit On.
    Reset(/*vbe*/ true, true, /*virtio*/ true, /*ok*/ true);
    EXPECT_TRUE(DpmsSetState(DpmsState::Off));
    EXPECT_TRUE(DpmsGet() == DpmsState::Off);
    g_vbe_ok = true;
    g_vbe_rollback_ok = false;
    g_virtio_ok = false;
    g_vbe_calls.clear();
    g_virtio_calls.clear();
    EXPECT_TRUE(DpmsSetState(DpmsState::On));
    EXPECT_TRUE(DpmsGet() == DpmsState::On);
    EXPECT_TRUE(g_vbe_enabled);
    EXPECT_EQ(g_vbe_calls.size(), size_t(2)); // enable succeeded, rollback failed
    if (g_vbe_calls.size() == 2)
    {
        EXPECT_TRUE(g_vbe_calls[0]);
        EXPECT_FALSE(g_vbe_calls[1]);
    }
    EXPECT_EQ(g_virtio_calls.size(), size_t(1));
}

// L17 r4 (B2): Primary virtio-gpu wake transport failure sets
// VirtioGpuScanoutUncertain(). BackendHook MUST commit On (never leave DPMS in
// confirmed Off) both when VBE is absent and when VBE already woke (keeping
// VBE On to match), and a subsequent Off request must reach virtio-gpu and veto.
void TestWakeVirtioUncertainCommitsOn()
{
    // 1. VBE absent, virtio wake fails with uncertain=true -> commits On.
    Reset(/*vbe*/ false, true, /*virtio*/ true, /*ok*/ true);
    EXPECT_TRUE(DpmsSetState(DpmsState::Off));
    EXPECT_TRUE(DpmsGet() == DpmsState::Off);
    g_virtio_ok = false;
    g_virtio_set_uncertain_on_fail = true;
    g_virtio_calls.clear();
    EXPECT_TRUE(DpmsSetState(DpmsState::On));
    EXPECT_TRUE(DpmsGet() == DpmsState::On);
    EXPECT_TRUE(g_virtio_uncertain);
    EXPECT_EQ(g_virtio_calls.size(), size_t(1));
    EXPECT_FALSE(DpmsSetState(DpmsState::Off)); // NOT idempotent true!
    EXPECT_TRUE(DpmsGet() == DpmsState::On);
    EXPECT_EQ(g_virtio_calls.size(), size_t(2));

    // 2. VBE present and woke On, virtio wake fails with uncertain=true ->
    //    commits On without rolling VBE back to Off.
    Reset(/*vbe*/ true, true, /*virtio*/ true, /*ok*/ true);
    EXPECT_TRUE(DpmsSetState(DpmsState::Off));
    g_vbe_ok = true;
    g_virtio_ok = false;
    g_virtio_set_uncertain_on_fail = true;
    g_vbe_calls.clear();
    g_virtio_calls.clear();
    EXPECT_TRUE(DpmsSetState(DpmsState::On));
    EXPECT_TRUE(DpmsGet() == DpmsState::On);
    EXPECT_TRUE(g_vbe_enabled);
    EXPECT_EQ(g_vbe_calls.size(), size_t(1)); // no Off rollback when committing On
}

// L17 r4 (N1): DisplayInfo::Query() returns PresentBackend::Unknown (not
// Direct) when VirtioGpuScanoutSnapshot times out under a busy GPU domain.
void TestDisplayInfoSnapshotTimeoutReturnsUnknown()
{
    using namespace duetos::drivers::gpu;
    using namespace duetos::drivers::video;
    Reset(/*vbe*/ false, true, /*virtio*/ true, /*ok*/ true);
    g_fb_available = true;

    EXPECT_TRUE(Query().backend == PresentBackend::VirtioGpu);

    GpuDomainLockCore& lock = GpuDomainLockForTest();
    constexpr u64 kForeign = 0x7E59ull;
    EXPECT_TRUE(lock.TryAcquire(kForeign));
    GpuDomainTestSetBudgetCap(2'000'000ull);
    EXPECT_TRUE(Query().backend == PresentBackend::Unknown);
    GpuDomainTestSetBudgetCap(0);
    EXPECT_TRUE(lock.Release(kForeign));

    g_virtio_ready = false;
    EXPECT_TRUE(Query().backend == PresentBackend::Direct);
}

} // namespace

// --- Kernel services the linked TUs reference -------------------------------

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void InitcallAutoRegister(Phase, const char*, InitcallFn) {}
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort(); // dpms.cpp's self-test asserts; never reached here
}
} // namespace duetos::core

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::drivers::gpu
{
VbeCaps VbeQuery()
{
    VbeCaps c{};
    c.present = g_vbe_present;
    return c;
}

bool VbeSetEnabled(bool enable)
{
    g_vbe_calls.push_back(enable);
    const bool ok = (!enable && !g_vbe_rollback_ok) ? false : g_vbe_ok;
    if (ok)
        g_vbe_enabled = enable;
    return ok;
}

bool GpuSnapshot(u64, GpuInfo*, u64* count_out)
{
    if (count_out != nullptr)
        *count_out = 0;
    return false;
}

const VirtioScanoutInfo& VirtioGpuScanoutInfo()
{
    g_scanout.ready = g_virtio_ready;
    return g_scanout;
}

bool VirtioGpuScanoutSnapshot(VirtioScanoutInfo* out)
{
    if (out == nullptr)
        return false;
    GpuDomainScope domain;
    if (!domain.Held())
        return false;
    g_scanout.ready = g_virtio_ready;
    *out = g_scanout;
    return true;
}

u32 VirtioGpuBoundMirrorMask()
{
    return g_virtio_bound_mirrors;
}

bool VirtioGpuScanoutUncertain()
{
    return g_virtio_uncertain;
}

bool VirtioGpuSetScanoutEnabled(bool enable)
{
    g_virtio_calls.push_back(enable);
    const bool ok = (!enable && !g_virtio_rollback_ok) ? false : g_virtio_ok;
    if (ok)
        g_virtio_enabled = enable;
    else if (enable && g_virtio_set_uncertain_on_fail)
        g_virtio_uncertain = true;
    return ok;
}

bool VirtioGpuScanoutEnabled()
{
    return g_virtio_ready && g_virtio_enabled;
}
} // namespace duetos::drivers::gpu

namespace duetos::drivers::video
{
bool FramebufferAvailable()
{
    return g_fb_available;
}

FramebufferInfo FramebufferGet()
{
    FramebufferInfo fb{};
    fb.width = 1024;
    fb.height = 768;
    fb.pitch = 1024 * 4;
    fb.bpp = 32;
    return fb;
}

bool FramebufferComposeActive()
{
    return false;
}
} // namespace duetos::drivers::video

int main()
{
    TestLiveBackendFailureVetoes();
    TestPartialFailureRollsBack();
    TestLowPowerToLowPowerNoRollback();
    TestNoBackendCommits();
    TestAllBackendsAcceptCommits();
    TestReapplyAfterRestartDetachesAgain();
    TestReapplyVetoFallsBackToOn();
    TestTransitionRefusedWhileDomainBusy();
    TestReapplyRefusedWhileDomainBusy();
    TestAbandonedPrimaryWithLiveMirrorsOrUncertainVetoesOff();
    TestWakeFailedRollbackCommitsOn();
    TestWakeVirtioUncertainCommitsOn();
    TestDisplayInfoSnapshotTimeoutReturnsUnknown();
    return finish_main("display_power_veto");
}
