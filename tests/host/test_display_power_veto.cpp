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
#include "drivers/gpu/virtio_gpu.h"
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
bool g_virtio_ready = false;
bool g_virtio_ok = true;
std::vector<bool> g_vbe_calls;    // enable argument of each VbeSetEnabled
std::vector<bool> g_virtio_calls; // enable argument of each VirtioGpuSetScanoutEnabled
duetos::drivers::gpu::VirtioScanoutInfo g_scanout{};

void Reset(bool vbe_present, bool vbe_ok, bool virtio_ready, bool virtio_ok)
{
    // The production hook is registered once (DpmsRegisterBackendHook is
    // idempotent); return the bookkeeper to On with every backend absent,
    // which the hook commits without touching a controller.
    duetos::drivers::gpu::DpmsRegisterBackendHook();
    g_vbe_present = false;
    g_virtio_ready = false;
    EXPECT_TRUE(DpmsSetState(DpmsState::On));
    g_vbe_present = vbe_present;
    g_vbe_ok = vbe_ok;
    g_virtio_ready = virtio_ready;
    g_virtio_ok = virtio_ok;
    g_vbe_calls.clear();
    g_virtio_calls.clear();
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
    return g_vbe_ok;
}

const VirtioScanoutInfo& VirtioGpuScanoutInfo()
{
    g_scanout.ready = g_virtio_ready;
    return g_scanout;
}

bool VirtioGpuSetScanoutEnabled(bool enable)
{
    g_virtio_calls.push_back(enable);
    return g_virtio_ok;
}
} // namespace duetos::drivers::gpu

int main()
{
    TestLiveBackendFailureVetoes();
    TestPartialFailureRollsBack();
    TestLowPowerToLowPowerNoRollback();
    TestNoBackendCommits();
    TestAllBackendsAcceptCommits();
    return finish_main("display_power_veto");
}
