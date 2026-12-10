// SPDX-License-Identifier: MIT
//
// Hosted regression test for failure-ledger row FL-23 (wave 26b, AHCI part):
// RecoverPortSlot (kernel/drivers/storage/ahci.cpp) is the hotplug-poll
// response to a fatal PxSERR / PHY-not-ready event. The whole sequence --
// detach, COMRESET, re-enumerate -- must run under the port lock, so no I/O
// path can issue a command between the decision and the COMRESET and the
// port state cannot change between detach and re-enumerate.
//
// RecoverPortSlot is compiled verbatim from the production source via
// host_kernel_function. Its callees (DetachPortLocked, PortComreset,
// ReattachPortLocked, PortErrorRecoverLocked) are lock-observing fakes that
// record, at call time, whether the port's sched::Mutex is held and in what
// order they ran. The sched::Mutex lock/unlock fakes track a per-mutex hold
// count so a callee running with the lock dropped is detected.
//
// Mirrored (not linked): the file-local `Port` fields RecoverPortSlot touches,
// PortLockScope, and the register offsets / constants from ahci.cpp
// (kPortRegSsts 0x28, kPortRegSerr 0x30, kSstsDetReady 3, kMmioGone ~0u).

#include "host_test_helper.h"

#include "drivers/storage/ahci.h"
#include "log/klog.h"
#include "sched/sched.h"

#include <cstring>
#include <vector>

namespace
{
using duetos::u32;
using duetos::u64;
using duetos::u8;

struct HoldState
{
    const duetos::sched::Mutex* mu;
    int depth;
};
std::vector<HoldState> g_holds;
int g_lock_acquires = 0;

int HoldDepth(const duetos::sched::Mutex* mu)
{
    for (const auto& h : g_holds)
        if (h.mu == mu)
            return h.depth;
    return 0;
}
} // namespace

namespace duetos::sched
{
void MutexLock(Mutex* m)
{
    ++g_lock_acquires;
    for (auto& h : g_holds)
    {
        if (h.mu == m)
        {
            ++h.depth;
            return;
        }
    }
    g_holds.push_back({m, 1});
}
void MutexUnlock(Mutex* m)
{
    for (auto& h : g_holds)
    {
        if (h.mu == m)
        {
            --h.depth;
            return;
        }
    }
    std::abort(); // unlock of a mutex that was never locked
}
} // namespace duetos::sched

namespace duetos::core
{
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::drivers::storage
{
namespace
{
constexpr u64 kPortRegSsts = 0x28;
constexpr u64 kPortRegSerr = 0x30;
constexpr u32 kSstsDetReady = 0x3u;
constexpr u32 kMmioGone = 0xFFFFFFFFu;
constexpr u32 kMaxPorts = 8;

struct Port
{
    volatile u8* regs;
    u32 port_idx;
    bool online;
    sched::Mutex lock;
};

struct PortLockScope
{
    sched::Mutex* m;
    explicit PortLockScope(sched::Mutex& mu) : m(&mu) { sched::MutexLock(m); }
    ~PortLockScope() { sched::MutexUnlock(m); }
    PortLockScope(const PortLockScope&) = delete;
    PortLockScope& operator=(const PortLockScope&) = delete;
};

volatile u32& Reg(volatile u8* base, u64 off)
{
    return *reinterpret_cast<volatile u32*>(base + off);
}

Port g_ports[kMaxPorts];
u32 g_port_count = 0;
bool g_init_done = false;
bool g_ahci_suspended = false;

// ---- lock-observing fakes -------------------------------------------------
enum Step : int
{
    kStepErrRecover = 1,
    kStepDetach,
    kStepComreset,
    kStepReattach,
};
std::vector<int> g_steps;
std::vector<int> g_depth_at_step; // port-lock hold depth observed at each step
bool g_err_recover_result = false;
bool g_comreset_result = true;
bool g_reattach_result = true;
const Port* g_observed = nullptr;

void Note(int step, const Port& p)
{
    g_steps.push_back(step);
    g_depth_at_step.push_back(HoldDepth(&p.lock));
    g_observed = &p;
}

bool DetachPortLocked(Port& p, const char*)
{
    Note(kStepDetach, p);
    __atomic_store_n(&p.online, false, __ATOMIC_RELEASE);
    return true;
}
bool PortErrorRecoverLocked(Port& p)
{
    Note(kStepErrRecover, p);
    return g_err_recover_result;
}
// PortComreset takes only the register window; find the owning port by regs.
bool PortComreset(volatile u8* regs)
{
    for (u32 i = 0; i < g_port_count; ++i)
    {
        if (g_ports[i].regs == regs)
        {
            Note(kStepComreset, g_ports[i]);
            return g_comreset_result;
        }
    }
    std::abort();
}
bool ReattachPortLocked(Port& p)
{
    Note(kStepReattach, p);
    if (g_reattach_result)
        __atomic_store_n(&p.online, true, __ATOMIC_RELEASE);
    return g_reattach_result;
}

#include "ar_recover_port_slot.inc"
} // namespace

bool TestRecover(u32 slot)
{
    return RecoverPortSlot(slot);
}
} // namespace duetos::drivers::storage

namespace
{
using namespace duetos;
using namespace duetos::drivers::storage;

alignas(8) u8 g_regs[0x200];

void Setup(u32 ssts, u32 serr, bool online)
{
    g_holds.clear();
    g_lock_acquires = 0;
    g_steps.clear();
    g_depth_at_step.clear();
    g_observed = nullptr;
    g_err_recover_result = false;
    g_comreset_result = true;
    g_reattach_result = true;
    std::memset(g_regs, 0, sizeof(g_regs));
    std::memset(static_cast<void*>(&g_ports[0]), 0, sizeof(g_ports[0]));
    g_ports[0].regs = g_regs;
    g_ports[0].port_idx = 0;
    g_ports[0].online = online;
    g_port_count = 1;
    g_init_done = true;
    g_ahci_suspended = false;
    std::memcpy(g_regs + 0x28, &ssts, sizeof(ssts));
    std::memcpy(g_regs + 0x30, &serr, sizeof(serr));
}

bool StepsAre(std::initializer_list<int> want)
{
    return g_steps == std::vector<int>(want);
}
bool AllStepsHeldLock()
{
    for (int d : g_depth_at_step)
        if (d != 1)
            return false;
    return !g_depth_at_step.empty();
}

constexpr u32 kLinkDown = 0x0u;     // PxSSTS.DET = 0 (no device / PHY down)
constexpr u32 kLinkUp = 0x3u;       // PxSSTS.DET = 3 (device + PHY established)
constexpr u32 kSerrFatal = 1u << 17; // an arbitrary non-zero error bit that is not DIAG.X

void TestLinkLostRunsDetachComresetReattachUnderLock()
{
    Setup(kLinkDown, kSerrFatal, true);
    EXPECT_TRUE(TestRecover(0));
    EXPECT_TRUE(StepsAre({kStepDetach, kStepComreset, kStepReattach}));
    // Every stage of the sequence ran with the port lock held exactly once.
    EXPECT_TRUE(AllStepsHeldLock());
    EXPECT_EQ(g_depth_at_step.size(), 3u);
    // One acquisition for the whole sequence (not one per stage) and it is released.
    EXPECT_EQ(g_lock_acquires, 1);
    EXPECT_EQ(HoldDepth(&g_ports[0].lock), 0);
    EXPECT_TRUE(__atomic_load_n(&g_ports[0].online, __ATOMIC_ACQUIRE));
}

void TestComresetFailureStillUnderLockAndReleased()
{
    Setup(kLinkDown, kSerrFatal, true);
    g_comreset_result = false;
    EXPECT_FALSE(TestRecover(0));
    EXPECT_TRUE(StepsAre({kStepDetach, kStepComreset})); // no re-enumerate after a failed COMRESET
    EXPECT_TRUE(AllStepsHeldLock());
    EXPECT_EQ(HoldDepth(&g_ports[0].lock), 0);
    EXPECT_FALSE(__atomic_load_n(&g_ports[0].online, __ATOMIC_ACQUIRE));
}

void TestReattachFailureReportsOfflineAndReleases()
{
    Setup(kLinkDown, kSerrFatal, true);
    g_reattach_result = false;
    EXPECT_FALSE(TestRecover(0));
    EXPECT_TRUE(StepsAre({kStepDetach, kStepComreset, kStepReattach}));
    EXPECT_TRUE(AllStepsHeldLock());
    EXPECT_EQ(HoldDepth(&g_ports[0].lock), 0);
}

void TestDeviceExchangeForcesComresetEvenWithLinkUp()
{
    // Link up and port online, but DIAG.X (device exchanged) is set: no
    // in-place recovery, full detach/COMRESET/reattach under the lock.
    Setup(kLinkUp, kSerrFatal | kAhciSerrDiagExchanged, true);
    EXPECT_TRUE(TestRecover(0));
    EXPECT_TRUE(StepsAre({kStepDetach, kStepComreset, kStepReattach}));
    EXPECT_TRUE(AllStepsHeldLock());
    EXPECT_EQ(g_lock_acquires, 1);
}

void TestInPlaceRecoverySuccessIsUnderLockWithoutComreset()
{
    Setup(kLinkUp, kSerrFatal, true);
    g_err_recover_result = true;
    EXPECT_TRUE(TestRecover(0));
    EXPECT_TRUE(StepsAre({kStepErrRecover}));
    EXPECT_TRUE(AllStepsHeldLock());
    EXPECT_EQ(HoldDepth(&g_ports[0].lock), 0);
}

void TestInPlaceRecoveryFailureFallsBackToComresetUnderSameLock()
{
    Setup(kLinkUp, kSerrFatal, true);
    g_err_recover_result = false;
    EXPECT_TRUE(TestRecover(0));
    EXPECT_TRUE(StepsAre({kStepErrRecover, kStepDetach, kStepComreset, kStepReattach}));
    EXPECT_TRUE(AllStepsHeldLock());
    EXPECT_EQ(g_depth_at_step.size(), 4u);
    EXPECT_EQ(g_lock_acquires, 1);
    EXPECT_EQ(HoldDepth(&g_ports[0].lock), 0);
}

void TestMmioGoneDetachesUnderLockWithoutComreset()
{
    Setup(kMmioGone, kMmioGone, true);
    EXPECT_FALSE(TestRecover(0));
    EXPECT_TRUE(StepsAre({kStepDetach}));
    EXPECT_TRUE(AllStepsHeldLock());
    EXPECT_EQ(HoldDepth(&g_ports[0].lock), 0);
}

void TestGuardsReturnFalseWithoutTouchingTheLock()
{
    Setup(kLinkDown, kSerrFatal, true);
    g_ahci_suspended = true;
    EXPECT_FALSE(TestRecover(0));
    g_ahci_suspended = false;
    g_init_done = false;
    EXPECT_FALSE(TestRecover(0));
    g_init_done = true;
    EXPECT_FALSE(TestRecover(1)); // slot >= g_port_count
    EXPECT_FALSE(TestRecover(0xFFFFFFFFu));
    g_ports[0].regs = nullptr;
    EXPECT_FALSE(TestRecover(0)); // lock taken, nothing to recover, released
    EXPECT_TRUE(g_steps.empty());
    EXPECT_EQ(HoldDepth(&g_ports[0].lock), 0);
}

} // namespace

int main()
{
    TestLinkLostRunsDetachComresetReattachUnderLock();
    TestComresetFailureStillUnderLockAndReleased();
    TestReattachFailureReportsOfflineAndReleases();
    TestDeviceExchangeForcesComresetEvenWithLinkUp();
    TestInPlaceRecoverySuccessIsUnderLockWithoutComreset();
    TestInPlaceRecoveryFailureFallsBackToComresetUnderSameLock();
    TestMmioGoneDetachesUnderLockWithoutComreset();
    TestGuardsReturnFalseWithoutTouchingTheLock();
    return ::duetos_host_test::finish_main("ahci_recover_lock_wave26b");
}
