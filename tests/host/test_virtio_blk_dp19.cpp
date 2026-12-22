// Hosted tests for the virtio-blk follow-ups DP-19b and DP-19c
// (kernel/drivers/virtio/virtio_blk.cpp):
//   DP-19b  after a quiesce the device must re-initialise (reset, renegotiate,
//           requeue) instead of staying down until reboot. The pure policy is
//           VirtioBlkDecideReinit; the source checks pin that every request
//           entry point actually calls VirtioBlkTryReinit.
//   DP-19c  polling mode must yield, then sleep, between polls instead of
//           spinning on `pause` for up to the 60 s hard budget.
// The pure region of virtio_blk.cpp is compiled directly (the file's
// DUETOS_VIRTIO_BLK_PURE_ONLY switch). QuiesceDevice, ClaimSlot and
// VirtioBlkTryReinit are compiled verbatim (host_kernel_function) against a
// fake transport; the request entry points are checked against the source
// text because they need the live PCI device.

#include "host_test_helper.h"

#define DUETOS_VIRTIO_BLK_PURE_ONLY 1
#include "drivers/virtio/virtio_blk.cpp"

#include <fstream>
#include <sstream>
#include <string>

// ---- Executable re-init harness --------------------------------------------
// QuiesceDevice, ClaimSlot and VirtioBlkTryReinit are compiled verbatim from
// virtio_blk.cpp (host_kernel_function). Mirrored, not linked: the file-local
// DeviceState/ReqSlot (only the fields those three functions touch), the
// VirtioPciLayout fields they read, and the transport, lock, tick and wait
// queue calls, which drive a fake device.
namespace duetos::sync
{
struct SpinLock
{
    int held;
};
using IrqFlags = u64;
int g_spin_depth = 0;
IrqFlags SpinLockAcquire(SpinLock& lock)
{
    ++lock.held;
    ++g_spin_depth;
    return 0;
}
void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    --lock.held;
    --g_spin_depth;
}
} // namespace duetos::sync

namespace duetos::arch
{
u64 g_ticks = 1000;
u64 TimerTicks()
{
    return g_ticks;
}
bool IsEmulator()
{
    return true;
}
} // namespace duetos::arch

namespace duetos::sched
{
struct WaitQueue
{
    u32 wakes;
};
void (*g_wake_hook)(const WaitQueue*) = nullptr; // DP-19a ordering seam
void WaitQueueWakeAll(WaitQueue* q)
{
    ++q->wakes;
    if (g_wake_hook != nullptr)
        g_wake_hook(q);
}
bool WaitQueueBlockTimeout(WaitQueue*, u64 ticks)
{
    duetos::arch::g_ticks += ticks;
    return false;
}
enum class WaitQueueBlockResult : u8
{
    Woken,
    TimedOut,
    Cancelled,
    SequenceChanged,
};
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeout(WaitQueue*, const u64* sequence, u64 observed, u64 ticks)
{
    if (*sequence != observed)
        return WaitQueueBlockResult::SequenceChanged;
    duetos::arch::g_ticks += ticks;
    return WaitQueueBlockResult::TimedOut;
}
} // namespace duetos::sched

namespace duetos::drivers::virtio
{
namespace
{
int g_warns = 0;
#define KLOG_WARN(subsys, msg) (++g_warns)
#define KLOG_WARN_V(subsys, msg, value) (++g_warns)
#define KLOG_INFO_V(subsys, msg, value) ((void)0)

namespace virtio_irq_contract
{
constexpr u16 kConfigMsixEntry = 1;
} // namespace virtio_irq_contract

constexpr u32 kBlkSlots = 10;         // production: kBlkSlots
constexpr u64 kBlkWaitChunkTicks = 2; // production: kBlkWaitChunkTicks

struct PciAddr
{
    u8 bus;
    u8 device;
    u8 function;
};

struct VirtioPciLayout
{
    PciAddr addr;
    volatile u8* common_cfg;
    volatile u8* notify;
    u32 notify_off_multiplier;
    volatile u8* isr;
    volatile u8* device_cfg;
    u32 device_features_lo;
    u32 device_features_hi;
    u8 device_status_after_reset;
    bool present;
    const void* dma_device; // DP-20 DMA identity (only compared and cleared here)
};

struct VirtioQueue
{
    u32 unused;
};

struct ReqSlot
{
    volatile u8 done;
    u8 in_use;
    u64 wake_seq;
    duetos::sched::WaitQueue wait;
};

struct DeviceState
{
    bool attached;
    bool up;
    u8 irq_vector;
    u8 num_slots;
    u8 config_vector;
    bool quiesce_started;
    bool quiesced;
    u64 features;
    u64 quiesce_tick;
    u32 reinit_attempts;
    u32 reinit_busy;
    bool giveup_logged;
    bool reset_unconfirmed;
    VirtioPciLayout layout;
    VirtioQueue q;
    ReqSlot slots[kBlkSlots];
    sync::SpinLock vq_lock;
    duetos::sched::WaitQueue cq_wait;
    duetos::sched::WaitQueue slot_free_wait;
    u64 slot_free_seq;
};

// The fake transport. Every knob defaults to a healthy device.
struct FakeTransport
{
    VirtioPciLayout probe_result;
    bool park_ok = true;
    bool negotiate_ok = true;
    bool reprogram_ok = true;
    bool msix_ok = true;
    bool driver_ok_latched = true;
    bool gone = false;
    DeviceState* claim_slot_during_negotiate = nullptr; // a slot claimed mid re-init
    u32 probes = 0;
    u32 negotiates = 0;
    u32 reprograms = 0;
    u32 parks = 0;
    u32 driver_oks = 0;
    u32 spin_depth_at_negotiate = 0;
};
FakeTransport g_tp;

// DP-19a ordering seam: what QuiesceDevice's state looked like at the moments
// the device was parked and the waiters were woken.
struct DeviceState;
const DeviceState* g_obs_dev = nullptr;
bool g_obs_up_at_park = true;
bool g_obs_quiesced_at_park = true;
bool g_obs_started_at_park = false;

VirtioPciLayout VirtioPciProbe(PciAddr)
{
    ++g_tp.probes;
    return g_tp.probe_result;
}
bool VirtioNegotiate(VirtioPciLayout*, u64)
{
    ++g_tp.negotiates;
    g_tp.spin_depth_at_negotiate = static_cast<u32>(sync::g_spin_depth);
    if (g_tp.claim_slot_during_negotiate != nullptr)
        g_tp.claim_slot_during_negotiate->slots[0].in_use = 1;
    return g_tp.negotiate_ok;
}
bool VirtioQueueReprogram(VirtioPciLayout*, VirtioQueue*)
{
    ++g_tp.reprograms;
    return g_tp.reprogram_ok;
}
bool VirtioQueueMsixVectorSet(VirtioPciLayout*, VirtioQueue*, u16)
{
    return g_tp.msix_ok;
}
bool VirtioConfigMsixVectorSet(VirtioPciLayout*, u16)
{
    return g_tp.msix_ok;
}
void VirtioMarkDriverOk(VirtioPciLayout*)
{
    ++g_tp.driver_oks;
}
bool VirtioPciDeviceGone(const VirtioPciLayout*)
{
    return g_tp.gone;
}
bool VirtioBlkDriverOkLatched(const VirtioPciLayout*)
{
    return g_tp.driver_ok_latched;
}
bool VirtioPciParkUnclaimed(VirtioPciLayout*)
{
    ++g_tp.parks;
    if (g_obs_dev != nullptr)
    {
        g_obs_up_at_park = g_obs_dev->up;
        g_obs_quiesced_at_park = g_obs_dev->quiesced;
        g_obs_started_at_park = g_obs_dev->quiesce_started;
    }
    return g_tp.park_ok;
}

// DP-20: QuiesceDevice parks through ParkKeepingDmaDomain (the parked copy
// carries no DMA identity, so the domain survives for TryReinit).
bool ParkKeepingDmaDomain(const VirtioPciLayout& layout)
{
    VirtioPciLayout parked = layout;
    parked.dma_device = nullptr;
    return VirtioPciParkUnclaimed(&parked);
}

#include "vbd_claim_slot.inc"
#include "vbd_wake_slot_owners.inc"
#include "vbd_quiesce_device.inc"
#include "vbd_try_reinit.inc"

#undef KLOG_WARN
#undef KLOG_WARN_V
#undef KLOG_INFO_V

u8 g_common_cfg[64];
u8 g_notify[64];
u8 g_isr[8];
u8 g_device_cfg[64];
constexpr u64 kFeatures = 0x5ull;
constexpr u8 kLayoutSentinel = 0xABu;

// A live, attached, up device with three slots, plus a healthy fake transport
// whose re-probe lands on the same mappings.
DeviceState& FreshDevice()
{
    static DeviceState dev;
    dev = DeviceState{};
    dev.attached = true;
    dev.up = true;
    dev.num_slots = 3;
    dev.irq_vector = 0x40;
    dev.features = kFeatures;
    dev.layout.common_cfg = g_common_cfg;
    dev.layout.notify = g_notify;
    dev.layout.notify_off_multiplier = 4;
    dev.layout.isr = g_isr;
    dev.layout.device_cfg = g_device_cfg;
    dev.layout.present = true;
    // Snapshot fields the re-init must never copy back into dev->layout.
    dev.layout.device_status_after_reset = kLayoutSentinel;
    g_tp = FakeTransport{};
    g_tp.probe_result = dev.layout;
    g_tp.probe_result.device_status_after_reset = 0;
    g_tp.probe_result.device_features_lo = static_cast<u32>(kFeatures | 0x100u);
    sync::g_spin_depth = 0;
    g_warns = 0;
    return dev;
}
} // namespace
} // namespace duetos::drivers::virtio


using namespace duetos;
using namespace duetos::drivers::virtio;

namespace
{

std::string ReadSource()
{
    std::ifstream in(std::string(DUETOS_KERNEL_DIR) + "/drivers/virtio/virtio_blk.cpp", std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Body of the function whose signature line starts with `signature`, up to
// the first closing brace in column 0.
std::string FunctionBody(const std::string& src, const std::string& signature)
{
    const size_t start = src.find("\n" + signature);
    if (start == std::string::npos)
        return std::string();
    const size_t end = src.find("\n}\n", start);
    if (end == std::string::npos)
        return std::string();
    return src.substr(start, end - start);
}

bool Contains(const std::string& hay, const char* needle)
{
    return hay.find(needle) != std::string::npos;
}

void TestPollStepYieldsThenSleeps()
{
    using S = VirtioBlkPollStep;
    // Time-bounded yield phase: a yield on an idle CPU returns at once, so the
    // phase ends on elapsed wall time, not on a poll count alone.
    EXPECT_TRUE(VirtioBlkPollStepFor(0, 0) == S::Yield);
    EXPECT_TRUE(VirtioBlkPollStepFor(0, 1000000u) == S::Sleep); // clock stuck at 0
    EXPECT_TRUE(VirtioBlkPollStepFor(kBlkPollYieldWindowNs - 1, kBlkPollYieldMaxPolls - 1) == S::Yield);
    EXPECT_TRUE(VirtioBlkPollStepFor(kBlkPollYieldWindowNs - 1, kBlkPollYieldMaxPolls) == S::Sleep);
    EXPECT_TRUE(VirtioBlkPollStepFor(kBlkPollYieldWindowNs, 0) == S::Sleep);
    EXPECT_TRUE(VirtioBlkPollStepFor(~0ull, ~0u) == S::Sleep);
    EXPECT_TRUE(kBlkPollSleepTicks >= 1u);
    // 16 instant yields must not already end the phase (the old count policy).
    EXPECT_TRUE(VirtioBlkPollStepFor(100, 16) == S::Yield);

    // A stalled device runs the emulator hard budget: after the yield window
    // every poll sleeps, so the poll count is bounded by budget / sleep, and
    // the CPU is never held for the whole budget.
    const u64 hard = VirtioBlkHardBudgetTicks(/*is_emulator=*/true);
    u64 now = 0;
    u64 elapsed_ns = kBlkPollYieldWindowNs; // the yield window already spent
    u32 empty_polls = 0;
    u64 sleeps = 0;
    while (VirtioBlkDecideWait(false, true, now, true, true) == VirtioBlkWaitAction::KeepWaiting)
    {
        EXPECT_TRUE(VirtioBlkPollStepFor(elapsed_ns, empty_polls) == S::Sleep);
        ++sleeps;
        now += kBlkPollSleepTicks;
        elapsed_ns += 10u * 1000u * 1000u;
        if (sleeps > hard * 2)
            break; // runaway guard: the wait would be unbounded
    }
    EXPECT_EQ(now, hard);
    EXPECT_EQ(sleeps, hard / kBlkPollSleepTicks);
}

// Advance the fake clock past the re-init cool-down measured from the quiesce.
void CoolDown(const DeviceState& dev)
{
    duetos::arch::g_ticks = dev.quiesce_tick + kBlkReinitCooldownTicks;
}

// DP-19b: a quiesce is no longer a dead end. A request that arrives after the
// quiesce cannot claim a slot; once the cool-down has run the re-init brings
// the device back, without rewriting dev->layout, and slots work again.
void TestQuiesceThenReinitRestoresDevice()
{
    DeviceState& dev = FreshDevice();
    QuiesceDevice(&dev, /*wait_for_quiesced=*/false);
    EXPECT_FALSE(dev.up);
    EXPECT_TRUE(dev.quiesced);
    EXPECT_FALSE(dev.reset_unconfirmed);
    EXPECT_EQ(g_tp.parks, 1u);
    EXPECT_EQ(dev.cq_wait.wakes, 1u);
    EXPECT_EQ(dev.slot_free_wait.wakes, 1u);
    // Every request waiter sleeps on its own slot: each one must be woken, and
    // its sequence bumped so a waiter about to sleep does not.
    for (const ReqSlot& s : dev.slots)
    {
        EXPECT_EQ(s.wait.wakes, 1u);
        EXPECT_EQ(s.wake_seq, 1u);
    }
    EXPECT_EQ(dev.slot_free_seq, 1u);
    // A delayed request that passed the `up` check before the quiesce.
    EXPECT_EQ(ClaimSlot(&dev), -1);

    duetos::arch::g_ticks = dev.quiesce_tick + kBlkReinitCooldownTicks - 1u;
    EXPECT_FALSE(VirtioBlkTryReinit(&dev));
    EXPECT_EQ(g_tp.probes, 0u);

    CoolDown(dev);
    EXPECT_TRUE(VirtioBlkTryReinit(&dev));
    EXPECT_EQ(g_tp.probes, 1u);
    EXPECT_EQ(g_tp.negotiates, 1u);
    EXPECT_EQ(g_tp.reprograms, 1u);
    EXPECT_EQ(g_tp.driver_oks, 1u);
    EXPECT_EQ(g_tp.spin_depth_at_negotiate, 0u); // the handshake runs unlocked
    EXPECT_TRUE(dev.up);
    EXPECT_FALSE(dev.quiesced);
    EXPECT_FALSE(dev.quiesce_started);
    EXPECT_EQ(dev.reinit_busy, 0u);
    EXPECT_EQ(dev.reinit_attempts, 1u);
    EXPECT_EQ(sync::g_spin_depth, 0);
    // dev->layout is read unlocked by other tasks: the re-init leaves it alone.
    EXPECT_EQ(dev.layout.device_status_after_reset, kLayoutSentinel);
    EXPECT_EQ(ClaimSlot(&dev), 0);
    // Already up: no further probe.
    EXPECT_TRUE(VirtioBlkTryReinit(&dev));
    EXPECT_EQ(g_tp.probes, 1u);
}

// An unconfirmed quiesce reset is a sticky latch: the re-init never probes,
// however long the cool-down, even after an OK completion zeroes the counter.
void TestUnconfirmedQuiesceResetIsFinal()
{
    DeviceState& dev = FreshDevice();
    g_tp.park_ok = false;
    QuiesceDevice(&dev, false);
    EXPECT_TRUE(dev.reset_unconfirmed);
    EXPECT_EQ(dev.reinit_attempts, 0u);
    g_tp.park_ok = true;
    duetos::arch::g_ticks = dev.quiesce_tick + kBlkReinitCooldownTicks * 50u;
    EXPECT_FALSE(VirtioBlkTryReinit(&dev));
    EXPECT_EQ(g_tp.probes, 0u);
    EXPECT_TRUE(dev.giveup_logged);
    dev.reinit_attempts = 0; // what an OK completion does
    EXPECT_FALSE(VirtioBlkTryReinit(&dev));
    EXPECT_EQ(g_tp.probes, 0u);
    EXPECT_FALSE(dev.up);
}

// A slot owned when the reprogram section runs aborts the re-init: the
// ownership survives, the rings are not reprogrammed, and the attempt is
// given back because the device did not fail.
void TestOwnedSlotAbortsReinit()
{
    DeviceState& dev = FreshDevice();
    QuiesceDevice(&dev, false);
    CoolDown(dev);
    g_tp.claim_slot_during_negotiate = &dev;
    EXPECT_FALSE(VirtioBlkTryReinit(&dev));
    EXPECT_EQ(g_tp.negotiates, 1u);
    EXPECT_EQ(g_tp.reprograms, 0u);
    EXPECT_EQ(dev.slots[0].in_use, 1u);
    EXPECT_EQ(dev.reinit_attempts, 0u);
    EXPECT_FALSE(dev.up);
    EXPECT_EQ(dev.reinit_busy, 0u);
    EXPECT_EQ(sync::g_spin_depth, 0);
    // While the slot stays owned the policy waits instead of probing.
    g_tp.claim_slot_during_negotiate = nullptr;
    CoolDown(dev);
    EXPECT_FALSE(VirtioBlkTryReinit(&dev));
    EXPECT_EQ(g_tp.probes, 1u);
}

// A failed re-init whose park is not confirmed is final as well.
void TestFailedReinitWithUnconfirmedParkIsFinal()
{
    DeviceState& dev = FreshDevice();
    QuiesceDevice(&dev, false);
    CoolDown(dev);
    g_tp.negotiate_ok = false;
    g_tp.park_ok = false;
    EXPECT_FALSE(VirtioBlkTryReinit(&dev));
    EXPECT_EQ(g_tp.parks, 2u);
    EXPECT_TRUE(dev.reset_unconfirmed);
    g_tp.negotiate_ok = true;
    g_tp.park_ok = true;
    CoolDown(dev);
    EXPECT_FALSE(VirtioBlkTryReinit(&dev));
    EXPECT_EQ(g_tp.probes, 1u);
    EXPECT_FALSE(dev.up);
}

// The re-probe must land on the same register mappings and confirm its own
// reset; otherwise the device stays down and dev->layout is untouched.
void TestReprobeMustMatchAndConfirmReset()
{
    DeviceState& dev = FreshDevice();
    QuiesceDevice(&dev, false);
    CoolDown(dev);
    u8 moved[64] = {};
    g_tp.probe_result.common_cfg = moved;
    EXPECT_FALSE(VirtioBlkTryReinit(&dev));
    EXPECT_EQ(g_tp.negotiates, 0u);
    EXPECT_TRUE(dev.layout.common_cfg == g_common_cfg);
    EXPECT_FALSE(dev.reset_unconfirmed);
    EXPECT_FALSE(dev.up);

    g_tp.probe_result.common_cfg = g_common_cfg;
    g_tp.probe_result.device_status_after_reset = 0x40; // NEEDS_RESET, not 0
    CoolDown(dev);
    EXPECT_FALSE(VirtioBlkTryReinit(&dev));
    EXPECT_EQ(g_tp.negotiates, 0u);
    EXPECT_FALSE(dev.up);
    EXPECT_EQ(dev.reinit_attempts, 2u);
}

// A device that keeps failing is given up after kBlkReinitMaxAttempts probes,
// and a re-init whose DRIVER_OK does not latch counts as a failure.
void TestReinitGivesUpAfterMaxAttempts()
{
    DeviceState& dev = FreshDevice();
    QuiesceDevice(&dev, false);
    g_tp.driver_ok_latched = false;
    for (u32 i = 0; i < kBlkReinitMaxAttempts + 2u; ++i)
    {
        CoolDown(dev);
        EXPECT_FALSE(VirtioBlkTryReinit(&dev));
    }
    EXPECT_EQ(g_tp.probes, kBlkReinitMaxAttempts);
    EXPECT_EQ(g_tp.driver_oks, kBlkReinitMaxAttempts);
    EXPECT_TRUE(dev.giveup_logged);
    EXPECT_FALSE(dev.up);
    EXPECT_EQ(dev.reinit_busy, 0u);
}

void TestReinitPolicy()
{
    using A = VirtioBlkReinitAction;
    const u64 cool = kBlkReinitCooldownTicks;
    // Detached or already up: nothing to do.
    EXPECT_TRUE(VirtioBlkDecideReinit(false, false, true, 0, cool, 0) == A::NotNeeded);
    EXPECT_TRUE(VirtioBlkDecideReinit(true, true, false, 0, cool, 0) == A::NotNeeded);
    // Quiesce still in progress: wait for it.
    EXPECT_TRUE(VirtioBlkDecideReinit(true, false, false, 0, cool, 0) == A::Wait);
    // Quiesced, idle, cooled down: re-init.
    EXPECT_TRUE(VirtioBlkDecideReinit(true, false, true, 0, cool, 0) == A::Reinit);
    EXPECT_TRUE(VirtioBlkDecideReinit(true, false, true, 0, cool, kBlkReinitMaxAttempts - 1) == A::Reinit);
    // An unwinding waiter still owns a slot, or the cool-down is running.
    EXPECT_TRUE(VirtioBlkDecideReinit(true, false, true, 1, cool, 0) == A::Wait);
    EXPECT_TRUE(VirtioBlkDecideReinit(true, false, true, 0, cool - 1, 0) == A::Wait);
    // Attempts exhausted (also how an unconfirmed reset is recorded): stay down.
    EXPECT_TRUE(VirtioBlkDecideReinit(true, false, true, 0, cool * 100, kBlkReinitMaxAttempts) == A::GiveUp);
}

// The quiesce must not be a dead end: every request entry point asks for a
// re-init, the re-init renegotiates, re-programs the queue and re-routes the
// MSI-X vectors, and an OK completion resets the attempt counter.
void TestReinitWiring()
{
    const std::string src = ReadSource();
    EXPECT_TRUE(!src.empty());
    for (const char* entry : {"i32 VirtioBlkBlockRequest(", "i32 VirtioBlkBlockFlush(", "i32 VirtioBlkBlockDiscard("})
    {
        const std::string body = FunctionBody(src, entry);
        EXPECT_TRUE(!body.empty());
        EXPECT_TRUE(Contains(body, "VirtioBlkTryReinit("));
    }
    const std::string reinit = FunctionBody(src, "bool VirtioBlkTryReinit(");
    EXPECT_TRUE(!reinit.empty());
    EXPECT_TRUE(Contains(reinit, "VirtioBlkDecideReinit("));
    EXPECT_TRUE(Contains(reinit, "VirtioNegotiate("));
    EXPECT_TRUE(Contains(reinit, "VirtioQueueReprogram("));
    // The reprogram is gated by the under-lock re-count and never clears
    // slot ownership.
    EXPECT_TRUE(Contains(reinit, "VirtioBlkMayReprogramQueue("));
    EXPECT_FALSE(Contains(reinit, "].in_use = 0"));
    EXPECT_TRUE(Contains(reinit, "VirtioBlkDriverOkLatched("));
    const std::string claim = FunctionBody(src, "i32 ClaimSlot(");
    EXPECT_TRUE(Contains(claim, "VirtioBlkMayClaimSlot("));
    EXPECT_TRUE(Contains(reinit, "VirtioQueueMsixVectorSet("));
    EXPECT_TRUE(Contains(reinit, "VirtioMarkDriverOk("));
    const std::string submit = FunctionBody(src, "i32 VirtioBlkSubmitAndWait(");
    EXPECT_TRUE(Contains(submit, "reinit_attempts"));
    // An unconfirmed reset is a sticky latch: the quiesce sets it, the policy
    // honours it, and an OK completion (which only touches reinit_attempts)
    // cannot clear it.
    const std::string quiesce = FunctionBody(src, "void QuiesceDevice(");
    EXPECT_TRUE(Contains(quiesce, "reset_unconfirmed"));
    EXPECT_FALSE(Contains(quiesce, "reinit_attempts, kBlkReinitMaxAttempts"));
    EXPECT_TRUE(Contains(reinit, "reset_unconfirmed"));
    EXPECT_FALSE(Contains(submit, "reset_unconfirmed"));
    const std::string detach = FunctionBody(src, "VirtioDetachResult VirtioBlkDetach(");
    EXPECT_TRUE(Contains(detach, "reinit_busy"));
    EXPECT_FALSE(Contains(detach, "WaitQueueBlockTimeout("));
    EXPECT_TRUE(Contains(detach, "QuiesceDevice(&g_blk, /*wait_for_quiesced=*/false)"));
    EXPECT_TRUE(Contains(detach, "VirtioDetachResult::Busy"));
}

// DP-19c: the polling branch of the completion wait must not spin on `pause`.
void TestPollWaitDoesNotSpin()
{
    const std::string src = ReadSource();
    const std::string wait = FunctionBody(src, "bool WaitForSlot(");
    EXPECT_TRUE(!wait.empty());
    EXPECT_TRUE(Contains(wait, "VirtioBlkPollStepFor("));
    EXPECT_TRUE(Contains(wait, "MonotonicNs("));
    EXPECT_FALSE(Contains(wait, "\"pause\""));
}

// DP-19a: ordering seam for QuiesceDevice. The verbatim-compiled function is
// observed at the two moments that matter: when the device is parked it must
// already be marked down (no new request is admitted past the park) and not
// yet published as quiesced (a waiter must not treat the buffer as safe
// before the reset is confirmed); when the waiters are woken the park result,
// the quiesce tick and the `quiesced` publication must all be in place.
struct WakeObservation
{
    u32 wakes = 0;
    bool quiesced = false;
    bool up = true;
    bool unconfirmed = false;
    u64 tick = 0;
};
WakeObservation g_wake_obs;
const DeviceState* g_wake_dev = nullptr;
void ObserveWake(const duetos::sched::WaitQueue*)
{
    if (g_wake_obs.wakes++ != 0u || g_wake_dev == nullptr)
        return;
    g_wake_obs.quiesced = g_wake_dev->quiesced;
    g_wake_obs.up = g_wake_dev->up;
    g_wake_obs.unconfirmed = g_wake_dev->reset_unconfirmed;
    g_wake_obs.tick = g_wake_dev->quiesce_tick;
}

void TestQuiesceOrdering(bool park_ok)
{
    DeviceState& dev = FreshDevice();
    g_tp.park_ok = park_ok;
    g_obs_dev = &dev;
    g_obs_up_at_park = true;
    g_obs_quiesced_at_park = true;
    g_obs_started_at_park = false;
    g_wake_obs = WakeObservation{};
    g_wake_dev = &dev;
    duetos::sched::g_wake_hook = &ObserveWake;
    duetos::arch::g_ticks = 4242;

    QuiesceDevice(&dev, /*wait_for_quiesced=*/false);

    duetos::sched::g_wake_hook = nullptr;
    g_obs_dev = nullptr;
    g_wake_dev = nullptr;
    // At the park: elected, marked down, not yet quiesced.
    EXPECT_TRUE(g_obs_started_at_park);
    EXPECT_FALSE(g_obs_up_at_park);
    EXPECT_FALSE(g_obs_quiesced_at_park);
    // At the first wake: quiesced is published with the park result and tick.
    EXPECT_EQ(g_wake_obs.wakes, 2u + kBlkSlots); // cq_wait, each slot's owner, then slot_free_wait
    EXPECT_TRUE(g_wake_obs.quiesced);
    EXPECT_FALSE(g_wake_obs.up);
    EXPECT_EQ(g_wake_obs.unconfirmed, !park_ok);
    EXPECT_EQ(g_wake_obs.tick, 4242u);
    // Idempotent: a second caller neither parks nor wakes again.
    QuiesceDevice(&dev, /*wait_for_quiesced=*/true);
    EXPECT_EQ(g_tp.parks, 1u);
}

void TestQuiesceOrderingConfirmedAndUnconfirmed()
{
    TestQuiesceOrdering(true);
    TestQuiesceOrdering(false);
}

// DP-19d: the boot self-test joins lanes that each issue
// kBlkSelfTestRequestsPerLane sequential requests. One slow-but-live request
// is allowed the full hard ceiling; every other request in the lane the soft
// budget, so a lane that is merely slow is never declared wedged.
void TestSelfTestJoinCoversEveryRequest()
{
    for (const bool emu : {false, true})
    {
        const u64 hard = VirtioBlkHardBudgetTicks(emu);
        const u64 soft = VirtioBlkEffectiveBudgetTicks(emu);
        const u64 need = hard + (kBlkSelfTestRequestsPerLane - 1u) * soft;
        EXPECT_TRUE(VirtioBlkSelfTestJoinTicks(emu) >= need);
        // 16 requests at the emulator's 7 s each (the review's figure).
        if (emu)
            EXPECT_TRUE(VirtioBlkSelfTestJoinTicks(true) >= 16u * 700u);
    }
    EXPECT_EQ(kBlkSelfTestRequestsPerLane, 16u);
}

// S13 (blk): a used-ring id only retires the slot that owns that descriptor
// head, and only while that slot is in flight and not already done.
void TestCompletionIdValidation()
{
    constexpr u32 per = 3;
    constexpr u32 slots = 4;
    EXPECT_EQ(VirtioBlkCompletionSlotIndex(0, per, slots), 0);
    EXPECT_EQ(VirtioBlkCompletionSlotIndex(9, per, slots), 3);
    // Not a descriptor head (mid-chain id).
    EXPECT_EQ(VirtioBlkCompletionSlotIndex(1, per, slots), -1);
    EXPECT_EQ(VirtioBlkCompletionSlotIndex(5, per, slots), -1);
    // Past the usable slots (including the unused tail descriptors).
    EXPECT_EQ(VirtioBlkCompletionSlotIndex(12, per, slots), -1);
    EXPECT_EQ(VirtioBlkCompletionSlotIndex(30, per, slots), -1);
    EXPECT_EQ(VirtioBlkCompletionSlotIndex(0xFFFFFFFFu, per, slots), -1);
    // Slot state.
    EXPECT_TRUE(VirtioBlkCompletionAccept(/*in_use=*/1, /*done=*/0));
    EXPECT_FALSE(VirtioBlkCompletionAccept(/*in_use=*/0, /*done=*/0)); // idle slot
    EXPECT_FALSE(VirtioBlkCompletionAccept(/*in_use=*/1, /*done=*/1)); // duplicate
}

// S13 (blk) wiring: the pure helpers above are only a defence if the drain and
// the wait actually use them. Source contract (the drain needs a live queue).
void TestCompletionWiring()
{
    const std::string src = ReadSource();
    const std::string drain = FunctionBody(src, "u32 DrainUsedRingLocked(");
    EXPECT_TRUE(!drain.empty());
    EXPECT_TRUE(Contains(drain, "VirtioBlkCompletionSlotIndex("));
    EXPECT_TRUE(Contains(drain, "VirtioBlkCompletionAccept("));
    EXPECT_FALSE(Contains(drain, "kBlkDescsPerSlot;")); // no raw id / descs-per-slot
    EXPECT_FALSE(Contains(drain, "/ kBlkDescsPerSlot"));
    const std::string wait = FunctionBody(src, "bool WaitForSlot(");
    EXPECT_TRUE(!wait.empty());
    EXPECT_TRUE(Contains(wait, "q.faulted"));
}

} // namespace

int main()
{
    TestCompletionWiring();
    TestPollStepYieldsThenSleeps();
    TestReinitPolicy();
    TestQuiesceThenReinitRestoresDevice();
    TestUnconfirmedQuiesceResetIsFinal();
    TestOwnedSlotAbortsReinit();
    TestFailedReinitWithUnconfirmedParkIsFinal();
    TestReprobeMustMatchAndConfirmReset();
    TestReinitGivesUpAfterMaxAttempts();
    TestReinitWiring();
    TestPollWaitDoesNotSpin();
    TestQuiesceOrderingConfirmedAndUnconfirmed();
    TestSelfTestJoinCoversEveryRequest();
    TestCompletionIdValidation();
    return ::duetos_host_test::finish_main("virtio_blk_dp19");
}
