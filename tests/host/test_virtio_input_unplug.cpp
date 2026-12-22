// Hosted test: a virtio keyboard that is unplugged with keys down lets go of
// them exactly once, also when the device does not confirm its stop, and not
// while its worker may still be decoding.
// Real code: VirtioInputQuiesceSlot and its helpers from
// kernel/drivers/virtio/virtio_input.cpp, taken verbatim by CMake.

#include "host_test_helper.h"

#include "drivers/input/held_keys.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/irq_poll_gate.h"
#include "drivers/net/wireless_watch.h"
#include "drivers/virtio/virtio_pci.h"

#include <vector>

#undef KLOG_WARN_V
#undef KLOG_ERROR_V
#define KLOG_WARN_V(...) ((void)0)
#define KLOG_ERROR_V(...) ((void)0)

namespace
{
std::vector<duetos::drivers::input::KeyEvent> g_events;
bool g_stop_confirmed = true;
duetos::u32 g_gate_wakes = 0;
} // namespace

namespace duetos::sched
{
u64 WaitQueueWakeAll(WaitQueue*)
{
    ++g_gate_wakes;
    return 0;
}
} // namespace duetos::sched

namespace duetos::input_unplug_test
{
namespace input = ::duetos::drivers::input;
namespace virtio_irq_contract = ::duetos::drivers::virtio::virtio_irq_contract;
namespace driver_lifetime = ::duetos::drivers::net;
namespace irq_poll = ::duetos::drivers::irq_poll;
using input::KeyEvent;

namespace sync
{
struct SpinLock
{
};
int SpinLockAcquire(SpinLock&)
{
    return 0;
}
void SpinLockRelease(SpinLock&, int) {}
} // namespace sync
namespace duetos
{
namespace sched
{
void SchedSleepTicks(u64) {}
} // namespace sched
namespace arch
{
void IrqFreeVector(u8) {}
} // namespace arch
} // namespace duetos

// The members the extracted functions use.
struct InputState
{
    bool attached, up, stsq_up;
    u8 irq_vector, led_mask;
    bool shift, ctrl, alt, meta;
    bool caps_lock, num_lock, scroll_lock;
    input::HeldKeys held_keys;
    i32 ptr_dx, ptr_dy, ptr_dz;
    u8 ptr_buttons;
    bool ptr_dirty;
    i32 last_abs_x, last_abs_y;
    bool abs_seen_x, abs_seen_y;
    int layout, evtq, stsq;
    sync::SpinLock vq_lock;
    irq_poll::Gate poll_gate;
    driver_lifetime::DriverWorkerLease poll_worker;
    u32 stsq_inflight;
    u64 events_seen, status_sent, irq_notifications;
};

InputState g_inputs[virtio_irq_contract::kMaxVirtioInputDevices] = {};
u8 g_shared_led_mask = 0;
constexpr u32 kInputJoinBudgetTicks = 3;

bool VirtioPciParkUnclaimed(int*)
{
    return g_stop_confirmed;
}
void VirtioQueueTeardown(int*) {}
void FreeEvtBuf(InputState&) {}
void EmitEvent(const KeyEvent& ev)
{
    g_events.push_back(ev);
}

#include "viu_mod_mask.inc"
#include "viu_release_held.inc"
#include "viu_quiesce_slot.inc"

void HoldShiftAndQ()
{
    InputState& dev = g_inputs[0];
    dev = InputState{};
    dev.attached = dev.up = true;
    dev.shift = true;
    (void)dev.held_keys.Press(16, 'Q');
    (void)dev.held_keys.Press(17, 'W');
    g_events.clear();
}

void ExpectReleasedOnce()
{
    u32 q = 0, w = 0;
    for (const KeyEvent& ev : g_events)
    {
        EXPECT_TRUE(ev.code == input::kKeyNone || ev.is_release);
        q += ev.code == 'Q' ? 1u : 0u;
        w += ev.code == 'W' ? 1u : 0u;
    }
    EXPECT_EQ(q, 1u);
    EXPECT_EQ(w, 1u);
    EXPECT_TRUE(!g_events.empty() && g_events.back().modifiers == 0);
}

void TestUnplugReleasesOnce(bool stop_confirmed)
{
    g_stop_confirmed = stop_confirmed;
    HoldShiftAndQ();
    VirtioInputQuiesceSlot(0);
    VirtioInputQuiesceSlot(0);
    ExpectReleasedOnce();
}

void TestNothingHeldSendsNothing()
{
    g_stop_confirmed = true;
    HoldShiftAndQ();
    g_inputs[0].shift = false;
    g_inputs[0].held_keys = {};
    VirtioInputQuiesceSlot(0);
    EXPECT_TRUE(g_events.empty());
}

void TestAWorkerThatStaysKeepsItsState()
{
    g_stop_confirmed = true;
    HoldShiftAndQ();
    EXPECT_TRUE(driver_lifetime::DriverWorkerLeasePrepare(&g_inputs[0].poll_worker) != 0u);
    irq_poll::GateOpen(g_inputs[0].poll_gate, /*irq_bound=*/true);
    const u64 observed = g_inputs[0].poll_gate.observed_seq;
    g_gate_wakes = 0;
    VirtioInputQuiesceSlot(0);
    EXPECT_TRUE(g_events.empty());
    // It was asked to look again, also if it was just about to sleep.
    EXPECT_TRUE(g_gate_wakes != 0u);
    EXPECT_TRUE(irq_poll::LoadCount(g_inputs[0].poll_gate.seq) != observed);
}
} // namespace duetos::input_unplug_test

int main()
{
    using namespace duetos::input_unplug_test;
    TestUnplugReleasesOnce(/*stop_confirmed=*/true);
    TestUnplugReleasesOnce(/*stop_confirmed=*/false);
    TestNothingHeldSendsNothing();
    TestAWorkerThatStaysKeepsItsState();
    return duetos_host_test::finish_main("virtio_input_unplug");
}
