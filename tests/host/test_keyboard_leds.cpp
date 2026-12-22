// Host test: hw-keyboard-leds. Real code under test: keyboard_leds.cpp (the
// command task's pass), caps_lock.h, hid_keyboard.cpp and, verbatim from
// ps2kbd.cpp, the interrupt handler, the event reader and the command path.
// XhciKeyboardsSetLeds is compiled verbatim from xhci_input.cpp.
// Doubles: an 8042 with a keyboard behind it, a USB report sink, the ring
// reader's blocking and the scheduler.

#include "host_test_helper.h"

#include "core/init.h"
#include "drivers/input/hid_keyboard.h"
#include "drivers/input/keyboard_leds.h"
#include "drivers/input/held_keys.h"
#include "drivers/input/keymaps.h"
#include "drivers/input/ps2_modifiers.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/secure_attention_key.h"
#include "drivers/usb/hid_descriptor.h"
#include "drivers/usb/xhci.h"
#include "drivers/usb/xhci_internal.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <deque>
#include <functional>
#include <string>
#include <vector>

namespace
{
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

// ---- the keyboard behind the fake 8042 ----
std::deque<u8> g_output;            // bytes waiting in port 0x60
std::vector<u8> g_sent;             // bytes the host wrote to port 0x60
std::function<void(u8)> g_keyboard; // reacts to a written byte
bool g_no_controller = false;
u32 g_slept = 0;

struct UsbReport
{
    u64 token;
    u8 iface;
    u8 report_id;
    std::vector<u8> bytes;
};
std::vector<UsbReport> g_usb_reports;
bool g_usb_refuses = false;

void Acknowledge(u8)
{
    g_output.push_back(0xFA);
}
} // namespace

namespace duetos::arch
{
void Cli() {}
void Sti() {}
void SerialWrite(const char*) {}
u8 Inb(u16 port)
{
    if (g_no_controller)
        return 0xFF;
    if (port == 0x64)
        return g_output.empty() ? 0x00 : 0x01;
    const u8 byte = g_output.front();
    g_output.pop_front();
    return byte;
}
void Outb(u16 port, u8 byte)
{
    if (port != 0x60)
        return;
    g_sent.push_back(byte);
    if (g_keyboard)
        g_keyboard(byte);
}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem, message);
    std::exit(1);
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::drivers::input
{
namespace
{
using arch::Inb;
using arch::Outb;
#include "leds_ports.inc"
#include "leds_status.inc"
#include "leds_ring.inc"
#include "leds_command_state.inc"
#include "leds_scan_consts_a.inc"
#include "leds_scan_consts_b.inc"
#include "leds_ring_pop.inc"

u64 g_irqs_seen = 0;
u64 g_bytes_buffered = 0;
u64 g_bytes_dropped = 0;
int g_readers = 0;
const Keymap* g_keymap = &kKeymapDefault;
bool g_extended_pending = false;
bool s_kbd_initialised = true;
sched::Mutex g_controller_mutex{};
Ps2ModifierState g_mods{};
HeldKeys g_held_keys{};
u64 g_reset_done = 0;
u8 g_scan_again = 0;
SakFilter g_sak{};
bool g_inject_served_last = false;
#include "leds_held.inc"
KeyEvent g_unread_event{};
bool g_unread_pending = false;
#include "leds_ahead.inc"
std::deque<KeyEvent> g_injected;

bool InjectRingPop(KeyEvent* out)
{
    if (g_injected.empty())
        return false;
    *out = g_injected.front();
    g_injected.pop_front();
    return true;
}
} // namespace
} // namespace duetos::drivers::input

namespace duetos::sched
{
void WaitQueueWakeOne(int*) {}
void SchedSleepTicks(u64 ticks);
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
} // namespace duetos::sched

namespace duetos::drivers::input
{
namespace
{
#include "leds_wake_reader.inc"
#include "leds_irq_handler.inc"
} // namespace

u8 Ps2KeyboardRead()
{
    u8 byte = 0;
    return RingPop(&byte, true) ? byte : u8(0); // the kernel blocks here
}
const Keymap& Ps2KeyboardActiveKeymap()
{
    return *g_keymap;
}
void KeyboardInjectEvent(const KeyEvent& ev)
{
    g_injected.push_back(ev);
}

namespace
{
#include "leds_current_modifiers.inc"
#include "leds_delete_modifiers.inc"
#include "leds_translate_ext.inc"
#include "leds_translate_fkey.inc"
u8 TryReadScanCode()
{
    return 0; // only KeyboardLookAhead asks
}
#include "leds_read_key_rings.inc"
} // namespace
#include "leds_read_event.inc"
namespace
{
#include "leds_kbd_command.inc"
}
#include "leds_send_typematic.inc"
#include "leds_send_leds.inc"
} // namespace duetos::drivers::input

namespace duetos::sched
{
namespace
{
u32 g_tasks = 0;
u32 g_wakes = 0;
} // namespace
// The keyboard interrupt arrives while a task sleeps.
void SchedSleepTicks(u64 ticks)
{
    g_slept += static_cast<u32>(ticks);
    if (!g_no_controller && !g_output.empty())
        drivers::input::IrqHandler();
}
void SchedExemptCurrentFromHungTask() {}
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    ++g_tasks;
    TaskCreateResult r{};
    r.created = true;
    return r;
}
Task* WaitQueueWakeOne(WaitQueue*)
{
    ++g_wakes;
    return nullptr;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedCancellable(WaitQueue*, const u64*, u64)
{
    return WaitQueueBlockResult::Cancelled;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64*, u64, u64)
{
    return WaitQueueBlockResult::Cancelled;
}
} // namespace duetos::sched

namespace duetos::core
{
void InitcallAutoRegister(Phase, const char*, InitcallFn fn)
{
    (void)fn();
}
} // namespace duetos::core

namespace duetos::drivers::usb::xhci
{
namespace internal
{
constinit DeviceState g_devices[kMaxDevicesTotal] = {};
DeviceState* DeviceOpAcquireByToken(u64 token)
{
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
        if (g_devices[i].in_use && XhciMakeDeviceToken(i, g_devices[i].device_gen) == token)
            return &g_devices[i];
    return nullptr;
}
void DeviceOpRelease(DeviceState&) {}
bool XhciSendHidOutputReportByToken(u64 token, u8 iface, u8 int_out_ep, u8 report_id, const u8* data, u32 len, u32*)
{
    EXPECT_EQ(int_out_ep, 0u);
    if (g_usb_refuses)
        return false;
    g_usb_reports.push_back({token, iface, report_id, std::vector<u8>(data, data + len)});
    return true;
}
#include "leds_apply_layout.inc"
} // namespace internal
#include "leds_xhci_set.inc"
} // namespace duetos::drivers::usb::xhci

namespace
{
using namespace duetos::drivers::input;

constexpr u8 kScanA = 0x1E;
constexpr u8 kScanS = 0x1F;
constexpr u8 kUsageA = 0x04;
constexpr u8 kUsageCaps = 0x39;

void Reset()
{
    CapsLockSet(false);
    g_output.clear();
    g_keyboard = Acknowledge;
    (void)KeyboardCommandsTestPass(); // settle the light the pass remembers
    g_sent.clear();
    g_injected.clear();
    g_ring_head = g_ring_tail = 0;
    g_no_controller = false;
    g_slept = 0;
    g_usb_reports.clear();
    g_usb_refuses = false;
    g_mods = Ps2ModifierState{};
    g_held_keys = HeldKeys{};
}

// The bytes of one press and release arrive by interrupt.
void PressPs2(u8 scan)
{
    g_output.push_back(scan);
    g_output.push_back(static_cast<u8>(scan | 0x80));
    IrqHandler();
}

// The reader compares this count before it sleeps: without it, a key that
// arrives between its look at the ring and its sleep waits for the next one.
void TheInterruptCountsAsAnEvent()
{
    Reset();
    const u64 before = g_event_seq;
    g_output.push_back(kScanA);
    IrqHandler();
    EXPECT_EQ(g_ring_head - g_ring_tail, u64(1));
    EXPECT_EQ(g_event_seq, before + 1);
}

std::string ReadAll()
{
    std::string typed;
    while (g_ring_head != g_ring_tail || !g_injected.empty())
    {
        const KeyEvent ev = Ps2KeyboardReadEvent();
        if (!ev.is_release && ev.code != 0 && ev.code < 0x80)
            typed.push_back(static_cast<char>(ev.code));
    }
    return typed;
}

void PressUsb(u8 usage)
{
    static u8 prev[8] = {};
    const u8 down[8] = {0, 0, usage, 0, 0, 0, 0, 0};
    const u8 up[8] = {};
    HidKeyboardBootReportStep(prev, down);
    HidKeyboardBootReportStep(prev, up);
}

void RunCommands()
{
    (void)KeyboardCommandsTestPass();
}

void UsbCapsLockTypesCapitals()
{
    Reset();
    PressUsb(kUsageA);
    PressUsb(kUsageCaps);
    PressUsb(kUsageA);
    PressUsb(kUsageCaps);
    PressUsb(kUsageA);
    EXPECT_TRUE(ReadAll() == "aAa");
}

void Ps2LightFollowsCapsLock()
{
    Reset();
    PressPs2(0x3A);
    (void)ReadAll();
    RunCommands();
    EXPECT_TRUE((g_sent == std::vector<u8>{0xED, 0x04}));
    PressPs2(0x3A);
    (void)ReadAll();
    RunCommands();
    EXPECT_TRUE((g_sent == std::vector<u8>{0xED, 0x04, 0xED, 0x00}));
}

// Keys typed while the light command is on the wire arrive around its
// acknowledgements; every one of them must still be typed.
void KeysAroundTheAcknowledgementSurvive()
{
    Reset();
    g_keyboard = [](u8)
    {
        for (const u8 b : {kScanA, u8(kScanA | 0x80), u8(0xFA), kScanS, u8(kScanS | 0x80)})
            g_output.push_back(b);
    };
    PressPs2(0x3A);
    (void)ReadAll();
    RunCommands();
    EXPECT_TRUE((g_sent == std::vector<u8>{0xED, 0x04}));
    EXPECT_TRUE(ReadAll() == "ASAS");
}

void ResendAndSilence()
{
    // The keyboard asks for the byte again, once.
    Reset();
    int asked = 0;
    g_keyboard = [&asked](u8) { g_output.push_back(asked++ == 0 ? 0xFE : 0xFA); };
    EXPECT_TRUE(Ps2KeyboardSendLeds(kPs2LedCapsLock));
    EXPECT_TRUE((g_sent == std::vector<u8>{0xED, 0xED, 0x04}));

    // It never answers: bounded, and the keys still work afterwards. A late
    // acknowledgement is not taken for an answer to nothing.
    Reset();
    g_keyboard = [](u8) {};
    EXPECT_FALSE(Ps2KeyboardSendLeds(kPs2LedCapsLock));
    EXPECT_TRUE(g_slept <= 20);
    PressPs2(kScanA);
    EXPECT_TRUE(ReadAll() == "a");
    // With no command in flight 0xFE is the release of key 0x7E: kept raw.
    g_output.push_back(0xFE);
    IrqHandler();
    EXPECT_EQ(g_ring_head - g_ring_tail, u64(1));

    // No 8042: every port reads 0xFF.
    Reset();
    g_no_controller = true;
    EXPECT_FALSE(Ps2KeyboardSendLeds(kPs2LedCapsLock));
    EXPECT_TRUE(g_sent.empty());
}

void UsbLightsFollowCapsLock()
{
    namespace xi = duetos::drivers::usb::xhci::internal;
    namespace x = duetos::drivers::usb::xhci;
    Reset();
    // A boot keyboard, a keyboard with report IDs next to a mouse, a gamepad.
    // xhci_keyboard_ep0 checks that the bring-up fills these records in.
    xi::DeviceState& boot = xi::g_devices[1];
    boot.in_use = true;
    boot.device_gen = 7;
    boot.hid_eps[0].ready = true;
    boot.hid_eps[0].kbd_light = {.present = true, .report_id = 0, .bytes = 1, .caps_bit = 1, .lit = false};
    xi::DeviceState& combo = xi::g_devices[4];
    combo.in_use = true;
    combo.device_gen = 9;
    combo.hid_eps[0].ready = true;
    combo.hid_eps[0].is_mouse = true;
    combo.hid_eps[1].ready = true;
    combo.hid_eps[1].iface_num = 2;
    combo.hid_eps[1].kbd_light = {.present = true, .report_id = 3, .bytes = 1, .caps_bit = 1, .lit = false};
    combo.hid_eps[2].ready = true; // types, but has no light
    xi::DeviceState& pad = xi::g_devices[5];
    pad.in_use = true;
    pad.hid_eps[0].ready = true;
    pad.hid_eps[0].is_gamepad = true;

    // Enumeration still talks to both keyboards: no report, and no retry.
    PressUsb(kUsageCaps);
    EXPECT_FALSE(KeyboardCommandsTestPass());
    EXPECT_TRUE(g_usb_reports.empty());
    for (xi::DeviceState* d : {&boot, &combo, &pad})
        d->enumerated = true;
    g_sent.clear();
    EXPECT_FALSE(KeyboardCommandsTestPass());
    EXPECT_EQ(g_usb_reports.size(), size_t(2));
    if (g_usb_reports.size() == 2)
    {
        EXPECT_EQ(g_usb_reports[0].token, x::XhciMakeDeviceToken(1, 7));
        EXPECT_TRUE((g_usb_reports[0].bytes == std::vector<u8>{0x02}));
        EXPECT_EQ(g_usb_reports[1].iface, 2u);
        EXPECT_EQ(g_usb_reports[1].report_id, 3u);
        EXPECT_TRUE((g_usb_reports[1].bytes == std::vector<u8>{3, 0x02}));
    }
    // The PS/2 keyboard shows the same state.
    EXPECT_TRUE((g_sent == std::vector<u8>{0xED, 0x04}));

    // Both show it now: nothing to say.
    EXPECT_FALSE(KeyboardCommandsTestPass());
    EXPECT_EQ(g_usb_reports.size(), size_t(2));

    // A keyboard that does not take it is asked again a few times, not forever.
    CapsLockSet(false);
    g_usb_refuses = true;
    int passes = 0;
    while (KeyboardCommandsTestPass() && passes < 50)
        ++passes;
    EXPECT_EQ(passes, 3);
    for (xi::DeviceState* d : {&boot, &combo, &pad})
        *d = {};
}

// The light's bit has to lie in the report that carries it: the bit number
// comes from the device, and the report is a buffer on the stack.
void ALightOutsideItsReportIsNoLight()
{
    namespace xi = duetos::drivers::usb::xhci::internal;
    duetos::drivers::usb::hid::HidKeyboardLayout layout{};
    layout.valid = true;
    layout.led_present = true;
    layout.led_report_bytes = 2;
    for (const u32 bit : {0u, 1u, 15u, 16u, 2048u, 65535u})
    {
        xi::HidEndpoint ep{};
        layout.caps_lock_bit = static_cast<u16>(bit);
        xi::ApplyHidKeyboardLayout(&ep, layout, /*report_protocol=*/true);
        EXPECT_EQ(ep.kbd_light.present, bit < 16u);
    }
}

// A Bluetooth keyboard toggles the latch under a spinlock: that must not
// create a task.
void TheTaskExistsBeforeTheFirstToggle()
{
    EXPECT_EQ(duetos::sched::g_tasks, 1u);
    const u32 wakes = duetos::sched::g_wakes;
    CapsLockToggle();
    EXPECT_EQ(duetos::sched::g_tasks, 1u);
    EXPECT_EQ(duetos::sched::g_wakes, wakes + 1);
}

void OneTaskAndNoNeedlessTraffic()
{
    Reset();
    const u32 wakes = duetos::sched::g_wakes;
    KeyboardLedsRefresh(); // Caps Lock off: a new keyboard starts dark
    EXPECT_EQ(duetos::sched::g_wakes, wakes);
    CapsLockToggle();
    KeyboardLedsRefresh();
    EXPECT_TRUE(duetos::sched::g_wakes >= wakes + 1);
    EXPECT_EQ(duetos::sched::g_tasks, 1u);

    // The repeat rate goes the same way, once.
    Reset();
    KeyboardRequestTypematic(0x2B);
    RunCommands();
    RunCommands();
    EXPECT_TRUE((g_sent == std::vector<u8>{0xF3, 0x2B}));
}
} // namespace

int main()
{
    TheTaskExistsBeforeTheFirstToggle();
    ALightOutsideItsReportIsNoLight();
    UsbCapsLockTypesCapitals();
    Ps2LightFollowsCapsLock();
    KeysAroundTheAcknowledgementSurvive();
    ResendAndSilence();
    TheInterruptCountsAsAnEvent();
    UsbLightsFollowCapsLock();
    OneTaskAndNoNeedlessTraffic();
    return duetos_host_test::finish_main("keyboard_leds");
}
