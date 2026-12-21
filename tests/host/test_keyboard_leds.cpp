// Host test: hw-keyboard-leds. Real code under test: hid_keyboard.cpp and,
// verbatim from ps2kbd.cpp, the interrupt handler and the event reader.
// Doubles: an 8042 with a keyboard behind it, a USB report sink, the ring
// reader's blocking and the scheduler.

#include "host_test_helper.h"

#include "drivers/input/hid_keyboard.h"
#include "drivers/input/keymaps.h"
#include "drivers/input/ps2_modifiers.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/secure_attention_key.h"
#include "log/klog.h"
#include "sched/sched.h"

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

namespace duetos::drivers::input
{
namespace
{
using arch::Inb;
using arch::Outb;
#include "leds_ports.inc"
#include "leds_status.inc"
#include "leds_ring.inc"
#include "leds_scan_consts_a.inc"
#include "leds_scan_consts_b.inc"

u64 g_irqs_seen = 0;
u64 g_bytes_buffered = 0;
u64 g_bytes_dropped = 0;
int g_readers = 0;
const Keymap* g_keymap = &kKeymapDefault;
bool g_capslock_on = false;
bool g_extended_pending = false;
bool s_kbd_initialised = true;
Ps2ModifierState g_mods{};
SakFilter g_sak{};
bool g_inject_served_last = false;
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
} // namespace duetos::sched

namespace duetos::drivers::input
{
namespace
{
#include "leds_irq_handler.inc"
}

u8 Ps2KeyboardRead()
{
    if (g_ring_head == g_ring_tail)
        return 0; // the kernel blocks here
    return g_ring[g_ring_tail++ & kRingMask];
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
} // namespace
#include "leds_read_event.inc"
} // namespace duetos::drivers::input

namespace
{
using namespace duetos::drivers::input;

constexpr u8 kScanA = 0x1E;
constexpr u8 kScanS = 0x1F;
constexpr u8 kUsageA = 0x04;
constexpr u8 kUsageCaps = 0x39;

void Reset()
{
    g_output.clear();
    g_keyboard = Acknowledge;
    g_sent.clear();
    g_injected.clear();
    g_ring_head = g_ring_tail = 0;
    g_no_controller = false;
    g_slept = 0;
    g_usb_reports.clear();
    g_usb_refuses = false;
    g_mods = Ps2ModifierState{};
}

// The bytes of one press and release arrive by interrupt.
void PressPs2(u8 scan)
{
    g_output.push_back(scan);
    g_output.push_back(static_cast<u8>(scan | 0x80));
    IrqHandler();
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

void RunCommands() {} // nothing in the kernel sends keyboard commands yet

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
} // namespace

int main()
{
    UsbCapsLockTypesCapitals();
    Ps2LightFollowsCapsLock();
    return duetos_host_test::finish_main("keyboard_leds");
}
