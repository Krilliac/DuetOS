// LG-input-keyboard (triage-C B42): a USB HID boot keyboard that reports
// ErrorRollOver (every key slot 0x01, HID 1.11 Appendix B.1 / HUT 0x01)
// must not look like "every held key was released", and the keys still
// held when the phantom state clears must not be pressed a second time.
//
// Real kernel code under test:
//   kernel/drivers/input/hid_keyboard.cpp   (whole TU)
//   kernel/drivers/usb/xhci_input.cpp       HidKeyboardReportInject, verbatim
//                                           via host_kernel_function()
#include "host_test_helper.h"

#include "drivers/input/hid_keyboard.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/usb/xhci_internal.h"

#include <vector>

using duetos::u16;
using duetos::u32;
using duetos::u8;
using duetos::drivers::input::KeyEvent;

namespace
{

std::vector<KeyEvent> g_injected;

const char* LowerMap()
{
    static char map[256] = {};
    map[0x1E] = 'a';
    map[0x30] = 'b';
    map[0x2E] = 'c';
    return map;
}

const char* UpperMap()
{
    static char map[256] = {};
    map[0x1E] = 'A';
    map[0x30] = 'B';
    map[0x2E] = 'C';
    return map;
}

u32 Presses(u16 code)
{
    u32 n = 0;
    for (const KeyEvent& ev : g_injected)
        n += (ev.code == code && !ev.is_release) ? 1u : 0u;
    return n;
}

u32 Releases(u16 code)
{
    u32 n = 0;
    for (const KeyEvent& ev : g_injected)
        n += (ev.code == code && ev.is_release) ? 1u : 0u;
    return n;
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    if (s != nullptr)
        std::fputs(s, stdout);
}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem, message);
    std::exit(1);
}
} // namespace duetos::core

namespace duetos::drivers::input
{
const char* Ps2KeyboardActiveLowerMap()
{
    return LowerMap();
}
const char* Ps2KeyboardActiveUpperMap()
{
    return UpperMap();
}
const Keymap& Ps2KeyboardActiveKeymap()
{
    static const Keymap map{KeyboardLayout::US, Ps2KeyboardActiveLowerMap(), Ps2KeyboardActiveUpperMap(), nullptr};
    return map;
}
void KeyboardInjectEvent(const KeyEvent& ev)
{
    g_injected.push_back(ev);
}
} // namespace duetos::drivers::input

namespace duetos::drivers::usb::xhci::internal
{
using namespace duetos::drivers::input;

// xhci_input.cpp keeps this helper in its anonymous namespace.
bool UsageListContains(const u8* list, u8 count, u8 usage)
{
    for (u8 i = 0u; i < count; ++i)
    {
        if (list[i] == usage)
            return true;
    }
    return false;
}

#include "lg_hid_report_inject.inc"
} // namespace duetos::drivers::usb::xhci::internal

using duetos::drivers::usb::xhci::internal::HidEndpoint;
using duetos::drivers::usb::xhci::internal::HidKeyboardReportInject;

namespace
{

const u8 kNone[8] = {0, 0, 0, 0, 0, 0, 0, 0};
const u8 kA[8] = {0, 0, 0x04, 0, 0, 0, 0, 0};
const u8 kAB[8] = {0, 0, 0x04, 0x05, 0, 0, 0, 0};
const u8 kRollover[8] = {0, 0, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01};
const u8 kShiftRollover[8] = {0x02, 0, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01};

// The pure diff: a rollover report is "state unknown", not "all released".
void TestDiffIgnoresRolloverReport()
{
    KeyEvent ev[duetos::drivers::input::kHidKbMaxEventsPerDiff];
    EXPECT_EQ(duetos::drivers::input::HidKeyboardDiffEvents(kA, kRollover, ev, 16u), 0u);
    EXPECT_EQ(duetos::drivers::input::HidKeyboardDiffEvents(kAB, kRollover, ev, 16u), 0u);
    // The modifier byte of a phantom report is not trusted either.
    EXPECT_EQ(duetos::drivers::input::HidKeyboardDiffEvents(kA, kShiftRollover, ev, 16u), 0u);
    EXPECT_TRUE(duetos::drivers::input::HidKeyboardReportIsRollover(kRollover));
    EXPECT_FALSE(duetos::drivers::input::HidKeyboardReportIsRollover(kAB));
    EXPECT_FALSE(duetos::drivers::input::HidKeyboardReportIsRollover(nullptr));
    // A normal release still works.
    EXPECT_EQ(duetos::drivers::input::HidKeyboardDiffEvents(kA, kNone, ev, 16u), 1u);
    EXPECT_TRUE(ev[0].is_release);
}

// The live xHCI 8-byte boot path: {A} -> rollover -> {A} is silent.
void TestXhciBootPathKeepsHeldKeysAcrossRollover()
{
    HidEndpoint ep{};
    g_injected.clear();
    HidKeyboardReportInject(ep, kA, 8u);
    EXPECT_EQ(g_injected.size(), std::size_t{1});
    EXPECT_EQ(Presses('a'), 1u);

    g_injected.clear();
    HidKeyboardReportInject(ep, kRollover, 8u);
    EXPECT_EQ(Releases('a'), 0u); // no false release
    EXPECT_EQ(g_injected.size(), std::size_t{0});
    EXPECT_EQ(ep.prev[2], u8{0x04}); // the last trusted state is kept

    HidKeyboardReportInject(ep, kA, 8u);
    EXPECT_EQ(Presses('a'), 0u); // no duplicate press
    EXPECT_EQ(g_injected.size(), std::size_t{0});

    // The key really released while the keyboard was in the phantom state:
    // the first trusted report after it carries the release.
    HidKeyboardReportInject(ep, kRollover, 8u);
    HidKeyboardReportInject(ep, kNone, 8u);
    EXPECT_EQ(Releases('a'), 1u);
    EXPECT_EQ(g_injected.size(), std::size_t{1});
}

// Several rollover reports in a row, then one more key than before.
void TestXhciBootPathRolloverRunThenNewKey()
{
    HidEndpoint ep{};
    g_injected.clear();
    HidKeyboardReportInject(ep, kA, 8u);
    g_injected.clear();
    for (int i = 0; i < 5; ++i)
        HidKeyboardReportInject(ep, kRollover, 8u);
    HidKeyboardReportInject(ep, kAB, 8u);
    EXPECT_EQ(Presses('a'), 0u);
    EXPECT_EQ(Releases('a'), 0u);
    EXPECT_EQ(Presses('b'), 1u);
    EXPECT_EQ(g_injected.size(), std::size_t{1});
}

// The shared step (USB boot path and Bluetooth boot path both follow it).
void TestBootReportStep()
{
    u8 prev[8] = {};
    g_injected.clear();
    duetos::drivers::input::HidKeyboardBootReportStep(prev, kAB);
    EXPECT_EQ(g_injected.size(), std::size_t{2});
    g_injected.clear();
    duetos::drivers::input::HidKeyboardBootReportStep(prev, kShiftRollover);
    EXPECT_EQ(g_injected.size(), std::size_t{0});
    EXPECT_EQ(prev[0], u8{0});
    EXPECT_EQ(prev[2], u8{0x04});
    EXPECT_EQ(prev[3], u8{0x05});
    duetos::drivers::input::HidKeyboardBootReportStep(prev, kA);
    EXPECT_EQ(Releases('b'), 1u);
    EXPECT_EQ(g_injected.size(), std::size_t{1});
    duetos::drivers::input::HidKeyboardBootReportStep(nullptr, kA); // null guard
    duetos::drivers::input::HidKeyboardBootReportStep(prev, nullptr);
    EXPECT_EQ(g_injected.size(), std::size_t{1});
}

} // namespace

int main()
{
    TestDiffIgnoresRolloverReport();
    TestBootReportStep();
    TestXhciBootPathKeepsHeldKeysAcrossRollover();
    TestXhciBootPathRolloverRunThenNewKey();
    duetos::drivers::input::HidKeyboardSelfTest();
    return ::duetos_host_test::finish_main("lg_hid_rollover");
}
