// A USB or Bluetooth keyboard must deliver Home, End, Page Up, Page Down and
// Insert. Seen live while checking the Browser address bar on a USB keyboard:
// Left, Right and Delete moved the caret, Home did nothing. The HID usage
// table (kernel/drivers/input/hid_keyboard.cpp) had the arrows and Delete but
// no entry for the rest of the navigation block, so those keys were dropped
// for every app; the PS/2 driver maps all of them.
//
// Real kernel code under test: the whole of hid_keyboard.cpp. Only the kernel
// services it calls (serial, panic, the active PS/2 layout, the input ring)
// are doubles.

#include "host_test_helper.h"

#include "drivers/input/hid_keyboard.h"
#include "drivers/input/ps2kbd.h"

#include <cstdio>
#include <cstdlib>
#include <vector>

using duetos::u16;
using duetos::u32;
using duetos::u8;
using namespace duetos::drivers::input;

namespace
{

std::vector<KeyEvent> g_injected;

const char* EmptyMap()
{
    static char map[256] = {};
    return map;
}

struct NavKey
{
    u8 usage; // HID Usage Tables 1.4, Keyboard/Keypad page (0x07)
    u16 code;
    const char* name;
};

const NavKey kNavKeys[] = {
    {0x49, kKeyInsert, "Insert"},    {0x4A, kKeyHome, "Home"},      {0x4B, kKeyPageUp, "PageUp"},
    {0x4C, kKeyDelete, "Delete"},    {0x4D, kKeyEnd, "End"},        {0x4E, kKeyPageDown, "PageDown"},
    {0x4F, kKeyArrowRight, "Right"}, {0x50, kKeyArrowLeft, "Left"}, {0x51, kKeyArrowDown, "Down"},
    {0x52, kKeyArrowUp, "Up"},
};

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
    return EmptyMap();
}
const char* Ps2KeyboardActiveUpperMap()
{
    return EmptyMap();
}
const Keymap& Ps2KeyboardActiveKeymap()
{
    static const Keymap map{KeyboardLayout::US, EmptyMap(), EmptyMap(), nullptr};
    return map;
}
void KeyboardInjectEvent(const KeyEvent& ev)
{
    g_injected.push_back(ev);
}
} // namespace duetos::drivers::input

int main()
{
    // Every key of the navigation block has a key code, with and without Shift
    // (Shift+Home extends a selection; it must stay Home).
    for (const NavKey& k : kNavKeys)
    {
        const u16 plain = HidKeyboardTranslateUsage(k.usage, false);
        const u16 shifted = HidKeyboardTranslateUsage(k.usage, true);
        if (plain != k.code || shifted != k.code)
            std::fprintf(stderr, "usage 0x%02X (%s): got 0x%X / 0x%X, want 0x%X\n", static_cast<unsigned>(k.usage),
                         k.name, static_cast<unsigned>(plain), static_cast<unsigned>(shifted),
                         static_cast<unsigned>(k.code));
        EXPECT_EQ(plain, k.code);
        EXPECT_EQ(shifted, k.code);
    }

    // And through the report path both HID transports use: a Shift+Home press
    // and its release arrive as kKeyHome carrying Shift.
    const u8 shiftOnly[8] = {0x02, 0, 0, 0, 0, 0, 0, 0}; // LShift held
    const u8 shiftHome[8] = {0x02, 0, 0x4A, 0, 0, 0, 0, 0};
    KeyEvent ev[kHidKbMaxEventsPerDiff];
    u32 n = HidKeyboardDiffEvents(shiftOnly, shiftHome, ev, kHidKbMaxEventsPerDiff);
    EXPECT_EQ(n, 1u);
    EXPECT_TRUE(n == 1 && ev[0].code == u16{kKeyHome} && !ev[0].is_release);
    EXPECT_TRUE(n == 1 && (ev[0].modifiers & kKeyModShift) != 0);
    n = HidKeyboardDiffEvents(shiftHome, shiftOnly, ev, kHidKbMaxEventsPerDiff);
    EXPECT_TRUE(n == 1 && ev[0].code == u16{kKeyHome} && ev[0].is_release);

    // End and Page Down reach the input ring from a live report step.
    u8 prev[8] = {};
    const u8 endDown[8] = {0, 0, 0x4D, 0x4E, 0, 0, 0, 0};
    g_injected.clear();
    HidKeyboardBootReportStep(prev, endDown);
    u32 ends = 0;
    u32 pageDowns = 0;
    for (const KeyEvent& e : g_injected)
    {
        ends += (e.code == u16{kKeyEnd} && !e.is_release) ? 1u : 0u;
        pageDowns += (e.code == u16{kKeyPageDown} && !e.is_release) ? 1u : 0u;
    }
    EXPECT_EQ(ends, 1u);
    EXPECT_EQ(pageDowns, 1u);

    return ::duetos_host_test::finish_main("hid_keyboard_nav_keys");
}
