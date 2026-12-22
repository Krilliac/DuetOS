// LG-input-keyboard (RBAC v1 Secure Attention Key, review fix): a USB or
// Bluetooth keyboard must be able to raise the Secure Attention Key.
//
// The HID usage table had no entry for Delete Forward (0x4C) or Keypad . /
// Delete (0x63), so neither HID path ever produced a Delete key and the
// filter never saw a Ctrl+Alt+Del from such a keyboard.
//
// Real kernel code under test:
//   kernel/drivers/input/hid_keyboard.cpp        whole TU (the USB boot path
//       and the Bluetooth HID path both go through HidKeyboardDiffEvents)
//   kernel/drivers/usb/xhci_input.cpp            HidKeyboardReportInject,
//       verbatim via host_kernel_function() (boot and NKRO reports)
//   kernel/drivers/input/secure_attention_key.h  SakFilter
// Only KeyboardInjectEvent (the ring in ps2kbd.cpp) is a test double: it
// hands each injected event to the filter, as Ps2KeyboardReadEvent does.
#include "host_test_helper.h"

#include "drivers/input/hid_keyboard.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/secure_attention_key.h"
#include "drivers/usb/xhci_internal.h"

#include <initializer_list>
#include <vector>

using duetos::u16;
using duetos::u32;
using duetos::u8;
using duetos::drivers::input::KeyEvent;
using duetos::drivers::input::kKeyDelete;
using duetos::drivers::input::kKeyKeypadDelete;
using duetos::drivers::input::kKeyModAlt;
using duetos::drivers::input::kKeyModCtrl;
using duetos::drivers::input::kKeyNone;
using duetos::drivers::input::kKeySecureAttention;
using duetos::drivers::input::kKeySourceLocal;
using duetos::drivers::input::SakFilter;

namespace
{

// What the HID layer injected, and what the reader hands on after the filter.
std::vector<KeyEvent> g_injected;
std::vector<KeyEvent> g_seen;
SakFilter g_filter{};

void Reset()
{
    g_injected.clear();
    g_seen.clear();
    g_filter = SakFilter{};
}

u32 Seen(u16 code)
{
    u32 n = 0;
    for (const KeyEvent& ev : g_seen)
        n += ev.code == code ? 1u : 0u;
    return n;
}

u32 SeenReleases()
{
    u32 n = 0;
    for (const KeyEvent& ev : g_seen)
        n += ev.is_release ? 1u : 0u;
    return n;
}

u32 Injected(u16 code, bool release)
{
    u32 n = 0;
    for (const KeyEvent& ev : g_injected)
        n += (ev.code == code && ev.is_release == release) ? 1u : 0u;
    return n;
}

// The one printable key the kernel's HID self-test (run at the end) types.
const char* LowerMap()
{
    static char map[256] = {};
    map[0x1E] = 'a';
    return map;
}

const char* UpperMap()
{
    static char map[256] = {};
    map[0x1E] = 'A';
    return map;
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
    g_seen.push_back(g_filter.Apply(ev));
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

#include "lg_hid_sak_report_inject.inc"
} // namespace duetos::drivers::usb::xhci::internal

using duetos::drivers::usb::xhci::internal::HidEndpoint;
using duetos::drivers::usb::xhci::internal::HidKeyboardReportInject;

namespace
{

constexpr u8 kHidLCtrl = 0x01;
constexpr u8 kHidLAlt = 0x04;
constexpr u8 kHidRCtrl = 0x10;
constexpr u8 kHidRAlt = 0x40;
constexpr u8 kHidCtrlAlt = kHidLCtrl | kHidLAlt;
constexpr u8 kUsageDelete = 0x4C;    // Delete Forward
constexpr u8 kUsageKeypadDel = 0x63; // Keypad . and Delete
constexpr u8 kUsageA = 0x04;

struct Boot
{
    u8 b[8];
};

Boot BootReport(u8 mods, u8 k0 = 0, u8 k1 = 0)
{
    return Boot{{mods, 0, k0, k1, 0, 0, 0, 0}};
}

// A 16-byte NKRO bitmap report: [modifiers, bitmap of usages 0x00..0x77].
struct Nkro
{
    u8 b[16];
};

Nkro NkroReport(u8 mods, std::initializer_list<u8> usages)
{
    Nkro r{};
    r.b[0] = mods;
    for (u8 u : usages)
        r.b[1u + u / 8u] = static_cast<u8>(r.b[1u + u / 8u] | (1u << (u % 8u)));
    return r;
}

void ExpectOneSakAndNoDelete()
{
    EXPECT_EQ(Seen(kKeySecureAttention), 1u);
    EXPECT_EQ(Seen(kKeyDelete), 0u);       // never a Delete key
    EXPECT_EQ(Seen(kKeyKeypadDelete), 0u); // the internal code never leaves the filter
    EXPECT_EQ(SeenReleases(), 0u);         // the Delete release is swallowed
    EXPECT_FALSE(g_filter.SwallowsDeleteRelease());
    for (const KeyEvent& ev : g_seen)
        EXPECT_EQ(ev.source, kKeySourceLocal);
}

// USB boot protocol, the usual order: Ctrl, Alt, Delete, Delete up, mods up.
void TestBootReportChord()
{
    Reset();
    HidEndpoint ep{};
    HidKeyboardReportInject(ep, BootReport(kHidLCtrl).b, 8u);
    HidKeyboardReportInject(ep, BootReport(kHidCtrlAlt).b, 8u);
    EXPECT_EQ(Seen(kKeySecureAttention), 0u);
    HidKeyboardReportInject(ep, BootReport(kHidCtrlAlt, kUsageDelete).b, 8u);
    // The HID layer produced a Delete press with Ctrl+Alt ...
    EXPECT_EQ(Injected(kKeyDelete, false), 1u);
    EXPECT_EQ(g_injected.back().modifiers, static_cast<u8>(kKeyModCtrl | kKeyModAlt));
    // ... and the filter made it the Secure Attention Key.
    EXPECT_EQ(Seen(kKeySecureAttention), 1u);
    EXPECT_EQ(g_seen.back().code, u16{kKeySecureAttention});
    EXPECT_FALSE(g_seen.back().is_release);

    HidKeyboardReportInject(ep, BootReport(kHidCtrlAlt).b, 8u);
    EXPECT_EQ(Injected(kKeyDelete, true), 1u); // the release was injected
    EXPECT_EQ(g_seen.back().code, u16{kKeyNone});
    EXPECT_FALSE(g_seen.back().is_release); // and swallowed
    HidKeyboardReportInject(ep, BootReport(0).b, 8u);
    ExpectOneSakAndNoDelete();
}

// The whole chord in one report, right-hand modifiers, and Ctrl+Alt let go
// before Delete.
void TestBootReportChordVariants()
{
    Reset();
    HidEndpoint ep{};
    HidKeyboardReportInject(ep, BootReport(kHidRCtrl | kHidRAlt, kUsageDelete).b, 8u);
    EXPECT_EQ(Seen(kKeySecureAttention), 1u);
    HidKeyboardReportInject(ep, BootReport(0, kUsageDelete).b, 8u); // mods up first
    HidKeyboardReportInject(ep, BootReport(0).b, 8u);               // then Delete
    ExpectOneSakAndNoDelete();

    // A second chord on the same keyboard is a second key.
    HidKeyboardReportInject(ep, BootReport(kHidCtrlAlt, kUsageDelete).b, 8u);
    HidKeyboardReportInject(ep, BootReport(0).b, 8u);
    EXPECT_EQ(Seen(kKeySecureAttention), 2u);
    EXPECT_EQ(Seen(kKeyDelete), 0u);
    EXPECT_EQ(SeenReleases(), 0u);

    // Another key held along with the chord does not hide it.
    Reset();
    HidEndpoint ep2{};
    HidKeyboardReportInject(ep2, BootReport(kHidCtrlAlt, kUsageA).b, 8u);
    HidKeyboardReportInject(ep2, BootReport(kHidCtrlAlt, kUsageA, kUsageDelete).b, 8u);
    EXPECT_EQ(Seen(kKeySecureAttention), 1u);
    EXPECT_EQ(Seen(kKeyDelete), 0u);
}

// USB report protocol (NKRO bitmap): {LCtrl|LAlt, 0x4C}.
void TestNkroReportChord()
{
    Reset();
    HidEndpoint ep{};
    ep.is_nkro_kbd = true;
    HidKeyboardReportInject(ep, NkroReport(kHidCtrlAlt, {}).b, 16u);
    HidKeyboardReportInject(ep, NkroReport(kHidCtrlAlt, {kUsageDelete}).b, 16u);
    EXPECT_EQ(Injected(kKeyDelete, false), 1u);
    EXPECT_EQ(Seen(kKeySecureAttention), 1u);
    EXPECT_EQ(g_seen.back().code, u16{kKeySecureAttention});
    // The same report again (the key is held): nothing new.
    HidKeyboardReportInject(ep, NkroReport(kHidCtrlAlt, {kUsageDelete}).b, 16u);
    EXPECT_EQ(Seen(kKeySecureAttention), 1u);
    HidKeyboardReportInject(ep, NkroReport(kHidCtrlAlt, {}).b, 16u);
    EXPECT_EQ(Injected(kKeyDelete, true), 1u);
    HidKeyboardReportInject(ep, NkroReport(0, {}).b, 16u);
    ExpectOneSakAndNoDelete();

    // One NKRO report that carries the whole chord.
    Reset();
    HidEndpoint ep2{};
    ep2.is_nkro_kbd = true;
    HidKeyboardReportInject(ep2, NkroReport(kHidCtrlAlt, {kUsageDelete}).b, 16u);
    HidKeyboardReportInject(ep2, NkroReport(0, {}).b, 16u);
    ExpectOneSakAndNoDelete();
}

// Keypad Del (0x63) forms the chord on both report kinds, like the PS/2
// keypad Del, and is not a key without Ctrl+Alt.
void TestKeypadDelChord()
{
    Reset();
    HidEndpoint ep{};
    HidKeyboardReportInject(ep, BootReport(kHidCtrlAlt).b, 8u);
    HidKeyboardReportInject(ep, BootReport(kHidCtrlAlt, kUsageKeypadDel).b, 8u);
    EXPECT_EQ(Injected(kKeyKeypadDelete, false), 1u);
    EXPECT_EQ(Seen(kKeySecureAttention), 1u);
    HidKeyboardReportInject(ep, BootReport(0, kUsageKeypadDel).b, 8u); // mods up first
    HidKeyboardReportInject(ep, BootReport(0).b, 8u);
    EXPECT_EQ(Injected(kKeyKeypadDelete, true), 1u);
    ExpectOneSakAndNoDelete();

    Reset();
    HidEndpoint nk{};
    nk.is_nkro_kbd = true;
    HidKeyboardReportInject(nk, NkroReport(kHidCtrlAlt, {kUsageKeypadDel}).b, 16u);
    HidKeyboardReportInject(nk, NkroReport(kHidCtrlAlt, {}).b, 16u);
    HidKeyboardReportInject(nk, NkroReport(0, {}).b, 16u);
    ExpectOneSakAndNoDelete();

    // No Ctrl+Alt: the keypad key reaches no consumer, as a Delete or
    // otherwise (press and release both leave the filter as kKeyNone).
    Reset();
    HidEndpoint plain{};
    HidKeyboardReportInject(plain, BootReport(0, kUsageKeypadDel).b, 8u);
    HidKeyboardReportInject(plain, BootReport(0).b, 8u);
    HidKeyboardReportInject(plain, BootReport(kHidLCtrl, kUsageKeypadDel).b, 8u); // Ctrl only
    HidKeyboardReportInject(plain, BootReport(0).b, 8u);
    EXPECT_EQ(Injected(kKeyKeypadDelete, false), 2u);
    EXPECT_EQ(Seen(kKeySecureAttention), 0u);
    EXPECT_EQ(Seen(kKeyDelete), 0u);
    EXPECT_EQ(Seen(kKeyKeypadDelete), 0u);
    EXPECT_EQ(SeenReleases(), 0u);
}

// Without the full chord the grey Delete is an ordinary Delete key.
void TestPlainDeleteIsADeleteKey()
{
    Reset();
    HidEndpoint ep{};
    HidKeyboardReportInject(ep, BootReport(0, kUsageDelete).b, 8u);
    HidKeyboardReportInject(ep, BootReport(0).b, 8u);
    EXPECT_EQ(g_seen.size(), std::size_t{2});
    EXPECT_EQ(g_seen[0].code, u16{kKeyDelete});
    EXPECT_FALSE(g_seen[0].is_release);
    EXPECT_EQ(g_seen[1].code, u16{kKeyDelete});
    EXPECT_TRUE(g_seen[1].is_release);

    Reset();
    HidEndpoint ctrl_only{};
    HidKeyboardReportInject(ctrl_only, BootReport(kHidLCtrl, kUsageDelete).b, 8u);
    EXPECT_EQ(Seen(kKeyDelete), 1u);
    EXPECT_EQ(Seen(kKeySecureAttention), 0u);
}

// The Bluetooth HID path (net/bluetooth/hid.cpp EmitReportLocked) calls
// HidKeyboardDiffAndInject with boot-format reports.
void TestBluetoothEntryChord()
{
    Reset();
    const Boot none = BootReport(0);
    const Boot mods = BootReport(kHidCtrlAlt);
    const Boot chord = BootReport(kHidCtrlAlt, kUsageDelete);
    duetos::drivers::input::HidKeyboardDiffAndInject(none.b, mods.b);
    duetos::drivers::input::HidKeyboardDiffAndInject(mods.b, chord.b);
    EXPECT_EQ(Seen(kKeySecureAttention), 1u);
    duetos::drivers::input::HidKeyboardDiffAndInject(chord.b, mods.b);
    duetos::drivers::input::HidKeyboardDiffAndInject(mods.b, none.b);
    ExpectOneSakAndNoDelete();
}

// The translator itself.
void TestTranslateUsage()
{
    using duetos::drivers::input::HidKeyboardTranslateUsage;
    EXPECT_EQ(HidKeyboardTranslateUsage(kUsageDelete, false), u16{kKeyDelete});
    EXPECT_EQ(HidKeyboardTranslateUsage(kUsageDelete, true), u16{kKeyDelete});
    EXPECT_EQ(HidKeyboardTranslateUsage(kUsageKeypadDel, false), u16{kKeyKeypadDelete});
    EXPECT_EQ(HidKeyboardTranslateUsage(kUsageKeypadDel, true), u16{kKeyKeypadDelete});
}

} // namespace

int main()
{
    TestTranslateUsage();
    TestBootReportChord();
    TestBootReportChordVariants();
    TestNkroReportChord();
    TestKeypadDelChord();
    TestPlainDeleteIsADeleteKey();
    TestBluetoothEntryChord();
    duetos::drivers::input::HidKeyboardSelfTest();
    return ::duetos_host_test::finish_main("lg_hid_sak");
}
