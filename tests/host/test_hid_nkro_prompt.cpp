// Hosted test: while a kernel-modal prompt captures the keyboard, every USB
// keyboard answers it and nothing typed reaches the program behind it, whatever
// report format the keyboard uses (8-byte boot report or NKRO bitmap).
// Real code: kernel/drivers/input/{hid_keyboard,hid_console}.cpp with the
// capture step compiled in (DUETOS_HOST_HID_CAPTURE) and the verbatim
// HidKeyboardReportInject from kernel/drivers/usb/xhci_input.cpp.

#include "host_test_helper.h"

#include "drivers/input/hid_console.h"
#include "drivers/input/hid_keyboard.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/usb/xhci_internal.h"
#include "drivers/usb/xhci_quirks.h"
#include "sync/spinlock.h"

#include <cstdlib>
#include <vector>

using duetos::u16;
using duetos::u32;
using duetos::u8;
using duetos::drivers::input::KeyEvent;

namespace
{

std::vector<KeyEvent> g_injected;
u32 g_ui_notified = 0;

const char* Map()
{
    static char map[256] = {};
    map[0x15] = 'y';
    map[0x1E] = 'a';
    return map;
}

} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0u};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::printf("FAIL: kernel panic from %s: %s\n", subsystem, message);
    std::exit(1);
}
} // namespace duetos::core

namespace duetos::i18n
{
void UiNotifyHidKeyInjected(u32, u16, u8, bool)
{
    ++g_ui_notified;
}
} // namespace duetos::i18n

namespace duetos::drivers::input
{
const char* Ps2KeyboardActiveLowerMap()
{
    return Map();
}
const char* Ps2KeyboardActiveUpperMap()
{
    return Map();
}
const Keymap& Ps2KeyboardActiveKeymap()
{
    static const Keymap map{KeyboardLayout::US, Map(), Map(), nullptr};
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

#include "hnp_report_inject.inc"
} // namespace duetos::drivers::usb::xhci::internal

using duetos::drivers::usb::xhci::internal::HidEndpoint;
using duetos::drivers::usb::xhci::internal::HidKeyboardReportInject;

namespace
{

using namespace duetos::drivers::input;

constexpr u8 kUsageY = 0x1C;
constexpr u32 kNkroBytes = 16;

// [modifiers, bitmap of usages 0x00..0x77]; usage 0 = no key.
void SendNkro(HidEndpoint& ep, u8 usage, u8 modifiers = 0)
{
    u8 report[kNkroBytes] = {};
    report[0] = modifiers;
    if (usage != 0)
        report[1u + usage / 8u] = static_cast<u8>(1u << (usage % 8u));
    HidKeyboardReportInject(ep, report, kNkroBytes);
}

void SendBoot(HidEndpoint& ep, u8 usage)
{
    const u8 report[8] = {0, 0, usage, 0, 0, 0, 0, 0};
    HidKeyboardReportInject(ep, report, 8u);
}

u32 Injected(u16 code, bool release)
{
    u32 n = 0;
    for (const KeyEvent& ev : g_injected)
        n += (ev.code == code && ev.is_release == release) ? 1u : 0u;
    return n;
}

void TestPromptTakesTheKey(bool nkro)
{
    HidEndpoint ep{};
    ep.is_nkro_kbd = nkro;
    g_injected.clear();
    HidConsoleCaptureBegin();
    if (nkro)
        SendNkro(ep, kUsageY);
    else
        SendBoot(ep, kUsageY);
    EXPECT_EQ(HidConsoleTryReadChar(), 'y');
    EXPECT_EQ(Injected('y', /*release=*/false), 0u);
    HidConsoleCaptureEnd();
    if (nkro)
        SendNkro(ep, 0);
    else
        SendBoot(ep, 0);
}

void TestNoPromptDeliversTheKey(bool nkro)
{
    HidEndpoint ep{};
    ep.is_nkro_kbd = nkro;
    g_injected.clear();
    g_ui_notified = 0;
    if (nkro)
    {
        SendNkro(ep, kUsageY);
        SendNkro(ep, 0);
    }
    else
    {
        SendBoot(ep, kUsageY);
        SendBoot(ep, 0);
    }
    EXPECT_FALSE(HidConsolePending());
    EXPECT_EQ(Injected('y', /*release=*/false), 1u);
    EXPECT_EQ(Injected('y', /*release=*/true), 1u);
    EXPECT_EQ(g_ui_notified, 2u); // the screen reader hears both report formats
}

// A modifier edge is not an answer: it goes on to the normal key stream.
void TestModifierPassesThePrompt()
{
    HidEndpoint ep{};
    ep.is_nkro_kbd = true;
    g_injected.clear();
    HidConsoleCaptureBegin();
    SendNkro(ep, 0, /*left shift*/ 0x02);
    EXPECT_FALSE(HidConsolePending());
    EXPECT_EQ(g_injected.size(), std::size_t{1});
    HidConsoleCaptureEnd();
}

} // namespace

int main()
{
    TestPromptTakesTheKey(/*nkro=*/false);
    TestPromptTakesTheKey(/*nkro=*/true);
    TestNoPromptDeliversTheKey(/*nkro=*/false);
    TestNoPromptDeliversTheKey(/*nkro=*/true);
    TestModifierPassesThePrompt();
    return duetos_host_test::finish_main("hid_nkro_prompt");
}
