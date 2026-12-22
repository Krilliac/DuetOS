// tests/host/test_session_theme_apply.cpp
//
// A theme that SESSION.CFG brings back at boot must reach every surface that
// keeps its own copy of the palette (taskbar, menus, window frames, buttons,
// console, cursor), not only the code that asks ThemeCurrent() while drawing.
//
// Real code under test: kernel/drivers/video/theme.cpp (linked),
// SessionRestoreApply + ApplyPayload + ApplyOne and their helpers (lifted out
// of kernel/core/session_restore.cpp) and the shell's `theme` command (lifted
// out of kernel/shell/shell_dispatch.cpp). The surfaces are recorders: they
// keep the colours that were last published to them.

#include "accessibility/a11y_compositor.h"
#include "accessibility/speech_output.h"
#include "apps/calculator.h"
#include "apps/imageview.h"
#include "apps/settings.h"
#include "core/session_restore.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/power/backlight.h"
#include "drivers/video/calendar.h"
#include "drivers/video/console.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/magnifier.h"
#include "drivers/video/menu.h"
#include "drivers/video/netpanel.h"
#include "drivers/video/osk.h"
#include "drivers/video/sound_cue.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"
#include "drivers/video/tray_flyout.h"
#include "drivers/video/wallpaper_aurora.h"
#include "drivers/video/widget.h"
#include "fs/fat32.h"
#include "host_test_helper.h"
#include "i18n/ime_input_bridge.h"
#include "i18n/live_ui_hooks.h"
#include "i18n/locale_table.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "subsystems/audio/audio_backend.h"
#include "sync/lockdep.h"
#include "time/timezone.h"
#include "util/string.h"

#include <cstring>
#include <string>

using duetos::i32;
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

// What the surfaces hold.
struct Published
{
    u32 taskbar_bg = 0;
    u32 taskbar_tab = 0;
    u32 menu_body = 0;
    u32 calendar_body = 0;
    u32 netpanel_body = 0;
    u32 flyout_body = 0;
    u32 button_fill = 0;
    u32 button_border = 0;
    u32 window_border = 0;
    u32 console_bg = 0;
    u32 cursor_desktop = 0;
};
Published g_pub;
u32 g_publish_count = 0;
u32 g_publish_unlocked = 0; // publishes made without the compositor lock

bool g_compositor_held = false;
bool g_session_held = false;
u32 g_lock_order_errors = 0; // compositor lock taken while the session mutex is held
u32 g_compose_count = 0;
u32 g_compose_unlocked = 0;
u32 g_compose_rgb = 0;       // ground colour of the last compose
u32 g_compose_stale = 0;     // frames drawn before the current theme's palette went out
u32 g_compose_cursor_up = 0; // desktop frames drawn over a pointer that was not lifted first
bool g_tty = false;          // text-mode boot (boot=tty)
bool g_cursor_hidden = false;
u32 g_cursor_calls = 0;

// The one file on the fake volume. Empty: no saved session.
std::string g_session_cfg;
std::string g_console;

// What reached the narrator voice; 0 calls = the key was ignored.
u32 g_speech_rate = 0;
u32 g_speech_rate_calls = 0;
u32 g_speech_volume = 0;
u32 g_speech_volume_calls = 0;

constexpr duetos::drivers::video::WindowHandle kSettingsWindow = 3u;

} // namespace

// ---------------------------------------------------------------- recorders

namespace duetos::drivers::video
{

void TaskbarSetColours(u32 bg, u32, u32, u32 tab_inactive, u32)
{
    ++g_publish_count;
    g_publish_unlocked += g_compositor_held ? 0u : 1u;
    g_pub.taskbar_bg = bg;
    g_pub.taskbar_tab = tab_inactive;
}
void MenuSetColours(u32 body, u32, u32, u32)
{
    g_pub.menu_body = body;
}
void CalendarSetColours(u32 body, u32, u32, u32)
{
    g_pub.calendar_body = body;
}
void NetPanelSetColours(u32 body, u32, u32, u32, u32)
{
    g_pub.netpanel_body = body;
}
void TrayFlyoutSetColours(u32 body, u32, u32, u32, u32, u32)
{
    g_pub.flyout_body = body;
}
void WidgetRethemeAll(u32 normal, u32, u32 border, u32)
{
    g_pub.button_fill = normal;
    g_pub.button_border = border;
}
void WindowSetColours(WindowHandle, u32 border, u32, u32, u32)
{
    g_pub.window_border = border;
}
void ConsoleSetColours(u32, u32 bg)
{
    g_pub.console_bg = bg;
}
void CursorSetDesktopBackground(u32 rgb)
{
    g_pub.cursor_desktop = rgb;
}
void CursorSetColours(u32, u32) {}
void FramebufferDropSnapshot() {}
void AuroraWallpaperInvalidate() {}

bool WindowIsAlive(WindowHandle h)
{
    return h == kSettingsWindow;
}
void WindowSetPinned(WindowHandle, bool) {}

void CompositorLock()
{
    g_lock_order_errors += (g_session_held || g_compositor_held) ? 1u : 0u;
    g_compositor_held = true;
}
void CompositorUnlock()
{
    g_compositor_held = false;
}
void DesktopCompose(u32 desktop_rgb, const char*)
{
    ++g_compose_count;
    g_compose_unlocked += g_compositor_held ? 0u : 1u;
    g_compose_rgb = desktop_rgb;
    g_compose_stale += (g_pub.taskbar_bg == ThemeCurrent().taskbar_bg) ? 0u : 1u;
    g_compose_cursor_up += (g_tty || g_cursor_hidden) ? 0u : 1u;
}
DisplayMode GetDisplayMode()
{
    return g_tty ? DisplayMode::Tty : DisplayMode::Desktop;
}
void CursorHide()
{
    ++g_cursor_calls;
    g_cursor_hidden = true;
}
void CursorShow()
{
    ++g_cursor_calls;
    g_cursor_hidden = false;
}
void ConsoleWrite(const char* s)
{
    g_console += s;
}
void ConsoleWriteln(const char* s)
{
    g_console += s;
    g_console += '\n';
}

// Session keys this test does not look at.
void WindowSetDoubleClickTicks(u32) {}
void WindowSetMouseSensitivity(u8) {}
void WindowSetMouseButtonSwap(bool) {}
void SoundCueSetEnabled(bool) {}
void OskShow() {}
bool MagnifierIsActive()
{
    return false;
}
bool MagnifierToggle()
{
    return true;
}
bool WindowGetBounds(WindowHandle, u32*, u32*, u32*, u32*)
{
    return false;
}
void WindowMoveTo(WindowHandle, u32, u32) {}
void WindowResizeTo(WindowHandle, u32, u32) {}

} // namespace duetos::drivers::video

namespace duetos::apps::settings
{
u8 KeyboardTypematicRateIdx()
{
    return 0;
}
u8 KeyboardTypematicDelayIdx()
{
    return 0;
}
void KeyboardSetTypematicIdx(u8, u8) {}
void SettingsDisplayLoadSavedMode(u32, u32) {}
bool SettingsDisplaySavedModeRestorePending()
{
    return false;
}
void DateTimeSetNtpEnabled(bool) {}
} // namespace duetos::apps::settings

namespace duetos::apps::calculator
{
void CalculatorMemoryRestore(i64, bool) {}
} // namespace duetos::apps::calculator

namespace duetos::apps::imageview
{
bool ImageViewSelectByName(const char*)
{
    return false;
}
} // namespace duetos::apps::imageview

namespace duetos::drivers::input
{
bool Ps2KeyboardSetLayout(KeyboardLayout)
{
    return true;
}
} // namespace duetos::drivers::input

namespace duetos::drivers::power
{
void BacklightPersistLoad(u8) {}
} // namespace duetos::drivers::power

namespace duetos::subsystems::audio
{
void AudioSetMasterVolume(u8) {}
void AudioSetMuted(bool) {}
} // namespace duetos::subsystems::audio

namespace duetos::time
{
void SetTimezoneOffsetMinutes(i32) {}
} // namespace duetos::time

namespace duetos::i18n
{
const char* LocaleTag(LocaleId) noexcept
{
    return "en-US";
}
bool ApplySettingsLocaleSelection(u32, const char*, bool, accessibility::A11yCompositorBridge*)
{
    return true;
}
void UiSetNarratorOutputEnabled(bool) {}
} // namespace duetos::i18n

namespace duetos::accessibility
{
void A11yCompositorBridge::SetScreenReaderEnabled(bool) {}
A11yCompositorBridge& GlobalA11yCompositor() noexcept
{
    std::abort(); // no payload here turns the screen reader on
}
namespace speech
{
void SpeechSetRate(u32 pct)
{
    g_speech_rate = pct;
    ++g_speech_rate_calls;
}
void SpeechSetVolume(u32 pct)
{
    g_speech_volume = pct;
    ++g_speech_volume_calls;
}
} // namespace speech
} // namespace duetos::accessibility

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sched
{
Task* CurrentTask()
{
    static int boot_task = 0;
    return reinterpret_cast<Task*>(&boot_task);
}
void MutexLock(Mutex* m)
{
    m->owner = CurrentTask();
    g_session_held = true;
}
void MutexUnlock(Mutex* m)
{
    m->owner = nullptr;
    g_session_held = false;
}
} // namespace duetos::sched

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32)
{
    static Volume volume{};
    return &volume;
}
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    if (g_session_cfg.empty() || std::strcmp(path, "SESSION.CFG") != 0)
    {
        return false;
    }
    *out = DirEntry{};
    out->attributes = 0x20;
    out->size_bytes = static_cast<u32>(g_session_cfg.size());
    return true;
}
i64 Fat32ReadAt(const Volume*, const DirEntry*, u64 offset, void* out, u64 len)
{
    if (offset != 0 || len != g_session_cfg.size())
    {
        return -1;
    }
    std::memcpy(out, g_session_cfg.data(), g_session_cfg.size());
    return static_cast<i64>(len);
}
bool Fat32DeleteAtPath(const Volume*, const char*)
{
    return true;
}
Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume*, const char*, const char*, const void*, u64)
{
    return Fat32ReplaceStatus::Committed;
}
} // namespace duetos::fs::fat32

// ---------------------------------------------------------- code under test

namespace duetos::core
{
namespace
{
using duetos::core::StrEqual;
using duetos::core::StrLen;
#include "sta_session_state.inc"

#include "sta_parse_u32.inc"

#include "sta_parse_i32.inc"

#include "sta_parse_i64.inc"

#include "sta_layout_from_name.inc"

#include "sta_apply_one.inc"

#include "sta_held_win_forget.inc"

#include "sta_apply_payload.inc"

#include "sta_apply_saved_session.inc"
} // namespace

#include "sta_session_restore_apply.inc"
} // namespace duetos::core

namespace shell_under_test
{
using namespace duetos;
using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteln;

bool StrEq(const char* a, const char* b)
{
    return duetos::core::StrEqual(a, b);
}

#include "sta_apply_theme_and_repaint.inc"

#include "sta_cmd_theme.inc"
} // namespace shell_under_test

// -------------------------------------------------------------------- tests

namespace
{

namespace v = duetos::drivers::video;

void ResetCounters()
{
    g_publish_count = 0;
    g_publish_unlocked = 0;
    g_lock_order_errors = 0;
    g_compose_count = 0;
    g_compose_unlocked = 0;
    g_compose_rgb = 0;
    g_compose_stale = 0;
    g_compose_cursor_up = 0;
    g_cursor_calls = 0;
    g_console.clear();
}

// The state BootBringupDesktop leaves behind: `boot` set and published.
void BootWithTheme(v::ThemeId boot)
{
    v::ThemeSet(boot);
    v::ThemeApplyToAll();
    ResetCounters();
}

void ExpectPublished(v::ThemeId id)
{
    EXPECT_TRUE(v::ThemeCurrentId() == id);
    const v::Theme& t = v::ThemeCurrent();
    EXPECT_EQ(g_pub.taskbar_bg, t.taskbar_bg);
    EXPECT_EQ(g_pub.taskbar_tab, t.taskbar_tab_inactive);
    EXPECT_EQ(g_pub.menu_body, t.taskbar_tab_inactive);
    EXPECT_EQ(g_pub.calendar_body, t.taskbar_tab_inactive);
    EXPECT_EQ(g_pub.netpanel_body, t.taskbar_tab_inactive);
    EXPECT_EQ(g_pub.flyout_body, t.taskbar_tab_inactive);
    EXPECT_EQ(g_pub.button_fill, t.taskbar_tab_inactive);
    EXPECT_EQ(g_pub.button_border, t.window_border);
    EXPECT_EQ(g_pub.window_border, t.window_border);
    EXPECT_EQ(g_pub.console_bg, g_tty ? 0u : t.console_bg); // text mode stays black
    EXPECT_EQ(g_pub.cursor_desktop, t.desktop_bg);
}

void TestDuetBootRestoresDuetLight()
{
    BootWithTheme(v::ThemeId::Duet);
    EXPECT_EQ(g_pub.taskbar_bg, 0x001C222Bu);
    EXPECT_EQ(g_pub.taskbar_tab, 0x000F1319u);
    EXPECT_EQ(g_pub.window_border, 0x002A323Cu);

    // As the kernel writes it: the theme line first, other keys after it.
    g_session_cfg = "theme=duetlight\nmouse.dblclick=50\nwin.7.x=100\ntz.minutes=0\n";
    duetos::core::SessionRestoreApply();

    EXPECT_EQ(g_pub.taskbar_bg, 0x00DDE1E6u);
    EXPECT_EQ(g_pub.taskbar_tab, 0x00CFD4DAu);
    EXPECT_EQ(g_pub.button_fill, 0x00CFD4DAu);
    EXPECT_EQ(g_pub.button_border, 0x00B5BCC4u);
    EXPECT_EQ(g_pub.window_border, 0x00B5BCC4u);
    ExpectPublished(v::ThemeId::DuetLight);

    // Once, under the compositor lock, and that lock never inside the
    // session mutex: savers take them the other way round.
    EXPECT_EQ(g_publish_count, 1u);
    EXPECT_EQ(g_publish_unlocked, 0u);
    EXPECT_EQ(g_lock_order_errors, 0u);
    EXPECT_FALSE(g_compositor_held);
    EXPECT_FALSE(g_session_held);

    // And one frame of it, in the same lock hold: the desktop of the boot
    // theme is already on screen, and the publish alone repaints only the
    // pointer. Without the frame the two themes stay mixed until the
    // ui-ticker's first compose, more than a second later.
    EXPECT_EQ(g_compose_count, 1u);
    EXPECT_EQ(g_compose_unlocked, 0u);
    EXPECT_EQ(g_compose_stale, 0u);
    EXPECT_EQ(g_compose_rgb, 0x00EDEFF2u);
    EXPECT_EQ(g_compose_rgb, v::ThemeCurrent().desktop_bg);
    EXPECT_EQ(g_compose_cursor_up, 0u);
    EXPECT_FALSE(g_cursor_hidden);
}

void TestEveryThemeIsRestoredWhole()
{
    for (u32 i = 0; i < static_cast<u32>(v::ThemeId::kCount); ++i)
    {
        const auto id = static_cast<v::ThemeId>(i);
        const v::ThemeId boot = (id == v::ThemeId::Duet) ? v::ThemeId::Classic : v::ThemeId::Duet;
        BootWithTheme(boot);
        g_session_cfg = std::string("theme=") + v::ThemeIdName(id) + "\n";
        duetos::core::SessionRestoreApply();
        ExpectPublished(id);
        EXPECT_EQ(g_compose_count, 1u);
        EXPECT_EQ(g_compose_stale, 0u);
        EXPECT_EQ(g_compose_rgb, v::ThemeCurrent().desktop_bg);
    }
}

// A text-mode boot has no desktop and no pointer: the frame is the console on
// black, as every other compose in that mode.
void TestTextModeBootComposesTheConsole()
{
    g_tty = true;
    BootWithTheme(v::ThemeId::Duet);
    g_session_cfg = "theme=duetlight\n";
    duetos::core::SessionRestoreApply();
    ExpectPublished(v::ThemeId::DuetLight);
    EXPECT_EQ(g_compose_count, 1u);
    EXPECT_EQ(g_compose_unlocked, 0u);
    EXPECT_EQ(g_compose_stale, 0u);
    EXPECT_EQ(g_compose_rgb, 0u);
    EXPECT_EQ(g_cursor_calls, 0u);
    g_tty = false;
}

void TestNothingToRepublish()
{
    // The saved theme is the boot theme, unknown, missing, or there is no file.
    for (const char* cfg : {"theme=duet\n", "theme=nosuchtheme\n", "mouse.dblclick=50\n", ""})
    {
        BootWithTheme(v::ThemeId::Duet);
        g_session_cfg = cfg;
        duetos::core::SessionRestoreApply();
        EXPECT_EQ(g_publish_count, 0u);
        EXPECT_EQ(g_compose_count, 0u);
        ExpectPublished(v::ThemeId::Duet);
        EXPECT_FALSE(g_compositor_held);
        EXPECT_FALSE(g_session_held);
    }
}

// The narrator's saved voice reaches it. A value out of range is ignored, not
// clamped: the file is damaged, and the default voice is the safe one.
void TestSpeechSettingsAreRestored()
{
    struct Case
    {
        const char* rate;
        const char* volume;
        bool taken;
        u32 rate_pct;
        u32 volume_pct;
    };
    constexpr Case kCases[] = {
        {"50", "0", true, 50, 0},      {"300", "100", true, 300, 100}, {"175", "40", true, 175, 40},
        {"49", "101", false, 0, 0},    {"301", "101", false, 0, 0},    {"0", "4294967296", false, 0, 0},
        {"fast", "loud", false, 0, 0}, {"", "", false, 0, 0},          {"-60", "-1", false, 0, 0},
    };
    for (const Case& c : kCases)
    {
        BootWithTheme(v::ThemeId::Duet);
        g_speech_rate = g_speech_rate_calls = g_speech_volume = g_speech_volume_calls = 0;
        g_session_cfg =
            std::string("theme=duetlight\na11y.speech_rate=") + c.rate + "\na11y.speech_volume=" + c.volume + "\n";
        duetos::core::SessionRestoreApply();
        EXPECT_EQ(g_speech_rate_calls, c.taken ? 1u : 0u);
        EXPECT_EQ(g_speech_volume_calls, c.taken ? 1u : 0u);
        EXPECT_EQ(g_speech_rate, c.rate_pct);
        EXPECT_EQ(g_speech_volume, c.volume_pct);
        // Neither value disturbs the theme in the same file.
        ExpectPublished(v::ThemeId::DuetLight);
        EXPECT_EQ(g_compose_count, 1u);
    }
}

void TypeTheme(const char* name)
{
    char cmd[] = "theme";
    char arg[32] = {};
    std::strncpy(arg, name, sizeof(arg) - 1);
    char* argv[] = {cmd, arg};
    shell_under_test::CmdTheme(2, argv);
}

// Typing the current theme's name is what a user does when the desktop looks
// wrong, so it must publish and repaint even though the id does not change.
void TestThemeCommandRepairsCurrentTheme()
{
    BootWithTheme(v::ThemeId::Duet);
    v::ThemeSet(v::ThemeId::DuetLight); // id only: the half-applied state
    TypeTheme("duetlight");
    EXPECT_TRUE(g_console == "Duet Light is already the theme. Repainted.\n");
    ExpectPublished(v::ThemeId::DuetLight);
    EXPECT_EQ(g_compose_count, 1u);
    EXPECT_EQ(g_compose_unlocked, 0u);
    EXPECT_EQ(g_publish_unlocked, 0u);

    ResetCounters();
    TypeTheme("duetviolet");
    EXPECT_TRUE(g_console == "THEME -> duetviolet\n");
    ExpectPublished(v::ThemeId::DuetViolet);
    EXPECT_EQ(g_compose_count, 1u);

    ResetCounters();
    TypeTheme("nosuchtheme");
    ExpectPublished(v::ThemeId::DuetViolet);
    EXPECT_EQ(g_compose_count, 0u);
}

} // namespace

int main()
{
    v::ThemeRegisterWindow(v::ThemeRole::Settings, kSettingsWindow);
    TestDuetBootRestoresDuetLight();
    TestEveryThemeIsRestoredWhole();
    TestTextModeBootComposesTheConsole();
    TestNothingToRepublish();
    TestSpeechSettingsAreRestored();
    TestThemeCommandRepairsCurrentTheme();
    return ::duetos_host_test::finish_main(__FILE__);
}
