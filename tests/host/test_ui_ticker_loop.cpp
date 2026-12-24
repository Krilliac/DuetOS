// The ui-ticker's compose decision. Runs the real UiTickerTask from
// kernel/core/boot_tasks.cpp with the real narrator code from
// kernel/i18n/live_ui_hooks.cpp and the real toast code from
// kernel/drivers/video/notify.cpp on a virtual clock. All telemetry is flat, so
// each compose after the first has to come from something that asked for it:
// what appears or ends by the clock must not wait for an unrelated change.

// svga2.h declares the driver; this file supplies the one call the ticker makes.
#define DUETOS_HOST_TEST_SVGA2 1

#include "host_test_helper.h"

#include "accessibility/a11y_compositor.h"
#include "apps/browser.h"
#include "apps/dbg.h"
#include "apps/settings.h"
#include "apps/sysmon.h"
#include "apps/terminal.h"
#include "arch/x86_64/rtc.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "core/boot_tasks.h"
#include "core/session_restore.h"
#include "crypto_host_shims.h"
#include "diag/fix_journal_persist.h"
#include "drivers/gpu/svga2.h"
#include "drivers/gpu/virtio_gpu_heads.h"
#include "drivers/iommu/iommu.h"
#include "drivers/net/net.h"
#include "drivers/usb/xhci.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/cursor.h"
#include "drivers/video/drive_index.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/netpanel.h"
#include "drivers/video/notify.h"
#include "drivers/video/render_stats.h"
#include "drivers/video/shadow.h"
#include "drivers/video/sound_cue.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"
#include "drivers/video/top_strip.h"
#include "drivers/video/tray_flyout.h"
#include "drivers/video/ui_cadence.h"
#include "drivers/video/widget.h"
#include "i18n/live_ui_hooks.h"
#include "log/klog_persist.h"
#include "mm/kheap.h"
#include "net/wireguard.h"
#include "sched/sched.h"
#include "sched/sched_sample_ring.h"
#include "security/guard.h"
#include "security/login.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"

#include <vector>

using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

constexpr u64 kPass = 100;
constexpr u64 kHold = duetos::i18n::kNarrationCaptionHoldTicks;

u64 g_now = 10'000;
u64 g_end = 0;
bool g_locked = false;
u64 g_stall = 0; // the next log flush takes this long
bool g_net_panel_open = false;
bool g_display_mode_changes = false; // the next pass changes the resolution
bool g_svga2_repaint = false;        // a DPMS wake asks for a whole frame, once
u32 g_fb_w = 1024;

struct Event
{
    u64 at;
    void (*run)();
};
std::vector<Event> g_events;

struct Stop
{
};

// One entry per compose: when, the sequence number of the caption in the frame
// (0 = no caption), and whether a toast is in it.
struct Frame
{
    u64 at;
    u32 caption;
    bool toast;
};
std::vector<Frame> g_frames;
u32 g_toast_text_draws = 0;

void SetClock(u64 now)
{
    g_now = now;
    duetos::i18n::UiTestSetNarrationClock(now);
}

} // namespace

namespace duetos::util
{
void SatLogClamp(const char*, u64, u64, void*) {}
} // namespace duetos::util

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0u};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::sched
{
u64 CurrentTaskId()
{
    return 1;
}
u64 SchedNowTicks()
{
    return g_now;
}
SchedStats SchedStatsRead()
{
    return {};
}
void SchedSleepTicks(u64 ticks)
{
    EXPECT_FALSE(g_locked);
    EXPECT_TRUE(ticks >= 1);
    const u64 wake = g_now + ticks;
    while (!g_events.empty() && g_events.front().at <= wake)
    {
        const Event ev = g_events.front();
        g_events.erase(g_events.begin());
        SetClock((ev.at > g_now) ? ev.at : g_now);
        ev.run();
    }
    SetClock(wake);
    if (g_now >= g_end)
        throw Stop{};
}
} // namespace duetos::sched

namespace duetos::time
{
u64 MonotonicNs()
{
    return g_now * 10'000'000ULL;
}
} // namespace duetos::time

namespace duetos::arch
{
void RtcRead(RtcTime* out)
{
    *out = {};
}
u64 TimerTicks()
{
    return g_now;
}
} // namespace duetos::arch

namespace duetos::mm
{
SystemMemoryStats SystemMemoryStatsRead()
{
    return {};
}
} // namespace duetos::mm

namespace duetos::net::wireguard
{
bool AnyPeerActiveSession()
{
    return false;
}
} // namespace duetos::net::wireguard

namespace duetos::security
{
Mode GuardMode()
{
    return Mode::Off;
}
} // namespace duetos::security

namespace duetos::diag
{
void FixJournalPersistPeriodicTick() {}
} // namespace duetos::diag

namespace duetos::apps::browser
{
drivers::video::WindowHandle BrowserWindow()
{
    return drivers::video::kWindowInvalid;
}
bool BrowserTick(u64)
{
    return false;
}
} // namespace duetos::apps::browser
namespace duetos::apps::sysmon
{
void SysmonTick() {}
} // namespace duetos::apps::sysmon
namespace duetos::apps::dbg
{
void DbgTick() {}
} // namespace duetos::apps::dbg
namespace duetos::apps::settings
{
bool SettingsDisplayRevertTick()
{
    const bool changed = g_display_mode_changes;
    g_display_mode_changes = false;
    return changed;
}
} // namespace duetos::apps::settings
namespace duetos::apps::terminal
{
u32 TerminalPumpPtySessions()
{
    return 0;
}
} // namespace duetos::apps::terminal

namespace duetos::drivers::iommu
{
bool IommuTranslationActive()
{
    return false;
}
} // namespace duetos::drivers::iommu
namespace duetos::drivers::net
{
void NetHealthPoll() {}
} // namespace duetos::drivers::net
namespace duetos::drivers::usb::xhci
{
void XhciHealthPoll() {}
} // namespace duetos::drivers::usb::xhci
namespace duetos::drivers::gpu
{
bool VirtioGpuHeadsPoll(u64)
{
    return false;
}
bool Svga2Poll()
{
    const bool due = g_svga2_repaint;
    g_svga2_repaint = false;
    return due;
}
} // namespace duetos::drivers::gpu

namespace duetos::drivers::video
{
const Theme& ThemeCurrent()
{
    static const Theme theme{};
    return theme;
}
bool WindowIsVisible(WindowHandle)
{
    return false;
}
bool WindowRepaintDue(u64)
{
    return false;
}
bool TrayFlyoutIsOpen()
{
    return false;
}
bool NetPanelIsOpen()
{
    return g_net_panel_open;
}
// What notify.cpp paints with. The toast's text is the mark that it was drawn.
ThemeId ThemeCurrentId()
{
    return ThemeId::Classic;
}
bool ThemeTactilityEffective()
{
    return false;
}
u8 ThemeIntensityEffective(u8 raw)
{
    return raw;
}
FramebufferInfo FramebufferGet()
{
    FramebufferInfo info{};
    info.width = g_fb_w;
    info.height = 768;
    return info;
}
u32 TaskbarHeight()
{
    return 40;
}
void SoundCueError() {}
void SoundCueChime() {}
bool SoundCueIsEnabled()
{
    return false;
}
void SoundCueSetEnabled(bool) {}
void FramebufferDropSnapshot() {}
void FramebufferFillRect(u32, u32, u32, u32, u32) {}
void FramebufferDrawRect(u32, u32, u32, u32, u32, u32) {}
void FramebufferBlendFill(u32, u32, u32, u32, u32) {}
void FramebufferDrawRoundRect(u32, u32, u32, u32, u32, u32) {}
void FramebufferFillRoundRect(u32, u32, u32, u32, u32, u32) {}
bool FramebufferApplyBackdropBlur(u32, u32, u32, u32, u32, u32, u32, u32)
{
    return false;
}
void RenderSoftShadow(i32, i32, u32, u32, u32, u8, u32) {}
u32 ChromeTextMeasure(ChromeTextRole, const char*, ChromeTextWeight)
{
    return 40;
}
u32 ChromeTextRoleHeight(ChromeTextRole)
{
    return 8;
}
void ChromeTextDraw(ChromeTextRole, u32, u32, const char*, u32, u32, ChromeTextWeight)
{
    ++g_toast_text_draws;
}
// AppLabel draws a toast's text clipped to its box: 8x8 text, set at the top.
void ChromeTextDrawClippedTo(ChromeTextRole, u32, u32, const char*, u32, u32, ChromeTextWeight, const ChromeTextClip&)
{
    ++g_toast_text_draws;
}
bool ChromeTextUsesTtf()
{
    return false;
}
u32 ChromeTextCenterY(ChromeTextRole, u32 box_y, u32)
{
    return box_y;
}
void TopStripUpdateTelemetry(const TopStripTelemetry&) {}
DisplayMode GetDisplayMode()
{
    return DisplayMode::Desktop;
}
void DriveIndexRefresh() {}
void CursorHide() {}
void CursorShow() {}
void CompositorLock()
{
    EXPECT_FALSE(g_locked);
    g_locked = true;
}
void CompositorUnlock()
{
    EXPECT_TRUE(g_locked);
    g_locked = false;
}
void DesktopCompose(u32, const char*)
{
    // The toast and caption steps of the real one.
    const u32 draws_before = g_toast_text_draws;
    NotifyRedraw();
    const bool toast = g_toast_text_draws != draws_before;
    char text[duetos::accessibility::kUtteranceTextCap] = {};
    u32 seq = 0;
    const bool live = duetos::i18n::UiGetNarrationCaption(text, sizeof(text), &seq);
    const bool drawn = duetos::i18n::UiRenderNarrationCaption(g_fb_w, 768, 40);
    EXPECT_TRUE(!drawn || live);
    g_frames.push_back({g_now, drawn ? seq : 0, toast});
}
} // namespace duetos::drivers::video

namespace duetos::core
{
bool KlogPersistFlush()
{
    SetClock(g_now + g_stall);
    g_stall = 0;
    return true;
}
void SessionRestoreSave() {}
void SessionRestoreApplyHeldWindows() {}
bool LoginIsActive()
{
    return false;
}
LoginMode LoginCurrentMode()
{
    return LoginMode::Gui;
}
void LoginRepaint() {}

#include "utl_task.inc"
} // namespace duetos::core

#include "drivers/video/notify.cpp"

namespace
{

void Run(u64 ticks)
{
    g_end = g_now + ticks;
    try
    {
        duetos::core::UiTickerTask(nullptr);
    }
    catch (const Stop&)
    {
    }
}

// The first pass of a run always composes; drop that frame. The events are
// placed after it.
void RunAfterFirstPass(u64 ticks, std::vector<Event> events)
{
    g_frames.clear();
    g_events = {{g_now + kPass + 20, []
                 {
                     EXPECT_TRUE(g_frames.size() == 1);
                     g_frames.clear();
                 }}};
    for (const Event& ev : events)
        g_events.push_back(ev);
    Run(ticks);
    EXPECT_TRUE(g_events.empty());
}

void Reset()
{
    duetos::i18n::UiResetLiveHooks(true, true);
    duetos::i18n::UiSetNarratorOutputEnabled(true);
    duetos::i18n::UiNotifyWindowOpened(1, "Files", 0, 0, 300, 200);
    duetos::i18n::UiNotifyWindowOpened(2, "Notes", 0, 0, 300, 200);
    (void)duetos::i18n::UiDrainNarrationsToCue(false);
    duetos::i18n::UiClearNarrationCaption();
    duetos::drivers::video::NotifyShow(nullptr);
    duetos::drivers::video::DesktopCompose(0, nullptr);
    g_net_panel_open = false;
    g_fb_w = 1024;
}

// What a click into a window does: the focus hook posts the caption.
void Speak()
{
    duetos::i18n::UiNotifyWindowFocused(1, 0, 0, 16, 0, false);
    EXPECT_TRUE(duetos::i18n::UiGetLiveHookStats().captions_posted >= 1);
}

void SpeakAgain()
{
    duetos::i18n::UiNotifyWindowFocused(2, 0, 0, 16, 0, false);
}

} // namespace

int main()
{
    // Nothing happens: no compose, but every pass is counted. `gfx stats` prints
    // that count, and tools/test/gfx-frames-clean-smoke.sh reads it as the sign
    // that the ticker still runs.
    Reset();
    duetos::drivers::video::RenderStatsReset();
    RunAfterFirstPass(2000, {});
    EXPECT_TRUE(g_frames.empty());
    EXPECT_EQ(duetos::drivers::video::RenderStatsRead().ui_ticker_passes, (2000 - 1) / kPass);

    // A caption is painted within one pass of the post and erased within one
    // pass of its deadline. Those are the only two composes it costs.
    {
        Reset();
        const u64 at = g_now + 330;
        RunAfterFirstPass(2000, {{at, Speak}});
        EXPECT_TRUE(g_frames.size() == 2);
        if (g_frames.size() == 2)
        {
            EXPECT_TRUE(g_frames[0].caption != 0 && g_frames[0].at <= at + kPass);
            EXPECT_TRUE(g_frames[1].caption == 0);
            EXPECT_TRUE(g_frames[1].at >= at + kHold && g_frames[1].at <= at + kHold + kPass);
        }
    }

    // A second caption replaces the first while it is up.
    {
        Reset();
        const u64 at = g_now + 330;
        RunAfterFirstPass(2000, {{at, Speak}, {at + 200, SpeakAgain}});
        EXPECT_TRUE(g_frames.size() == 3);
        if (g_frames.size() == 3)
        {
            EXPECT_TRUE(g_frames[0].caption != 0 && g_frames[1].caption != 0);
            EXPECT_TRUE(g_frames[1].caption != g_frames[0].caption);
            EXPECT_TRUE(g_frames[1].at <= at + 200 + kPass);
            EXPECT_TRUE(g_frames[2].caption == 0 && g_frames[2].at <= at + 200 + kHold + kPass);
        }
    }

    // The input thread's own compose painted it: the ticker only erases it,
    // also when a pass is held up past the whole life of the caption.
    for (const bool stalled : {false, true})
    {
        Reset();
        static bool s_stalled;
        s_stalled = stalled;
        const u64 at = g_now + 330;
        RunAfterFirstPass(3000, {{at, []
                                  {
                                      Speak();
                                      duetos::drivers::video::DesktopCompose(0, nullptr);
                                      g_stall = s_stalled ? 800 : 0;
                                  }}});
        EXPECT_TRUE(g_frames.size() == 2);
        if (g_frames.size() == 2)
        {
            EXPECT_TRUE(g_frames[0].at == at && g_frames[0].caption != 0);
            EXPECT_TRUE(g_frames[1].caption == 0 && g_frames[1].at >= at + kHold);
            EXPECT_TRUE(g_frames[1].at <= at + (stalled ? 800 : kHold) + kPass);
        }
    }

    // A toast that the poster's own compose painted is erased once its 3 s are
    // over, also when a pass is held up for longer than its whole life.
    for (const bool stalled : {false, true})
    {
        Reset();
        static bool s_stalled;
        s_stalled = stalled;
        constexpr u64 kLife = duetos::drivers::video::kNotifyDefaultTtlTicks * duetos::arch::kTickFrequencyHz;
        const u64 at = g_now + 330;
        RunAfterFirstPass(3000, {{at, []
                                  {
                                      duetos::drivers::video::NotifyShow("saved");
                                      duetos::drivers::video::DesktopCompose(0, nullptr);
                                      g_stall = s_stalled ? 800 : 0;
                                  }}});
        EXPECT_TRUE(g_frames.size() >= 2);
        if (g_frames.size() >= 2)
        {
            const Frame& last = g_frames.back();
            EXPECT_TRUE(g_frames[0].at == at && g_frames[0].toast);
            EXPECT_TRUE(g_frames[g_frames.size() - 2].toast);
            EXPECT_TRUE(!last.toast && last.at >= at + kLife);
            EXPECT_TRUE(last.at <= at + (stalled ? 800 : kLife) + kPass);
        }
    }

    // A toast taken back without a compose (the scrub when the desktop goes to
    // another user) goes with the next pass, also when no pass saw it live.
    {
        Reset();
        const u64 at = g_now + 330;
        RunAfterFirstPass(2000, {{at,
                                  []
                                  {
                                      duetos::drivers::video::NotifyShow("saved");
                                      duetos::drivers::video::DesktopCompose(0, nullptr);
                                  }},
                                 {at + 20, [] { duetos::drivers::video::NotifyScrubAll(); }}});
        EXPECT_TRUE(g_frames.size() == 2);
        if (g_frames.size() == 2)
            EXPECT_TRUE(g_frames[0].toast && !g_frames[1].toast && g_frames[1].at <= at + 20 + kPass);
    }

    // Switching the narrator off takes the strip away.
    {
        Reset();
        const u64 at = g_now + 330;
        RunAfterFirstPass(2000, {{at, Speak}, {at + 200, [] { duetos::i18n::UiSetNarratorOutputEnabled(false); }}});
        EXPECT_TRUE(g_frames.size() == 2);
        if (g_frames.size() == 2)
            EXPECT_TRUE(g_frames[1].caption == 0 && g_frames[1].at <= at + 200 + kPass);
    }

    // A screen too narrow for the strip does not compose every pass for it.
    {
        Reset();
        g_fb_w = 100;
        RunAfterFirstPass(2000, {{g_now + 330, Speak}});
        EXPECT_TRUE(g_frames.size() == 2);
        g_fb_w = 1024;
    }

    // A resolution change leaves a surface without a frame: the pass that made
    // it paints it, once.
    {
        Reset();
        const u64 at = g_now + 330;
        RunAfterFirstPass(1050, {{at, [] { g_display_mode_changes = true; }}});
        EXPECT_TRUE(g_frames.size() == 1 && g_frames[0].at <= at + kPass);
    }

    // An SVGA II adapter that DPMS switched on again may have lost the desktop:
    // an idle one is composed once, by the next pass.
    {
        Reset();
        const u64 at = g_now + 330;
        RunAfterFirstPass(2000, {{at, [] { g_svga2_repaint = true; }}});
        EXPECT_TRUE(g_frames.size() == 1 && g_frames[0].at <= at + kPass);
    }

    // The open network panel shows link and lease state.
    {
        Reset();
        g_net_panel_open = true;
        RunAfterFirstPass(1050, {});
        EXPECT_TRUE(g_frames.size() == 9);
        g_net_panel_open = false;
    }

    return duetos_host_test::finish_main("test_ui_ticker_loop");
}
