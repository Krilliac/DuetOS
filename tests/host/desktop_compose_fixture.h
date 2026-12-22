#pragma once
// The shipped DesktopCompose (lifted from widget.cpp) and the shipped image
// guard prompt over the shipped framebuffer.cpp. What DesktopCompose calls to
// paint chrome is a stub; the windows are one rectangle. The keyboard, the
// session and the clock are fakes, the compositor lock is a std::mutex.
#include "framebuffer_surface_fixture.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/timer.h"
#include "drivers/gpu/dpms.h"
#include "drivers/input/hid_console.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "security/auth.h"
#include "security/guard.h"
#include "security/guard_boot_policy.h"
#include "security/guard_prompt_screen.h"
#include "security/login.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#include "util/saturating.h"

#include <atomic>
#include <mutex>
#include <thread>

namespace fbtest
{
inline std::atomic<u64> g_ticks{0};
inline std::atomic<bool> g_clock_held{false}; // the prompt waits: its time does not pass
using TickFn = void (*)(u64);
inline std::atomic<TickFn> g_on_tick{nullptr};
inline std::atomic<bool> g_login_active{false};
inline std::atomic<u64> g_answer_from{~0ULL}; // 'y' from this tick on, Enter two ticks later
inline std::atomic<u32> g_answer_sent{0};
inline std::mutex g_compositor;
inline std::atomic<std::thread::id> g_compositor_owner{};
inline u32 g_login_paints = 0;
inline bool g_broker_prompt = false; // the elevation prompt's panel is up
inline std::atomic<duetos::drivers::gpu::DpmsState> g_dpms{duetos::drivers::gpu::DpmsState::On};
inline std::atomic<u64> g_dpms_transitions{0};
inline void SetDpms(duetos::drivers::gpu::DpmsState s)
{
    g_dpms_transitions += g_dpms.exchange(s) != s;
}
// Runs at the top of the prompt's loop: what other CPUs did while its task did
// not look (g_on_tick runs inside the loop, between its check and the keys).
inline std::atomic<TickFn> g_on_pass{nullptr};
inline std::atomic<bool> g_dark_with_enter{false};
} // namespace fbtest

namespace duetos::arch
{
i32 SerialReadByteNonblocking()
{
    return -1;
}
void SerialRxCaptureBegin() {}
void SerialRxCaptureEnd() {}
u64 TimerTicks()
{
    if (fbtest::g_clock_held)
    {
        std::this_thread::yield();
        return fbtest::g_ticks;
    }
    const u64 t = fbtest::g_ticks.fetch_add(1);
    if (const fbtest::TickFn fn = fbtest::g_on_tick; fn != nullptr)
        fn(t);
    return t;
}
} // namespace duetos::arch

namespace duetos::core
{
void InputActivityStamp() {}
} // namespace duetos::core
namespace duetos::sched
{
struct WaitQueue
{
    int unused = 0;
};
void WaitQueueWakeOne(WaitQueue*) {}
} // namespace duetos::sched

// The shipped queue between every pointer device and the mouse reader.
namespace duetos::drivers::input
{
namespace
{
#include "dcf_mouse_ring.inc"
constinit duetos::sched::WaitQueue g_readers{};
u64 g_packets_decoded = 0;
u64 g_bytes_dropped = 0;
#include "dcf_mouse_capture.inc"
#include "dcf_mouse_push.inc"
void WarnRingFullOnce() {}
} // namespace
#include "dcf_mouse_inject.inc"
#include "dcf_mouse_capture_begin.inc"
#include "dcf_mouse_capture_end.inc"
#include "dcf_mouse_try_read.inc"
} // namespace duetos::drivers::input

namespace duetos::drivers::input
{
char Ps2KeyboardTryReadChar()
{
    const u64 now = fbtest::g_ticks;
    const u64 from = fbtest::g_answer_from;
    if (fbtest::g_answer_sent == 0 && now >= from)
    {
        fbtest::g_answer_sent = 1;
        return 'y';
    }
    if (fbtest::g_answer_sent == 1 && now >= from + 2)
    {
        fbtest::g_answer_sent = 2;
        if (fbtest::g_dark_with_enter)
            fbtest::SetDpms(duetos::drivers::gpu::DpmsState::Off);
        return '\r';
    }
    return 0;
}
bool Ps2KeyboardRawPending()
{
    return false;
}
void Ps2KeyboardCaptureBegin() {}
void Ps2KeyboardCaptureEnd() {}
void HidConsoleCaptureBegin() {}
void HidConsoleCaptureEnd() {}
char HidConsoleTryReadChar()
{
    return 0;
}
bool HidConsolePending()
{
    return false;
}
} // namespace duetos::drivers::input

namespace duetos::core
{
struct Process;
Process* CurrentProcess()
{
    return nullptr; // a kernel task gates the image
}
AuthSessionSnapshot AuthCurrentSession()
{
    return AuthSessionSnapshot{true, AuthRole::Admin, AuthChannel::Local, 7};
}
bool LoginIsActive()
{
    // Not from the compose gate, which asks with the compositor lock held.
    if (const fbtest::TickFn fn = fbtest::g_on_pass;
        fn != nullptr && fbtest::g_compositor_owner.load() != std::this_thread::get_id())
        fn(fbtest::g_ticks);
    return fbtest::g_login_active;
}
LoginMode LoginCurrentMode()
{
    return LoginMode::Gui;
}
void GuiPaintFrame()
{
    using namespace duetos::drivers::video;
    ++fbtest::g_login_paints;
    FramebufferBeginCompose();
    FramebufferClear(0x00112233);
    FramebufferEndCompose();
    FramebufferPresent();
}
#include "dcf_gui_repaint.inc"
void LoginRepaint()
{
    GuiRepaint();
}
} // namespace duetos::core

namespace duetos::security
{
bool SecureAttentionScreenActive()
{
    return false;
}
void SecureAttentionRepaint() {}
bool BrokerPromptActive()
{
    return fbtest::g_broker_prompt;
}
void BrokerPromptRepaint()
{
    using namespace duetos::drivers::video;
    FramebufferBeginCompose();
    FramebufferFillRect(322, 311, 380, 146, 0x00181820);
    FramebufferEndCompose();
    FramebufferPresent();
}
} // namespace duetos::security
namespace duetos::drivers::gpu
{
DpmsState DpmsGet()
{
    return fbtest::g_dpms;
}
u64 DpmsTransitionCount()
{
    return fbtest::g_dpms_transitions;
}
// What the ui ticker asks before each frame: VMware SVGA II after DPMS.
namespace
{
struct GpuDomainScope
{
    bool Held() const { return true; }
};
struct SvgaStub
{
    bool enabled = true, unsettled = false, probe_queued = false, repaint = false, owe_full = false;
    u32 width = 0, height = 0, pitch = 0, fb_offset = 0;
} g_svga;
constexpr u32 kRegEnable = 1;
void BlackenVgaPalette() {}
bool TakeLostPresent()
{
    return false;
}
void WriteReg(u32, u32) {}
u32 ReadReg(u32)
{
    return 0;
}
bool ProgramMode(u32, u32)
{
    g_svga.enabled = true;
    return true;
}
bool Svga2Ready()
{
    return true;
}
void SettleAfterModeSet() {}
bool QueueUpdate(u32, u32, u32, u32)
{
    return true;
}
} // namespace
#include "dcf_svga2_poll.inc"
#include "dcf_svga2_set_enabled.inc"
} // namespace duetos::drivers::gpu
namespace duetos::sched
{
struct ScopedPromptWait // the budget: test_guard_prompt_gp.cpp
{
    ScopedPromptWait() {}
    ~ScopedPromptWait() {}
};
u64 SchedNowTicks()
{
    return 0;
}
} // namespace duetos::sched
namespace duetos::i18n
{
void UiNoteActiveWindow(u32) {}
bool UiRenderCachedImeOverlay(u32, u32)
{
    return false;
}
bool UiRenderNarrationCaption(u32, u32, u32)
{
    return false;
}
} // namespace duetos::i18n

namespace duetos::drivers::video
{
void CompositorLock()
{
    fbtest::g_compositor.lock();
    fbtest::g_compositor_owner = std::this_thread::get_id();
}
bool CompositorTryLock()
{
    if (!fbtest::g_compositor.try_lock())
        return false;
    fbtest::g_compositor_owner = std::this_thread::get_id();
    return true;
}
bool CompositorHeldByCurrentTask()
{
    return fbtest::g_compositor_owner.load() == std::this_thread::get_id();
}
void CompositorUnlock()
{
    fbtest::g_compositor_owner = std::thread::id{};
    fbtest::g_compositor.unlock();
}
// Stand-ins for the chrome, found before the real names.
namespace
{
#define DCF_NOP(name)                                                                                                  \
    template <class... A> void name(A&&...) {}
DCF_NOP(WallpaperPaint)
DCF_NOP(DesktopIconsPaint)
DCF_NOP(DesktopGadgetsPaint)
DCF_NOP(QuakeShellAdvance)
DCF_NOP(TopStripSetActiveWorkspace)
DCF_NOP(TopStripSetTilingMode)
DCF_NOP(TopStripSetActiveWindow)
DCF_NOP(PaintButton)
DCF_NOP(ChromeTextDraw)
DCF_NOP(SnapPreviewCompose)
DCF_NOP(SnapGridRenderPopover)
DCF_NOP(TopStripRedraw)
DCF_NOP(TopStripMenuRedraw)
DCF_NOP(AeroStartMenuRedraw)
DCF_NOP(MenuRedraw)
DCF_NOP(CalendarRedraw)
DCF_NOP(NetPanelRedraw)
DCF_NOP(VolumeFlyoutRedraw)
DCF_NOP(TrayFlyoutRedraw)
DCF_NOP(QuakeShellRedraw)
DCF_NOP(NotifyRedraw)
DCF_NOP(MagnifierRedraw)
DCF_NOP(OskPaint)
DCF_NOP(DndCompose)
DCF_NOP(WidgetTooltipRender)
DCF_NOP(DialogComposeScrim)
DCF_NOP(DialogComposeBox)
DCF_NOP(ConsoleSetTextMode)
DCF_NOP(CaretComposePaint)
DCF_NOP(CaretComposeCheckCovered)
DCF_NOP(CursorOverlayInCompose)
DCF_NOP(CadenceKickLocked)
#undef DCF_NOP

enum class DisplayMode : u8
{
    Desktop,
    Tty
};
constinit DisplayMode g_display_mode = DisplayMode::Desktop;
enum class TaskbarDock
{
    Top,
    Bottom
};
TaskbarDock TaskbarGetDock()
{
    return TaskbarDock::Bottom;
}
u32 TaskbarHeight()
{
    return 0;
}
struct OskRect
{
    u32 x, y, w, h;
    bool IsEmpty() const { return true; }
};
OskRect OskPanelRect()
{
    return {};
}
bool AeroStartMenuIsOpen()
{
    return false;
}
bool DialogIsActive()
{
    return false;
}
enum class ChromeTextRole
{
    Title
};
enum class ChromeTextWeight
{
    Bold
};
enum class ShellAbiKind : u8
{
    Duet
};
struct Bsp
{
    u32 ActiveWorkspace() const { return 0; }
    bool IsAutoBspEnabled() const { return false; }
} g_bsp_mgr;
struct Win
{
    const char* title;
} g_windows[1];
struct Wdg
{
    u32 owner;
} g_widgets[1];
constexpr u32 kWindowInvalid = 0xFFFFFFFFu;
u32 g_active_window = kWindowInvalid;
u32 g_widget_count = 0;
u32 g_compose_desktop_rgb = 0;
bool g_cadence_desktop_hidden = false;
bool WindowValid(u32)
{
    return false;
}
u32 WindowPublicHandle(u32)
{
    return 0;
}
u8 ClassifyWindowAbiLocked(u32)
{
    return 0;
}
struct Popover
{
    bool open;
    u32 btn_x, btn_y, btn_w, btn_h, hover_cell;
} g_snap_popover{};
struct AeroGlassTokens
{
    bool light_surface;
};
u32 ThemeCurrentId()
{
    return 0;
}
AeroGlassTokens AeroGlassTokensForTheme(u32)
{
    return {};
}
struct ThemeStub
{
    bool aurora_wallpaper;
    u32 desktop_bg;
};
ThemeStub ThemeCurrent()
{
    return {false, 0x00203040};
}
u32 LightenRgb(u32 c, u32)
{
    return c + 0x101010;
}
u32 DarkenRgb(u32 c, u32)
{
    return c;
}

// The text console, where ConsoleSetOrigin put it.
void ConsoleRedraw()
{
    if (g_display_mode == DisplayMode::Tty)
        FramebufferDrawString(16, 16, "duetos> _", 0x00FFFFFF, 0);
}
void (*g_mid_compose)() = nullptr;
void (*g_top_window)() = nullptr; // painted over everything else
void WindowDrawAllOrdered()
{
    if (g_mid_compose != nullptr)
        g_mid_compose();
    FramebufferFillRect(240, 160, 500, 400, 0x00F0F0F0);
    if (g_top_window != nullptr)
        g_top_window();
}
void TaskbarRedraw()
{
    FramebufferFillRect(960, 748, 50, 10, 0);
}
} // namespace

#include "dcf_desktop_compose.inc"
#include "dcf_set_display_mode.inc"
#include "dcf_desktop_owns_screen.inc"
} // namespace duetos::drivers::video

namespace duetos::security
{
namespace
{
constinit bool g_prompt_active = false;
constinit u32 g_prompt_hold_offs = 0;
constinit u64 g_program_prompts_quiet_until = 0;
constexpr u64 kProgramPromptQuietTicks = 3000;
constexpr u64 kPromptTimeoutSecs = 10;
enum class PromptChoice : u8
{
    Deny,
    AllowOnce,
    AllowAlways,
};
constexpr u64 kPromptIdleTicks = 100;
constexpr u64 kPromptDecisionTicks = 40;
void WriteImageName(const ImageDescriptor&) {}
bool PromptMayEnableInterrupts()
{
    return true;
}
#include "dcf_kind_name.inc"
#include "dcf_verdict_name.inc"
#include "dcf_finding_name.inc"
#include "dcf_flush_prompt_input.inc"
#include "dcf_show_prompt_decision.inc"
#include "dcf_prompt_user.inc"
} // namespace
#include "dcf_prompt_active.inc"
#include "dcf_hold_off_end.inc"
#include "dcf_hold_off_raise.inc"
#include "dcf_hold_off_begin.inc"

// One prompt for `name`; `ticks` = 0 is the shipped 10 s window.
inline PromptChoice RunPrompt(const char* name, u64 ticks)
{
    const ImageDescriptor desc{ImageKind::WindowsPE, name, nullptr, 0};
    Report report{};
    report.verdict = Verdict::Warn;
    report.finding_count = 1;
    report.findings[0] = Finding{kFindingPeNoImports, "test"};
    return PromptUser(desc, report, ticks);
}
} // namespace duetos::security
