/*
 * DuetOS - the screen half of the image guard's prompt.
 *
 * See guard_prompt_screen.h for the rules. The panel is painted as a composed
 * frame, so repainting an unchanged prompt sends nothing to the display and
 * an adapter that shows only presented rectangles gets the panel.
 */

#include "security/guard_prompt_screen.h"

#include "arch/x86_64/timer.h"
#include "drivers/gpu/dpms.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "log/klog.h"
#include "security/login.h"
#include "sync/spinlock.h"
#include "time/tick.h"

namespace duetos::security
{

namespace
{

constinit sync::SpinLock g_lock{};
// Guarded by g_lock.
constinit GuardPromptView g_view{};
constinit bool g_open = false;
// Counts every change of the prompt; written under g_lock, read without it.
constinit u64 g_version = 0;
// The version on the screen. Written with the compositor lock held.
constinit u64 g_painted_version = 0;

// How long Close tries for the compositor lock before it leaves the repaint
// to the next compose.
constexpr u64 kCloseTicks = 2 * ::duetos::time::kTickHz;

void PaintPanel(const GuardPromptView& v)
{
    namespace fb = duetos::drivers::video;
    constexpr u32 kBorderRgb = 0xCC2222;
    constexpr u32 kBodyRgb = 0x101418;
    constexpr u32 kTextRgb = 0xEEEEEE;
    constexpr u32 kHeaderRgb = 0xFFCC00;

    const auto info = fb::FramebufferGet();
    const u32 mw = 600, mh = 240;
    const u32 mx = (info.width > mw) ? (info.width - mw) / 2 : 0;
    const u32 my = (info.height > mh) ? (info.height - mh) / 2 : 0;

    fb::FramebufferFillRect(mx, my, mw, mh, kBodyRgb);
    fb::FramebufferDrawRect(mx, my, mw, mh, kBorderRgb, 3);

    fb::FramebufferDrawString(mx + 16, my + 12, "!! SECURITY GUARD PROMPT !!", kHeaderRgb, kBodyRgb);
    fb::FramebufferDrawString(mx + 16, my + 40, "image  :", kTextRgb, kBodyRgb);
    fb::FramebufferDrawString(mx + 96, my + 40, v.image, kTextRgb, kBodyRgb);
    fb::FramebufferDrawString(mx + 16, my + 56, "kind   :", kTextRgb, kBodyRgb);
    fb::FramebufferDrawString(mx + 96, my + 56, v.kind, kTextRgb, kBodyRgb);
    fb::FramebufferDrawString(mx + 16, my + 72, "verdict:", kTextRgb, kBodyRgb);
    fb::FramebufferDrawString(mx + 96, my + 72, v.verdict, kBorderRgb, kBodyRgb);

    u32 line_y = my + 100;
    fb::FramebufferDrawString(mx + 16, line_y, "findings:", kTextRgb, kBodyRgb);
    for (u32 i = 0; i < v.finding_count && i < GuardPromptView::kMaxFindings; ++i)
    {
        line_y += 16;
        fb::FramebufferDrawString(mx + 32, line_y, v.findings[i], kTextRgb, kBodyRgb);
    }

    fb::FramebufferDrawString(mx + 16, my + mh - 40, "Wait 1s: once [y Ent] always [a Ent] deny [n]", kHeaderRgb,
                              kBodyRgb);
    if (v.decision != nullptr)
    {
        fb::FramebufferDrawString(mx + 16, my + mh - 20, v.decision, v.decision_rgb, kBodyRgb);
    }
}

} // namespace

void GuardPromptSetImage(GuardPromptView& view, const char* name)
{
    if (name == nullptr)
    {
        name = "<unnamed>";
    }
    u64 len = 0;
    while (name[len] != '\0')
    {
        ++len;
    }
    constexpr u32 kGap = 3; // "..."
    constexpr u32 kHead = 20;
    constexpr u32 kTail = GuardPromptView::kImageCells - kHead - kGap;
    const bool cut = len > GuardPromptView::kImageCells;
    const u32 shown = cut ? GuardPromptView::kImageCells : static_cast<u32>(len);
    for (u32 i = 0; i < shown; ++i)
    {
        char c = 0;
        if (!cut || i < kHead)
        {
            c = name[i];
        }
        else if (i < kHead + kGap)
        {
            c = '.';
        }
        else
        {
            c = name[len - kTail + (i - kHead - kGap)];
        }
        const u8 byte = static_cast<u8>(c);
        view.image[i] = (byte < 0x20 || byte == 0x7F) ? '?' : c;
    }
    view.image[shown] = '\0';
}

void GuardPromptScreenOpen(const GuardPromptView& view)
{
    sync::SpinLockGuard guard(g_lock);
    g_view = view;
    g_open = true;
    __atomic_store_n(&g_version, g_version + 1, __ATOMIC_RELEASE);
}

void GuardPromptScreenDecide(const char* what, u32 rgb)
{
    sync::SpinLockGuard guard(g_lock);
    g_view.decision = what;
    g_view.decision_rgb = rgb;
    __atomic_store_n(&g_version, g_version + 1, __ATOMIC_RELEASE);
}

bool GuardPromptScreenShown()
{
    return duetos::drivers::gpu::DpmsGet() == duetos::drivers::gpu::DpmsState::On &&
           duetos::drivers::video::FramebufferHoldPainted() &&
           __atomic_load_n(&g_painted_version, __ATOMIC_ACQUIRE) == __atomic_load_n(&g_version, __ATOMIC_ACQUIRE);
}

u64 GuardPromptScreenEpoch()
{
    // Both only grow, so the sum stands still only if both do. The second one
    // also counts mode changes and lost holds.
    return duetos::drivers::gpu::DpmsTransitionCount() + duetos::drivers::video::FramebufferPixelsLostCount();
}

bool GuardPromptOwnsScreen()
{
    sync::SpinLockGuard guard(g_lock);
    return g_open && duetos::drivers::video::FramebufferScreenHeld();
}

bool GuardPromptComposeGate()
{
    namespace video = duetos::drivers::video;
    const bool gate_up = duetos::core::LoginIsActive();
    GuardPromptView view{};
    u64 version = 0;
    bool open = false;
    {
        sync::SpinLockGuard guard(g_lock);
        open = g_open && !gate_up;
        if (open)
        {
            view = g_view;
            version = g_version;
            // Under g_lock, so Close sees either no hold or this one.
            if (!video::FramebufferScreenHeld())
            {
                video::FramebufferHoldScreen(true);
            }
        }
    }
    if (!open)
    {
        if (video::FramebufferScreenHeld())
        {
            video::FramebufferHoldScreen(false);
            video::FramebufferDropSnapshot(); // the next frame repaints every pixel
        }
        return false;
    }
    if (video::FramebufferHoldPainted() && __atomic_load_n(&g_painted_version, __ATOMIC_ACQUIRE) == version)
    {
        return true;
    }
    if (!video::FramebufferAvailable())
    {
        return true; // not painted: GuardPromptScreenShown stays false
    }
    video::FramebufferHoldPaintBegin();
    video::FramebufferBeginCompose();
    PaintPanel(view);
    video::FramebufferEndCompose();
    video::FramebufferPresent();
    __atomic_store_n(&g_painted_version, version, __ATOMIC_RELEASE);
    video::FramebufferHoldPaintEnd();
    return true;
}

bool GuardPromptScreenPump()
{
    namespace video = duetos::drivers::video;
    if (GuardPromptScreenShown())
    {
        return true;
    }
    const bool mine = video::CompositorHeldByCurrentTask();
    if (mine ? video::FramebufferComposeActive() : !video::CompositorTryLock())
    {
        return false; // another task has the screen, or this one is inside a frame
    }
    (void)GuardPromptComposeGate();
    if (!mine)
    {
        video::CompositorUnlock();
    }
    return GuardPromptScreenShown();
}

void GuardPromptScreenClose()
{
    namespace video = duetos::drivers::video;
    {
        sync::SpinLockGuard guard(g_lock);
        g_open = false;
        __atomic_store_n(&g_version, g_version + 1, __ATOMIC_RELEASE);
        if (!video::FramebufferScreenHeld())
        {
            return; // it never got on the screen
        }
    }
    const u64 start = arch::TimerTicks();
    while (video::FramebufferScreenHeld())
    {
        const bool mine = video::CompositorHeldByCurrentTask();
        if (mine || video::CompositorTryLock())
        {
            video::DesktopCompose(video::ThemeCurrent().desktop_bg, nullptr);
            if (!mine)
            {
                video::CompositorUnlock();
            }
            return;
        }
        if (arch::TimerTicks() - start >= kCloseTicks)
        {
            KLOG_WARN("security/guard", "compositor busy: the closed prompt goes with the next desktop frame");
            return;
        }
        asm volatile("pause" ::: "memory");
    }
}

} // namespace duetos::security
