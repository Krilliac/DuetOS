/*
 * DuetOS boot splash — implementation.
 *
 * State machine: kUninitialised → kActive → kDismissed.
 * - SplashInit:          wallpaper, mark, empty bar.
 * - SplashAdvancePhase:  wallpaper, mark, bar one step further, caption.
 * - SplashTick:          forwards to WallpaperTick for ambient motion.
 * - SplashDismiss:       wallpaper only, so the login screen paints over a
 *                        clean backdrop.
 *
 * Nothing here clears with a flat rectangle: on a wallpaper that is not one
 * colour (every Aurora theme) that left a visible band, which the dismiss
 * then left behind for the login screen.
 *
 * None of these are thread-safe on their own — callers hold the compositor
 * lock, matching the contract in splash.h.
 *
 * Self-test (SplashSelfTest) walks the full state machine, then logs a
 * single PASS/FAIL sentinel on serial.
 */

#include "drivers/video/splash.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/chrome_text_layout.h"
#include "drivers/video/font8x8.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/ui_metrics.h"
#include "drivers/video/wallpaper.h"
#include "util/types.h"

namespace duetos::drivers::video
{

namespace
{

// ── State ────────────────────────────────────────────────────────────────────

enum class State : u8
{
    kUninitialised,
    kActive,
    kDismissed,
};

static State g_state = State::kUninitialised;

// Current phase name displayed in the ticker. Bounded by kPhaseMax including
// the NUL terminator so the caption copy never reads past the buffer end.
static constexpr u32 kPhaseMax = 64;
static char g_phase[kPhaseMax] = {};

// Set to true by SplashSelfTest on PASS; read by SplashSelfTestPassed().
static bool g_selftest_passed = false;

// Phases reported since SplashInit; drives the progress bar.
static u32 g_phases_done = 0;

// ── Painting ─────────────────────────────────────────────────────────────────

// Caption ink: the theme's text colour on its desktop, at the muted level
// on the Aurora themes (5:1 or better on their backdrops, light or dark).
// One fixed light grey was unreadable on the two light themes.
u32 CaptionInk(const Theme& theme)
{
    const u32 ink = UiInk(theme);
    return theme.aurora_wallpaper ? UiMutedInk(ink, theme.desktop_bg) : ink;
}

// The Duet mark: two interlocking rings, the left in the theme's accent and
// the right in its peer accent, each with the inner curve of the asset
// (userland/assets/wallpapers/duet-mark.svg). Arcs only, so it needs
// neither the SVG set nor a font.
void DrawMark(const SplashLayout& l, const Theme& theme)
{
    const u32 left_rgb = theme.taskbar_accent & 0x00FFFFFFU;
    const u32 right_rgb = ((theme.accent_peer != 0) ? theme.accent_peer : theme.taskbar_accent) & 0x00FFFFFFU;
    const i32 cy = static_cast<i32>(l.mark_cy);
    const i32 left_cx = static_cast<i32>(l.mark_cx) - static_cast<i32>(l.ring_offset);
    const i32 right_cx = static_cast<i32>(l.mark_cx) + static_cast<i32>(l.ring_offset);
    const i32 r = static_cast<i32>(l.ring_radius);
    FramebufferStrokeArc(left_cx, cy, r, 0, 360, l.ring_stroke, left_rgb);
    FramebufferStrokeArc(right_cx, cy, r, 0, 360, l.ring_stroke, right_rgb);
    // Inner curves: from the top of each ring to its bottom, bowed towards
    // the other ring by 15/36 of the radius. That is a quarter turn of a
    // circle 1.41 radii wide whose centre lies one radius outside.
    const i32 inner_r = (r * 141) / 100;
    const u32 inner_stroke = (l.ring_stroke > 2U) ? l.ring_stroke - 1U : l.ring_stroke;
    FramebufferStrokeArc(left_cx - r, cy, inner_r, -45, 90, inner_stroke, left_rgb);
    FramebufferStrokeArc(right_cx + r, cy, inner_r, 135, 90, inner_stroke, right_rgb);
}

void DrawProgressBar(const SplashLayout& l, const Theme& theme)
{
    const u32 radius = l.bar_h / 2U;
    // Track: a faint wash of the ink over the wallpaper.
    FramebufferBlendRoundRect(l.bar_x, l.bar_y, l.bar_w, l.bar_h, radius, (40U << 24) | UiInk(theme));
    u32 fill_w = (l.bar_w * SplashProgressPermille(g_phases_done)) / 1000U;
    if (fill_w == 0)
    {
        return;
    }
    if (fill_w < l.bar_h)
    {
        fill_w = l.bar_h; // a full round cap, not a sliver
    }
    FramebufferFillRoundRect(l.bar_x, l.bar_y, fill_w, l.bar_h, radius, UiAccentFill(theme));
}

// Caption: the phase name with its first letter in upper case, centred in
// its band. Drawn without a background, so the wallpaper stays whole.
void DrawCaption(const SplashLayout& l, const Theme& theme, u32 fb_w)
{
    if (g_phase[0] == '\0')
    {
        return;
    }
    char caption[kPhaseMax];
    u32 n = 0;
    for (; g_phase[n] != '\0' && n < kPhaseMax - 1U; ++n)
    {
        caption[n] = g_phase[n];
    }
    caption[n] = '\0';
    if (caption[0] >= 'a' && caption[0] <= 'z')
    {
        caption[0] = static_cast<char>(caption[0] - 'a' + 'A');
    }

    const u32 ink = CaptionInk(theme);
    if (ChromeTextUsesTtf())
    {
        const u32 w = ChromeTextMeasure(ChromeTextRole::Caption, caption);
        const u32 x = (fb_w > w) ? (fb_w - w) / 2U : 0U;
        ChromeTextDraw(ChromeTextRole::Caption, x, ChromeTextCenterY(ChromeTextRole::Caption, l.caption_y, l.caption_h),
                       caption, ink, theme.desktop_bg);
        return;
    }
    // No chrome face yet (the first phases of every boot) or a bitmap
    // theme: the ROM font, glyph pixels only.
    const u32 w = Font8x8CellCount(caption) * 8U;
    const u32 x = (fb_w > w) ? (fb_w - w) / 2U : 0U;
    FramebufferDrawStringTransparent(x, l.caption_y + (l.caption_h - 8U) / 2U, caption, ink);
}

/// Paint mark, bar and caption over a wallpaper that was just painted.
void DrawSplashContent()
{
    if (!FramebufferAvailable())
    {
        return;
    }
    const auto info = FramebufferGet();
    const Theme& theme = ThemeCurrent();
    const SplashLayout l = SplashLayoutFor(info.width, info.height);
    if (l.show_mark)
    {
        DrawMark(l, theme);
        DrawProgressBar(l, theme);
    }
    DrawCaption(l, theme, info.width);
}

} // anonymous namespace

// ── Public API ───────────────────────────────────────────────────────────────

void SplashInit()
{
    if (g_state != State::kUninitialised)
    {
        return;
    }

    if (!FramebufferAvailable())
    {
        // TTY path: skip the splash entirely.
        g_state = State::kDismissed;
        return;
    }

    // Paint the initial backdrop using the active theme's desktop colour.
    WallpaperPaint(ThemeCurrent().desktop_bg);

    // Mark and an empty bar; the first AdvancePhase adds the caption.
    g_phase[0] = '\0';
    g_phases_done = 0;
    DrawSplashContent();

    g_state = State::kActive;
}

void SplashAdvancePhase(const char* name)
{
    if (g_state != State::kActive)
    {
        return;
    }

    // Copy into g_phase, always NUL-terminating within kPhaseMax.
    u32 i = 0;
    if (name != nullptr)
    {
        for (; name[i] != '\0' && i < kPhaseMax - 1U; ++i)
        {
            g_phase[i] = name[i];
        }
    }
    g_phase[i] = '\0';

    // Re-paint the wallpaper backdrop on every phase advance. Subsystem
    // init that runs between phases (console buffer paint, taskbar
    // placeholder, kernel banner write, etc.) can poke through the
    // splash backdrop because it paints directly to the framebuffer.
    // Re-running WallpaperPaint wipes those artifacts and leaves the
    // splash visually clean. Cost: ~6 wallpaper paints across boot,
    // ~10 ms total — invisible against subsystem-bringup wall time.
    if (g_phases_done < 0xFFFFFFFFU)
    {
        ++g_phases_done;
    }
    WallpaperPaint(ThemeCurrent().desktop_bg);
    DrawSplashContent();
    // Drawn outside a compose: an adapter with a present hook (virtio-gpu,
    // SVGA II, live from GpuInit on) shows nothing it is not told about.
    FramebufferPresent();
}

void SplashTick()
{
    if (g_state != State::kActive)
    {
        return;
    }

    WallpaperTick();
}

void SplashDismiss()
{
    if (g_state != State::kActive)
    {
        return; // Already dismissed or never initialised — idempotent.
    }

    // Repaint the wallpaper: mark, bar and caption go, and what is left is
    // exactly the backdrop, with no band where the caption was.
    if (FramebufferAvailable())
    {
        WallpaperPaint(ThemeCurrent().desktop_bg);
        FramebufferPresent();
    }

    g_state = State::kDismissed;
}

// ── Self-test ─────────────────────────────────────────────────────────────────

void SplashSelfTest()
{
    using duetos::arch::SerialWrite;

    g_selftest_passed = false;
    bool pass = true;
    u32 failed_step = 0;

    auto mark_fail = [&](u32 step)
    {
        if (pass)
        {
            pass = false;
            failed_step = step;
        }
    };

    // Capture existing state so we can restore it after the test.
    const State saved_state = g_state;
    char saved_phase[kPhaseMax];
    for (u32 i = 0; i < kPhaseMax; ++i)
    {
        saved_phase[i] = g_phase[i];
    }

    const u32 saved_phases_done = g_phases_done;

    // ── Step 0: the bar never goes backwards and ends full ───────────────
    for (u32 done = 0; done < kSplashPhaseCount + 3U; ++done)
    {
        if (SplashProgressPermille(done + 1U) < SplashProgressPermille(done))
        {
            SerialWrite("[splash-selftest] FAIL progress went backwards\n");
            KBP_PROBE_V(debug::ProbeId::kBootSelftestFail, 0xB6);
            mark_fail(7);
        }
    }
    if (SplashProgressPermille(0) != 0 || SplashProgressPermille(kSplashPhaseCount) != 1000U)
    {
        SerialWrite("[splash-selftest] FAIL progress does not run 0..1000\n");
        KBP_PROBE_V(debug::ProbeId::kBootSelftestFail, 0xB6);
        mark_fail(8);
    }

    // ── Step 1: SplashInit from kUninitialised ────────────────────────────
    g_state = State::kUninitialised;
    g_phase[0] = '\0';

    SplashInit();

    // After Init the state must be either kActive (FB present) or kDismissed
    // (TTY path). It must never stay kUninitialised.
    if (g_state == State::kUninitialised)
    {
        SerialWrite("[splash-selftest] FAIL init left state kUninitialised\n");
        KBP_PROBE_V(debug::ProbeId::kBootSelftestFail, 0xB6);
        mark_fail(1);
    }

    // ── Step 2: SplashAdvancePhase (FB path only) ─────────────────────────
    if (pass && g_state == State::kActive)
    {
        SplashAdvancePhase("memory");
        // Phase buffer must contain "memory".
        if (g_phase[0] != 'm')
        {
            SerialWrite("[splash-selftest] FAIL phase not stored after AdvancePhase\n");
            KBP_PROBE_V(debug::ProbeId::kBootSelftestFail, 0xB6);
            mark_fail(2);
        }
    }

    // ── Step 3: second AdvancePhase ───────────────────────────────────────
    if (pass && g_state == State::kActive)
    {
        SplashAdvancePhase("scheduler");
        if (g_phase[0] != 's')
        {
            SerialWrite("[splash-selftest] FAIL second phase not stored\n");
            KBP_PROBE_V(debug::ProbeId::kBootSelftestFail, 0xB6);
            mark_fail(3);
        }
    }

    // ── Step 4: Dismiss must move state to kDismissed ─────────────────────
    if (pass && g_state == State::kActive)
    {
        SplashDismiss();
        if (g_state != State::kDismissed)
        {
            SerialWrite("[splash-selftest] FAIL dismiss did not set kDismissed\n");
            KBP_PROBE_V(debug::ProbeId::kBootSelftestFail, 0xB6);
            mark_fail(4);
        }
    }

    // ── Step 5: Double-dismiss must be a no-op (already kDismissed) ───────
    if (pass)
    {
        const State pre = g_state;
        SplashDismiss();
        if (g_state != pre)
        {
            SerialWrite("[splash-selftest] FAIL double-dismiss changed state\n");
            KBP_PROBE_V(debug::ProbeId::kBootSelftestFail, 0xB6);
            mark_fail(5);
        }
    }

    // ── Step 6: Init-again from kDismissed must be a no-op ───────────────
    if (pass)
    {
        SplashInit(); // kDismissed — must stay kDismissed.
        if (g_state != State::kDismissed)
        {
            SerialWrite("[splash-selftest] FAIL reinit from dismissed changed state\n");
            KBP_PROBE_V(debug::ProbeId::kBootSelftestFail, 0xB6);
            mark_fail(6);
        }
    }

    // ── Restore state for the real boot ──────────────────────────────────
    g_state = saved_state;
    for (u32 i = 0; i < kPhaseMax; ++i)
    {
        g_phase[i] = saved_phase[i];
    }
    g_phases_done = saved_phases_done;

    // The cycle above ended on a bare wallpaper. A splash that was showing
    // before the test goes back up.
    if (g_state == State::kActive && FramebufferAvailable())
    {
        WallpaperPaint(ThemeCurrent().desktop_bg);
        DrawSplashContent();
        FramebufferPresent(); // the cycle's last present was the bare wallpaper
    }

    // ── Report ────────────────────────────────────────────────────────────
    if (pass)
    {
        SerialWrite("[splash-selftest] PASS\n");
        g_selftest_passed = true;
    }
    else
    {
        char msg[64] = "[splash-selftest] FAIL at step ";
        u32 o = 31;
        msg[o++] = static_cast<char>('0' + (failed_step % 10));
        msg[o++] = '\n';
        msg[o] = '\0';
        SerialWrite(msg);
    }
}

bool SplashSelfTestPassed()
{
    return g_selftest_passed;
}

} // namespace duetos::drivers::video
