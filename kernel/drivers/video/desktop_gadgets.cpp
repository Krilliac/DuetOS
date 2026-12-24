#include "drivers/video/desktop_gadgets.h"

#include "arch/x86_64/rtc.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/shadow.h"
#include "drivers/video/shell_stats_text.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"
#include "drivers/video/top_strip.h"
#include "drivers/video/wallpaper_aurora.h"
#include "sched/sched.h"
#include "sched/sched_sample_ring.h"

namespace duetos::drivers::video
{

namespace
{

// Gadget column metrics. docs/aurora-theme/README.md §1 puts the column
// at right:44 top:44 with width 300 on the 1920 canvas;
// IMPLEMENTATION.md §7 scales the column to 220 at 1024. The panel
// height is not in the table — 88 is what the reference's clock panel
// measures once the type stops scaling at 11 px.
constexpr u32 kColW = 220;
constexpr u32 kEdgeInset = 24;
constexpr u32 kClockH = 88;
constexpr u32 kPanelGap = 12;
constexpr u32 kPadX = 16;
constexpr u32 kDialR = 18;
constexpr u32 kCardPadY = 12; // above the first and below the last line
constexpr u32 kSparkW = 46;
constexpr u32 kSparkH = 14;
constexpr u32 kSystemRows = 3;
constexpr u32 kValueX = 64; // value column, right of the widest label ("Processor")

// Sine of 6*k degrees in Q10, k = 0..15 (0..90 degrees). A minute hand
// needs 60 distinct directions, so a 12-entry hour table won't do; the
// quadrant table plus reflection covers all 60 in 16 constants.
constexpr i32 kSinQ10[16] = {0, 107, 213, 316, 417, 512, 602, 685, 761, 828, 887, 935, 974, 1002, 1018, 1024};

// sin(6*k degrees), k = 0..59, Q10.
i32 Sin60(u32 k)
{
    k %= 60U;
    if (k <= 15U)
        return kSinQ10[k];
    if (k <= 30U)
        return kSinQ10[30U - k];
    if (k <= 45U)
        return -kSinQ10[k - 30U];
    return -kSinQ10[60U - k];
}

i32 Cos60(u32 k)
{
    return Sin60(k + 15U);
}

// Draw a clock hand from the dial centre to `len` pixels out, pointing
// at position `pos` on a 60-step dial where 0 is straight up and the
// count runs clockwise.
void DrawHand(i32 cx, i32 cy, u32 pos, i32 len, u32 rgb)
{
    const i32 ex = cx + (len * Sin60(pos)) / 1024;
    const i32 ey = cy - (len * Cos60(pos)) / 1024;
    FramebufferDrawLine(cx, cy, ex, ey, rgb);
}

// Append `s` to `dst` at `*at`, stopping before `cap - 1`. Returns
// nothing; `*at` advances by however much actually fit.
void Append(char* dst, u32* at, u32 cap, const char* s)
{
    while (*s != '\0' && *at + 1U < cap)
    {
        dst[(*at)++] = *s++;
    }
    dst[*at] = '\0';
}

void AppendU32(char* dst, u32* at, u32 cap, u32 v)
{
    char tmp[12];
    u32 n = 0;
    do
    {
        tmp[n++] = static_cast<char>('0' + (v % 10U));
        v /= 10U;
    } while (v != 0 && n < sizeof(tmp));
    while (n > 0 && *at + 1U < cap)
    {
        dst[(*at)++] = tmp[--n];
    }
    dst[*at] = '\0';
}

void AppendMb(char* dst, u32* at, u32 cap, u32 mb)
{
    AppendU32(dst, at, cap, mb);
    Append(dst, at, cap, " MB");
}

// Distance between two lines of Caption text.
u32 CaptionStep()
{
    const u32 h = ChromeTextRoleHeight(ChromeTextRole::Caption);
    return h + h / 4U + 2U;
}

// The System card: a heading line, a small gap, the rows.
u32 SystemRowsY()
{
    return kCardPadY + CaptionStep() + 4U;
}

u32 SystemCardH()
{
    return SystemRowsY() + (kSystemRows - 1U) * CaptionStep() + ChromeTextRoleHeight(ChromeTextRole::Caption) +
           kCardPadY;
}

u32 ColumnH()
{
    return kClockH + kPanelGap + SystemCardH();
}

OverlayFrostedThemeInput BuildGadgetThemeInput(const Theme& th)
{
    return OverlayFrostedThemeInput{
        .tactility_enabled = ThemeTactilityEffective(),
        .surface_radius = th.surface_radius,
        .glass_alpha = th.glass_alpha,
        .sheen_alpha = th.sheen_alpha,
        .hover_lift_alpha = th.hover_lift_alpha,
        .shadow_intensity_active = th.shadow_intensity_active,
        .surface_bg = th.taskbar_bg,
        .surface_border = th.taskbar_border,
        .surface_fg = th.taskbar_fg,
        .accent = th.taskbar_accent,
        .accent_peer = th.accent_peer,
    };
}

void DrawGlassPanel(u32 x, u32 y, u32 w, u32 h, const Theme& theme, const OverlayFrostedPalette& pal)
{
    const u32 radius = pal.corner_radius ? pal.corner_radius : theme.surface_radius;
    const u8 shadow_op = static_cast<u8>(ThemeIntensityEffective(theme.shadow_intensity_active) / 2u);
    if (shadow_op > 0u)
    {
        RenderSoftShadowRounded(static_cast<i32>(x), static_cast<i32>(y), w, h, 10U, shadow_op, 0x00000000U, radius);
    }
    const u8 gadget_alpha = pal.is_light ? u8{206u} : u8{168u};
    const u32 gadget_argb = (static_cast<u32>(gadget_alpha) << 24) | (pal.surface_rgb & 0x00FFFFFFU);
    // The cards sit on the wallpaper itself, so its blurred copy is what a live
    // blur would come to, at the cost of a copy.
    if (AuroraWallpaperHasPreblurred())
    {
        AuroraWallpaperBlitPreblurredGlass(x, y, w, h, pal.surface_rgb & 0x00FFFFFFU, gadget_alpha, radius);
    }
    else
    {
        FramebufferApplyBackdropBlur(x, y, w, h, 5u, 2u, gadget_argb, radius);
    }
    FramebufferDrawRoundRect(x, y, w, h, radius, pal.border_rgb);
    if (w > 2U * radius)
    {
        FramebufferBlendFill(x + radius, y + 1U, w - 2U * radius, 1U, pal.sheen_argb);
    }
}

void DrawMetricRow(u32 x, u32 y, const char* label, const char* value, const OverlayFrostedPalette& pal)
{
    ChromeTextDraw(ChromeTextRole::Caption, x, y, label, pal.muted_ink_rgb, pal.surface_rgb);
    ChromeTextDraw(ChromeTextRole::Caption, x + kValueX, y, value, pal.ink_rgb, pal.surface_rgb);
}

void DrawCpuSparkline(u32 x, u32 y, u32 w, u32 h, const sched::SchedStatsSampleSnapshot& samples, u32 ink, u32 dim)
{
    if (w == 0 || h == 0)
    {
        return;
    }
    FramebufferFillRect(x, y + h - 1U, w, 1U, dim);
    const u32 count = (samples.count > w) ? w : samples.count;
    const u32 left_pad = w - count;
    for (u32 i = 0; i < count; ++i)
    {
        const auto& s = samples.samples[samples.count - count + i];
        const u32 pct = s.valid ? s.cpu_busy_pct : 0U;
        u32 bar_h = (pct * (h - 1U) + 99U) / 100U;
        if (bar_h == 0)
        {
            bar_h = 1U;
        }
        FramebufferFillRect(x + left_pad + i, y + h - bar_h, 1U, bar_h, ink);
    }
}

// Zeller's congruence — same derivation as the taskbar's date row.
// Returns 0 = Sunday.
u32 DayOfWeek(u32 year, u32 month, u32 day)
{
    if (month < 1U || month > 12U)
        month = 1U;
    if (month < 3U)
    {
        month += 12U;
        --year;
    }
    const u32 k = year % 100U;
    const u32 j = year / 100U;
    const u32 h = (day + (13U * (month + 1U)) / 5U + k + k / 4U + j / 4U + 5U * j) % 7U;
    return (h + 6U) % 7U;
}

// Top-left of the gadget column, and whether it fits at all. The column
// has to clear the taskbar's reserve at the bottom; on a framebuffer too
// narrow or short to hold it the gadget simply doesn't paint.
bool ColumnOrigin(u32* out_x, u32* out_y)
{
    const FramebufferInfo fb = FramebufferGet();
    if (fb.width < kColW + 2U * kEdgeInset)
    {
        return false;
    }
    const u32 strip_h = ShellTopStripHeight();
    const u32 top_y = (strip_h > 0U) ? (strip_h + 12U) : kEdgeInset;
    const u32 bottom_limit = (fb.height > TaskbarHeight()) ? fb.height - TaskbarHeight() : 0U;
    if (top_y + ColumnH() >= bottom_limit)
    {
        return false;
    }
    *out_x = fb.width - kEdgeInset - kColW;
    *out_y = top_y;
    return true;
}

} // namespace

void DesktopGadgetsPaint()
{
    const Theme& theme = ThemeCurrent();
    // No glass vocabulary, no gadget: on a flat palette this would be an
    // opaque slab sitting on the wallpaper, which is worse than absent.
    if (theme.surface_radius == 0 || !ThemeTactilityEffective())
    {
        return;
    }
    u32 px = 0;
    u32 py = 0;
    if (!ColumnOrigin(&px, &py))
    {
        return;
    }

    const OverlayFrostedPalette pal = ComputeOverlayFrostedPalette(BuildGadgetThemeInput(theme));
    const u32 accent = pal.accent_rgb;

    // Frosted glass clock panel matching Aurora Dark & Aurora Light material.
    DrawGlassPanel(px, py, kColW, kClockH, theme, pal);

    arch::RtcTime rtc{};
    arch::RtcRead(&rtc);

    // "HH:MM" at Title weight, the panel's dominant figure.
    char clk[6];
    clk[0] = static_cast<char>('0' + rtc.hour / 10U);
    clk[1] = static_cast<char>('0' + rtc.hour % 10U);
    clk[2] = ':';
    clk[3] = static_cast<char>('0' + rtc.minute / 10U);
    clk[4] = static_cast<char>('0' + rtc.minute % 10U);
    clk[5] = '\0';
    const u32 clk_h = ChromeTextRoleHeight(ChromeTextRole::Title);
    const u32 clk_y = py + kClockH / 2U - clk_h;
    ChromeTextDraw(ChromeTextRole::Title, px + kPadX, clk_y, clk, pal.ink_rgb, pal.surface_rgb, ChromeTextWeight::Bold);

    // "Tuesday, July 28" underneath, in contrast-safe muted ink.
    static const char* const kWeekday[7] = {"Sunday",   "Monday", "Tuesday", "Wednesday",
                                            "Thursday", "Friday", "Saturday"};
    static const char* const kMonth[12] = {"January", "February", "March",     "April",   "May",      "June",
                                           "July",    "August",   "September", "October", "November", "December"};
    char date[32];
    u32 at = 0;
    date[0] = '\0';
    Append(date, &at, sizeof(date), kWeekday[DayOfWeek(rtc.year, rtc.month, rtc.day) % 7U]);
    Append(date, &at, sizeof(date), ", ");
    Append(date, &at, sizeof(date), kMonth[((rtc.month >= 1U && rtc.month <= 12U) ? rtc.month : 1U) - 1U]);
    Append(date, &at, sizeof(date), " ");
    AppendU32(date, &at, sizeof(date), rtc.day);
    ChromeTextDraw(ChromeTextRole::Caption, px + kPadX, clk_y + clk_h + 6U, date, pal.muted_ink_rgb, pal.surface_rgb);

    // Analogue dial on the right: rim, hour hand, minute hand, and a
    // glowing accent hub.
    const i32 dcx = static_cast<i32>(px + kColW - kPadX - kDialR);
    const i32 dcy = static_cast<i32>(py + kClockH / 2U);
    FramebufferDrawCircle(dcx, dcy, kDialR, pal.muted_ink_rgb);
    for (u32 tick = 0; tick < 12U; ++tick)
    {
        const i32 tx = dcx + (static_cast<i32>(kDialR - 3U) * Sin60(tick * 5U)) / 1024;
        const i32 ty = dcy - (static_cast<i32>(kDialR - 3U) * Cos60(tick * 5U)) / 1024;
        FramebufferFillRect(static_cast<u32>(tx), static_cast<u32>(ty), 1U, 1U, pal.muted_ink_rgb);
    }
    const u32 hour_pos = ((rtc.hour % 12U) * 5U + rtc.minute / 12U) % 60U;
    DrawHand(dcx, dcy, hour_pos, static_cast<i32>(kDialR) - 9, pal.ink_rgb);
    DrawHand(dcx, dcy, rtc.minute % 60U, static_cast<i32>(kDialR) - 5, pal.ink_rgb);
    FramebufferBlendFill(static_cast<u32>(dcx) - 2U, static_cast<u32>(dcy) - 2U, 5U, 5U,
                         (110U << 24) | (accent & 0x00FFFFFFU));
    FramebufferFillRect(static_cast<u32>(dcx) - 1U, static_cast<u32>(dcy) - 1U, 2U, 2U, accent);

    sched::SchedStatsSampleSnapshot samples{};
    sched::SchedStatsSampleSnapshotRead(&samples);
    const sched::SchedStatsSample* latest = (samples.count != 0 && samples.samples[samples.count - 1U].valid)
                                                ? &samples.samples[samples.count - 1U]
                                                : nullptr;
    const u32 cpu_pct = (latest != nullptr) ? latest->cpu_busy_pct : 0U;

    const u32 system_y = py + kClockH + kPanelGap;
    DrawGlassPanel(px, system_y, kColW, SystemCardH(), theme, pal);
    ChromeTextDraw(ChromeTextRole::Caption, px + kPadX, system_y + kCardPadY, "System", pal.ink_rgb, pal.surface_rgb,
                   ChromeTextWeight::Bold);
    DrawCpuSparkline(px + kColW - kPadX - kSparkW, system_y + kCardPadY, kSparkW, kSparkH, samples, accent,
                     pal.divider_rgb);

    char cpu_val[12];
    u32 at_cpu = 0;
    AppendU32(cpu_val, &at_cpu, sizeof(cpu_val), (cpu_pct < 100U) ? cpu_pct : 100U);
    Append(cpu_val, &at_cpu, sizeof(cpu_val), " %");

    char mem_val[32];
    {
        // The once-a-second reading the strip and the dock show too: a memory
        // read walks the heap under its lock, so no repaint makes one.
        const TopStripTelemetry tel = TopStripTelemetryRead();
        u32 at_mem = 0;
        AppendMb(mem_val, &at_mem, sizeof(mem_val), tel.ram_used_mb);
        Append(mem_val, &at_mem, sizeof(mem_val), " of ");
        AppendMb(mem_val, &at_mem, sizeof(mem_val), tel.ram_total_mb);
    }

    // Time since boot, and not frames per second: a desktop that repaints on
    // change has a low rate by design, which reads as a fault.
    char up_val[20];
    (void)FormatUptime(up_val, sizeof(up_val), arch::TimerTicks() / arch::kTickFrequencyHz);

    u32 row_y = system_y + SystemRowsY();
    DrawMetricRow(px + kPadX, row_y, "Processor", cpu_val, pal);
    row_y += CaptionStep();
    DrawMetricRow(px + kPadX, row_y, "Memory", mem_val, pal);
    row_y += CaptionStep();
    DrawMetricRow(px + kPadX, row_y, "Up", up_val, pal);
}

void DesktopGadgetsSelfTest()
{
    const FramebufferInfo fb = FramebufferGet();
    u32 px = 0;
    u32 py = 0;
    bool ok = true;
    if (ColumnOrigin(&px, &py))
    {
        // Fully on screen horizontally, and clear of the taskbar reserve.
        if (px + kColW > fb.width)
            ok = false;
        if (py + ColumnH() > fb.height - TaskbarHeight())
            ok = false;
    }
    arch::SerialWrite(ok ? "[desktop-gadgets] selftest PASS\n" : "[desktop-gadgets] selftest FAIL\n");
}

} // namespace duetos::drivers::video
