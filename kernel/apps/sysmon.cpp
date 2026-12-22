#include "apps/sysmon.h"

#include "apps/files_filter.h"
#include "apps/settings.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/video/app_widgets/app_button.h"
#include "drivers/video/app_widgets/app_label.h"
#include "drivers/video/app_widgets/app_toolbar.h"
#include "drivers/video/app_widgets/widget_group.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "mm/kheap.h"
#include "sched/sched.h"
#include "time/tick.h"
#include "util/string.h"

namespace duetos::apps::sysmon
{

namespace
{

using duetos::drivers::video::FramebufferDrawString;
using duetos::drivers::video::FramebufferFillRect;
using duetos::drivers::video::FramebufferPutPixel;
using duetos::drivers::video::kWindowInvalid;
using duetos::drivers::video::ThemeCurrent;
using duetos::drivers::video::WindowHandle;
using duetos::drivers::video::WindowRegistryCount;
using duetos::drivers::video::WindowSetContentDraw;

constexpr u32 kRowH = 12;
constexpr u32 kPad = 4;
constexpr u32 kPanelGap = 6;

/// Maximum per-core entries captured per sample. Physical CPUs beyond
/// this are aggregated only into the system-wide cpu_pct. 4 is enough
/// to show differentiation on a typical SMP=2..4 test guest without
/// adding unbounded storage to the ring.
inline constexpr u32 kSysmonMaxCores = 4;

// One ring slot. Fields are sized to the values they hold; the
// ring uses a flat-array circular buffer indexed by (head + i)
// modulo kSysmonRingDepth.
struct Sample
{
    u8 cpu_pct;        // 0..100, instantaneous CPU-busy over the last sample window
    u8 heap_used_pct;  // 0..100
    u8 frag_score;     // 0..100, clamped from free_chunk_count
    u16 alive_windows; // 0..kMaxWindows (16) but width-friendly
    // Per-core CPU-busy %, indexed by cpu_id. 0 when the CPU is
    // offline or the slot is beyond the observed cpu_id_limit.
    u8 core_pct[kSysmonMaxCores];
    // Number of valid entries in core_pct (≤ kSysmonMaxCores).
    u8 core_count;
    u8 _pad[2];
};

struct State
{
    WindowHandle handle;
    Sample ring[kSysmonRingDepth];
    u32 head;  // next-write index
    u32 count; // populated entries (≤ kSysmonRingDepth)
    // CPU-busy is published as lifetime tick counters; the
    // instantaneous percentage for each sample is the delta between
    // consecutive reads. These hold the previous read so CollectSample
    // can difference against it. Seeded on first Init.
    u64 prev_total_ticks;
    u64 prev_idle_ticks;
    // Per-core previous tick snapshots for the same differencing.
    u64 prev_core_total[kSysmonMaxCores];
    u64 prev_core_idle[kSysmonMaxCores];
    u32 history_offset; // 0 = live newest sample, >0 = older sample inspection
    u8 selected_panel;  // 0 = CPU, 1 = HEAP, 2 = FRAG
    u8 filter_panel;    // 0 = ALL, 1 = CPU, 2 = HEAP, 3 = FRAG
    bool panel_expanded;
    bool cpu_seeded;
    bool initted;
};

constinit State g_state = {
    .handle = kWindowInvalid,
    .ring = {},
    .head = 0,
    .count = 0,
    .prev_total_ticks = 0,
    .prev_idle_ticks = 0,
    .prev_core_total = {},
    .prev_core_idle = {},
    .history_offset = 0,
    .selected_panel = 0,
    .filter_panel = 0,
    .panel_expanded = false,
    .cpu_seeded = false,
    .initted = false,
};

// -------------------------------------------------------------------
// Ring helpers — small + testable.
// -------------------------------------------------------------------

void RingPush(Sample s)
{
    g_state.ring[g_state.head] = s;
    g_state.head = (g_state.head + 1) % kSysmonRingDepth;
    if (g_state.count < kSysmonRingDepth)
    {
        ++g_state.count;
    }
}

// Read entry at logical index (0 = newest, count-1 = oldest).
Sample RingAt(u32 i)
{
    if (g_state.count == 0 || i >= g_state.count)
    {
        return Sample{};
    }
    // head points at the next-write slot; the most recent populated
    // slot is head-1 (modulo). i-th most recent is head - 1 - i.
    const u32 idx = (g_state.head + kSysmonRingDepth - 1 - i) % kSysmonRingDepth;
    return g_state.ring[idx];
}

void RingClear()
{
    g_state.head = 0;
    g_state.count = 0;
    g_state.history_offset = 0;
    for (u32 i = 0; i < kSysmonRingDepth; ++i)
    {
        g_state.ring[i] = Sample{};
    }
}

// -------------------------------------------------------------------
// Sample collection — pure read of kernel state. Cheap.
// -------------------------------------------------------------------

Sample CollectSample()
{
    Sample s{};
    // CPU-busy: difference the lifetime tick counters since the last
    // sample so the bar shows the *instantaneous* load over this
    // window rather than the since-boot average the tray pill shows.
    // busy = total - idle, both deltas; pct = busy_delta / total_delta.
    const auto sched_stats = ::duetos::sched::SchedStatsRead();
    // Save seeded flag before updating so both system-wide and per-core
    // blocks share the same "was this the first sample?" gate.
    const bool was_seeded = g_state.cpu_seeded;
    if (was_seeded)
    {
        const u64 total_delta = (sched_stats.total_ticks > g_state.prev_total_ticks)
                                    ? (sched_stats.total_ticks - g_state.prev_total_ticks)
                                    : 0;
        const u64 idle_delta =
            (sched_stats.idle_ticks > g_state.prev_idle_ticks) ? (sched_stats.idle_ticks - g_state.prev_idle_ticks) : 0;
        if (total_delta > 0)
        {
            const u64 busy_delta = (total_delta > idle_delta) ? (total_delta - idle_delta) : 0;
            const u64 pct = (busy_delta * 100ULL) / total_delta;
            s.cpu_pct = static_cast<u8>(pct > 100 ? 100 : pct);
        }
    }
    g_state.prev_total_ticks = sched_stats.total_ticks;
    g_state.prev_idle_ticks = sched_stats.idle_ticks;
    g_state.cpu_seeded = true;

    // Per-core CPU-busy: difference per-CPU lifetime tick counters
    // the same way the system-wide sparkline does. Uses `was_seeded`
    // to match the system-wide "skip the very first sample" gate.
    const u32 cpu_limit = ::duetos::arch::SmpCpuIdLimit();
    const u32 max_cores = (cpu_limit < kSysmonMaxCores) ? cpu_limit : kSysmonMaxCores;
    s.core_count = static_cast<u8>(max_cores);
    for (u32 c = 0; c < max_cores; ++c)
    {
        u64 ct = 0, ci = 0;
        if (::duetos::sched::SchedStatsReadCpu(c, &ct, &ci))
        {
            if (was_seeded)
            {
                const u64 td = (ct > g_state.prev_core_total[c]) ? (ct - g_state.prev_core_total[c]) : 0;
                const u64 id = (ci > g_state.prev_core_idle[c]) ? (ci - g_state.prev_core_idle[c]) : 0;
                if (td > 0)
                {
                    const u64 busy = (td > id) ? (td - id) : 0;
                    const u64 pct = (busy * 100ULL) / td;
                    s.core_pct[c] = static_cast<u8>(pct > 100 ? 100 : pct);
                }
            }
            g_state.prev_core_total[c] = ct;
            g_state.prev_core_idle[c] = ci;
        }
    }

    const auto h = mm::KernelHeapStatsRead();
    if (h.limit_bytes > 0)
    {
        const u64 pct = (h.used_bytes * 100ULL) / h.limit_bytes;
        s.heap_used_pct = static_cast<u8>(pct > 100 ? 100 : pct);
    }
    // Fragmentation proxy: more freelist nodes = more
    // fragmentation. 32 nodes maps to "100%" on the chart so a
    // healthy run sits near the bottom and a runaway alloc/free
    // cadence pushes the trace up visibly.
    const u64 frag = (h.free_chunk_count > 32) ? 32 : h.free_chunk_count;
    s.frag_score = static_cast<u8>((frag * 100) / 32);
    // Alive-window count: walk the registry cheaply.
    u16 alive = 0;
    const u32 n = WindowRegistryCount();
    for (u32 i = 0; i < n; ++i)
    {
        if (duetos::drivers::video::WindowIsAlive(i))
        {
            ++alive;
        }
    }
    s.alive_windows = alive;
    return s;
}

// -------------------------------------------------------------------
// Tiny formatting helpers — same convention as About / Files.
// -------------------------------------------------------------------

void AppendU64(char* dst, u32* pos, u32 cap, u64 v)
{
    char tmp[24];
    u32 n = 0;
    if (v == 0)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (v > 0 && n < sizeof(tmp))
        {
            tmp[n++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
    }
    while (n > 0 && *pos + 1 < cap)
    {
        dst[(*pos)++] = tmp[--n];
    }
}

using duetos::core::AppendStr;

void AppendBytes(char* dst, u32* pos, u32 cap, u64 bytes)
{
    if (bytes >= (1ULL << 20))
    {
        AppendU64(dst, pos, cap, bytes >> 20);
        AppendStr(dst, pos, cap, " MiB");
    }
    else if (bytes >= (1ULL << 10))
    {
        AppendU64(dst, pos, cap, bytes >> 10);
        AppendStr(dst, pos, cap, " KiB");
    }
    else
    {
        AppendU64(dst, pos, cap, bytes);
        AppendStr(dst, pos, cap, " B");
    }
}

void AppendUptime(char* dst, u32* pos, u32 cap, u64 ticks, u64 hz)
{
    if (hz == 0)
    {
        AppendStr(dst, pos, cap, "(no tick)");
        return;
    }
    u64 secs = ticks / hz;
    if (secs > 99ULL * 3600 + 59 * 60 + 59)
    {
        secs = 99ULL * 3600 + 59 * 60 + 59;
    }
    const u64 hh = secs / 3600;
    const u64 mm = (secs / 60) % 60;
    const u64 ss = secs % 60;
    if (*pos + 9 < cap)
    {
        dst[(*pos)++] = static_cast<char>('0' + (hh / 10) % 10);
        dst[(*pos)++] = static_cast<char>('0' + hh % 10);
        dst[(*pos)++] = ':';
        dst[(*pos)++] = static_cast<char>('0' + (mm / 10) % 10);
        dst[(*pos)++] = static_cast<char>('0' + mm % 10);
        dst[(*pos)++] = ':';
        dst[(*pos)++] = static_cast<char>('0' + (ss / 10) % 10);
        dst[(*pos)++] = static_cast<char>('0' + ss % 10);
    }
}

// -------------------------------------------------------------------
// Sparkline panel painter (carve-out).
// -------------------------------------------------------------------
//
// Paints `count` samples right-aligned inside (x, y, w, h). Each
// sample is rendered as a 4-px-wide vertical bar whose height is
// proportional to its 0..100 value. Newest sample lands at the
// right edge — the trace scrolls left as new samples arrive.

void PaintSparkline(u32 x, u32 y, u32 w, u32 h, u32 trace_rgb, u32 axis_rgb, u8 (*read_field)(const Sample&))
{
    constexpr u32 kColW = 4;
    if (w == 0 || h == 0)
        return;
    // Frame.
    duetos::drivers::video::FramebufferDrawRect(x, y, w, h, axis_rgb, 1);
    if (g_state.count == 0)
        return;
    const u32 inner_x = x + 1;
    const u32 inner_y = y + 1;
    const u32 inner_w = (w >= 2) ? w - 2 : 0;
    const u32 inner_h = (h >= 2) ? h - 2 : 0;
    if (inner_w == 0 || inner_h == 0)
        return;
    // Number of bars that fit inside the frame.
    const u32 bars = inner_w / kColW;
    if (bars == 0)
        return;
    const u32 offset = (g_state.history_offset < g_state.count) ? g_state.history_offset : 0U;
    const u32 avail = g_state.count - offset;
    const u32 to_draw = (avail < bars) ? avail : bars;
    // i = 0 is the newest visible sample at `offset`; paint right-to-left.
    for (u32 i = 0; i < to_draw; ++i)
    {
        const Sample s = RingAt(offset + i);
        const u32 v = read_field(s);
        const u32 bar_h = (v * inner_h) / 100;
        if (bar_h == 0)
            continue;
        const u32 bar_x = inner_x + inner_w - (i + 1) * kColW;
        const u32 bar_y = inner_y + inner_h - bar_h;
        FramebufferFillRect(bar_x, bar_y, kColW - 1, bar_h, trace_rgb);
    }
}

// ---------------------------------------------------------------
// Pass D chrome: AppToolbar (back) + 2 AppButtons (SAMPLE, CLEAR)
// + 3 AppLabels (header summary, heap-usage detail, footer hint).
// The toolbar exposes both ring-mutating actions ('C' / clear and
// the F5 / force-sample shortcut from SysmonFeedChar) as
// discoverable buttons, so an operator who never reads the footer
// hint can still drive the app.
//
// Carve-outs that stay raw paint:
//   - Two stacked sparkline panels (HEAP USED %, FRAGMENTATION).
//     AppPanel has no time-series / per-sample bar model, the
//     trace colour varies per panel (green for heap-used, amber
//     for frag), and the right-aligned bar layout has no AppList
//     equivalent.
// AppLabel paints the header / heap-detail / footer lines; the
// carve-out band sits between the heap-detail label and the
// footer label.

constexpr u32 kSmToolbarH = 22U;
constexpr u32 kSmToolbarBtnW = 60U;
constexpr u32 kSmToolbarBtnH = 18U;
constexpr u32 kSmToolbarBtnGap = 4U;
constexpr u32 kSmToolbarPadX = 4U;
constexpr u32 kSmToolbarPadY = 2U;
constexpr u32 kSmActionBtnCount = 2U;
constexpr u32 kSmHeaderH = kRowH + 2U;
constexpr u32 kSmDetailH = kRowH + 2U;
constexpr u32 kSmFooterH = kRowH;

using duetos::drivers::video::ChromeTextRole;
using duetos::drivers::video::ChromeTextWeight;
using duetos::drivers::video::app_widgets::AppButton;
using duetos::drivers::video::app_widgets::AppLabel;
using duetos::drivers::video::app_widgets::AppToolbar;
using duetos::drivers::video::app_widgets::Compose;
using duetos::drivers::video::app_widgets::Event;
using duetos::drivers::video::app_widgets::EventKind;
using duetos::drivers::video::app_widgets::EventResult;
using duetos::drivers::video::app_widgets::MakeWidgetGroup;
using duetos::drivers::video::app_widgets::Rect;

// AppLabel stores text by pointer so the buffers must outlive
// every Paint. DrawFn re-renders them each frame.
constinit char g_header_text[96] = {};
constinit char g_detail_text[96] = {};
constinit char g_footer_text[64] = {};

// Forward decls for the toolbar click trampolines (defined below;
// they have to live above the constinit g_sysmon that captures
// them by function-pointer value).
void ClickSample();
void ClickClear();

// Toolbar (back), then 2 action AppButtons, then 3 AppLabels
// (header, detail, footer). Declaration order is dispatch order
// — buttons get first refusal on clicks.
constinit auto g_sysmon = MakeWidgetGroup(AppToolbar{}, AppButton{}, AppButton{}, AppLabel{}, AppLabel{}, AppLabel{});

constinit bool g_sysmon_bound = false;
constinit bool g_sysmon_prev_left_down = false;
constinit bool g_sysmon_self_test_passed = false;

// Walk the recursive WidgetChain by hand to grab stable pointers
// to each action button + label. Chain order mirrors the
// MakeWidgetGroup argument list (toolbar -> btn[0] -> btn[1] ->
// label[0] -> label[1] -> label[2]).
AppButton* SmActionButton(u32 idx)
{
    if (idx == 0)
        return &g_sysmon.chain.tail.head;  // toolbar -> btn[0]
    return &g_sysmon.chain.tail.tail.head; // toolbar -> btn[0] -> btn[1]
}

AppLabel& SmHeaderLabel()
{
    return g_sysmon.chain.tail.tail.tail.head;
}
AppLabel& SmDetailLabel()
{
    return g_sysmon.chain.tail.tail.tail.tail.head;
}
AppLabel& SmFooterLabel()
{
    return g_sysmon.chain.tail.tail.tail.tail.tail.head;
}

using duetos::apps::settings::AppThemeSurface;
using duetos::apps::settings::ResolveAppThemeSurface;
using duetos::drivers::video::ThemeRole;

AppThemeSurface SysmonSurface()
{
    const auto& th = ThemeCurrent();
    const u32 raw_bg = th.role_client[static_cast<u32>(ThemeRole::Sysmon)];
    return ResolveAppThemeSurface(raw_bg, th.desktop_bg, th.console_fg, th.taskbar_accent, th.accent_peer,
                                  th.taskbar_bg, th.glass_alpha, th.aurora_wallpaper);
}

void ApplySysmonPalette(const AppThemeSurface& surf)
{
    auto& toolbar = g_sysmon.chain.head;
    toolbar.bg_rgb = surf.toolbar_bg;

    for (u32 i = 0; i < kSmActionBtnCount; ++i)
    {
        AppButton* btn = SmActionButton(i);
        btn->bg_rgb = surf.aurora ? 0U : surf.surface_recess;
        btn->fg_rgb = surf.aurora ? surf.fg_muted : surf.fg;
    }

    auto& header = SmHeaderLabel();
    header.fg_rgb = surf.fg;
    header.bg_rgb = surf.bg;

    auto& detail = SmDetailLabel();
    detail.fg_rgb = surf.fg_muted;
    detail.bg_rgb = surf.bg;

    auto& footer = SmFooterLabel();
    footer.fg_rgb = surf.footer_fg;
    footer.bg_rgb = surf.footer_bg;
}

void BindSysmonOnce()
{
    if (g_sysmon_bound)
        return;
    g_sysmon_bound = true;

    static const char* const kBtnLabels[kSmActionBtnCount] = {"SAMPLE", "CLEAR"};
    static void (*const kBtnHandlers[kSmActionBtnCount])() = {ClickSample, ClickClear};
    for (u32 i = 0; i < kSmActionBtnCount; ++i)
    {
        AppButton* btn = SmActionButton(i);
        btn->label = kBtnLabels[i];
        btn->on_click = kBtnHandlers[i];
        btn->weight = ChromeTextWeight::Regular;
    }

    auto& header = SmHeaderLabel();
    header.text = g_header_text;
    header.role = ChromeTextRole::Body;
    header.weight = ChromeTextWeight::Bold;
    header.align_left = true;

    auto& detail = SmDetailLabel();
    detail.text = g_detail_text;
    detail.role = ChromeTextRole::Body;
    detail.weight = ChromeTextWeight::Regular;
    detail.align_left = true;

    auto& footer = SmFooterLabel();
    footer.text = g_footer_text;
    footer.role = ChromeTextRole::Caption;
    footer.weight = ChromeTextWeight::Regular;
    footer.align_left = true;

    ApplySysmonPalette(SysmonSurface());
}

// Re-anchor the toolbar + buttons + labels to the live client
// rect. Called from DrawFn before PaintAll and from
// SysmonMouseInput before DispatchEvent so hit-tests + visuals
// stay consistent across window moves / resizes.
void RebindSysmonBounds(u32 cx, u32 cy, u32 cw, u32 ch)
{
    auto& toolbar = g_sysmon.chain.head;
    toolbar.bounds = Rect{cx, cy, cw, kSmToolbarH};

    for (u32 i = 0; i < kSmActionBtnCount; ++i)
    {
        const u32 bx = cx + kSmToolbarPadX + i * (kSmToolbarBtnW + kSmToolbarBtnGap);
        SmActionButton(i)->bounds = Rect{bx, cy + kSmToolbarPadY, kSmToolbarBtnW, kSmToolbarBtnH};
    }

    // Header sits directly below the toolbar.
    const u32 header_y = cy + kSmToolbarH;
    SmHeaderLabel().bounds = Rect{cx + kPad, header_y, (cw > kPad) ? cw - kPad : cw, kSmHeaderH};

    // Detail row directly below header.
    const u32 detail_y = header_y + kSmHeaderH;
    SmDetailLabel().bounds = Rect{cx + kPad, detail_y, (cw > kPad) ? cw - kPad : cw, kSmDetailH};

    // Footer hint band along the bottom of the client area.
    const u32 fy = (ch > kSmFooterH) ? cy + ch - kSmFooterH : cy;
    const u32 fw = (cw > kPad) ? cw - kPad : cw;
    SmFooterLabel().bounds = Rect{cx + kPad, fy, fw, kSmFooterH};
}

void RefreshSysmonHeader()
{
    const u32 off = (g_state.history_offset < g_state.count) ? g_state.history_offset : 0U;
    const Sample latest = (g_state.count > 0) ? RingAt(off) : Sample{};
    const auto mem = mm::SystemMemoryStatsRead();
    u32 lp = 0;
    AppendStr(g_header_text, &lp, sizeof(g_header_text), "CPU ");
    AppendU64(g_header_text, &lp, sizeof(g_header_text), latest.cpu_pct);
    if (off > 0)
    {
        AppendStr(g_header_text, &lp, sizeof(g_header_text), "% [-");
        AppendU64(g_header_text, &lp, sizeof(g_header_text), off);
        AppendStr(g_header_text, &lp, sizeof(g_header_text), "] UPT ");
    }
    else
    {
        AppendStr(g_header_text, &lp, sizeof(g_header_text), "%  UPT ");
    }
    AppendUptime(g_header_text, &lp, sizeof(g_header_text), time::TickCount(), time::TickHz());
    AppendStr(g_header_text, &lp, sizeof(g_header_text), "  RAM ");
    AppendU64(g_header_text, &lp, sizeof(g_header_text), mem.active_used_bytes >> 20);
    AppendStr(g_header_text, &lp, sizeof(g_header_text), "/");
    AppendU64(g_header_text, &lp, sizeof(g_header_text), mem.total_bytes >> 20);
    AppendStr(g_header_text, &lp, sizeof(g_header_text), "M  AVAIL ");
    AppendU64(g_header_text, &lp, sizeof(g_header_text), mem.available_bytes >> 20);
    AppendStr(g_header_text, &lp, sizeof(g_header_text), "M");
    if (mem.installed_bytes > mem.total_bytes)
    {
        // The machine has RAM the kernel cannot use yet: say so, or the
        // total above looks like a mistake.
        AppendStr(g_header_text, &lp, sizeof(g_header_text), "  FITTED ");
        AppendU64(g_header_text, &lp, sizeof(g_header_text), mem.installed_bytes >> 20);
        AppendStr(g_header_text, &lp, sizeof(g_header_text), "M");
    }
    g_header_text[(lp < sizeof(g_header_text)) ? lp : sizeof(g_header_text) - 1] = '\0';
}

void RefreshSysmonDetail()
{
    const u32 off = (g_state.history_offset < g_state.count) ? g_state.history_offset : 0U;
    const Sample latest = (g_state.count > 0) ? RingAt(off) : Sample{};
    const auto h = mm::KernelHeapStatsRead();
    const auto mem = mm::SystemMemoryStatsRead();
    u32 lp = 0;
    AppendStr(g_detail_text, &lp, sizeof(g_detail_text), "KRN ");
    AppendU64(g_detail_text, &lp, sizeof(g_detail_text), mem.kernel_image_bytes >> 20);
    AppendStr(g_detail_text, &lp, sizeof(g_detail_text), "M  HEAP ");
    AppendBytes(g_detail_text, &lp, sizeof(g_detail_text), h.used_bytes);
    AppendStr(g_detail_text, &lp, sizeof(g_detail_text), "/");
    AppendBytes(g_detail_text, &lp, sizeof(g_detail_text), h.limit_bytes);
    AppendStr(g_detail_text, &lp, sizeof(g_detail_text), " (");
    AppendU64(g_detail_text, &lp, sizeof(g_detail_text), latest.heap_used_pct);
    AppendStr(g_detail_text, &lp, sizeof(g_detail_text), "%)  FRAG ");
    AppendU64(g_detail_text, &lp, sizeof(g_detail_text), h.free_chunk_count);
    g_detail_text[(lp < sizeof(g_detail_text)) ? lp : sizeof(g_detail_text) - 1] = '\0';
}

void RefreshSysmonFooter()
{
    static const char* const kFilterNames[4] = {"ALL", "CPU", "HEAP", "FRAG"};
    u32 o = 0;
    g_footer_text[0] = '\0';
    const u8 f = (g_state.filter_panel <= 3U) ? g_state.filter_panel : 0U;
    if (f != 0 || g_state.panel_expanded || g_state.history_offset > 0)
    {
        if (f != 0)
        {
            ux::AppendLiteral(g_footer_text, sizeof(g_footer_text), &o, "FILTER:");
            ux::AppendLiteral(g_footer_text, sizeof(g_footer_text), &o, kFilterNames[f]);
            ux::AppendLiteral(g_footer_text, sizeof(g_footer_text), &o, "  ");
        }
        if (g_state.panel_expanded)
            ux::AppendLiteral(g_footer_text, sizeof(g_footer_text), &o, "ZOOM  ");
        if (g_state.history_offset > 0)
        {
            ux::AppendLiteral(g_footer_text, sizeof(g_footer_text), &o, "HIST:-");
            ux::AppendU32Dec(g_footer_text, sizeof(g_footer_text), &o, g_state.history_offset);
            ux::AppendLiteral(g_footer_text, sizeof(g_footer_text), &o, "  ");
        }
        ux::AppendLiteral(g_footer_text, sizeof(g_footer_text), &o, "ESC:RESET  ENTER:VIEW  R/C");
    }
    else
    {
        ux::AppendLiteral(g_footer_text, sizeof(g_footer_text), &o,
                          "UP/DN:PANEL  ENTER:ZOOM  /:FILTER  R:SAMPLE  C:CLEAR");
    }
}

// Forwarding helper to keep SysmonTick / SysmonFeedChar from
// repeating the collect-then-push pattern. Stays in the
// anonymous namespace.
void PushNewSample()
{
    RingPush(CollectSample());
}

// ----- Pass D click trampolines --------------------------------
// AppButton::on_click is a plain `void (*)()` so the constinit
// g_sysmon above captures them by function-pointer value. SAMPLE
// pushes one new sample (mirrors the F5 / 'r' kbd shortcut),
// CLEAR resets the ring (mirrors the 'c' kbd shortcut). Both
// mutate only the sysmon-local ring — no cross-subsystem state
// touched.

void ClickSample()
{
    PushNewSample();
    duetos::drivers::video::NotifyShow("sysmon: sampled");
}

void ClickClear()
{
    RingClear();
    duetos::drivers::video::NotifyShow("sysmon: ring cleared");
}

// Render a compact per-core CPU% row: one "CN NN%" text badge per
// CPU, laid out horizontally. Each badge is a fixed-width cell so the
// row looks tabular regardless of the digit count. Height = kRowH.
// Called inside PaintSysmonContent after the CPU sparkline chart.
void PaintPerCoreBars(u32 x, u32 y, u32 w, const Sample& latest, const AppThemeSurface& surf)
{
    constexpr u32 kCoreColW = 56; // px per core cell (label + 3-digit % + gap)

    const u32 n = (latest.core_count < kSysmonMaxCores) ? latest.core_count : kSysmonMaxCores;
    if (n == 0)
        return;

    u32 col_x = x;
    for (u32 c = 0; c < n && col_x + kCoreColW <= x + w; ++c)
    {
        // Build "C<n> NNN%" string.
        char cell[12];
        u32 cp = 0;
        cell[cp++] = 'C';
        cell[cp++] = static_cast<char>('0' + (c < 9 ? c : 9));
        cell[cp++] = ' ';
        const u8 pct = latest.core_pct[c];
        AppendU64(cell, &cp, sizeof(cell), pct);
        cell[cp++] = '%';
        cell[(cp < sizeof(cell)) ? cp : sizeof(cell) - 1] = '\0';

        // Colour: green if <30%, amber if <70%, red if >=70% — contrast-tuned
        // per light/dark theme via AppThemeSurface.
        u32 fg = (pct >= 70) ? surf.danger_fg : (pct >= 30) ? surf.warn_fg : surf.ok_fg;
        if (pct == 0)
            fg = surf.fg_dim;

        FramebufferDrawString(col_x, y, cell, fg, surf.bg);
        col_x += kCoreColW;
    }
}

// Paint the raw sparkline content (carve-out) inside the band
// DrawFn carves out between the detail label at the top and the
// AppLabel footer at the bottom.
void PaintSysmonContent(u32 cx, u32 cy, u32 cw, u32 ch, const AppThemeSurface& surf)
{
    const u32 bg = surf.bg;
    const u32 dim = surf.fg_muted;
    const u32 axis_rgb = surf.surface_line;
    const u32 active_axis_rgb = surf.header_fg;
    const u32 trace_cpu = surf.is_light ? 0x000284C7U : 0x0040A0F0U;
    const u32 trace_used = surf.ok_fg;
    const u32 trace_frag = surf.warn_fg;
    FramebufferFillRect(cx, cy, cw, ch, bg);

    const u32 panels_w = (cw > 2 * kPad) ? cw - 2 * kPad : cw;
    const u32 off = (g_state.history_offset < g_state.count) ? g_state.history_offset : 0U;
    const Sample latest = (g_state.count > 0) ? RingAt(off) : Sample{};

    const u8 single_panel = (g_state.filter_panel != 0) ? static_cast<u8>(g_state.filter_panel - 1U)
                                                        : (g_state.panel_expanded ? g_state.selected_panel : 0xFFU);

    auto paint_cpu = [&](u32 top, u32 h, bool focused)
    {
        char cpu_cap[20];
        u32 cp = 0;
        AppendStr(cpu_cap, &cp, sizeof(cpu_cap), "CPU ");
        AppendU64(cpu_cap, &cp, sizeof(cpu_cap), latest.cpu_pct);
        AppendStr(cpu_cap, &cp, sizeof(cpu_cap), "%");
        cpu_cap[(cp < sizeof(cpu_cap)) ? cp : sizeof(cpu_cap) - 1] = '\0';
        FramebufferDrawString(cx + kPad, top, cpu_cap, focused ? active_axis_rgb : dim, bg);
        const u32 core_row_y = top + kRowH;
        PaintPerCoreBars(cx + kPad, core_row_y, panels_w, latest, surf);
        const u32 sparkline_y = core_row_y + kRowH;
        const u32 sparkline_h = (h > 2 * kRowH) ? h - 2 * kRowH : 0;
        if (sparkline_h > 0)
        {
            FramebufferFillRect(cx + kPad, sparkline_y, panels_w, sparkline_h, surf.surface_recess);
            PaintSparkline(cx + kPad, sparkline_y, panels_w, sparkline_h, trace_cpu,
                           focused ? active_axis_rgb : axis_rgb, [](const Sample& s) -> u8 { return s.cpu_pct; });
        }
    };
    auto paint_heap = [&](u32 top, u32 h, bool focused)
    {
        FramebufferDrawString(cx + kPad, top, "HEAP USED %", focused ? active_axis_rgb : dim, bg);
        if (h > kRowH)
        {
            FramebufferFillRect(cx + kPad, top + kRowH, panels_w, h - kRowH, surf.surface_recess);
            PaintSparkline(cx + kPad, top + kRowH, panels_w, h - kRowH, trace_used,
                           focused ? active_axis_rgb : axis_rgb, [](const Sample& s) -> u8 { return s.heap_used_pct; });
        }
    };
    auto paint_frag = [&](u32 top, u32 h, bool focused)
    {
        FramebufferDrawString(cx + kPad, top, "FRAGMENTATION", focused ? active_axis_rgb : dim, bg);
        if (h > kRowH)
        {
            FramebufferFillRect(cx + kPad, top + kRowH, panels_w, h - kRowH, surf.surface_recess);
            PaintSparkline(cx + kPad, top + kRowH, panels_w, h - kRowH, trace_frag,
                           focused ? active_axis_rgb : axis_rgb, [](const Sample& s) -> u8 { return s.frag_score; });
        }
    };

    if (single_panel <= 2U)
    {
        if (ch > 2U * kRowH)
        {
            if (single_panel == 0)
                paint_cpu(cy, ch, true);
            else if (single_panel == 1)
                paint_heap(cy, ch, true);
            else
                paint_frag(cy, ch, true);
        }
        return;
    }

    const u32 gaps_total = 2 * kPanelGap;
    const u32 panel_h = (ch > gaps_total) ? (ch - gaps_total) / 3 : 0;
    if (panel_h > 8)
    {
        const u32 cpu_top = cy;
        paint_cpu(cpu_top, panel_h, g_state.selected_panel == 0);
        const u32 panel_top = cpu_top + panel_h + kPanelGap;
        paint_heap(panel_top, panel_h, g_state.selected_panel == 1);
        const u32 panel2_top = panel_top + panel_h + kPanelGap;
        paint_frag(panel2_top, panel_h, g_state.selected_panel == 2);
    }
}

void DrawFn(u32 cx, u32 cy, u32 cw, u32 ch, void* /*cookie*/)
{
    const AppThemeSurface surf = SysmonSurface();
    FramebufferFillRect(cx, cy, cw, ch, surf.bg);
    const u32 footer_band_y = (ch > kSmFooterH + 2U) ? (cy + ch - kSmFooterH - 2U) : cy;
    FramebufferFillRect(cx, footer_band_y, cw, kSmFooterH + 2U, surf.footer_bg);
    FramebufferFillRect(cx, footer_band_y, cw, 1U, surf.surface_line);

    // Pass D chrome: refresh the header / detail / footer text
    // from live state, re-anchor the toolbar / labels to the
    // current client rect, refresh live theme colours, and paint
    // the WidgetGroup. The raw sparkline panels (carve-out) sit
    // in the band between the detail label and the AppLabel footer.
    BindSysmonOnce();
    ApplySysmonPalette(surf);
    RefreshSysmonHeader();
    RefreshSysmonDetail();
    RefreshSysmonFooter();
    RebindSysmonBounds(cx, cy, cw, ch);

    Compose compose_ctx{};
    g_sysmon.PaintAll(compose_ctx);

    // Content band — between (toolbar + header + detail) at the
    // top and the AppLabel footer at the bottom.
    const u32 top_band = kSmToolbarH + kSmHeaderH + kSmDetailH + kPad;
    const u32 bot_band = kSmFooterH + kPad;
    const u32 list_x = cx;
    const u32 list_y = cy + top_band;
    const u32 list_w = cw;
    const u32 list_h = (ch > top_band + bot_band) ? (ch - top_band - bot_band) : 0;
    if (list_h > 0)
    {
        PaintSysmonContent(list_x, list_y, list_w, list_h, surf);
    }
}

} // namespace

void SysmonInit(WindowHandle handle)
{
    g_state.handle = handle;
    g_state.head = 0;
    g_state.count = 0;
    g_state.history_offset = 0;
    g_state.selected_panel = 0;
    g_state.filter_panel = 0;
    g_state.panel_expanded = false;
    g_state.initted = true;
    WindowSetContentDraw(handle, DrawFn, nullptr);
    duetos::drivers::video::WindowSetRepaintPeriod(handle, 1000U);
    duetos::drivers::video::WindowSetWheelHandler(handle, &SysmonOnWheel);
    BindSysmonOnce();
}

WindowHandle SysmonWindow()
{
    return g_state.handle;
}

void SysmonTick()
{
    // The UI ticker calls this outside the compositor lock, while the
    // sysmon render and its key / mouse handlers run under it. Take the
    // lock so the ring push never races a render's RingAt walk or a
    // RingClear from the keyboard (B42).
    duetos::drivers::video::CompositorLock();
    if (g_state.initted)
        PushNewSample();
    duetos::drivers::video::CompositorUnlock();
}

void SysmonOnWheel(duetos::i32 dz, duetos::u8 modifiers)
{
    if (g_state.count <= 1U || dz == 0)
        return;
    const u32 step = (modifiers & duetos::drivers::input::kKeyModShift) ? 1U : ux::kSmoothWheelRowsPerNotch;
    g_state.history_offset = ux::WheelStepBackOffset(g_state.history_offset, g_state.count - 1U, dz, step);
}

bool SysmonFeedKey(duetos::u16 keycode)
{
    using namespace duetos::drivers::input;
    switch (keycode)
    {
    case kKeyArrowUp:
        g_state.selected_panel = (g_state.selected_panel == 0) ? 2U : static_cast<u8>(g_state.selected_panel - 1U);
        return true;
    case kKeyArrowDown:
        g_state.selected_panel = static_cast<u8>((g_state.selected_panel + 1U) % 3U);
        return true;
    case kKeyArrowLeft:
    case kKeyPageUp:
        SysmonOnWheel(1, (keycode == kKeyArrowLeft) ? kKeyModShift : 0U);
        return true;
    case kKeyArrowRight:
    case kKeyPageDown:
        SysmonOnWheel(-1, (keycode == kKeyArrowRight) ? kKeyModShift : 0U);
        return true;
    case kKeyHome:
        g_state.history_offset = (g_state.count > 0) ? (g_state.count - 1U) : 0U;
        return true;
    case kKeyEnd:
        g_state.history_offset = 0;
        return true;
    case kKeyEnter:
        g_state.panel_expanded = !g_state.panel_expanded;
        return true;
    case kKeyF5:
        PushNewSample();
        return true;
    case kKeyEsc:
    {
        const bool had = (g_state.filter_panel != 0 || g_state.panel_expanded || g_state.history_offset != 0);
        g_state.filter_panel = 0;
        g_state.panel_expanded = false;
        g_state.history_offset = 0;
        return had;
    }
    default:
        return false;
    }
}

bool SysmonFeedChar(char c)
{
    if (c == 'c' || c == 'C')
    {
        RingClear();
        return true;
    }
    if (c == 'r' || c == 'R')
    {
        PushNewSample();
        return true;
    }
    if (c == '\n' || c == '\r')
    {
        g_state.panel_expanded = !g_state.panel_expanded;
        return true;
    }
    if (c == '/')
    {
        g_state.filter_panel = static_cast<u8>((g_state.filter_panel + 1U) % 4U);
        if (g_state.filter_panel != 0)
            g_state.selected_panel = static_cast<u8>(g_state.filter_panel - 1U);
        return true;
    }
    if (c >= '0' && c <= '3')
    {
        g_state.filter_panel = static_cast<u8>(c - '0');
        if (g_state.filter_panel != 0)
            g_state.selected_panel = static_cast<u8>(g_state.filter_panel - 1U);
        return true;
    }
    return false;
}

void SysmonSelfTest()
{
    using arch::SerialWrite;
    // Save state so the operator's view (if Init already ran) is
    // not clobbered.
    const State save = g_state;
    g_state = State{};
    g_state.initted = true;

    bool ok = true;

    // Empty ring.
    ok = ok && (g_state.count == 0);
    Sample empty = RingAt(0);
    ok = ok && (empty.heap_used_pct == 0);

    // Push three known samples and assert newest-first ordering.
    Sample a{};
    a.cpu_pct = 11;
    a.heap_used_pct = 10;
    a.frag_score = 5;
    a.alive_windows = 1;
    Sample b{};
    b.cpu_pct = 22;
    b.heap_used_pct = 20;
    b.frag_score = 15;
    b.alive_windows = 2;
    Sample c{};
    c.cpu_pct = 33;
    c.heap_used_pct = 30;
    c.frag_score = 25;
    c.alive_windows = 3;
    RingPush(a);
    RingPush(b);
    RingPush(c);
    ok = ok && (g_state.count == 3);
    ok = ok && (RingAt(0).heap_used_pct == 30 && RingAt(0).cpu_pct == 33);
    ok = ok && (RingAt(1).heap_used_pct == 20 && RingAt(1).cpu_pct == 22);
    ok = ok && (RingAt(2).heap_used_pct == 10 && RingAt(2).cpu_pct == 11);

    // Wrap: push enough to evict the oldest.
    for (u32 i = 0; i < kSysmonRingDepth; ++i)
    {
        Sample s{};
        s.heap_used_pct = static_cast<u8>(i % 100);
        RingPush(s);
    }
    ok = ok && (g_state.count == kSysmonRingDepth);
    // Newest pushed value was kSysmonRingDepth - 1.
    ok = ok && (RingAt(0).heap_used_pct == static_cast<u8>((kSysmonRingDepth - 1) % 100));

    // Clear.
    RingClear();
    ok = ok && (g_state.count == 0);

    // Wheel history pan, panel selection, Enter zoom, and filter cycling.
    for (u32 i = 0; i < 8U; ++i)
    {
        Sample s{};
        s.cpu_pct = static_cast<u8>(i * 10U);
        RingPush(s);
    }
    SysmonOnWheel(1, 0U);
    ok = ok && (g_state.history_offset == 3U);
    SysmonOnWheel(-1, 0U);
    ok = ok && (g_state.history_offset == 0U);
    ok = ok && SysmonFeedKey(duetos::drivers::input::kKeyArrowDown) && (g_state.selected_panel == 1U);
    ok = ok && SysmonFeedKey(duetos::drivers::input::kKeyEnter) && g_state.panel_expanded;
    ok = ok && SysmonFeedChar('/') && (g_state.filter_panel == 1U);
    ok =
        ok && SysmonFeedKey(duetos::drivers::input::kKeyEsc) && (g_state.filter_panel == 0U) && !g_state.panel_expanded;
    RingClear();

    // Pass D: drive a synthetic click on each toolbar button via
    // the WidgetGroup dispatch chain. SAMPLE pushes one new
    // sample (collected from live heap state); CLEAR resets the
    // ring. Both are sysmon-local mutations of g_state.ring —
    // the surrounding `save` / `g_state = State{}` / restore
    // dance prevents leakage into the operator's view.
    BindSysmonOnce();
    // Anchor the toolbar at (0, 22, 380, 258) — same shape
    // boot_bringup.cpp registers the live sysmon window with
    // (380x280 minus 22 px title bar). Buttons sit at indices
    // 0 (SAMPLE) and 1 (CLEAR).
    RebindSysmonBounds(0U, 22U, 380U, 258U);

    auto click_button = [&ok](u32 btn_idx)
    {
        const u32 nx = kSmToolbarPadX + btn_idx * (kSmToolbarBtnW + kSmToolbarBtnGap) + kSmToolbarBtnW / 2U;
        const u32 ny = 22U + kSmToolbarPadY + kSmToolbarBtnH / 2U;
        const Event move{EventKind::MouseMove, nx, ny, 0U, 0U};
        const Event down{EventKind::MouseDown, nx, ny, 0U, 0U};
        const Event up{EventKind::MouseUp, nx, ny, 0U, 0U};
        if (g_sysmon.DispatchEvent(move) != EventResult::Consumed)
            ok = false;
        if (g_sysmon.DispatchEvent(down) != EventResult::Consumed)
            ok = false;
        if (g_sysmon.DispatchEvent(up) != EventResult::Consumed)
            ok = false;
    };

    // SAMPLE: starts from empty ring, must produce count == 1.
    RingClear();
    click_button(0);
    ok = ok && (g_state.count == 1);

    // CLEAR: starts from non-empty ring (1 from SAMPLE above +
    // 2 manual pushes = 3), must produce count == 0.
    PushNewSample();
    PushNewSample();
    ok = ok && (g_state.count == 3);
    click_button(1);
    ok = ok && (g_state.count == 0);

    // Header / detail / footer composers must produce non-empty
    // text after a refresh.
    RefreshSysmonHeader();
    if (g_header_text[0] == '\0')
        ok = false;
    RefreshSysmonDetail();
    if (g_detail_text[0] == '\0')
        ok = false;
    RefreshSysmonFooter();
    if (g_footer_text[0] == '\0')
        ok = false;

    // F-023: verify the per-core accessor. CPU 0 (BSP) must always be
    // reachable. We do NOT require c0_total > 0 here because this
    // self-test runs before the LAPIC timer fires its first tick —
    // the structural invariants (accessor returns true, total >= idle)
    // are sufficient at this point in boot.
    {
        u64 c0_total = 0, c0_idle = 0;
        const bool cpu0_ok = ::duetos::sched::SchedStatsReadCpu(0, &c0_total, &c0_idle);
        ok = ok && cpu0_ok;
        // total_ticks >= idle_ticks is the invariant: idle is a
        // subset of total, so idle can never exceed total.
        if (cpu0_ok)
        {
            ok = ok && (c0_total >= c0_idle);
        }
        // A freshly-pushed sample must carry at least CPU0 in core_count.
        RingClear();
        PushNewSample();
        const Sample pushed = (g_state.count > 0) ? RingAt(0) : Sample{};
        ok = ok && (pushed.core_count >= 1);
    }

    // Restore.
    g_state = save;
    g_sysmon_self_test_passed = ok;
    SerialWrite(ok ? "[sysmon-selftest] PASS\n" : "[sysmon-selftest] FAIL\n");
}

bool SysmonSelfTestPassed()
{
    return g_sysmon_self_test_passed;
}

void SysmonMouseInput(duetos::u32 cx, duetos::u32 cy, duetos::u8 button_mask)
{
    using duetos::drivers::input::kMouseButtonLeft;
    if (g_state.handle == duetos::drivers::video::kWindowInvalid)
        return;
    duetos::u32 client_x = 0, client_y = 0, client_w = 0, client_h = 0;
    if (!duetos::drivers::video::WindowGetClientRect(g_state.handle, &client_x, &client_y, &client_w, &client_h))
        return;
    if (client_w == 0 || client_h == 0)
        return;
    BindSysmonOnce();
    RebindSysmonBounds(client_x, client_y, client_w, client_h);

    const bool left_down = (button_mask & kMouseButtonLeft) != 0;
    const bool press_edge = left_down && !g_sysmon_prev_left_down;
    const bool release_edge = !left_down && g_sysmon_prev_left_down;
    g_sysmon_prev_left_down = left_down;

    const bool inside_window =
        (cx >= client_x && cx < client_x + client_w && cy >= client_y && cy < client_y + client_h);
    if (inside_window)
    {
        const Event m{EventKind::MouseMove, cx, cy, 0U, 0U};
        g_sysmon.DispatchEvent(m);
    }
    if (press_edge && inside_window)
    {
        // Carve-out: the raw sparkline panels sit below the
        // toolbar / header / detail rows the WidgetGroup owns.
        // DispatchEvent's hit-test naturally short-circuits when
        // the click misses the toolbar bounds — the sparkline
        // panels have no per-bar click semantics (the panels are
        // an at-a-glance visualisation; mutating actions are on
        // the toolbar SAMPLE / CLEAR buttons).
        const Event d{EventKind::MouseDown, cx, cy, 0U, 0U};
        g_sysmon.DispatchEvent(d);
    }
    if (release_edge)
    {
        // Always dispatch MouseUp so a button pressed inside the
        // toolbar and dragged off clears its Pressed flag.
        const Event u{EventKind::MouseUp, cx, cy, 0U, 0U};
        g_sysmon.DispatchEvent(u);
    }
}

} // namespace duetos::apps::sysmon
