#include "apps/firewall.h"

#include "apps/settings.h"
#include "arch/x86_64/serial.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/video/app_widgets/app_button.h"
#include "drivers/video/app_widgets/app_label.h"
#include "drivers/video/app_widgets/app_toolbar.h"
#include "drivers/video/app_widgets/widget_group.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/theme.h"
#include "net/firewall.h"
#include "net/stack.h"

namespace duetos::apps::firewall
{

namespace
{

constexpr u32 kRowH = 14;
constexpr u32 kMargin = 16;
constexpr u32 kPad = 4;

constinit duetos::drivers::video::WindowHandle g_handle = duetos::drivers::video::kWindowInvalid;
constinit FirewallTab g_active_tab = FirewallTab::All;
constinit u32 g_fw_scroll_row = 0U;
constinit u32 g_fw_last_total_rows = 0U;

duetos::apps::settings::AppThemeSurface FirewallSurface()
{
    const auto& th = duetos::drivers::video::ThemeCurrent();
    const u32 body = th.role_client[static_cast<u32>(duetos::drivers::video::ThemeRole::Settings)];
    return duetos::apps::settings::ResolveAppThemeSurface(body, th.desktop_bg, th.console_fg, th.taskbar_accent,
                                                          th.accent_peer, th.taskbar_bg, th.glass_alpha,
                                                          th.aurora_wallpaper);
}

void Append(char* line, u32& pos, u32 cap, const char* s)
{
    while (*s != '\0' && pos + 1 < cap)
    {
        line[pos++] = *s++;
    }
}

void AppendU(char* line, u32& pos, u32 cap, u64 v)
{
    char buf[24];
    u32 t = 0;
    if (v == 0)
    {
        buf[t++] = '0';
    }
    while (v != 0)
    {
        buf[t++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    }
    while (t != 0 && pos + 1 < cap)
    {
        line[pos++] = buf[--t];
    }
}

void AppendIp(char* line, u32& pos, u32 cap, duetos::net::Ipv4Address ip, u8 mask)
{
    for (u32 i = 0; i < 4; ++i)
    {
        AppendU(line, pos, cap, ip.octets[i]);
        if (i < 3 && pos + 1 < cap)
        {
            line[pos++] = '.';
        }
    }
    if (pos + 1 < cap)
    {
        line[pos++] = '/';
    }
    AppendU(line, pos, cap, mask);
}

const char* DirName(duetos::net::firewall::Direction d)
{
    return d == duetos::net::firewall::Direction::Ingress ? "IN " : "OUT";
}

const char* ProtoName(duetos::net::firewall::Proto p)
{
    using duetos::net::firewall::Proto;
    switch (p)
    {
    case Proto::Icmp:
        return "ICMP";
    case Proto::Tcp:
        return "TCP ";
    case Proto::Udp:
        return "UDP ";
    case Proto::Any:
    default:
        return "ANY ";
    }
}

// ---------------------------------------------------------------
// Pass D chrome: AppToolbar (back) + 1 AppButton (RFRSH) + 2
// AppLabels (header "DUETOS FIREWALL", footer hint). The toolbar
// surfaces a read-only refresh trigger so a fresh user has a
// discoverable affordance without memorising the kernel-shell
// `firewall` subcommands.
//
// Carve-outs that stay raw paint:
//   - DEFAULTS line: "DEFAULT IN=ALLOW OUT=ALLOW" — single
//     coloured row composed from FwDefaultPolicy() calls.
//   - STATS line: dim-coloured aggregated counters from
//     FwStatsRead().
//   - RULES table: variable-length multi-column block (IDX / DIR /
//     PROTO / SRC / DST / ACTION / HITS) with a section heading
//     and a dim column-header subline. Per-row colour varies
//     (ALLOW=green, DENY=red). AppListRow has no multi-column /
//     per-row colour model.
//   - CONNTRACK table: variable-length multi-column block (PROTO
//     STATE LOCAL PEER) with its own heading + column-header.
//   - RECENT DENIALS: variable-length list of dim-coloured deny
//     records (DIR PROTO SRC -> DST) with its own heading.
//   - EDIT HINT: dim-coloured footer-band caption pointing at the
//     kernel-shell `firewall` subcommand surface.
//   AppPanel / AppListRow / AppLabel have no multi-column /
//   section-header / per-row colour model and would lose the
//   tabular alignment + colour cues. The lists paint inside the
//   band DrawFn carves out between the (toolbar + header) at the
//   top and the AppLabel footer at the bottom.

constexpr u32 kFwToolbarH = 22U;
constexpr u32 kFwToolbarBtnH = 18U;
constexpr u32 kFwToolbarPadX = 4U;
constexpr u32 kFwToolbarPadY = 2U;
constexpr u32 kFwToolbarBtnCount = 1U + kFwToolbarTabCount;
constexpr u32 kFwHeaderH = kRowH + 6U;
constexpr u32 kFwFooterH = kRowH;

using duetos::drivers::video::ChromeTextRole;
using duetos::drivers::video::ChromeTextWeight;
using duetos::drivers::video::ThemeCurrent;
using duetos::drivers::video::app_widgets::AppButton;
using duetos::drivers::video::app_widgets::AppLabel;
using duetos::drivers::video::app_widgets::AppToolbar;
using duetos::drivers::video::app_widgets::Compose;
using duetos::drivers::video::app_widgets::Event;
using duetos::drivers::video::app_widgets::EventKind;
using duetos::drivers::video::app_widgets::EventResult;
using duetos::drivers::video::app_widgets::MakeWidgetGroup;
using duetos::drivers::video::app_widgets::Rect;

constinit char g_header_text[48] = {};
constinit char g_footer_text[80] = {};

void ClickRefresh();
void ClickTabAll();
void ClickTabRules();
void ClickTabConntrack();
void ClickTabDenials();

// Toolbar (back), then RFRSH + 4 read-only section tab AppButtons, then 2 AppLabels (header, footer).
constinit auto g_firewall = MakeWidgetGroup(AppToolbar{}, AppButton{}, AppButton{}, AppButton{}, AppButton{},
                                            AppButton{}, AppLabel{}, AppLabel{});

constinit bool g_firewall_bound = false;
constinit bool g_firewall_prev_left_down = false;
constinit bool g_firewall_self_test_passed = false;

AppButton* FwToolbarButton(u32 idx)
{
    auto& a = g_firewall.chain.tail; // btn[0]: RFRSH
    auto& b = a.tail;                // btn[1]: ALL
    auto& c = b.tail;                // btn[2]: RULES
    auto& d = c.tail;                // btn[3]: CONNTRACK
    auto& e = d.tail;                // btn[4]: DENIALS
    AppButton* btns[kFwToolbarBtnCount] = {&a.head, &b.head, &c.head, &d.head, &e.head};
    return (idx < kFwToolbarBtnCount) ? btns[idx] : &a.head;
}

AppLabel& FwHeaderLabel()
{
    return g_firewall.chain.tail.tail.tail.tail.tail.tail.head;
}
AppLabel& FwFooterLabel()
{
    return g_firewall.chain.tail.tail.tail.tail.tail.tail.tail.head;
}

void ApplyFirewallPalette()
{
    using duetos::drivers::video::BlendOver;
    using duetos::drivers::video::app_widgets::HasFlag;
    using duetos::drivers::video::app_widgets::WidgetStateFlags;

    const auto surf = FirewallSurface();
    const auto& th = ThemeCurrent();

    auto& toolbar = g_firewall.chain.head;
    toolbar.bg_rgb = surf.toolbar_bg;

    for (u32 i = 0; i < kFwToolbarBtnCount; ++i)
    {
        AppButton* btn = FwToolbarButton(i);
        const bool is_tab = (i >= 1U);
        const bool active = is_tab && (static_cast<u32>(g_active_tab) == (i - 1U));
        const bool hovered = HasFlag(btn->state.flags, WidgetStateFlags::Hover);
        btn->weight = active ? ChromeTextWeight::Bold : ChromeTextWeight::Regular;
        if (surf.aurora)
        {
            u32 bg = active ? surf.sel_bg : surf.surface_recess;
            if (hovered && !active)
                bg = BlendOver(bg, surf.header_fg, 32U);
            btn->bg_rgb = bg;
            btn->fg_rgb = active ? surf.sel_fg : (hovered ? surf.fg : surf.fg_muted);
        }
        else
        {
            btn->bg_rgb = active ? th.taskbar_accent : 0U;
            btn->fg_rgb = active ? duetos::apps::settings::PickContrastingInk(th.taskbar_accent, surf.fg) : 0x00101828U;
        }
    }

    auto& header = FwHeaderLabel();
    header.fg_rgb = surf.fg;
    header.bg_rgb = surf.bg;

    auto& footer = FwFooterLabel();
    footer.fg_rgb = surf.footer_fg;
    footer.bg_rgb = surf.footer_bg;
}

void BindFirewallOnce()
{
    if (g_firewall_bound)
        return;
    g_firewall_bound = true;

    static const char* const kLabels[kFwToolbarBtnCount] = {"RFRSH", "ALL", "RULES", "CONNTRACK", "DENIALS"};
    using ClickFn = void (*)();
    static constexpr ClickFn kClicks[kFwToolbarBtnCount] = {ClickRefresh, ClickTabAll, ClickTabRules, ClickTabConntrack,
                                                            ClickTabDenials};
    for (u32 i = 0; i < kFwToolbarBtnCount; ++i)
    {
        AppButton* btn = FwToolbarButton(i);
        btn->label = kLabels[i];
        btn->on_click = kClicks[i];
        btn->weight = ChromeTextWeight::Regular;
    }

    auto& header = FwHeaderLabel();
    header.text = g_header_text;
    header.role = ChromeTextRole::Body;
    header.weight = ChromeTextWeight::Bold;
    header.align_left = true;

    auto& footer = FwFooterLabel();
    footer.text = g_footer_text;
    footer.role = ChromeTextRole::Caption;
    footer.weight = ChromeTextWeight::Regular;
    footer.align_left = true;

    ApplyFirewallPalette();
}

void RebindFirewallBounds(u32 cx, u32 cy, u32 cw, u32 ch)
{
    auto& toolbar = g_firewall.chain.head;
    toolbar.bounds = Rect{cx, cy, cw, kFwToolbarH};

    for (u32 i = 0; i < kFwToolbarBtnCount; ++i)
    {
        const u32 bx = FirewallToolbarButtonX(cx, kFwToolbarPadX, i);
        const u32 bw = kFwBtnWidths[i];
        if (bx + bw <= cx + cw)
            FwToolbarButton(i)->bounds = Rect{bx, cy + kFwToolbarPadY, bw, kFwToolbarBtnH};
        else
            FwToolbarButton(i)->bounds = Rect{bx, cy + kFwToolbarPadY, 0U, 0U};
    }

    const u32 header_y = cy + kFwToolbarH;
    const u32 header_x_pad = kMargin;
    FwHeaderLabel().bounds =
        Rect{cx + header_x_pad, header_y, (cw > header_x_pad) ? cw - header_x_pad : cw, kFwHeaderH};

    const u32 fy = (ch > kFwFooterH) ? cy + ch - kFwFooterH : cy;
    const u32 fw = (cw > kPad) ? cw - kPad : cw;
    FwFooterLabel().bounds = Rect{cx + kPad, fy, fw, kFwFooterH};
}

void RefreshFirewallHeader()
{
    static const char* const kHeaders[kFwToolbarTabCount] = {
        "DUETOS FIREWALL - ALL",
        "DUETOS FIREWALL - RULES",
        "DUETOS FIREWALL - CONNTRACK",
        "DUETOS FIREWALL - DENIALS",
    };
    const u32 tidx = static_cast<u32>(g_active_tab);
    const char* src = (tidx < kFwToolbarTabCount) ? kHeaders[tidx] : "DUETOS FIREWALL";
    u32 i = 0;
    for (; src[i] != '\0' && i + 1 < sizeof(g_header_text); ++i)
        g_header_text[i] = src[i];
    g_header_text[i] = '\0';
}

void RefreshFirewallFooter()
{
    static const char kHint[] = "Wheel:scroll  Tabs:ALL/RULES/CONN/DENY  Edit: firewall shell";
    u32 i = 0;
    for (; kHint[i] != '\0' && i + 1 < sizeof(g_footer_text); ++i)
        g_footer_text[i] = kHint[i];
    g_footer_text[i] = '\0';
}

void ClickTabAll()
{
    g_active_tab = FirewallTab::All;
    g_fw_scroll_row = 0U;
}
void ClickTabRules()
{
    g_active_tab = FirewallTab::Rules;
    g_fw_scroll_row = 0U;
}
void ClickTabConntrack()
{
    g_active_tab = FirewallTab::Conntrack;
    g_fw_scroll_row = 0U;
}
void ClickTabDenials()
{
    g_active_tab = FirewallTab::Denials;
    g_fw_scroll_row = 0U;
}

// ----- Pass D click trampoline ---------------------------------
// AppButton::on_click is a plain `void (*)()` so the constinit
// g_firewall above captures it by function-pointer value. RFRSH
// is intentionally read-only: it touches FwStatsRead +
// FwSnapshot (both read-only) so the snapshot the next paint
// reads is current, and posts a notify so the user gets visual
// confirmation. We deliberately do NOT bind destructive actions
// (FwRemove / FwReset / FwSetDefaultPolicy) to the toolbar —
// rule editing is gated behind the kernel shell with
// `kCapNetAdmin`, and the toolbar must never grant unprivileged
// rule edits.

void ClickRefresh()
{
    // Touch the read-only snapshot APIs so any lazy backing
    // store warms up before the next paint. Both calls are
    // side-effect-free at the firewall module's contract.
    (void)duetos::net::firewall::FwStatsRead();
    duetos::net::firewall::Rule snap_unused[duetos::net::firewall::kFwMaxRules];
    (void)duetos::net::firewall::FwSnapshot(snap_unused, duetos::net::firewall::kFwMaxRules);
    duetos::drivers::video::NotifyShow("firewall: refreshed");
}

// Paint the raw firewall content inside the band DrawFn carves out
// between (toolbar + header) at the top and AppLabel footer at the bottom.
void PaintFirewallContent(u32 cx, u32 cy, u32 cw, u32 ch)
{
    using duetos::drivers::video::FramebufferDrawString;
    using duetos::drivers::video::FramebufferFillRect;
    const auto surf = FirewallSurface();
    const u32 bg = surf.bg;
    const u32 fg = surf.fg;
    const u32 fg_dim = surf.fg_muted;
    const u32 hdr_fg = surf.header_fg;
    const u32 allow_fg = surf.ok_fg;
    const u32 deny_fg = surf.danger_fg;

    FramebufferFillRect(cx, cy, cw, ch, bg);
    const u32 visible_rows = ch / kRowH;
    if (visible_rows == 0U)
        return;

    u32 row = 0U;
    u32 drawn = 0U;
    const u32 max_chars = (cw > 2U * kMargin) ? ((cw - 2U * kMargin) / 8U) : 0U;
    auto emit = [&](const char* txt, u32 col)
    {
        if (row >= g_fw_scroll_row && drawn < visible_rows && max_chars > 0U && txt != nullptr)
        {
            char clipped[128];
            const u32 cap = (max_chars < sizeof(clipped) - 1U) ? max_chars : (sizeof(clipped) - 1U);
            u32 len = 0U;
            while (len < cap && txt[len] != '\0')
            {
                clipped[len] = txt[len];
                ++len;
            }
            clipped[len] = '\0';
            FramebufferDrawString(cx + kMargin, cy + drawn * kRowH, clipped, col, bg);
            ++drawn;
        }
        ++row;
    };

    char line[120];
    u32 pos = 0;

    if (g_active_tab == FirewallTab::All || g_active_tab == FirewallTab::Rules)
    {
        pos = 0;
        Append(line, pos, sizeof(line), "DEFAULT IN=");
        Append(line, pos, sizeof(line),
               duetos::net::firewall::FwDefaultPolicy(duetos::net::firewall::Direction::Ingress) ==
                       duetos::net::firewall::Action::Allow
                   ? "ALLOW"
                   : "DENY");
        Append(line, pos, sizeof(line), " OUT=");
        Append(line, pos, sizeof(line),
               duetos::net::firewall::FwDefaultPolicy(duetos::net::firewall::Direction::Egress) ==
                       duetos::net::firewall::Action::Allow
                   ? "ALLOW"
                   : "DENY");
        line[pos] = '\0';
        emit(line, fg);

        const duetos::net::firewall::Stats stats = duetos::net::firewall::FwStatsRead();
        pos = 0;
        Append(line, pos, sizeof(line), "STATS    IN: ");
        AppendU(line, pos, sizeof(line), stats.ingress_checked);
        Append(line, pos, sizeof(line), " chk/");
        AppendU(line, pos, sizeof(line), stats.ingress_denied);
        Append(line, pos, sizeof(line), " deny  OUT: ");
        AppendU(line, pos, sizeof(line), stats.egress_checked);
        Append(line, pos, sizeof(line), " chk/");
        AppendU(line, pos, sizeof(line), stats.egress_denied);
        Append(line, pos, sizeof(line), " deny");
        line[pos] = '\0';
        emit(line, fg_dim);

        emit("RULES (first match wins)", hdr_fg);
        emit("IDX  DIR PROTO SRC                DST                ACTION HITS", fg_dim);
        {
            duetos::net::firewall::Rule snap[duetos::net::firewall::kFwMaxRules];
            const u32 n = duetos::net::firewall::FwSnapshot(snap, duetos::net::firewall::kFwMaxRules);
            bool any = false;
            for (u32 i = 0; i < n; ++i)
            {
                if (!snap[i].active)
                    continue;
                any = true;
                pos = 0;
                if (i < 10)
                    line[pos++] = ' ';
                AppendU(line, pos, sizeof(line), i);
                Append(line, pos, sizeof(line), "   ");
                Append(line, pos, sizeof(line), DirName(snap[i].dir));
                line[pos++] = ' ';
                Append(line, pos, sizeof(line), ProtoName(snap[i].proto));
                line[pos++] = ' ';
                const u32 src_start = pos;
                AppendIp(line, pos, sizeof(line), snap[i].src.addr, snap[i].src.mask_bits);
                while (pos - src_start < 18 && pos + 1 < sizeof(line))
                    line[pos++] = ' ';
                line[pos++] = ' ';
                const u32 dst_start = pos;
                AppendIp(line, pos, sizeof(line), snap[i].dst.addr, snap[i].dst.mask_bits);
                while (pos - dst_start < 18 && pos + 1 < sizeof(line))
                    line[pos++] = ' ';
                line[pos++] = ' ';
                const bool allow = snap[i].action == duetos::net::firewall::Action::Allow;
                Append(line, pos, sizeof(line), allow ? "ALLOW " : "DENY  ");
                line[pos++] = ' ';
                AppendU(line, pos, sizeof(line), snap[i].hits);
                line[pos] = '\0';
                emit(line, allow ? allow_fg : deny_fg);
            }
            if (!any)
                emit("  (no active rules - only defaults apply)", fg_dim);
        }
    }

    if (g_active_tab == FirewallTab::All || g_active_tab == FirewallTab::Conntrack)
    {
        if (g_active_tab == FirewallTab::All)
            emit("", fg_dim);
        emit("CONNTRACK (active)", hdr_fg);
        emit("PROTO STATE LOCAL                   PEER", fg_dim);
        {
            duetos::net::firewall::ConntrackEntry ct[duetos::net::firewall::kConntrackCap];
            const u32 ct_n = duetos::net::firewall::ConntrackSnapshot(ct, duetos::net::firewall::kConntrackCap);
            if (ct_n == 0)
            {
                emit("  (no active conntrack entries)", fg_dim);
            }
            else
            {
                const u32 ct_show = (g_active_tab == FirewallTab::All && ct_n > 6U) ? 6U : ct_n;
                for (u32 i = 0; i < ct_show; ++i)
                {
                    const auto& e = ct[i];
                    pos = 0;
                    Append(line, pos, sizeof(line), ProtoName(e.proto));
                    line[pos++] = ' ';
                    Append(line, pos, sizeof(line), duetos::net::firewall::TcpStateName(e.tcp_state));
                    Append(line, pos, sizeof(line), "    ");
                    const u32 lstart = pos;
                    AppendIp(line, pos, sizeof(line), e.local_ip, 32);
                    if (pos < sizeof(line) - 1)
                        line[pos++] = ':';
                    AppendU(line, pos, sizeof(line), e.local_port);
                    while (pos - lstart < 21 && pos + 1 < sizeof(line))
                        line[pos++] = ' ';
                    line[pos++] = ' ';
                    AppendIp(line, pos, sizeof(line), e.peer_ip, 32);
                    if (pos < sizeof(line) - 1)
                        line[pos++] = ':';
                    AppendU(line, pos, sizeof(line), e.peer_port);
                    line[pos] = '\0';
                    emit(line, fg);
                }
            }
        }
    }

    if (g_active_tab == FirewallTab::All || g_active_tab == FirewallTab::Denials)
    {
        if (g_active_tab == FirewallTab::All)
            emit("", fg_dim);
        emit("RECENT DENIALS", hdr_fg);
        {
            duetos::net::firewall::DenialRecord dl[duetos::net::firewall::kFwLogCap];
            const u32 dl_n = duetos::net::firewall::FwLogSnapshot(dl, duetos::net::firewall::kFwLogCap);
            if (dl_n == 0)
            {
                emit("  (no denials recorded)", fg_dim);
            }
            else
            {
                const u32 dl_show = (g_active_tab == FirewallTab::All && dl_n > 6U) ? 6U : dl_n;
                const u32 dl_start = dl_n - dl_show;
                for (u32 i = dl_start; i < dl_n; ++i)
                {
                    const auto& r = dl[i];
                    pos = 0;
                    Append(line, pos, sizeof(line), DirName(r.dir));
                    line[pos++] = ' ';
                    Append(line, pos, sizeof(line), ProtoName(r.proto));
                    line[pos++] = ' ';
                    AppendIp(line, pos, sizeof(line), r.src_ip, 32);
                    if (pos < sizeof(line) - 1)
                        line[pos++] = ':';
                    AppendU(line, pos, sizeof(line), r.src_port);
                    Append(line, pos, sizeof(line), " -> ");
                    AppendIp(line, pos, sizeof(line), r.dst_ip, 32);
                    if (pos < sizeof(line) - 1)
                        line[pos++] = ':';
                    AppendU(line, pos, sizeof(line), r.dst_port);
                    line[pos] = '\0';
                    emit(line, deny_fg);
                }
            }
        }
    }

    g_fw_last_total_rows = row;
    const u32 max_scroll = (row > visible_rows) ? (row - visible_rows) : 0U;
    if (g_fw_scroll_row > max_scroll)
        g_fw_scroll_row = max_scroll;

    if (row > visible_rows && cw >= 8U)
    {
        const u32 sb_x = cx + cw - 3U;
        FramebufferFillRect(sb_x, cy, 3U, ch, surf.surface_recess);
        u32 thumb_h = (ch * visible_rows) / row;
        if (thumb_h < 10U)
            thumb_h = 10U;
        if (thumb_h > ch)
            thumb_h = ch;
        const u32 thumb_y = cy + ((max_scroll > 0U) ? ((ch - thumb_h) * g_fw_scroll_row) / max_scroll : 0U);
        FramebufferFillRect(sb_x, thumb_y, 3U, thumb_h, surf.fg_dim);
    }
}

u32 CountRowsForCurrentTab()
{
    u32 total = 0U;
    if (g_active_tab == FirewallTab::All || g_active_tab == FirewallTab::Rules)
    {
        total += 4U; // defaults, stats, header, col-hdr
        duetos::net::firewall::Rule snap[duetos::net::firewall::kFwMaxRules];
        const u32 n = duetos::net::firewall::FwSnapshot(snap, duetos::net::firewall::kFwMaxRules);
        u32 active_n = 0U;
        for (u32 i = 0; i < n; ++i)
        {
            if (snap[i].active)
                ++active_n;
        }
        total += (active_n > 0U) ? active_n : 1U;
    }
    if (g_active_tab == FirewallTab::All || g_active_tab == FirewallTab::Conntrack)
    {
        if (g_active_tab == FirewallTab::All)
            total += 1U;
        total += 2U;
        duetos::net::firewall::ConntrackEntry ct[duetos::net::firewall::kConntrackCap];
        const u32 ct_n = duetos::net::firewall::ConntrackSnapshot(ct, duetos::net::firewall::kConntrackCap);
        const u32 ct_show = (ct_n == 0U) ? 1U : ((g_active_tab == FirewallTab::All && ct_n > 6U) ? 6U : ct_n);
        total += ct_show;
    }
    if (g_active_tab == FirewallTab::All || g_active_tab == FirewallTab::Denials)
    {
        if (g_active_tab == FirewallTab::All)
            total += 1U;
        total += 1U;
        duetos::net::firewall::DenialRecord dl[duetos::net::firewall::kFwLogCap];
        const u32 dl_n = duetos::net::firewall::FwLogSnapshot(dl, duetos::net::firewall::kFwLogCap);
        const u32 dl_show = (dl_n == 0U) ? 1U : ((g_active_tab == FirewallTab::All && dl_n > 6U) ? 6U : dl_n);
        total += dl_show;
    }
    return total;
}

void OnWheel(duetos::i32 dz, duetos::u8 modifiers)
{
    if (dz == 0 || g_handle == duetos::drivers::video::kWindowInvalid)
        return;
    u32 cx = 0, cy = 0, cw = 0, ch = 0;
    if (!duetos::drivers::video::WindowGetClientRect(g_handle, &cx, &cy, &cw, &ch))
        return;
    const u32 top_band = kFwToolbarH + kFwHeaderH;
    const u32 bot_band = kFwFooterH + kPad;
    const u32 list_h = (ch > top_band + bot_band) ? (ch - top_band - bot_band) : 0U;
    const u32 visible_rows = list_h / kRowH;
    const u32 total_rows = CountRowsForCurrentTab();
    g_fw_last_total_rows = total_rows;
    const u32 step = (modifiers & duetos::drivers::input::kKeyModShift) ? 1U : ux::kSmoothWheelRowsPerNotch;
    g_fw_scroll_row = ux::WheelStepViewTop(g_fw_scroll_row, total_rows, visible_rows, dz, step);
}

void DrawFn(u32 cx, u32 cy, u32 cw, u32 ch, void* /*cookie*/)
{
    using duetos::drivers::video::FramebufferDrawRoundRect;
    using duetos::drivers::video::FramebufferFillRect;
    using duetos::drivers::video::app_widgets::HasFlag;
    using duetos::drivers::video::app_widgets::WidgetStateFlags;
    const auto surf = FirewallSurface();
    FramebufferFillRect(cx, cy, cw, ch, surf.bg);
    const u32 fy_band = (ch > kFwFooterH + 2U) ? (cy + ch - kFwFooterH - 2U) : cy;
    FramebufferFillRect(cx, fy_band, cw, kFwFooterH + 2U, surf.footer_bg);
    FramebufferFillRect(cx, fy_band, cw, 1U, surf.surface_line);

    BindFirewallOnce();
    ApplyFirewallPalette();
    RefreshFirewallHeader();
    RefreshFirewallFooter();
    RebindFirewallBounds(cx, cy, cw, ch);

    Compose compose_ctx{};
    g_firewall.PaintAll(compose_ctx);

    if (surf.aurora)
    {
        for (u32 i = 1U; i < kFwToolbarBtnCount; ++i)
        {
            AppButton* btn = FwToolbarButton(i);
            const bool active = (static_cast<u32>(g_active_tab) == (i - 1U));
            const bool hovered = HasFlag(btn->state.flags, WidgetStateFlags::Hover);
            if ((active || hovered) && btn->bounds.w > 0U)
            {
                FramebufferDrawRoundRect(btn->bounds.x, btn->bounds.y, btn->bounds.w, btn->bounds.h, 4U,
                                         active ? surf.header_fg : surf.surface_line);
            }
        }
    }

    const u32 top_band = kFwToolbarH + kFwHeaderH;
    const u32 bot_band = kFwFooterH + kPad;
    const u32 list_x = cx;
    const u32 list_y = cy + top_band;
    const u32 list_w = cw;
    const u32 list_h = (ch > top_band + bot_band) ? (ch - top_band - bot_band) : 0;
    if (list_h > 0)
    {
        PaintFirewallContent(list_x, list_y, list_w, list_h);
    }
}

} // namespace

void FirewallInit(duetos::drivers::video::WindowHandle handle)
{
    g_handle = handle;
    duetos::drivers::video::WindowSetContentDraw(handle, DrawFn, nullptr);
    duetos::drivers::video::WindowSetWheelHandler(handle, OnWheel);
    BindFirewallOnce();
}

duetos::drivers::video::WindowHandle FirewallWindow()
{
    return g_handle;
}

void FirewallSelfTest()
{
    using arch::SerialWrite;
    bool ok = true;

    // Compute checks on the line composers the content band
    // depends on.
    char line[64];
    u32 pos = 0;
    Append(line, pos, sizeof(line), "DEFAULT IN=");
    Append(line, pos, sizeof(line), "ALLOW");
    line[pos] = '\0';
    ok = ok && line[0] == 'D' && line[8] == 'I' && line[11] == 'A';

    pos = 0;
    AppendU(line, pos, sizeof(line), 0u);
    AppendU(line, pos, sizeof(line), 12345u);
    line[pos] = '\0';
    ok = ok && line[0] == '0' && line[1] == '1' && line[2] == '2' && line[3] == '3' && line[4] == '4' && line[5] == '5';

    pos = 0;
    duetos::net::Ipv4Address ip{};
    ip.octets[0] = 192;
    ip.octets[1] = 168;
    ip.octets[2] = 1;
    ip.octets[3] = 7;
    AppendIp(line, pos, sizeof(line), ip, 24);
    line[pos] = '\0';
    // Expect "192.168.1.7/24"
    ok = ok && line[0] == '1' && line[1] == '9' && line[2] == '2' && line[3] == '.';
    ok = ok && line[pos - 3] == '/' && line[pos - 2] == '2' && line[pos - 1] == '4';

    // Direction / proto name table sanity.
    ok = ok && DirName(duetos::net::firewall::Direction::Ingress)[0] == 'I';
    ok = ok && DirName(duetos::net::firewall::Direction::Egress)[0] == 'O';
    ok = ok && ProtoName(duetos::net::firewall::Proto::Tcp)[0] == 'T';
    ok = ok && ProtoName(duetos::net::firewall::Proto::Udp)[0] == 'U';
    ok = ok && ProtoName(duetos::net::firewall::Proto::Icmp)[0] == 'I';
    ok = ok && ProtoName(duetos::net::firewall::Proto::Any)[0] == 'A';

    // Pass D: drive a synthetic click on the RFRSH toolbar button
    // via the WidgetGroup dispatch chain. ClickRefresh only calls
    // read-only firewall snapshot APIs + NotifyShow — it never
    // mutates the rule table, default policies, or conntrack
    // state, so this self-test is safe to run unconditionally at
    // boot.
    BindFirewallOnce();
    // Anchor the toolbar at (0, 22, 440, 218) — same shape
    // boot_bringup.cpp registers the live Firewall window with
    // (440x240 minus 22 px title bar). RFRSH is action index 0.
    RebindFirewallBounds(0U, 22U, 440U, 218U);
    constexpr u32 kRfrshIdx = 0U;
    const u32 nx = FirewallToolbarButtonX(0U, kFwToolbarPadX, kRfrshIdx) + kFwBtnWidths[kRfrshIdx] / 2U;
    const u32 ny = 22U + kFwToolbarPadY + kFwToolbarBtnH / 2U;
    const Event n_move{EventKind::MouseMove, nx, ny, 0U, 0U};
    const Event n_down{EventKind::MouseDown, nx, ny, 0U, 0U};
    const Event n_up{EventKind::MouseUp, nx, ny, 0U, 0U};

    // Capture the pre-click stats counters. RFRSH must NOT
    // mutate them — read-only snapshot reads only.
    const duetos::net::firewall::Stats stats_before = duetos::net::firewall::FwStatsRead();
    const u64 log_before = duetos::net::firewall::FwLogTotalCount();

    if (g_firewall.DispatchEvent(n_move) != EventResult::Consumed)
        ok = false;
    if (g_firewall.DispatchEvent(n_down) != EventResult::Consumed)
        ok = false;
    if (g_firewall.DispatchEvent(n_up) != EventResult::Consumed)
        ok = false;

    const FirewallTab saved_tab = g_active_tab;
    const u32 saved_scroll = g_fw_scroll_row;
    for (u32 tidx = 1U; tidx < kFwToolbarBtnCount; ++tidx)
    {
        const u32 tx = FirewallToolbarButtonX(0U, kFwToolbarPadX, tidx) + kFwBtnWidths[tidx] / 2U;
        const Event tm{EventKind::MouseMove, tx, ny, 0U, 0U};
        const Event td{EventKind::MouseDown, tx, ny, 0U, 0U};
        const Event tu{EventKind::MouseUp, tx, ny, 0U, 0U};
        if (g_firewall.DispatchEvent(tm) != EventResult::Consumed)
            ok = false;
        if (g_firewall.DispatchEvent(td) != EventResult::Consumed)
            ok = false;
        if (g_firewall.DispatchEvent(tu) != EventResult::Consumed)
            ok = false;
        if (static_cast<u32>(g_active_tab) != (tidx - 1U))
            ok = false;
    }
    g_active_tab = saved_tab;
    g_fw_scroll_row = saved_scroll;

    const duetos::net::firewall::Stats stats_after = duetos::net::firewall::FwStatsRead();
    const u64 log_after = duetos::net::firewall::FwLogTotalCount();
    // Read-only contract: RFRSH and section tabs must not have touched any mutable counter.
    if (stats_before.ingress_checked != stats_after.ingress_checked)
        ok = false;
    if (stats_before.ingress_denied != stats_after.ingress_denied)
        ok = false;
    if (stats_before.egress_checked != stats_after.egress_checked)
        ok = false;
    if (stats_before.egress_denied != stats_after.egress_denied)
        ok = false;
    if (log_before != log_after)
        ok = false;

    // Header / footer composers must produce non-empty text
    // after a refresh.
    RefreshFirewallHeader();
    if (g_header_text[0] == '\0')
        ok = false;
    RefreshFirewallFooter();
    if (g_footer_text[0] == '\0')
        ok = false;

    g_firewall_self_test_passed = ok;
    SerialWrite(ok ? "[firewall-selftest] PASS\n" : "[firewall-selftest] FAIL\n");
}

bool FirewallSelfTestPassed()
{
    return g_firewall_self_test_passed;
}

void FirewallMouseInput(duetos::u32 cx, duetos::u32 cy, duetos::u8 button_mask)
{
    using duetos::drivers::input::kMouseButtonLeft;
    if (g_handle == duetos::drivers::video::kWindowInvalid)
        return;
    duetos::u32 client_x = 0, client_y = 0, client_w = 0, client_h = 0;
    if (!duetos::drivers::video::WindowGetClientRect(g_handle, &client_x, &client_y, &client_w, &client_h))
        return;
    if (client_w == 0 || client_h == 0)
        return;
    BindFirewallOnce();
    ApplyFirewallPalette();
    RebindFirewallBounds(client_x, client_y, client_w, client_h);

    const bool left_down = (button_mask & kMouseButtonLeft) != 0;
    const bool press_edge = left_down && !g_firewall_prev_left_down;
    const bool release_edge = !left_down && g_firewall_prev_left_down;
    g_firewall_prev_left_down = left_down;

    const bool inside_window =
        (cx >= client_x && cx < client_x + client_w && cy >= client_y && cy < client_y + client_h);
    if (inside_window)
    {
        const Event m{EventKind::MouseMove, cx, cy, 0U, 0U};
        g_firewall.DispatchEvent(m);
    }
    if (press_edge && inside_window)
    {
        // Carve-out: the raw firewall content (defaults / stats /
        // rules / conntrack / denials) sits below the toolbar /
        // header rows the WidgetGroup owns. DispatchEvent's
        // hit-test naturally short-circuits when the click misses
        // the toolbar bounds — the content tables have no per-row
        // click semantics in v0 (selection / detail is not
        // implemented; rule editing is gated to the kernel shell
        // with kCapNetAdmin). MouseDown still fires for the
        // toolbar Pressed-state visual.
        const Event d{EventKind::MouseDown, cx, cy, 0U, 0U};
        g_firewall.DispatchEvent(d);
    }
    if (release_edge)
    {
        // Always dispatch MouseUp so a button pressed inside the
        // toolbar and dragged off clears its Pressed flag.
        const Event u{EventKind::MouseUp, cx, cy, 0U, 0U};
        g_firewall.DispatchEvent(u);
    }
}

} // namespace duetos::apps::firewall
