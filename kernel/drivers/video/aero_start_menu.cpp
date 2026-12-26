#include "drivers/video/aero_start_menu.h"

#include "drivers/input/input_source.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/contrast.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/shadow.h"
#include "drivers/video/start_menu_apps.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"
#include "drivers/video/wallpaper_aurora.h"
#include "drivers/video/widget.h"
#include "security/auth.h"

namespace duetos::drivers::video
{

static_assert(kAeroStartKeyEsc == static_cast<u16>(input::kKeyEsc), "Esc key mismatch");
static_assert(kAeroStartKeyBackspace == static_cast<u16>(input::kKeyBackspace), "Backspace key mismatch");
static_assert(kAeroStartKeyTab == static_cast<u16>(input::kKeyTab), "Tab key mismatch");
static_assert(kAeroStartKeyEnter == static_cast<u16>(input::kKeyEnter), "Enter key mismatch");
static_assert(kAeroStartKeyArrowUp == static_cast<u16>(input::kKeyArrowUp), "ArrowUp key mismatch");
static_assert(kAeroStartKeyArrowDown == static_cast<u16>(input::kKeyArrowDown), "ArrowDown key mismatch");
static_assert(kAeroStartKeyArrowLeft == static_cast<u16>(input::kKeyArrowLeft), "ArrowLeft key mismatch");
static_assert(kAeroStartKeyArrowRight == static_cast<u16>(input::kKeyArrowRight), "ArrowRight key mismatch");
static_assert(kAeroStartKeyDelete == static_cast<u16>(input::kKeyDelete), "Delete key mismatch");

namespace
{

constinit AeroStartMenuState g_state{};
constinit bool g_initialized = false;
constinit u32 g_anchor_x = 10u;
constinit AeroStartMenuLayout g_last_layout{};
// Lines that opened or fed the menu since it last opened (input_source.h).
// Compositor-lock state, like g_state.
constinit input::OverlayLineTaint g_menu_line{};

void EnsureInitialized()
{
    if (!g_initialized)
    {
        g_state.ResetDefaults();
        g_initialized = true;
    }
}

u32 AbiAccentRgb(u8 abi_kind, bool light_surface)
{
    ShellAbiKind k = ShellAbiKind::Duet;
    if (abi_kind == kAeroStartAbiPe64)
    {
        k = ShellAbiKind::Pe64;
    }
    else if (abi_kind == kAeroStartAbiElf)
    {
        k = ShellAbiKind::Elf;
    }
    return ShellAbiAccentColor(k, light_surface) & 0x00FFFFFFu;
}

AeroStartMenuLayout CurrentLayout()
{
    if (!FramebufferAvailable())
    {
        return {};
    }
    const auto info = FramebufferGet();
    const ShellStyleConfig& style = ShellStyleCurrent();
    const bool centered = (style.taskbar_align == ShellTaskbarAlign::Centered);
    const u32 tb_h = (TaskbarHeight() > 0u) ? TaskbarHeight() : 44u;
    const u32 top_h = ShellTopStripHeight();
    u32 sx = g_anchor_x;
    u32 sy = 0u;
    u32 sw = 0u;
    u32 sh = 0u;
    TaskbarStartBounds(&sx, &sy, &sw, &sh);
    const u32 anchor = (sw > 0u) ? sx : g_anchor_x;
    return ComputeAeroStartMenuLayout(info.width, info.height, anchor, tb_h, top_h, centered);
}

void DrawClippedText(ChromeTextRole role, u32 x, u32 y, u32 max_w, const char* text, u32 fg, u32 bg,
                     ChromeTextWeight weight = ChromeTextWeight::Regular)
{
    if (text == nullptr || text[0] == '\0' || max_w == 0u)
    {
        return;
    }
    if (ChromeTextMeasure(role, text, weight) <= max_w)
    {
        ChromeTextDraw(role, x, y, text, fg, bg, weight);
        return;
    }
    char buf[kAeroStartLabelCap] = {};
    u32 n = 0u;
    while (text[n] != '\0' && n + 1u < sizeof(buf))
    {
        buf[n] = text[n];
        ++n;
    }
    buf[n] = '\0';
    while (n > 2u)
    {
        buf[n - 1u] = '.';
        buf[n - 2u] = '.';
        buf[n] = '\0';
        if (ChromeTextMeasure(role, buf, weight) <= max_w)
        {
            break;
        }
        --n;
    }
    ChromeTextDraw(role, x, y, buf, fg, bg, weight);
}

void DrawPowerButton(const AeroStartRect& r, const char* label, bool hovered, bool danger, bool light, u32 panel_bg)
{
    if (r.w == 0u || r.h == 0u)
    {
        return;
    }
    const u32 base_argb =
        hovered ? (danger ? 0x66EF4444u : (light ? 0x440EA5E9u : 0x4038BDF8u)) : (light ? 0x240F172Au : 0x1EFFFFFFu);
    const u32 border_rgb = hovered ? (danger ? 0x00F87171u : 0x0038BDF8u) : (light ? 0x0094A3B8u : 0x00334155u);
    const u32 text_rgb = (hovered && danger) ? 0x00FFFFFFu : (light ? 0x000F172Au : 0x00E2E8F0u);
    const u32 bg_approx = BlendOver(panel_bg, base_argb & 0x00FFFFFFu, static_cast<u8>((base_argb >> 24) & 0xFFu));

    FramebufferBlendRoundRect(r.x, r.y, r.w, r.h, 6u, base_argb);
    FramebufferDrawRoundRect(r.x, r.y, r.w, r.h, 6u, border_rgb);
    const u32 tw = ChromeTextMeasure(ChromeTextRole::Caption, label);
    const u32 tx = r.x + ((r.w > tw) ? (r.w - tw) / 2u : 2u);
    const u32 ty = r.y + ((r.h > 11u) ? (r.h - 11u) / 2u : 2u);
    ChromeTextDraw(ChromeTextRole::Caption, tx, ty, label, text_rgb, bg_approx);
}

} // namespace

void AeroStartMenuRefreshUserApps()
{
    EnsureInitialized();
    g_state.ResetDefaults();

    // Append discovered `/APPS/*.MNF` manifest shortcuts (PE64 / ELF / Role).
    const u32 count = StartMenuAppCount();
    for (u32 i = 0u; i < count; ++i)
    {
        StartMenuAppInfo info{};
        if (!StartMenuAppAt(i, &info) || info.label == nullptr)
        {
            continue;
        }
        const u8 abi = static_cast<u8>(info.abi);
        const char* kw = (abi == kAeroStartAbiPe64)
                             ? "pe64 win32 exe user app"
                             : ((abi == kAeroStartAbiElf) ? "elf linux user app" : "duet native user app");
        g_state.AddInstalledMenuApp(info.label, kw, info.action_id, abi, info.pinned);
    }

    // Surface live open windows in Recent/Open docs if any exist.
    u32 live_added = 0u;
    const u32 win_count = WindowRegistryCount();
    for (u32 i = 0u; i < win_count && live_added < kAeroStartRecentMax; ++i)
    {
        if (!WindowIsAlive(i))
        {
            continue;
        }
        const char* title = WindowTitle(i);
        if (title == nullptr || title[0] == '\0')
        {
            continue;
        }
        if (live_added == 0u)
        {
            g_state.ClearRecentDocs();
        }
        const u8 abi = TaskbarClassifyTitleAbi(title, WindowOwnerPid(i));
        g_state.AddRecentDoc(title, title, abi);
        ++live_added;
    }

    g_state.RebuildFiltered();
}

void AeroStartMenuOpen(u32 anchor_x)
{
    g_menu_line.Open(input::CurrentDesktopInputSource());
    g_anchor_x = anchor_x;
    AeroStartMenuRefreshUserApps();
    // The footer shows who is signed in (display only; an empty name keeps
    // the neutral default). It used to be a fixed string.
    g_state.SetUserLabel(core::AuthCurrentUserName());
    g_state.Open();
    g_last_layout = CurrentLayout();
}

void AeroStartMenuClose()
{
    if (!g_initialized)
    {
        return;
    }
    g_state.Close(true);
    FramebufferDropSnapshot();
}

void AeroStartMenuResetForLogout()
{
    g_menu_line = {};
    if (!g_initialized)
    {
        return; // never opened: nothing of any session is in it
    }
    g_state.ResetForLogout();
    FramebufferDropSnapshot();
}

void AeroStartMenuToggle(u32 anchor_x)
{
    if (AeroStartMenuIsOpen())
    {
        AeroStartMenuClose();
    }
    else
    {
        AeroStartMenuOpen(anchor_x);
    }
}

bool AeroStartMenuIsOpen()
{
    return g_initialized && g_state.IsOpen();
}

void AeroStartMenuRedraw()
{
    if (!AeroStartMenuIsOpen() || !FramebufferAvailable())
    {
        return;
    }
    const AeroStartMenuLayout lay = CurrentLayout();
    g_last_layout = lay;
    if (lay.panel.w == 0u || lay.panel.h == 0u)
    {
        return;
    }

    const bool light = (ThemeCurrentId() == ThemeId::DuetAeroLight);
    const ShellStyleConfig& style = ShellStyleCurrent();
    const u32 px = lay.panel.x;
    const u32 py = lay.panel.y;
    const u32 pw = lay.panel.w;
    const u32 ph = lay.panel.h;
    constexpr u32 kPanelRadius = 10u;

    const u32 panel_bg_rgb = light ? 0x00DCEAF8u : 0x000F1624u;
    const u32 panel_tint_argb = light ? 0xD8DCEAF8u : 0xDE0F1624u;
    const u32 border_rgb = light ? 0x00B8CBE0u : 0x00324764u;
    const u32 text_primary = light ? 0x000F172Au : 0x00E6EDF7u;
    const u32 text_muted = light ? 0x00475569u : 0x0094A3B8u;
    const u32 accent_rgb = light ? 0x000284C7u : 0x0038BDF8u;

    // Soft elevated drop shadow under the floating glass panel.
    if (ThemeTactilityEffective())
    {
        const u8 sh_alpha = light ? 72u : 132u;
        RenderSoftShadow(static_cast<i32>(px), static_cast<i32>(py), pw, ph, 16u, sh_alpha, 0x00000000u);
    }

    // Frosted glass panel surface: O(1) pre-blurred wallpaper or live blur fallback.
    if (style.glass_refraction == ShellGlassMode::Preblurred && AuroraWallpaperHasPreblurred())
    {
        AuroraWallpaperBlitPreblurredGlass(px, py, pw, ph, panel_tint_argb, light ? 216u : 222u);
    }
    else if (style.glass_refraction == ShellGlassMode::LiveFrosted)
    {
        FramebufferApplyBackdropBlur(px, py, pw, ph, 6u, 1u, panel_tint_argb, kPanelRadius);
    }
    else
    {
        FramebufferFillRoundRect(px, py, pw, ph, kPanelRadius, panel_bg_rgb);
    }

    FramebufferDrawRoundRect(px, py, pw, ph, kPanelRadius, border_rgb);
    // Crisp 1px Aero top specular highlight along the upper edge.
    if (pw > 2u * kPanelRadius)
    {
        FramebufferBlendFill(px + kPanelRadius, py + 1u, pw - 2u * kPanelRadius, 1u, light ? 0xF0FFFFFFu : 0x47FFFFFFu);
    }

    // --- Header command/search bar ---
    {
        const AeroStartRect& sb = lay.search_bar;
        const u32 sb_argb = light ? 0xB8FFFFFFu : 0x22FFFFFFu;
        const u32 sb_border = (g_state.QueryLength() > 0u) ? accent_rgb : (light ? 0x0094A3B8u : 0x003B5270u);
        const u32 sb_bg = BlendOver(panel_bg_rgb, sb_argb & 0x00FFFFFFu, static_cast<u8>((sb_argb >> 24) & 0xFFu));
        FramebufferBlendRoundRect(sb.x, sb.y, sb.w, sb.h, 8u, sb_argb);
        FramebufferDrawRoundRect(sb.x, sb.y, sb.w, sb.h, 8u, sb_border);

        // Magnifier icon inside left edge of search bar.
        const i32 lcx = static_cast<i32>(sb.x + 14u);
        const i32 lcy = static_cast<i32>(sb.y + sb.h / 2u - 1u);
        FramebufferDrawCircle(lcx, lcy, 4u, accent_rgb);
        FramebufferDrawLine(lcx + 3, lcy + 3, lcx + 6, lcy + 6, accent_rgb);

        const bool has_q = (g_state.QueryLength() > 0u);
        const char* display = has_q ? g_state.Query() : "Search apps, /duetfs, PE64 & ELF...";
        const u32 text_y = sb.y + ((sb.h > 13u) ? (sb.h - 13u) / 2u : 2u);
        DrawClippedText(ChromeTextRole::Body, sb.x + 28u, text_y, (sb.w > 38u) ? (sb.w - 38u) : 0u, display,
                        has_q ? text_primary : text_muted, sb_bg);
    }

    // --- Vertical column separator ---
    if (lay.left_rail.h > 8u)
    {
        const u32 sep_x = lay.left_rail.x + lay.left_rail.w + 4u;
        FramebufferBlendFill(sep_x, lay.left_rail.y, 1u, lay.left_rail.h, light ? 0x300F172Au : 0x1EFFFFFFu);
    }

    // --- Left rail: Pinned Apps 2x4 grid + Recent/Open docs ---
    ChromeTextDraw(ChromeTextRole::Caption, lay.left_rail.x + 2u, lay.left_rail.y + 2u, "PINNED APPS", text_muted,
                   panel_bg_rgb, ChromeTextWeight::Bold);

    for (u32 i = 0u; i < kAeroStartPinnedCount; ++i)
    {
        const AeroStartRect& tr = lay.pinned_tiles[i];
        if (tr.w == 0u || tr.h == 0u)
        {
            continue;
        }
        const bool selected = (g_state.FocusColumn() == 0u && g_state.SelectedPinnedIndex() == i);
        const bool hovered = (g_state.HoverZone() == AeroStartHitZone::PinnedTile && g_state.HoverIndex() == i);
        const u32 abi_rgb = AbiAccentRgb(kAeroStartPinnedApps[i].abi_kind, light);

        const u32 tile_argb =
            (selected || hovered) ? (light ? 0x400EA5E9u : 0x2E38BDF8u) : (light ? 0x55FFFFFFu : 0x14FFFFFFu);
        const u32 tile_border = (selected || hovered) ? abi_rgb : (light ? 0x00CBD5E1u : 0x0026354Au);
        const u32 tile_bg =
            BlendOver(panel_bg_rgb, tile_argb & 0x00FFFFFFu, static_cast<u8>((tile_argb >> 24) & 0xFFu));

        FramebufferBlendRoundRect(tr.x, tr.y, tr.w, tr.h, 7u, tile_argb);
        FramebufferDrawRoundRect(tr.x, tr.y, tr.w, tr.h, 7u, tile_border);

        // ABI accent dot + tile label.
        FramebufferFillRoundRect(tr.x + 8u, tr.y + tr.h / 2u - 3u, 6u, 6u, 3u, abi_rgb);
        const u32 label_y = tr.y + ((tr.h > 13u) ? (tr.h - 13u) / 2u : 2u);
        DrawClippedText(ChromeTextRole::Body, tr.x + 20u, label_y, (tr.w > 26u) ? (tr.w - 26u) : 0u,
                        kAeroStartPinnedApps[i].label, text_primary, tile_bg,
                        selected ? ChromeTextWeight::Bold : ChromeTextWeight::Regular);
    }

    // Recent / Open Docs sub-section.
    if (lay.recent_rows[0].h > 0u)
    {
        const u32 hdr_y = (lay.recent_rows[0].y >= 16u) ? (lay.recent_rows[0].y - 16u) : lay.recent_rows[0].y;
        ChromeTextDraw(ChromeTextRole::Caption, lay.left_rail.x + 2u, hdr_y, "RECENT & OPEN", text_muted, panel_bg_rgb,
                       ChromeTextWeight::Bold);
    }
    for (u32 i = 0u; i < g_state.RecentCount() && i < kAeroStartRecentMax; ++i)
    {
        const AeroStartRect& rr = lay.recent_rows[i];
        const AeroStartRecentItem* item = g_state.RecentAt(i);
        if (rr.w == 0u || rr.h == 0u || item == nullptr)
        {
            continue;
        }
        const bool hovered = (g_state.HoverZone() == AeroStartHitZone::RecentItem && g_state.HoverIndex() == i);
        const u32 abi_rgb = AbiAccentRgb(item->abi_kind, light);
        const u32 row_bg = hovered ? BlendOver(panel_bg_rgb, accent_rgb, 48u) : panel_bg_rgb;
        if (hovered)
        {
            FramebufferBlendRoundRect(rr.x, rr.y, rr.w, rr.h, 5u, light ? 0x300EA5E9u : 0x22FFFFFFu);
        }
        FramebufferFillRect(rr.x + 6u, rr.y + rr.h / 2u - 2u, 4u, 4u, abi_rgb);
        const u32 ty = rr.y + ((rr.h > 11u) ? (rr.h - 11u) / 2u : 2u);
        DrawClippedText(ChromeTextRole::Caption, rr.x + 15u, ty, (rr.w > 20u) ? (rr.w - 20u) : 0u, item->title,
                        text_primary, row_bg);
    }

    // --- Right rail: ABI filter chips + All Installed Apps ---
    for (u32 i = 0u; i < kAeroStartAbiChipCount; ++i)
    {
        const AeroStartRect& cr = lay.abi_chips[i];
        if (cr.w == 0u || cr.h == 0u)
        {
            continue;
        }
        const auto chip_filter = static_cast<AeroStartAbiFilter>(i);
        const bool active = (g_state.AbiFilter() == chip_filter);
        const bool hovered = (g_state.HoverZone() == AeroStartHitZone::AbiChip && g_state.HoverIndex() == i);
        u32 chip_accent = accent_rgb;
        if (chip_filter == AeroStartAbiFilter::Duet)
        {
            chip_accent = AbiAccentRgb(kAeroStartAbiDuet, light);
        }
        else if (chip_filter == AeroStartAbiFilter::Pe64)
        {
            chip_accent = AbiAccentRgb(kAeroStartAbiPe64, light);
        }
        else if (chip_filter == AeroStartAbiFilter::Elf)
        {
            chip_accent = AbiAccentRgb(kAeroStartAbiElf, light);
        }

        const u32 fill_argb =
            active ? ((0x48u << 24) | chip_accent)
                   : (hovered ? (light ? 0x300F172Au : 0x24FFFFFFu) : (light ? 0x44FFFFFFu : 0x12FFFFFFu));
        const u32 c_border = active ? chip_accent : (light ? 0x00CBD5E1u : 0x002B3D54u);
        const u32 c_bg = BlendOver(panel_bg_rgb, fill_argb & 0x00FFFFFFu, static_cast<u8>((fill_argb >> 24) & 0xFFu));

        FramebufferBlendRoundRect(cr.x, cr.y, cr.w, cr.h, 6u, fill_argb);
        FramebufferDrawRoundRect(cr.x, cr.y, cr.w, cr.h, 6u, c_border);
        const char* lbl = AeroStartAbiChipLabel(chip_filter);
        const u32 lw = ChromeTextMeasure(ChromeTextRole::Caption, lbl);
        const u32 lx = cr.x + ((cr.w > lw) ? (cr.w - lw) / 2u : 2u);
        const u32 ly = cr.y + ((cr.h > 11u) ? (cr.h - 11u) / 2u : 2u);
        ChromeTextDraw(ChromeTextRole::Caption, lx, ly, lbl, active ? (light ? text_primary : 0x00FFFFFFu) : text_muted,
                       c_bg, active ? ChromeTextWeight::Bold : ChromeTextWeight::Regular);
    }

    // All Installed Apps filtered rows.
    const u32 scroll = g_state.AppScrollOffset();
    for (u32 row = 0u; row < lay.visible_app_rows && row < kAeroStartVisibleAppRows; ++row)
    {
        const u32 idx = scroll + row;
        if (idx >= g_state.FilteredCount())
        {
            break;
        }
        const AeroStartRect& ar = lay.app_rows[row];
        const AeroStartAppEntry* entry = g_state.FilteredEntryAt(idx);
        if (entry == nullptr || ar.w == 0u || ar.h == 0u)
        {
            continue;
        }
        const bool selected = (g_state.FocusColumn() == 1u && g_state.SelectedAppIndex() == idx);
        const bool hovered = (g_state.HoverZone() == AeroStartHitZone::AllAppRow && g_state.HoverIndex() == idx);
        const u32 abi_rgb = AbiAccentRgb(entry->abi_kind, light);

        u32 row_bg = panel_bg_rgb;
        if (selected || hovered)
        {
            const u32 row_argb = light ? 0x380EA5E9u : 0x2638BDF8u;
            row_bg = BlendOver(panel_bg_rgb, row_argb & 0x00FFFFFFu, static_cast<u8>((row_argb >> 24) & 0xFFu));
            FramebufferBlendRoundRect(ar.x, ar.y, ar.w, ar.h, 6u, row_argb);
            FramebufferDrawRoundRect(ar.x, ar.y, ar.w, ar.h, 6u, abi_rgb);
        }

        // ABI pill badge at right end of row.
        constexpr u32 kBadgeW = 36u;
        constexpr u32 kBadgeH = 16u;
        const u32 bx = (ar.w > kBadgeW + 6u) ? (ar.x + ar.w - kBadgeW - 6u) : ar.x;
        const u32 by = ar.y + ((ar.h > kBadgeH) ? (ar.h - kBadgeH) / 2u : 0u);
        FramebufferBlendRoundRect(bx, by, kBadgeW, kBadgeH, 4u, (0x34u << 24) | abi_rgb);
        FramebufferDrawRoundRect(bx, by, kBadgeW, kBadgeH, 4u, abi_rgb);
        const char* badge = AeroStartAbiShortBadge(entry->abi_kind);
        const u32 bw = ChromeTextMeasure(ChromeTextRole::Caption, badge);
        const u32 b_bg = BlendOver(row_bg, abi_rgb, 0x34u);
        ChromeTextDraw(ChromeTextRole::Caption, bx + ((kBadgeW > bw) ? (kBadgeW - bw) / 2u : 2u), by + 2u, badge,
                       ReadableTint(abi_rgb, b_bg), b_bg);

        // App name on left.
        FramebufferFillRect(ar.x + 8u, ar.y + ar.h / 2u - 2u, 4u, 4u, abi_rgb);
        const u32 text_max_w = (bx > ar.x + 22u) ? (bx - ar.x - 22u) : 0u;
        const u32 ty = ar.y + ((ar.h > 13u) ? (ar.h - 13u) / 2u : 2u);
        DrawClippedText(ChromeTextRole::Body, ar.x + 18u, ty, text_max_w, entry->label, text_primary, row_bg,
                        selected ? ChromeTextWeight::Bold : ChromeTextWeight::Regular);
    }

    if (g_state.FilteredCount() == 0u && lay.app_rows[0].w > 0u)
    {
        ChromeTextDraw(ChromeTextRole::Caption, lay.app_rows[0].x + 8u, lay.app_rows[0].y + 8u,
                       "No matching apps — Enter for Palette", text_muted, panel_bg_rgb);
    }

    // --- Bottom footer strip: user badge + power buttons ---
    {
        const AeroStartRect& ft = lay.footer;
        FramebufferBlendFill(ft.x + 2u, ft.y, (ft.w > 4u) ? (ft.w - 4u) : ft.w, 1u, light ? 0x300F172Au : 0x20FFFFFFu);
        FramebufferBlendFill(ft.x + 1u, ft.y + 1u, (ft.w > 2u) ? (ft.w - 2u) : ft.w, (ft.h > 2u) ? (ft.h - 2u) : ft.h,
                             light ? 0x3294A3B8u : 0x38000000u);

        // User avatar circle (the name's initial) + the signed-in name.
        const u32 av_x = ft.x + 12u;
        const u32 av_y = ft.y + ((ft.h > 22u) ? (ft.h - 22u) / 2u : 4u);
        FramebufferFillRoundRect(av_x, av_y, 22u, 22u, 11u, accent_rgb);
        char initial[2] = {g_state.UserLabel()[0], '\0'};
        if (initial[0] >= 'a' && initial[0] <= 'z')
        {
            initial[0] = static_cast<char>(initial[0] - 'a' + 'A');
        }
        const u32 initial_w = ChromeTextMeasure(ChromeTextRole::Caption, initial, ChromeTextWeight::Bold);
        ChromeTextDraw(ChromeTextRole::Caption, av_x + ((22u > initial_w) ? (22u - initial_w) / 2u : 0u), av_y + 5u,
                       initial, 0x0007101Fu, accent_rgb, ChromeTextWeight::Bold);
        const u32 u_y = ft.y + ((ft.h > 13u) ? (ft.h - 13u) / 2u : 6u);
        const u32 u_max_w = (lay.btn_lock.x > av_x + 36u) ? (lay.btn_lock.x - av_x - 36u) : 80u;
        DrawClippedText(ChromeTextRole::Body, av_x + 30u, u_y, u_max_w, g_state.UserLabel(), text_primary, panel_bg_rgb,
                        ChromeTextWeight::Bold);

        DrawPowerButton(lay.btn_lock, "Lock", g_state.HoverZone() == AeroStartHitZone::PowerLock, false, light,
                        panel_bg_rgb);
        DrawPowerButton(lay.btn_restart, "Restart", g_state.HoverZone() == AeroStartHitZone::PowerRestart, false, light,
                        panel_bg_rgb);
        DrawPowerButton(lay.btn_sleep, "S3 Sleep", g_state.HoverZone() == AeroStartHitZone::PowerSleep, false, light,
                        panel_bg_rgb);
        DrawPowerButton(lay.btn_shutdown, "Shutdown", g_state.HoverZone() == AeroStartHitZone::PowerShutdown, true,
                        light, panel_bg_rgb);
    }
}

AeroStartHitResult AeroStartMenuHitTest(u32 x, u32 y)
{
    if (!AeroStartMenuIsOpen())
    {
        return {AeroStartHitZone::None, 0u};
    }
    const AeroStartMenuLayout lay = (g_last_layout.panel.w > 0u) ? g_last_layout : CurrentLayout();
    return g_state.HitTest(x, y, lay);
}

bool AeroStartMenuContains(u32 x, u32 y)
{
    if (!AeroStartMenuIsOpen())
    {
        return false;
    }
    const AeroStartMenuLayout lay = (g_last_layout.panel.w > 0u) ? g_last_layout : CurrentLayout();
    return lay.panel.Contains(x, y);
}

bool AeroStartMenuHandleMouse(u32 x, u32 y, bool click)
{
    if (!AeroStartMenuIsOpen())
    {
        return false;
    }
    const AeroStartMenuLayout lay = (g_last_layout.panel.w > 0u) ? g_last_layout : CurrentLayout();
    g_menu_line.Feed(input::CurrentDesktopInputSource());
    if (click)
    {
        const bool was_open = g_state.IsOpen();
        const bool handled = g_state.HandleClick(x, y, lay);
        if (was_open && !g_state.IsOpen())
        {
            FramebufferDropSnapshot();
        }
        return handled;
    }
    return g_state.TrackHover(x, y, lay);
}

bool AeroStartMenuFeedKey(u16 key_code)
{
    if (!AeroStartMenuIsOpen())
    {
        return false;
    }
    const bool was_open = g_state.IsOpen();
    g_menu_line.Feed(input::CurrentDesktopInputSource());
    const bool handled = g_state.FeedKey(key_code);
    if (was_open && !g_state.IsOpen())
    {
        FramebufferDropSnapshot();
    }
    return handled;
}

bool AeroStartMenuFeedChar(char ch)
{
    if (!AeroStartMenuIsOpen())
    {
        return false;
    }
    const bool was_open = g_state.IsOpen();
    g_menu_line.Feed(input::CurrentDesktopInputSource());
    const bool handled = g_state.FeedChar(ch);
    if (was_open && !g_state.IsOpen())
    {
        FramebufferDropSnapshot();
    }
    return handled;
}

AeroStartAction AeroStartMenuTakePendingAction()
{
    if (!g_initialized)
    {
        return {};
    }
    return g_state.TakePendingAction();
}

bool AeroStartMenuNeedsRemoteLine()
{
    return g_menu_line.NeedsRemoteLine();
}

} // namespace duetos::drivers::video
