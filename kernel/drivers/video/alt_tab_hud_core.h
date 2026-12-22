#pragma once

#include "drivers/input/pointer_abs.h"
#include "util/types.h"

/*
 * Pure, host-testable core for the Aurora Alt+Tab Window Switcher HUD,
 * drag-off-maximized geometry calculation, and mouse-motion coalescing.
 *
 * No kernel dependencies beyond util/types.h and the pure pointer_abs.h so ASan+UBSan host unit
 * tests exercise the exact math and state transitions shipped in the
 * freestanding kernel.
 */

namespace duetos::drivers::video
{

enum class AltTabAbi : u8
{
    Native = 0,
    Win32 = 1,
    Linux = 2,
};

inline constexpr u32 kAltTabMaxEntries = 40;
inline constexpr u32 kAltTabTitleCap = 64;
inline constexpr u32 kAltTabInvalidWindow = 0xFFFFFFFFu;
inline constexpr u32 kAltTabMaxCoalesceDrain = 256;

constexpr AltTabAbi ClassifyWindowAbi(u64 owner_pid, bool is_win32_pe, bool is_linux_elf)
{
    if (owner_pid == 0)
    {
        return AltTabAbi::Native;
    }
    if (is_win32_pe)
    {
        return AltTabAbi::Win32;
    }
    if (is_linux_elf)
    {
        return AltTabAbi::Linux;
    }
    return AltTabAbi::Native;
}

constexpr const char* AltTabAbiBadge(AltTabAbi abi)
{
    switch (abi)
    {
    case AltTabAbi::Win32:
        return "WIN32";
    case AltTabAbi::Linux:
        return "LINUX";
    case AltTabAbi::Native:
    default:
        return "NATIVE";
    }
}

struct AltTabHudItem
{
    u32 window;
    u32 public_hwnd;
    AltTabAbi abi;
    bool minimized;
    char title[kAltTabTitleCap];
};

struct AltTabHudLayout
{
    u32 panel_x;
    u32 panel_y;
    u32 panel_w;
    u32 panel_h;
    u32 cols;
    u32 visible_rows;
    u32 visible_start;
    u32 visible_count;
    u32 card_w;
    u32 card_h;
    u32 gap;
    u32 pad_x;
    u32 pad_top;
    u32 pad_bot;
};

inline constexpr u32 kAltTabCardW = 216;
inline constexpr u32 kAltTabCardH = 68;
inline constexpr u32 kAltTabGap = 12;
inline constexpr u32 kAltTabPadX = 16;
inline constexpr u32 kAltTabPadTop = 44;
inline constexpr u32 kAltTabPadBot = 16;
inline constexpr u32 kAltTabMaxCols = 3;
inline constexpr u32 kAltTabMaxVisibleRows = 3;

constexpr AltTabHudLayout AltTabHudComputeLayout(u32 fb_w, u32 fb_h, u32 taskbar_h, u32 count, u32 scroll_first)
{
    AltTabHudLayout layout{};
    layout.card_w = kAltTabCardW;
    layout.card_h = kAltTabCardH;
    layout.gap = kAltTabGap;
    layout.pad_x = kAltTabPadX;
    layout.pad_top = kAltTabPadTop;
    layout.pad_bot = kAltTabPadBot;

    if (count == 0)
    {
        return layout;
    }

    const u32 eff_w = (fb_w != 0) ? fb_w : 1024u;
    const u32 eff_h = (fb_h != 0) ? fb_h : 768u;
    const u32 work_h = (eff_h > taskbar_h + 16u) ? (eff_h - taskbar_h) : eff_h;

    u32 cols = kAltTabMaxCols;
    while (cols > 1u)
    {
        const u32 needed_w = 2u * layout.pad_x + cols * layout.card_w + (cols - 1u) * layout.gap;
        if (needed_w + 24u <= eff_w)
        {
            break;
        }
        --cols;
    }
    if (count < cols)
    {
        cols = count;
    }
    if (cols == 0)
    {
        cols = 1u;
    }

    // Clamp card width on very narrow framebuffers so the panel never overflows horizontally.
    const u32 overhead_w = 2u * layout.pad_x + (cols - 1u) * layout.gap;
    if (eff_w > overhead_w && overhead_w + cols * layout.card_w > eff_w)
    {
        const u32 avail = eff_w - overhead_w;
        const u32 margin = (avail > 16u) ? (avail - 16u) : avail;
        const u32 shrunk = margin / cols;
        layout.card_w = (shrunk > 0u) ? shrunk : 1u;
    }

    const u32 total_rows = (count + cols - 1u) / cols;
    u32 visible_rows = (total_rows < kAltTabMaxVisibleRows) ? total_rows : kAltTabMaxVisibleRows;
    while (visible_rows > 1u)
    {
        const u32 needed_h =
            layout.pad_top + layout.pad_bot + visible_rows * layout.card_h + (visible_rows - 1u) * layout.gap;
        if (needed_h + 16u <= work_h)
        {
            break;
        }
        --visible_rows;
    }

    const u32 max_visible = cols * visible_rows;
    u32 first = scroll_first;
    // Align scroll_first to row boundary and keep within bounds.
    first = (first / cols) * cols;
    if (first >= count)
    {
        first = 0;
    }
    u32 vis_count = count - first;
    if (vis_count > max_visible)
    {
        vis_count = max_visible;
    }

    layout.cols = cols;
    layout.visible_rows = visible_rows;
    layout.visible_start = first;
    layout.visible_count = vis_count;
    layout.panel_w = 2u * layout.pad_x + cols * layout.card_w + (cols - 1u) * layout.gap;
    layout.panel_h = layout.pad_top + layout.pad_bot + visible_rows * layout.card_h + (visible_rows - 1u) * layout.gap;
    layout.panel_x = (eff_w > layout.panel_w) ? (eff_w - layout.panel_w) / 2u : 0u;
    layout.panel_y = (work_h > layout.panel_h) ? (work_h - layout.panel_h) / 2u : 0u;
    return layout;
}

constexpr bool AltTabHudCardRect(const AltTabHudLayout& layout, u32 item_idx, u32* x_out, u32* y_out, u32* w_out,
                                 u32* h_out)
{
    if (layout.cols == 0 || item_idx < layout.visible_start || item_idx >= layout.visible_start + layout.visible_count)
    {
        return false;
    }
    const u32 rel = item_idx - layout.visible_start;
    const u32 col = rel % layout.cols;
    const u32 row = rel / layout.cols;
    if (x_out != nullptr)
    {
        *x_out = layout.panel_x + layout.pad_x + col * (layout.card_w + layout.gap);
    }
    if (y_out != nullptr)
    {
        *y_out = layout.panel_y + layout.pad_top + row * (layout.card_h + layout.gap);
    }
    if (w_out != nullptr)
    {
        *w_out = layout.card_w;
    }
    if (h_out != nullptr)
    {
        *h_out = layout.card_h;
    }
    return true;
}

constexpr bool AltTabHudPanelContains(const AltTabHudLayout& layout, u32 x, u32 y)
{
    if (layout.panel_w == 0 || layout.panel_h == 0)
    {
        return false;
    }
    return x >= layout.panel_x && x < layout.panel_x + layout.panel_w && y >= layout.panel_y &&
           y < layout.panel_y + layout.panel_h;
}

constexpr i32 AltTabHudHitTestLayout(const AltTabHudLayout& layout, u32 x, u32 y)
{
    for (u32 i = 0; i < layout.visible_count; ++i)
    {
        const u32 idx = layout.visible_start + i;
        u32 cx = 0;
        u32 cy = 0;
        u32 cw = 0;
        u32 ch = 0;
        if (AltTabHudCardRect(layout, idx, &cx, &cy, &cw, &ch) && x >= cx && x < cx + cw && y >= cy && y < cy + ch)
        {
            return static_cast<i32>(idx);
        }
    }
    return -1;
}

struct AltTabHudCore
{
    bool open;
    u32 count;
    u32 selected;
    i32 hovered;
    u32 scroll_first;
    AltTabHudItem items[kAltTabMaxEntries];

    constexpr void Reset()
    {
        open = false;
        count = 0;
        selected = 0;
        hovered = -1;
        scroll_first = 0;
        for (u32 i = 0; i < kAltTabMaxEntries; ++i)
        {
            items[i] = AltTabHudItem{};
        }
    }

    constexpr void EnsureSelectionVisible(u32 cols, u32 visible_rows)
    {
        if (count == 0 || cols == 0 || visible_rows == 0)
        {
            scroll_first = 0;
            return;
        }
        const u32 cap = cols * visible_rows;
        const u32 sel_row = selected / cols;
        const u32 first_row = scroll_first / cols;
        if (sel_row < first_row)
        {
            scroll_first = sel_row * cols;
        }
        else if (sel_row >= first_row + visible_rows)
        {
            scroll_first = (sel_row + 1u - visible_rows) * cols;
        }
        if (scroll_first + cap > count && count > cap)
        {
            const u32 total_rows = (count + cols - 1u) / cols;
            const u32 max_first_row = (total_rows > visible_rows) ? (total_rows - visible_rows) : 0u;
            const u32 max_first = max_first_row * cols;
            if (scroll_first > max_first)
            {
                scroll_first = max_first;
            }
        }
    }

    constexpr void Open(const AltTabHudItem* in_items, u32 in_count, i32 initial_step, u32 cols = kAltTabMaxCols,
                        u32 visible_rows = kAltTabMaxVisibleRows)
    {
        Reset();
        if (in_items == nullptr || in_count == 0)
        {
            return;
        }
        const u32 take = (in_count > kAltTabMaxEntries) ? kAltTabMaxEntries : in_count;
        for (u32 i = 0; i < take; ++i)
        {
            items[i] = in_items[i];
        }
        count = take;
        open = true;
        // Start on index 1 when index 0 is the currently-active visible window
        // so a single Alt+Tab selects the previous MRU window. If there is only
        // one window or the top entry is already minimized, target index 0.
        if (count == 1u || items[0].minimized)
        {
            selected = 0u;
        }
        else if (initial_step < 0)
        {
            selected = count - 1u;
        }
        else
        {
            selected = 1u % count;
        }
        EnsureSelectionVisible(cols, visible_rows);
    }

    constexpr void Step(i32 delta, u32 cols = kAltTabMaxCols, u32 visible_rows = kAltTabMaxVisibleRows)
    {
        if (!open || count == 0)
        {
            return;
        }
        const i64 n = static_cast<i64>(count);
        i64 next = (static_cast<i64>(selected) + static_cast<i64>(delta)) % n;
        if (next < 0)
        {
            next += n;
        }
        selected = static_cast<u32>(next);
        EnsureSelectionVisible(cols, visible_rows);
    }

    constexpr bool SelectIndex(u32 idx, u32 cols = kAltTabMaxCols, u32 visible_rows = kAltTabMaxVisibleRows)
    {
        if (!open || idx >= count)
        {
            return false;
        }
        selected = idx;
        EnsureSelectionVisible(cols, visible_rows);
        return true;
    }

    constexpr bool TrackHover(const AltTabHudLayout& layout, u32 x, u32 y)
    {
        if (!open)
        {
            const bool changed = (hovered != -1);
            hovered = -1;
            return changed;
        }
        const i32 next = AltTabHudHitTestLayout(layout, x, y);
        if (next == hovered)
        {
            return false;
        }
        hovered = next;
        return true;
    }

    constexpr u32 SelectedWindow() const
    {
        if (!open || selected >= count)
        {
            return kAltTabInvalidWindow;
        }
        return items[selected].window;
    }

    constexpr u32 SelectedPublicHwnd() const
    {
        if (!open || selected >= count)
        {
            return 0u;
        }
        return items[selected].public_hwnd;
    }
};

struct DragRestorePlacement
{
    u32 x;
    u32 y;
    u32 grab_offset_x;
    u32 grab_offset_y;
};

constexpr bool DragExceedsThreshold(u32 ax, u32 ay, u32 bx, u32 by, u32 threshold)
{
    const u32 dx = (ax >= bx) ? (ax - bx) : (bx - ax);
    const u32 dy = (ay >= by) ? (ay - by) : (by - ay);
    return dx >= threshold || dy >= threshold;
}

// Compute the post-restore window origin and cursor grab offsets when dragging a
// maximized window off its titlebar. Anchors the restored window horizontally
// at the same proportional ratio within the titlebar under `cursor_x`, keeps the
// vertical cursor offset within the titlebar, and clamps cleanly into `fb_w` x `fb_h`.
constexpr DragRestorePlacement ComputeDragRestorePlacement(u32 cursor_x, u32 cursor_y, u32 max_x, u32 max_y, u32 max_w,
                                                           u32 restored_w, u32 restored_h, u32 fb_w, u32 fb_h,
                                                           u32 title_h)
{
    u32 rel_x = (cursor_x > max_x) ? (cursor_x - max_x) : 0u;
    if (max_w > 0 && rel_x > max_w)
    {
        rel_x = max_w;
    }

    u32 grab_x = 0u;
    if (restored_w > 0)
    {
        grab_x = (max_w > 0) ? static_cast<u32>((static_cast<u64>(rel_x) * restored_w) / max_w) : (restored_w / 2u);
        if (restored_w >= 8u)
        {
            if (grab_x < 4u)
            {
                grab_x = 4u;
            }
            if (grab_x > restored_w - 4u)
            {
                grab_x = restored_w - 4u;
            }
        }
        else if (grab_x >= restored_w)
        {
            grab_x = restored_w - 1u;
        }
    }

    u32 grab_y = (cursor_y > max_y) ? (cursor_y - max_y) : 0u;
    const u32 max_grab_y = (title_h > 0 && (restored_h == 0 || title_h <= restored_h)) ? title_h : restored_h;
    if (max_grab_y > 0 && grab_y >= max_grab_y)
    {
        grab_y = max_grab_y - 1u;
    }

    u32 nx = (cursor_x > grab_x) ? (cursor_x - grab_x) : 0u;
    u32 ny = (cursor_y > grab_y) ? (cursor_y - grab_y) : 0u;

    if (fb_w > 0 && restored_w > 0)
    {
        const u32 max_nx = (fb_w > restored_w) ? (fb_w - restored_w) : 0u;
        if (nx > max_nx)
        {
            nx = max_nx;
        }
    }
    if (fb_h > 0 && restored_h > 0)
    {
        const u32 max_ny = (fb_h > restored_h) ? (fb_h - restored_h) : 0u;
        if (ny > max_ny)
        {
            ny = max_ny;
        }
    }

    const u32 out_grab_x = (cursor_x > nx) ? (cursor_x - nx) : 0u;
    const u32 out_grab_y = (cursor_y > ny) ? (cursor_y - ny) : 0u;
    return DragRestorePlacement{nx, ny, out_grab_x, out_grab_y};
}

constexpr i32 SaturatingAddI32(i32 a, i32 b)
{
    constexpr i64 kMin = -2147483647LL - 1LL;
    constexpr i64 kMax = 2147483647LL;
    const i64 sum = static_cast<i64>(a) + static_cast<i64>(b);
    if (sum < kMin)
    {
        return static_cast<i32>(kMin);
    }
    if (sum > kMax)
    {
        return static_cast<i32>(kMax);
    }
    return static_cast<i32>(sum);
}

// Drain queued same-button motion/wheel packets from `try_read` into `acc`.
// Stops immediately on the first packet whose button mask differs from
// `acc.buttons` and parks it in (`pending_valid`, `pending_pkt`) so discrete
// button transitions are never coalesced across an edge.
template <typename PacketT, typename TryReadFn>
u32 CoalesceSameButtonPackets(PacketT& acc, bool& pending_valid, PacketT& pending_pkt, TryReadFn try_read)
{
    if (pending_valid)
    {
        return 0u;
    }
    u32 merged = 0u;
    PacketT next{};
    while (merged < kAltTabMaxCoalesceDrain && try_read(&next))
    {
        // A packet from another input line (drsh vs local, PacketT::source) is
        // never folded into this one: it is parked like a button edge, so a
        // Remote motion cannot ride in under a Local packet's provenance.
        bool same_line = true;
        if constexpr (requires {
                          next.source;
                          acc.source;
                      })
        {
            same_line = (next.source == acc.source);
        }
        if (next.buttons == acc.buttons && same_line)
        {
            if (!input::PointerAbsFold(acc, next))
            {
                acc.dx = SaturatingAddI32(acc.dx, next.dx);
                acc.dy = SaturatingAddI32(acc.dy, next.dy);
            }
            acc.dz = SaturatingAddI32(acc.dz, next.dz);
            ++merged;
            continue;
        }
        pending_valid = true;
        pending_pkt = next;
        break;
    }
    return merged;
}

// ---------------------------------------------------------------------------
// Wave 17: Duet Aero Studio Alt+Tab HUD palette & 2px ABI stripe tokens.
// Pure constexpr so host tests validate dark/light Aero tokens without
// pulling kernel `theme.h`.
// ---------------------------------------------------------------------------

inline constexpr u8 kAltTabAeroAbiStripeHeight = 2u;
inline constexpr u32 kAltTabAeroCardRadius = 8u;
inline constexpr u32 kAltTabAeroPanelRadius = 10u;

struct AltTabAeroPalette
{
    u32 panel_bg;
    u32 panel_border;
    u32 panel_specular_argb;
    u32 card_fill;
    u32 card_fill_selected;
    u32 card_fill_hovered;
    u32 card_border;
    u32 card_border_selected;
    u32 card_border_hovered;
    u32 title_fg;
    u32 muted_fg;
    u8 panel_glass_alpha;
    u8 abi_stripe_height;
};

[[nodiscard]] constexpr AltTabAeroPalette ResolveAltTabAeroPalette(bool light_surface) noexcept
{
    if (light_surface)
    {
        return AltTabAeroPalette{
            .panel_bg = 0x00DCEAF8u,
            .panel_border = 0x00B8D0ECu,
            .panel_specular_argb = 0xF2FFFFFFu,
            .card_fill = 0x00EDF5FDu,
            .card_fill_selected = 0x00D2E6FAu,
            .card_fill_hovered = 0x00E2EFFBu,
            .card_border = 0x00B0C8E4u,
            .card_border_selected = 0x000EA5E9u,
            .card_border_hovered = 0x007CB8E8u,
            .title_fg = 0x000F172Au,
            .muted_fg = 0x00475569u,
            .panel_glass_alpha = 224u,
            .abi_stripe_height = kAltTabAeroAbiStripeHeight,
        };
    }
    return AltTabAeroPalette{
        .panel_bg = 0x000F1624u,
        .panel_border = 0x00334666u,
        .panel_specular_argb = 0x47FFFFFFu,
        .card_fill = 0x00162034u,
        .card_fill_selected = 0x001E3A5Fu,
        .card_fill_hovered = 0x0022324Cu,
        .card_border = 0x002B3D5Cu,
        .card_border_selected = 0x0038BDF8u,
        .card_border_hovered = 0x004B668Eu,
        .title_fg = 0x00E6EDF7u,
        .muted_fg = 0x0094A3B8u,
        .panel_glass_alpha = 230u,
        .abi_stripe_height = kAltTabAeroAbiStripeHeight,
    };
}

/// 0x00RRGGBB Aero Studio accent for Alt+Tab cards & ABI pills:
///   - Native (DUET): Teal (#2DD4BF dark / #0D9488 light)
///   - Win32  (PE64): Amber (#F59E0B dark / #D97706 light)
///   - Linux  (ELF):  Violet (#A78BFA dark / #7C3AED light)
[[nodiscard]] constexpr u32 AltTabAeroAbiAccentRgb(AltTabAbi abi, bool light_surface = false) noexcept
{
    if (light_surface)
    {
        switch (abi)
        {
        case AltTabAbi::Win32:
            return 0x00D97706u;
        case AltTabAbi::Linux:
            return 0x007C3AEDu;
        case AltTabAbi::Native:
        default:
            return 0x000D9488u;
        }
    }
    switch (abi)
    {
    case AltTabAbi::Win32:
        return 0x00F59E0Bu;
    case AltTabAbi::Linux:
        return 0x00A78BFAu;
    case AltTabAbi::Native:
    default:
        return 0x002DD4BFu;
    }
}

} // namespace duetos::drivers::video
