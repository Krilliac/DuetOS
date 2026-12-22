#pragma once

#include "util/types.h"

/*
 * Duet Aero Studio — 26px Cobalt Studio Top Utility & Global Menu Strip.
 *
 * Toggleable ultra-slim top bar spanning `(0, 0, fb_w, 26)` when
 * `ShellTopStripEffective()` is true (hidden when false):
 *   - Left  : `◈` Duet logo button (Start/Palette), active app title +
 *             color-coded ABI badge (`DUET` / `PE64` / `ELF`), and global menu
 *             triggers (`File`, `Edit`, `View`, `Window`, `Help`) with clean
 *             dropdown panels dispatchable by the Coordinator.
 *   - Center: Workspace switcher pills `1` `2` `3` `4` + Tiling mode toggle
 *             badge (`Float` vs `BSP`).
 *   - Right : Micro-telemetry chips (`CPU%`, `RAM`, `VT-d`, `WG0`), Control
 *             Center icon trigger, and crisp clock.
 *
 * Pure constexpr layout and hit-test helpers depend only on `util/types.h` so
 * host unit tests validate exact non-overlapping geometry across resolutions.
 */

namespace duetos::drivers::video
{

inline constexpr u32 kTopStripHeight = 26u;
inline constexpr u32 kTopStripGlobalMenuCount = 5u;
inline constexpr u32 kTopStripWorkspaceCount = 4u;
inline constexpr u32 kTopStripMenuMaxItems = 6u;
inline constexpr u32 kTopStripTitleCap = 48u;

inline constexpr u8 kTopStripAbiDuet = 0u;
inline constexpr u8 kTopStripAbiPe64 = 1u;
inline constexpr u8 kTopStripAbiElf = 2u;

struct TopStripRect
{
    u32 x;
    u32 y;
    u32 w;
    u32 h;

    [[nodiscard]] constexpr bool Contains(u32 px, u32 py) const noexcept
    {
        if (w == 0u || h == 0u)
        {
            return false;
        }
        const u64 x1 = static_cast<u64>(x) + static_cast<u64>(w);
        const u64 y1 = static_cast<u64>(y) + static_cast<u64>(h);
        return static_cast<u64>(px) >= static_cast<u64>(x) && static_cast<u64>(px) < x1 &&
               static_cast<u64>(py) >= static_cast<u64>(y) && static_cast<u64>(py) < y1;
    }
};

enum class TopStripGlobalMenu : u8
{
    File = 0,
    Edit = 1,
    View = 2,
    Window = 3,
    Help = 4,
};

enum class TopStripHitKind : u8
{
    None = 0,
    DuetLogo = 1,
    AppTitle = 2,
    GlobalMenu = 3,
    Workspace = 4,
    TilingToggle = 5,
    TelemetryChip = 6,
    ControlCenter = 7,
    Clock = 8,
    DropdownItem = 9,
};

enum class TopStripActionKind : u8
{
    None = 0,
    OpenStart = 1,
    OpenPalette = 2,
    SwitchWorkspace = 3, // arg0 = workspace 0..3
    ToggleTiling = 4,    // Float <-> BSP
    OpenControlCenter = 5,
    ToggleCalendar = 6,
    GlobalMenuCommand = 7, // arg0 = menu_index (0..4), arg1 = item_index
};

struct TopStripAction
{
    TopStripActionKind kind = TopStripActionKind::None;
    u32 arg0 = 0u;
    u32 arg1 = 0u;

    [[nodiscard]] constexpr bool IsValid() const noexcept { return kind != TopStripActionKind::None; }

    [[nodiscard]] constexpr explicit operator bool() const noexcept { return IsValid(); }
};

struct TopStripTelemetry
{
    u32 cpu_pct = 0u;
    u32 ram_used_mb = 0u;
    u32 ram_total_mb = 0u;
    bool vtd_active = false;
    bool wg0_up = false;
    bool guard_enforcing = true;
};

struct TopStripLayout
{
    TopStripRect bar;
    TopStripRect logo_btn;
    TopStripRect app_title;
    TopStripRect abi_badge;
    TopStripRect menu_triggers[kTopStripGlobalMenuCount];
    TopStripRect workspace_well;
    TopStripRect workspace_pills[kTopStripWorkspaceCount];
    TopStripRect tiling_pill;
    TopStripRect telemetry_cpu;
    TopStripRect telemetry_ram;
    TopStripRect telemetry_vtd;
    TopStripRect telemetry_wg0;
    TopStripRect control_center_btn;
    TopStripRect clock_btn;
    bool visible;
    bool show_global_menus;
    bool show_workspaces;
    bool show_telemetry;
};

struct TopStripHitResult
{
    TopStripHitKind kind = TopStripHitKind::None;
    u32 index = 0u;
};

struct TopStripDropdownLayout
{
    TopStripRect panel;
    TopStripRect items[kTopStripMenuMaxItems];
    u32 item_count;
};

[[nodiscard]] constexpr const char* TopStripGlobalMenuLabel(u32 index) noexcept
{
    switch (index)
    {
    case 0u:
        return "File";
    case 1u:
        return "Edit";
    case 2u:
        return "View";
    case 3u:
        return "Window";
    case 4u:
        return "Help";
    default:
        return "";
    }
}

[[nodiscard]] constexpr const char* TopStripAbiBadgeText(u8 abi_kind) noexcept
{
    switch (abi_kind)
    {
    case kTopStripAbiPe64:
        return "PE64";
    case kTopStripAbiElf:
        return "ELF";
    case kTopStripAbiDuet:
    default:
        return "DUET";
    }
}

/// Compute exact pixel bounds for the 26px Cobalt Studio Top Utility & Global
/// Menu Strip. Guarantees non-overlapping Left, Center, and Right clusters
/// across `1024x768`, `1280x720`, `1920x1080`, and gracefully collapses menus
/// or telemetry chips on narrower viewports.
[[nodiscard]] constexpr TopStripLayout TopStripComputeLayout(u32 fb_w, bool visible = true,
                                                             bool show_workspaces = true) noexcept
{
    TopStripLayout out{};
    out.visible = visible && (fb_w >= 320u);
    if (!out.visible)
    {
        return out;
    }

    constexpr u32 kPadX = 8u;
    constexpr u32 kItemY = 3u;
    constexpr u32 kItemH = 20u;
    constexpr u32 kWsPillW = 20u;
    constexpr u32 kWsPillGap = 3u;
    constexpr u32 kWsWellPad = 3u;
    constexpr u32 kTilingW = 50u;
    constexpr u32 kCenterGap = 6u;

    out.bar = {0u, 0u, fb_w, kTopStripHeight};
    out.show_workspaces = show_workspaces;

    // --- Center cluster: Workspaces 1..4 + Float/BSP tiling badge ---
    const u32 well_w =
        show_workspaces
            ? (2u * kWsWellPad + kTopStripWorkspaceCount * kWsPillW + (kTopStripWorkspaceCount - 1u) * kWsPillGap)
            : 0u;
    const u32 center_total_w = well_w + (show_workspaces ? kCenterGap : 0u) + kTilingW;
    const u32 center_x = (fb_w > center_total_w) ? (fb_w - center_total_w) / 2u : 0u;

    if (show_workspaces)
    {
        out.workspace_well = {center_x, kItemY, well_w, kItemH};
        for (u32 i = 0u; i < kTopStripWorkspaceCount; ++i)
        {
            out.workspace_pills[i] = {
                center_x + kWsWellPad + i * (kWsPillW + kWsPillGap),
                kItemY + 2u,
                kWsPillW,
                kItemH - 4u,
            };
        }
        out.tiling_pill = {center_x + well_w + kCenterGap, kItemY, kTilingW, kItemH};
    }
    else
    {
        out.tiling_pill = {center_x, kItemY, kTilingW, kItemH};
    }

    const u32 left_limit = (center_x > 8u) ? (center_x - 8u) : 0u;
    const u32 right_limit = center_x + center_total_w + 8u;

    // --- Left cluster: Logo + Active App Title + ABI Badge + Global Menus ---
    u32 lx = kPadX;
    out.logo_btn = {lx, kItemY, 22u, kItemH};
    lx += 26u;

    const u32 title_w = (fb_w >= 1280u) ? 140u : 108u;
    if (lx + title_w <= left_limit)
    {
        out.app_title = {lx, kItemY, title_w, kItemH};
        lx += title_w + 4u;
    }

    constexpr u32 kAbiW = 36u;
    if (lx + kAbiW <= left_limit)
    {
        out.abi_badge = {lx, kItemY + 2u, kAbiW, kItemH - 4u};
        lx += kAbiW + 8u;
    }

    constexpr u32 kMenuWidths[kTopStripGlobalMenuCount] = {34u, 34u, 36u, 52u, 36u};
    constexpr u32 kMenuGap = 4u;
    u32 menus_total_w = 0u;
    for (u32 i = 0u; i < kTopStripGlobalMenuCount; ++i)
    {
        menus_total_w += kMenuWidths[i] + ((i + 1u < kTopStripGlobalMenuCount) ? kMenuGap : 0u);
    }
    if (lx + menus_total_w <= left_limit)
    {
        out.show_global_menus = true;
        for (u32 i = 0u; i < kTopStripGlobalMenuCount; ++i)
        {
            out.menu_triggers[i] = {lx, kItemY, kMenuWidths[i], kItemH};
            lx += kMenuWidths[i] + kMenuGap;
        }
    }

    // --- Right cluster: Clock + Control Center + Telemetry chips (R -> L) ---
    u32 rx = (fb_w > kPadX) ? (fb_w - kPadX) : fb_w;
    constexpr u32 kRightGap = 6u;

    constexpr u32 kClockW = 46u;
    if (rx >= right_limit + kClockW)
    {
        rx -= kClockW;
        out.clock_btn = {rx, kItemY, kClockW, kItemH};
        rx = (rx > kRightGap) ? (rx - kRightGap) : 0u;
    }

    constexpr u32 kCcW = 26u;
    if (rx >= right_limit + kCcW)
    {
        rx -= kCcW;
        out.control_center_btn = {rx, kItemY, kCcW, kItemH};
        rx = (rx > kRightGap) ? (rx - kRightGap) : 0u;
    }

    constexpr u32 kWg0W = 32u;
    constexpr u32 kVtdW = 36u;
    constexpr u32 kRamW = 66u;
    constexpr u32 kCpuW = 60u;
    const u32 telemetry_total = kWg0W + kVtdW + kRamW + kCpuW + 3u * kRightGap;
    if (rx >= right_limit + telemetry_total)
    {
        out.show_telemetry = true;
        rx -= kWg0W;
        out.telemetry_wg0 = {rx, kItemY + 2u, kWg0W, kItemH - 4u};
        rx -= (kRightGap + kVtdW);
        out.telemetry_vtd = {rx, kItemY + 2u, kVtdW, kItemH - 4u};
        rx -= (kRightGap + kRamW);
        out.telemetry_ram = {rx, kItemY + 2u, kRamW, kItemH - 4u};
        rx -= (kRightGap + kCpuW);
        out.telemetry_cpu = {rx, kItemY + 2u, kCpuW, kItemH - 4u};
    }

    return out;
}

/// Compute global menu dropdown panel bounds anchored below `menu_triggers[menu_index]`.
[[nodiscard]] constexpr TopStripDropdownLayout TopStripComputeDropdownLayout(const TopStripLayout& layout,
                                                                             u32 menu_index, u32 item_count, u32 fb_w,
                                                                             u32 fb_h) noexcept
{
    TopStripDropdownLayout out{};
    if (!layout.visible || !layout.show_global_menus || menu_index >= kTopStripGlobalMenuCount || item_count == 0u)
    {
        return out;
    }
    const u32 count = (item_count > kTopStripMenuMaxItems) ? kTopStripMenuMaxItems : item_count;
    constexpr u32 kPanelW = 176u;
    constexpr u32 kRowH = 24u;
    constexpr u32 kPad = 6u;
    const u32 panel_h = 2u * kPad + count * kRowH;
    u32 px = layout.menu_triggers[menu_index].x;
    if (px + kPanelW + 6u > fb_w)
    {
        px = (fb_w > kPanelW + 6u) ? (fb_w - kPanelW - 6u) : 0u;
    }
    const u32 py = kTopStripHeight + 2u;
    if (py + panel_h > fb_h)
    {
        return out;
    }

    out.panel = {px, py, kPanelW, panel_h};
    out.item_count = count;
    for (u32 i = 0u; i < count; ++i)
    {
        out.items[i] = {px + kPad, py + kPad + i * kRowH, kPanelW - 2u * kPad, kRowH};
    }
    return out;
}

/// Hit-test a point against the 26px top utility strip.
[[nodiscard]] constexpr TopStripHitResult TopStripHitTest(const TopStripLayout& layout, u32 x, u32 y) noexcept
{
    if (!layout.visible || !layout.bar.Contains(x, y))
    {
        return {TopStripHitKind::None, 0u};
    }
    if (layout.logo_btn.Contains(x, y))
    {
        return {TopStripHitKind::DuetLogo, 0u};
    }
    if (layout.app_title.Contains(x, y) || layout.abi_badge.Contains(x, y))
    {
        return {TopStripHitKind::AppTitle, 0u};
    }
    if (layout.show_global_menus)
    {
        for (u32 i = 0u; i < kTopStripGlobalMenuCount; ++i)
        {
            if (layout.menu_triggers[i].Contains(x, y))
            {
                return {TopStripHitKind::GlobalMenu, i};
            }
        }
    }
    if (layout.show_workspaces)
    {
        for (u32 i = 0u; i < kTopStripWorkspaceCount; ++i)
        {
            if (layout.workspace_pills[i].Contains(x, y))
            {
                return {TopStripHitKind::Workspace, i};
            }
        }
    }
    if (layout.tiling_pill.Contains(x, y))
    {
        return {TopStripHitKind::TilingToggle, 0u};
    }
    if (layout.show_telemetry)
    {
        if (layout.telemetry_cpu.Contains(x, y))
        {
            return {TopStripHitKind::TelemetryChip, 0u};
        }
        if (layout.telemetry_ram.Contains(x, y))
        {
            return {TopStripHitKind::TelemetryChip, 1u};
        }
        if (layout.telemetry_vtd.Contains(x, y))
        {
            return {TopStripHitKind::TelemetryChip, 2u};
        }
        if (layout.telemetry_wg0.Contains(x, y))
        {
            return {TopStripHitKind::TelemetryChip, 3u};
        }
    }
    if (layout.control_center_btn.Contains(x, y))
    {
        return {TopStripHitKind::ControlCenter, 0u};
    }
    if (layout.clock_btn.Contains(x, y))
    {
        return {TopStripHitKind::Clock, 0u};
    }
    return {TopStripHitKind::None, 0u};
}

/// Hit-test the top strip plus an open global-menu dropdown panel.
[[nodiscard]] constexpr TopStripHitResult TopStripHitTestWithDropdown(const TopStripLayout& layout, bool dropdown_open,
                                                                      u32 open_menu_index, u32 dropdown_item_count,
                                                                      u32 fb_w, u32 fb_h, u32 x, u32 y) noexcept
{
    if (dropdown_open)
    {
        const TopStripDropdownLayout dd =
            TopStripComputeDropdownLayout(layout, open_menu_index, dropdown_item_count, fb_w, fb_h);
        for (u32 i = 0u; i < dd.item_count; ++i)
        {
            if (dd.items[i].Contains(x, y))
            {
                return {TopStripHitKind::DropdownItem, i};
            }
        }
    }
    return TopStripHitTest(layout, x, y);
}

// ---------------------------------------------------------------------------
// Kernel-side Top Strip state, renderer, and Coordinator hooks (.cpp).
// ---------------------------------------------------------------------------

void TopStripRedraw();
/// The open global menu's drop-down. Painted after the taskbar: it is a menu,
/// and lies over whatever it covers.
void TopStripMenuRedraw();
bool TopStripIsVisible();
u32 TopStripEffectiveHeight();
void TopStripUpdateTelemetry(const TopStripTelemetry& telemetry);
/// The figures of the last update, about one a second: what everything that
/// paints shows, so no repaint walks the heap for them. Before the first
/// update the memory figure is the frame allocator's count.
TopStripTelemetry TopStripTelemetryRead();
void TopStripSetActiveWindow(const char* title, u8 abi_kind);
void TopStripSetActiveWorkspace(u32 workspace_index);
u32 TopStripActiveWorkspace();
void TopStripSetTilingMode(bool bsp_enabled);
bool TopStripIsMenuOpen();
i32 TopStripOpenMenuIndex();
void TopStripCloseMenu();
bool TopStripContains(u32 x, u32 y);
bool TopStripHandleClick(u32 x, u32 y);
bool TopStripHandleHover(u32 x, u32 y);
TopStripAction TopStripTakePendingAction();
u32 TopStripGlobalMenuItemCount(u32 menu_index);
const char* TopStripGlobalMenuItemLabel(u32 menu_index, u32 item_index);

} // namespace duetos::drivers::video
