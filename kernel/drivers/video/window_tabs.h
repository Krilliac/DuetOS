#pragma once

#include "drivers/video/snap_zone_core.h"
#include "drivers/video/titlebar_buttons.h"
#include "util/types.h"

/*
 * DuetOS Wave 17 — Cross-ABI Titlebar Tab-Stacking & Aero Chrome Renderers.
 *
 * Allows grouping heterogeneous windows (Native DUET, Win32 PE64, Linux ELF)
 * into a single tabbed Aero glass frame with zero heap allocation.
 *
 * Pure core (`WindowTabsCore`, strip layout, hit-testing, drag-merge detector)
 * has zero kernel dependencies so hosted ASan/UBSan tests share the exact code
 * compiled into the freestanding kernel (`window_tabs.cpp`).
 *
 * Kernel functions assume the caller holds `CompositorLock()` (matching
 * `widget.cpp` and `alt_tab_hud.cpp`).
 */

namespace duetos::drivers::video
{

inline constexpr u32 kMaxTabGroups = 16u;
inline constexpr u32 kMaxTabsPerGroup = 8u;
inline constexpr u32 kWindowTabTitleCap = 40u;
inline constexpr u32 kWindowTabInvalidHandle = 0xFFFFFFFFu;

inline constexpr u32 kTabStripPadLeft = 6u;
inline constexpr u32 kTabStripPadRight = 6u;
inline constexpr u32 kTabStripGap = 4u;
inline constexpr u32 kTabPillMaxWidth = 148u;
inline constexpr u32 kTabPillMinWidth = 48u;
inline constexpr u32 kTabCloseMinPillWidth = 44u;
inline constexpr u32 kTabCloseSize = 14u;
inline constexpr u32 kTabClosePadRight = 4u;

/// ABI identity mirror matching `ShellAbiKind` (`theme.h`) and `AltTabAbi`
/// (`alt_tab_hud_core.h`) without pulling `theme.h` into host-only headers.
enum class WindowAbiKind : u8
{
    Duet = 0,
    Pe64 = 1,
    Elf = 2,
};

[[nodiscard]] constexpr WindowAbiKind WindowAbiFromU8(u8 raw) noexcept
{
    switch (raw)
    {
    case 1u:
        return WindowAbiKind::Pe64;
    case 2u:
        return WindowAbiKind::Elf;
    case 0u:
    default:
        return WindowAbiKind::Duet;
    }
}

[[nodiscard]] constexpr const char* WindowAbiShortLabel(WindowAbiKind abi) noexcept
{
    switch (abi)
    {
    case WindowAbiKind::Pe64:
        return "PE64";
    case WindowAbiKind::Elf:
        return "ELF";
    case WindowAbiKind::Duet:
    default:
        return "DUET";
    }
}

/// 0x00RRGGBB Aero Studio accent colour for each ABI (matches
/// `duetos_aero_studio_spec.md` §2 and `ShellAbiAccentColor`).
[[nodiscard]] constexpr u32 WindowAbiAccentRgb(WindowAbiKind abi, bool light_surface = false) noexcept
{
    if (light_surface)
    {
        switch (abi)
        {
        case WindowAbiKind::Pe64:
            return 0x00D97706u;
        case WindowAbiKind::Elf:
            return 0x007C3AEDu;
        case WindowAbiKind::Duet:
        default:
            return 0x000D9488u;
        }
    }
    switch (abi)
    {
    case WindowAbiKind::Pe64:
        return 0x00F59E0Bu;
    case WindowAbiKind::Elf:
        return 0x00A78BFAu;
    case WindowAbiKind::Duet:
    default:
        return 0x002DD4BFu;
    }
}

struct WindowTabItem
{
    u32 handle = kWindowTabInvalidHandle;
    u8 abi_kind = 0u;
    bool active = false;
    char title[kWindowTabTitleCap]{};
};

struct TitlebarTabPillRect
{
    u32 handle = kWindowTabInvalidHandle;
    u8 abi_kind = 0u;
    bool active = false;
    bool has_close_btn = false;
    TitlebarRect pill{};
    TitlebarRect close_btn{};
};

struct TitlebarTabStripLayout
{
    TitlebarRect strip_bounds{};
    u32 visible_count = 0u;
    TitlebarTabPillRect pills[kMaxTabsPerGroup]{};
};

enum class TitlebarTabHitKind : u8
{
    None = 0,
    SelectTab = 1,
    DetachTab = 2,
};

struct TitlebarTabHit
{
    TitlebarTabHitKind kind = TitlebarTabHitKind::None;
    u32 handle = kWindowTabInvalidHandle;
    u32 tab_index = 0u;
};

namespace detail
{

constexpr void CopyBoundedTabTitle(char* dst, u32 cap, const char* src) noexcept
{
    if (dst == nullptr || cap == 0u)
    {
        return;
    }
    if (src == nullptr)
    {
        dst[0] = '\0';
        return;
    }
    u32 i = 0u;
    while (src[i] != '\0' && i + 1u < cap)
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

} // namespace detail

/// Fixed-capacity Cross-ABI tab-stacking state machine (zero heap allocation).
class WindowTabsCore
{
  public:
    constexpr WindowTabsCore() noexcept = default;

    constexpr void Reset() noexcept
    {
        for (u32 g = 0u; g < kMaxTabGroups; ++g)
        {
            m_groups[g] = TabGroup{};
        }
    }

    constexpr bool Attach(u32 host_handle, u32 guest_handle, const char* guest_title, u8 guest_abi,
                          const char* host_title = nullptr, u8 host_abi = 0u) noexcept
    {
        if (host_handle == kWindowTabInvalidHandle || guest_handle == kWindowTabInvalidHandle ||
            host_handle == guest_handle)
        {
            return false;
        }

        const i32 host_g = FindGroupIndex(host_handle);
        const i32 guest_g = FindGroupIndex(guest_handle);

        // Already in the same group: refresh metadata and activate guest.
        if (host_g >= 0 && host_g == guest_g)
        {
            TabGroup& grp = m_groups[static_cast<u32>(host_g)];
            const i32 t_idx = FindTabIndex(grp, guest_handle);
            if (t_idx >= 0)
            {
                WindowTabItem& tab = grp.tabs[static_cast<u32>(t_idx)];
                if (guest_title != nullptr)
                {
                    detail::CopyBoundedTabTitle(tab.title, kWindowTabTitleCap, guest_title);
                }
                tab.abi_kind = static_cast<u8>(WindowAbiFromU8(guest_abi));
                SetGroupActiveIndex(grp, static_cast<u32>(t_idx));
                return true;
            }
        }

        // If guest belongs to another group, detach it cleanly before re-attaching.
        if (guest_g >= 0)
        {
            // Verify target group still has capacity before mutating guest's old group.
            if (host_g >= 0 && m_groups[static_cast<u32>(host_g)].count >= kMaxTabsPerGroup)
            {
                return false;
            }
            if (host_g < 0 && FindFreeGroupIndex() < 0 && m_groups[static_cast<u32>(guest_g)].count > 2u)
            {
                return false;
            }
            Detach(guest_handle);
        }

        const i32 target_g = FindGroupIndex(host_handle);
        if (target_g >= 0)
        {
            TabGroup& grp = m_groups[static_cast<u32>(target_g)];
            if (grp.count >= kMaxTabsPerGroup)
            {
                return false;
            }
            const u32 slot = grp.count++;
            grp.tabs[slot] = WindowTabItem{};
            grp.tabs[slot].handle = guest_handle;
            grp.tabs[slot].abi_kind = static_cast<u8>(WindowAbiFromU8(guest_abi));
            detail::CopyBoundedTabTitle(grp.tabs[slot].title, kWindowTabTitleCap,
                                        (guest_title != nullptr && guest_title[0] != '\0') ? guest_title : "Tab");
            SetGroupActiveIndex(grp, slot);
            return true;
        }

        const i32 free_g = FindFreeGroupIndex();
        if (free_g < 0)
        {
            return false;
        }

        TabGroup& grp = m_groups[static_cast<u32>(free_g)];
        grp = TabGroup{};
        grp.used = true;
        grp.count = 2u;
        grp.leader_handle = host_handle;

        grp.tabs[0].handle = host_handle;
        grp.tabs[0].abi_kind = static_cast<u8>(WindowAbiFromU8(host_abi));
        detail::CopyBoundedTabTitle(grp.tabs[0].title, kWindowTabTitleCap,
                                    (host_title != nullptr && host_title[0] != '\0') ? host_title : "Window");

        grp.tabs[1].handle = guest_handle;
        grp.tabs[1].abi_kind = static_cast<u8>(WindowAbiFromU8(guest_abi));
        detail::CopyBoundedTabTitle(grp.tabs[1].title, kWindowTabTitleCap,
                                    (guest_title != nullptr && guest_title[0] != '\0') ? guest_title : "Tab");

        SetGroupActiveIndex(grp, 1u);
        return true;
    }

    constexpr bool Detach(u32 handle) noexcept
    {
        const i32 g_idx = FindGroupIndex(handle);
        if (g_idx < 0)
        {
            return false;
        }
        TabGroup& grp = m_groups[static_cast<u32>(g_idx)];
        const i32 t_idx = FindTabIndex(grp, handle);
        if (t_idx < 0)
        {
            return false;
        }

        const u32 rem = static_cast<u32>(t_idx);
        for (u32 i = rem; i + 1u < grp.count; ++i)
        {
            grp.tabs[i] = grp.tabs[i + 1u];
        }
        grp.tabs[grp.count - 1u] = WindowTabItem{};
        --grp.count;

        // A single remaining window does not need a tab group; dissolve cleanly.
        if (grp.count < 2u)
        {
            grp = TabGroup{};
            return true;
        }

        if (grp.leader_handle == handle)
        {
            grp.leader_handle = grp.tabs[0].handle;
        }

        u32 next_active = grp.active_idx;
        if (rem < grp.active_idx)
        {
            next_active = grp.active_idx - 1u;
        }
        else if (next_active >= grp.count)
        {
            next_active = grp.count - 1u;
        }
        SetGroupActiveIndex(grp, next_active);
        return true;
    }

    constexpr void RemoveWindow(u32 handle) noexcept { (void)Detach(handle); }

    constexpr bool ActivateTab(u32 handle) noexcept
    {
        const i32 g_idx = FindGroupIndex(handle);
        if (g_idx < 0)
        {
            return false;
        }
        TabGroup& grp = m_groups[static_cast<u32>(g_idx)];
        const i32 t_idx = FindTabIndex(grp, handle);
        if (t_idx < 0)
        {
            return false;
        }
        SetGroupActiveIndex(grp, static_cast<u32>(t_idx));
        return true;
    }

    constexpr bool UpdateTitle(u32 handle, const char* title) noexcept
    {
        const i32 g_idx = FindGroupIndex(handle);
        if (g_idx < 0)
        {
            return false;
        }
        TabGroup& grp = m_groups[static_cast<u32>(g_idx)];
        const i32 t_idx = FindTabIndex(grp, handle);
        if (t_idx < 0)
        {
            return false;
        }
        detail::CopyBoundedTabTitle(grp.tabs[static_cast<u32>(t_idx)].title, kWindowTabTitleCap, title);
        return true;
    }

    constexpr bool UpdateAbi(u32 handle, u8 abi_kind) noexcept
    {
        const i32 g_idx = FindGroupIndex(handle);
        if (g_idx < 0)
        {
            return false;
        }
        TabGroup& grp = m_groups[static_cast<u32>(g_idx)];
        const i32 t_idx = FindTabIndex(grp, handle);
        if (t_idx < 0)
        {
            return false;
        }
        grp.tabs[static_cast<u32>(t_idx)].abi_kind = static_cast<u8>(WindowAbiFromU8(abi_kind));
        return true;
    }

    [[nodiscard]] constexpr bool IsGrouped(u32 handle) const noexcept
    {
        const i32 g_idx = FindGroupIndex(handle);
        return g_idx >= 0 && m_groups[static_cast<u32>(g_idx)].count >= 2u;
    }

    /// True iff `handle` is the active tab of its group, OR is ungrouped
    /// (so ungrouped windows remain unconditionally visible to the compositor).
    [[nodiscard]] constexpr bool IsActiveTab(u32 handle) const noexcept
    {
        if (handle == kWindowTabInvalidHandle)
        {
            return false;
        }
        const i32 g_idx = FindGroupIndex(handle);
        if (g_idx < 0)
        {
            return true;
        }
        const TabGroup& grp = m_groups[static_cast<u32>(g_idx)];
        if (grp.count == 0u || grp.active_idx >= grp.count)
        {
            return true;
        }
        return grp.tabs[grp.active_idx].handle == handle;
    }

    /// Returns the group leader handle when grouped, `handle` itself when
    /// ungrouped, or `kWindowTabInvalidHandle` for an invalid handle.
    [[nodiscard]] constexpr u32 GroupLeader(u32 handle) const noexcept
    {
        if (handle == kWindowTabInvalidHandle)
        {
            return kWindowTabInvalidHandle;
        }
        const i32 g_idx = FindGroupIndex(handle);
        if (g_idx < 0)
        {
            return handle;
        }
        return m_groups[static_cast<u32>(g_idx)].leader_handle;
    }

    /// Returns the active tab's handle inside `handle`'s group, or `handle`
    /// itself when ungrouped.
    [[nodiscard]] constexpr u32 ActiveHandle(u32 handle) const noexcept
    {
        if (handle == kWindowTabInvalidHandle)
        {
            return kWindowTabInvalidHandle;
        }
        const i32 g_idx = FindGroupIndex(handle);
        if (g_idx < 0)
        {
            return handle;
        }
        const TabGroup& grp = m_groups[static_cast<u32>(g_idx)];
        if (grp.count == 0u || grp.active_idx >= grp.count)
        {
            return handle;
        }
        return grp.tabs[grp.active_idx].handle;
    }

    [[nodiscard]] constexpr bool GetTabStrip(u32 handle, WindowTabItem* out_items, u32 max_items,
                                             u32& out_count) const noexcept
    {
        out_count = 0u;
        const i32 g_idx = FindGroupIndex(handle);
        if (g_idx < 0)
        {
            return false;
        }
        const TabGroup& grp = m_groups[static_cast<u32>(g_idx)];
        if (out_items == nullptr || max_items == 0u)
        {
            out_count = grp.count;
            return true;
        }
        const u32 copy_n = (grp.count < max_items) ? grp.count : max_items;
        for (u32 i = 0u; i < copy_n; ++i)
        {
            out_items[i] = grp.tabs[i];
        }
        out_count = copy_n;
        return true;
    }

    [[nodiscard]] constexpr u32 GroupCount() const noexcept
    {
        u32 n = 0u;
        for (u32 g = 0u; g < kMaxTabGroups; ++g)
        {
            if (m_groups[g].used && m_groups[g].count >= 2u)
            {
                ++n;
            }
        }
        return n;
    }

  private:
    struct TabGroup
    {
        bool used = false;
        u32 count = 0u;
        u32 active_idx = 0u;
        u32 leader_handle = kWindowTabInvalidHandle;
        WindowTabItem tabs[kMaxTabsPerGroup]{};
    };

    [[nodiscard]] constexpr i32 FindGroupIndex(u32 handle) const noexcept
    {
        if (handle == kWindowTabInvalidHandle)
        {
            return -1;
        }
        for (u32 g = 0u; g < kMaxTabGroups; ++g)
        {
            if (!m_groups[g].used)
            {
                continue;
            }
            for (u32 t = 0u; t < m_groups[g].count; ++t)
            {
                if (m_groups[g].tabs[t].handle == handle)
                {
                    return static_cast<i32>(g);
                }
            }
        }
        return -1;
    }

    [[nodiscard]] constexpr i32 FindTabIndex(const TabGroup& grp, u32 handle) const noexcept
    {
        for (u32 t = 0u; t < grp.count; ++t)
        {
            if (grp.tabs[t].handle == handle)
            {
                return static_cast<i32>(t);
            }
        }
        return -1;
    }

    [[nodiscard]] constexpr i32 FindFreeGroupIndex() const noexcept
    {
        for (u32 g = 0u; g < kMaxTabGroups; ++g)
        {
            if (!m_groups[g].used)
            {
                return static_cast<i32>(g);
            }
        }
        return -1;
    }

    static constexpr void SetGroupActiveIndex(TabGroup& grp, u32 idx) noexcept
    {
        if (grp.count == 0u)
        {
            grp.active_idx = 0u;
            return;
        }
        grp.active_idx = (idx < grp.count) ? idx : (grp.count - 1u);
        for (u32 i = 0u; i < grp.count; ++i)
        {
            grp.tabs[i].active = (i == grp.active_idx);
        }
    }

    TabGroup m_groups[kMaxTabGroups]{};
};

/// Compute tab-pill rectangles inside a window's titlebar left of the control
/// buttons (`controls_left_x`). Pills sit neatly below the 2px top ABI accent
/// bar and include a right-aligned detach (`x`) box whenever width allows.
[[nodiscard]] constexpr TitlebarTabStripLayout ComputeTitlebarTabStripLayout(u32 win_x, u32 win_y, u32 win_w,
                                                                             u32 title_h, u32 controls_left_x,
                                                                             const WindowTabItem* items,
                                                                             u32 count) noexcept
{
    TitlebarTabStripLayout out{};
    if (items == nullptr || count == 0u || win_w == 0u || title_h < 10u)
    {
        return out;
    }
    if (static_cast<u64>(win_x) + static_cast<u64>(win_w) > 0xFFFFFFFFULL ||
        static_cast<u64>(win_y) + static_cast<u64>(title_h) > 0xFFFFFFFFULL)
    {
        return out;
    }

    const u32 win_right = win_x + win_w;
    const u32 right_limit = (controls_left_x > win_x && controls_left_x <= win_right) ? controls_left_x : win_right;
    const u32 strip_x = win_x + kTabStripPadLeft;
    if (right_limit <= strip_x + kTabStripPadRight)
    {
        return out;
    }
    const u32 strip_w = right_limit - strip_x - kTabStripPadRight;

    const u32 top_inset = (title_h >= 24u) ? 4u : 2u;
    const u32 bot_inset = 2u;
    const u32 pill_h = (title_h > top_inset + bot_inset) ? (title_h - top_inset - bot_inset) : title_h;
    const u32 pill_y = win_y + top_inset;

    out.strip_bounds = TitlebarRect{strip_x, pill_y, strip_w, pill_h};

    u32 n = (count > kMaxTabsPerGroup) ? kMaxTabsPerGroup : count;
    // Drop trailing tabs if even the minimum pill width cannot fit all tabs.
    while (n > 1u)
    {
        const u64 min_needed =
            static_cast<u64>(n) * static_cast<u64>(kTabPillMinWidth) + static_cast<u64>(n - 1u) * kTabStripGap;
        if (min_needed <= static_cast<u64>(strip_w))
        {
            break;
        }
        --n;
    }
    if (strip_w < 24u)
    {
        return out;
    }

    const u32 total_gaps = (n > 1u) ? ((n - 1u) * kTabStripGap) : 0u;
    const u32 avail_w = (strip_w > total_gaps) ? (strip_w - total_gaps) : strip_w;
    u32 pill_w = avail_w / n;
    if (pill_w > kTabPillMaxWidth)
    {
        pill_w = kTabPillMaxWidth;
    }
    if (pill_w == 0u)
    {
        return out;
    }

    u32 cur_x = strip_x;
    for (u32 i = 0u; i < n; ++i)
    {
        TitlebarTabPillRect& p = out.pills[i];
        p.handle = items[i].handle;
        p.abi_kind = items[i].abi_kind;
        p.active = items[i].active;
        p.pill = TitlebarRect{cur_x, pill_y, pill_w, pill_h};

        if (pill_w >= kTabCloseMinPillWidth && pill_h >= 12u)
        {
            const u32 cs = (pill_h >= kTabCloseSize + 4u) ? kTabCloseSize : (pill_h - 4u);
            const u32 cx = cur_x + pill_w - kTabClosePadRight - cs;
            const u32 cy = pill_y + (pill_h - cs) / 2u;
            p.has_close_btn = true;
            p.close_btn = TitlebarRect{cx, cy, cs, cs};
        }

        cur_x += pill_w + kTabStripGap;
    }
    out.visible_count = n;
    return out;
}

/// Hit-test `(px, py)` against a computed tab strip layout. Checks each tab's
/// detach/close `x` box before the surrounding tab pill body.
[[nodiscard]] constexpr TitlebarTabHit HitTestTitlebarTabStrip(const TitlebarTabStripLayout& layout, u32 px,
                                                               u32 py) noexcept
{
    if (!layout.strip_bounds.Contains(px, py))
    {
        return TitlebarTabHit{};
    }
    for (u32 i = 0u; i < layout.visible_count; ++i)
    {
        const TitlebarTabPillRect& p = layout.pills[i];
        if (p.has_close_btn && p.close_btn.Contains(px, py))
        {
            return TitlebarTabHit{TitlebarTabHitKind::DetachTab, p.handle, i};
        }
        if (p.pill.Contains(px, py))
        {
            return TitlebarTabHit{TitlebarTabHitKind::SelectTab, p.handle, i};
        }
    }
    return TitlebarTabHit{};
}

/// Drag-merge proximity detector: returns true when a dragged window's cursor
/// lands over another window's titlebar merge zone (left of its window control
/// buttons, with a 4px vertical grace band).
[[nodiscard]] constexpr bool ShouldMergeDraggedTitlebars(u32 drag_x, u32 drag_y, u32 drag_w, u32 target_x, u32 target_y,
                                                         u32 target_w, u32 target_title_h, u32 cursor_x,
                                                         u32 cursor_y) noexcept
{
    (void)drag_x;
    (void)drag_y;
    if (drag_w == 0u || target_w == 0u || target_title_h == 0u)
    {
        return false;
    }
    if (static_cast<u64>(target_x) + static_cast<u64>(target_w) > 0xFFFFFFFFULL ||
        static_cast<u64>(target_y) + static_cast<u64>(target_title_h) + 4ULL > 0xFFFFFFFFULL)
    {
        return false;
    }

    const AeroTitlebarButtonRects btns = ComputeAeroTitlebarButtons(target_x, target_y, target_w, target_title_h);
    const u32 zone_left = target_x + kTabStripPadLeft;
    const u32 zone_right = btns.present ? btns.controls_left_x : (target_x + target_w);
    if (zone_right <= zone_left)
    {
        return false;
    }

    const u32 zone_top = target_y;
    const u32 zone_bot = target_y + target_title_h + 4u;
    return cursor_x >= zone_left && cursor_x < zone_right && cursor_y >= zone_top && cursor_y < zone_bot;
}

#ifndef DUETOS_HOST_TEST

// Kernel-resident singleton wrappers (implemented in `window_tabs.cpp`).
// Caller holds `CompositorLock()`.

void WindowTabsReset();
bool WindowTabsAttach(u32 host_handle, u32 guest_handle, const char* title, u8 abi_kind);
bool WindowTabsAttachWithHostInfo(u32 host_handle, const char* host_title, u8 host_abi, u32 guest_handle,
                                  const char* guest_title, u8 guest_abi);
bool WindowTabsDetach(u32 handle);
void WindowTabsRemoveWindow(u32 handle);
bool WindowTabsActivateTab(u32 handle);
bool WindowTabsUpdateTitle(u32 handle, const char* title);
bool WindowTabsUpdateAbi(u32 handle, u8 abi_kind);

bool WindowTabsIsGrouped(u32 handle);
bool WindowTabsIsActiveTab(u32 handle);
u32 WindowTabsGroupLeader(u32 handle);
u32 WindowTabsActiveHandle(u32 handle);
bool WindowTabsGetTabStrip(u32 handle, WindowTabItem* out_items, u32 max_items, u32& out_count);

/// Paint the 2px top ABI accent hairline on a Duet Aero Studio window.
void WindowChromeRenderAeroAccent(u32 win_x, u32 win_y, u32 win_w, u32 title_h, u8 abi_kind, bool active,
                                  bool light_surface);

/// Paint the Cross-ABI titlebar tab strip for `host_handle` when grouped.
/// No-op if `host_handle` is not part of a tab group.
void WindowTabsRenderStrip(u32 win_x, u32 win_y, u32 win_w, u32 title_h, u32 host_handle, bool active,
                           bool light_surface);

/// Paint the frosted-glass Hover Snap 6-Grid popover anchored to the Maximize
/// button, highlighting `hovered_cell` in Aero accent colour.
void SnapGridRenderPopover(u32 max_btn_x, u32 max_btn_y, u32 max_btn_w, u32 max_btn_h, SnapGridCell hovered_cell,
                           bool light_surface);

#endif

} // namespace duetos::drivers::video
