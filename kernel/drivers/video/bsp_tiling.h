#pragma once

#include "util/types.h"

/*
 * DuetOS Wave 17 — Dynamic BSP Auto-Tiling & 4 Virtual Workspaces.
 *
 * Header-only, zero-heap, pure C++23 module shared by the compositor
 * (`widget.cpp` / `boot_tasks.cpp`) and hosted ASan/UBSan unit tests
 * (`test_chrome_snap_bsp_wave17.cpp`).
 *
 * Design:
 *   - Fixed 4 virtual workspaces (`0..3`, mapped to `Win+1..4`).
 *   - Fixed static window table (`kBspMaxWindows = 32`) tracking workspace
 *     ownership, sticky/pinned flag, and master/slave ordering.
 *   - Recursive fixed-depth Binary Space Partition (BSP) solver supporting
 *     1..16 tiled windows with longest-axis splitting, adjustable root
 *     master ratio (`250..750` permille), subtle `6px` Studio gap, and
 *     minimum-dimension floors.
 *   - Never moves windows implicitly on DesktopCompose — Coordinator calls
 *     `ComputeActiveLayout` / `ComputeActiveManagedLayout` only on explicit
 *     `Win+T`, `Win+1..4`, or window attach/close while Auto-BSP is enabled.
 */

namespace duetos::drivers::video
{

inline constexpr u32 kBspMaxWorkspaces = 4u;
inline constexpr u32 kBspMaxWindows = 64u;
inline constexpr u32 kBspMaxTiledWindows = 16u;
inline constexpr u32 kBspDefaultGapPx = 6u;
inline constexpr u32 kBspMinWindowW = 96u;
inline constexpr u32 kBspMinWindowH = 64u;
inline constexpr u32 kBspInvalidHandle = 0xFFFFFFFFu;
inline constexpr u32 kBspDefaultSplitPermille = 500u;
inline constexpr u32 kBspMinSplitPermille = 250u;
inline constexpr u32 kBspMaxSplitPermille = 750u;

struct BspWorkArea
{
    u32 x;
    u32 y;
    u32 w;
    u32 h;
};

struct BspRect
{
    u32 x;
    u32 y;
    u32 w;
    u32 h;
};

struct BspSlotOut
{
    u32 handle;
    BspRect rect;
};

namespace detail
{

constexpr u32 ClampBspRatio(u32 permille) noexcept
{
    if (permille < kBspMinSplitPermille)
    {
        return kBspMinSplitPermille;
    }
    if (permille > kBspMaxSplitPermille)
    {
        return kBspMaxSplitPermille;
    }
    return permille;
}

constexpr void SplitBspRecursive(const BspRect& region, const u32* handles, u32 start, u32 count, u32 gap_px,
                                 u32 root_ratio_permille, u32 depth, BspSlotOut* out_slots, u32& out_written) noexcept
{
    if (count == 0u || region.w == 0u || region.h == 0u)
    {
        return;
    }
    if (count == 1u || depth >= 6u)
    {
        out_slots[out_written++] = BspSlotOut{handles[start], region};
        return;
    }

    const u32 left_count = count / 2u;
    const u32 right_count = count - left_count;
    const u32 ratio = (depth == 0u) ? ClampBspRatio(root_ratio_permille) : kBspDefaultSplitPermille;

    // Split along the longer axis (preferring vertical on ties for 16:9 / 4:3 ergonomics).
    const bool split_vertical = (region.w >= region.h);

    if (split_vertical)
    {
        const u32 eff_gap = (gap_px <= region.w && region.w - gap_px > 2u) ? gap_px : 0u;
        const u32 avail = region.w - eff_gap;
        u32 first_w = static_cast<u32>((static_cast<u64>(avail) * static_cast<u64>(ratio)) / 1000ULL);
        if (first_w < 1u)
        {
            first_w = 1u;
        }
        if (avail > 1u && first_w >= avail)
        {
            first_w = avail - 1u;
        }
        if (avail >= 2u * kBspMinWindowW)
        {
            if (first_w < kBspMinWindowW)
            {
                first_w = kBspMinWindowW;
            }
            if (first_w > avail - kBspMinWindowW)
            {
                first_w = avail - kBspMinWindowW;
            }
        }
        const u32 second_w = avail - first_w;

        const BspRect left_rect{region.x, region.y, first_w, region.h};
        const BspRect right_rect{region.x + first_w + eff_gap, region.y, second_w, region.h};

        SplitBspRecursive(left_rect, handles, start, left_count, gap_px, root_ratio_permille, depth + 1u, out_slots,
                          out_written);
        SplitBspRecursive(right_rect, handles, start + left_count, right_count, gap_px, root_ratio_permille, depth + 1u,
                          out_slots, out_written);
    }
    else
    {
        const u32 eff_gap = (gap_px <= region.h && region.h - gap_px > 2u) ? gap_px : 0u;
        const u32 avail = region.h - eff_gap;
        u32 first_h = static_cast<u32>((static_cast<u64>(avail) * static_cast<u64>(ratio)) / 1000ULL);
        if (first_h < 1u)
        {
            first_h = 1u;
        }
        if (avail > 1u && first_h >= avail)
        {
            first_h = avail - 1u;
        }
        if (avail >= 2u * kBspMinWindowH)
        {
            if (first_h < kBspMinWindowH)
            {
                first_h = kBspMinWindowH;
            }
            if (first_h > avail - kBspMinWindowH)
            {
                first_h = avail - kBspMinWindowH;
            }
        }
        const u32 second_h = avail - first_h;

        const BspRect top_rect{region.x, region.y, region.w, first_h};
        const BspRect bot_rect{region.x, region.y + first_h + eff_gap, region.w, second_h};

        SplitBspRecursive(top_rect, handles, start, left_count, gap_px, root_ratio_permille, depth + 1u, out_slots,
                          out_written);
        SplitBspRecursive(bot_rect, handles, start + left_count, right_count, gap_px, root_ratio_permille, depth + 1u,
                          out_slots, out_written);
    }
}

} // namespace detail

/// Compute a zero-overlap Binary Space Partition tiling layout inside `wa`
/// for up to `min(count, max_out, kBspMaxTiledWindows)` visible window handles.
/// Returns the number of populated slots in `out_slots`.
[[nodiscard]] constexpr u32 ComputeBspLayout(const BspWorkArea& wa, const u32* visible_handles, u32 count, u32 gap_px,
                                             BspSlotOut* out_slots, u32 max_out,
                                             u32 master_ratio_permille = kBspDefaultSplitPermille) noexcept
{
    if (visible_handles == nullptr || out_slots == nullptr || count == 0u || max_out == 0u || wa.w == 0u || wa.h == 0u)
    {
        return 0u;
    }

    u32 take = count;
    if (take > max_out)
    {
        take = max_out;
    }
    if (take > kBspMaxTiledWindows)
    {
        take = kBspMaxTiledWindows;
    }

    const BspRect root{wa.x, wa.y, wa.w, wa.h};
    u32 written = 0u;
    detail::SplitBspRecursive(root, visible_handles, 0u, take, gap_px, master_ratio_permille, 0u, out_slots, written);
    return written;
}

class BspWorkspaceManager
{
  public:
    constexpr BspWorkspaceManager() noexcept = default;

    constexpr void Reset() noexcept
    {
        m_active_workspace = 0u;
        m_gap_px = kBspDefaultGapPx;
        for (u32 i = 0u; i < kBspMaxWorkspaces; ++i)
        {
            m_auto_bsp_enabled[i] = false;
            m_ratio_permille[i] = kBspDefaultSplitPermille;
        }
        for (u32 i = 0u; i < kBspMaxWindows; ++i)
        {
            m_windows[i] = WindowSlot{};
        }
    }

    [[nodiscard]] constexpr u8 ActiveWorkspace() const noexcept { return m_active_workspace; }

    constexpr bool SetActiveWorkspace(u8 ws) noexcept
    {
        if (ws >= kBspMaxWorkspaces)
        {
            return false;
        }
        m_active_workspace = ws;
        return true;
    }

    constexpr bool SwitchWorkspace(u8 ws) noexcept { return SetActiveWorkspace(ws); }

    [[nodiscard]] constexpr bool IsAutoBspEnabled() const noexcept { return m_auto_bsp_enabled[m_active_workspace]; }

    [[nodiscard]] constexpr bool IsAutoBspEnabled(u8 ws) const noexcept
    {
        if (ws >= kBspMaxWorkspaces)
        {
            return false;
        }
        return m_auto_bsp_enabled[ws];
    }

    constexpr void SetAutoBspEnabled(bool enabled) noexcept { m_auto_bsp_enabled[m_active_workspace] = enabled; }

    constexpr bool SetAutoBspEnabled(u8 ws, bool enabled) noexcept
    {
        if (ws >= kBspMaxWorkspaces)
        {
            return false;
        }
        m_auto_bsp_enabled[ws] = enabled;
        return true;
    }

    constexpr bool ToggleAutoBsp() noexcept
    {
        m_auto_bsp_enabled[m_active_workspace] = !m_auto_bsp_enabled[m_active_workspace];
        return m_auto_bsp_enabled[m_active_workspace];
    }

    constexpr void SetGlobalAutoBsp(bool enabled) noexcept
    {
        for (u32 i = 0u; i < kBspMaxWorkspaces; ++i)
        {
            m_auto_bsp_enabled[i] = enabled;
        }
    }

    [[nodiscard]] constexpr u32 GapPx() const noexcept { return m_gap_px; }

    constexpr void SetGapPx(u32 gap_px) noexcept { m_gap_px = gap_px; }

    [[nodiscard]] constexpr u32 RatioPermille() const noexcept { return m_ratio_permille[m_active_workspace]; }

    [[nodiscard]] constexpr u32 RatioPermille(u8 ws) const noexcept
    {
        if (ws >= kBspMaxWorkspaces)
        {
            return kBspDefaultSplitPermille;
        }
        return m_ratio_permille[ws];
    }

    constexpr u32 AdjustRatio(i32 delta_permille) noexcept
    {
        const i64 next = static_cast<i64>(m_ratio_permille[m_active_workspace]) + static_cast<i64>(delta_permille);
        if (next < static_cast<i64>(kBspMinSplitPermille))
        {
            m_ratio_permille[m_active_workspace] = kBspMinSplitPermille;
        }
        else if (next > static_cast<i64>(kBspMaxSplitPermille))
        {
            m_ratio_permille[m_active_workspace] = kBspMaxSplitPermille;
        }
        else
        {
            m_ratio_permille[m_active_workspace] = static_cast<u32>(next);
        }
        return m_ratio_permille[m_active_workspace];
    }

    constexpr bool SetWindowWorkspace(u32 handle, u8 ws) noexcept
    {
        if (handle == kBspInvalidHandle || ws >= kBspMaxWorkspaces)
        {
            return false;
        }
        const i32 existing = FindSlot(handle);
        if (existing >= 0)
        {
            m_windows[static_cast<u32>(existing)].workspace = ws;
            return true;
        }
        for (u32 i = 0u; i < kBspMaxWindows; ++i)
        {
            if (!m_windows[i].used)
            {
                m_windows[i] = WindowSlot{true, handle, ws, false};
                return true;
            }
        }
        return false;
    }

    [[nodiscard]] constexpr u8 GetWindowWorkspace(u32 handle) const noexcept
    {
        const i32 idx = FindSlot(handle);
        if (idx < 0)
        {
            return 0u;
        }
        return m_windows[static_cast<u32>(idx)].workspace;
    }

    constexpr bool SetWindowPinned(u32 handle, bool pinned) noexcept
    {
        if (handle == kBspInvalidHandle)
        {
            return false;
        }
        const i32 existing = FindSlot(handle);
        if (existing >= 0)
        {
            m_windows[static_cast<u32>(existing)].pinned = pinned;
            return true;
        }
        for (u32 i = 0u; i < kBspMaxWindows; ++i)
        {
            if (!m_windows[i].used)
            {
                m_windows[i] = WindowSlot{true, handle, m_active_workspace, pinned};
                return true;
            }
        }
        return false;
    }

    [[nodiscard]] constexpr bool IsWindowPinned(u32 handle) const noexcept
    {
        const i32 idx = FindSlot(handle);
        if (idx < 0)
        {
            return false;
        }
        return m_windows[static_cast<u32>(idx)].pinned;
    }

    constexpr bool RemoveWindow(u32 handle) noexcept
    {
        const i32 idx = FindSlot(handle);
        if (idx < 0)
        {
            return false;
        }
        // Compact subsequent entries to preserve relative BSP order cleanly.
        for (u32 i = static_cast<u32>(idx); i + 1u < kBspMaxWindows; ++i)
        {
            m_windows[i] = m_windows[i + 1u];
        }
        m_windows[kBspMaxWindows - 1u] = WindowSlot{};
        return true;
    }

    /// True iff `handle` should be shown on `m_active_workspace`.
    /// Untracked windows default to workspace 0 so pre-Wave-17 windows stay
    /// visible on Workspace 1 until reassigned.
    [[nodiscard]] constexpr bool IsWindowVisibleOnActiveWorkspace(u32 handle, bool pinned = false) const noexcept
    {
        if (handle == kBspInvalidHandle)
        {
            return false;
        }
        if (pinned)
        {
            return true;
        }
        const i32 idx = FindSlot(handle);
        if (idx < 0)
        {
            return m_active_workspace == 0u;
        }
        const WindowSlot& slot = m_windows[static_cast<u32>(idx)];
        return slot.pinned || slot.workspace == m_active_workspace;
    }

    [[nodiscard]] constexpr u32 CollectActiveWorkspaceWindows(u32* out_handles, u32 max_out) const noexcept
    {
        if (out_handles == nullptr || max_out == 0u)
        {
            return 0u;
        }
        u32 written = 0u;
        for (u32 i = 0u; i < kBspMaxWindows && written < max_out; ++i)
        {
            if (m_windows[i].used && (m_windows[i].pinned || m_windows[i].workspace == m_active_workspace))
            {
                out_handles[written++] = m_windows[i].handle;
            }
        }
        return written;
    }

    constexpr bool SwapWindows(u32 handle_a, u32 handle_b) noexcept
    {
        if (handle_a == handle_b)
        {
            return false;
        }
        const i32 ia = FindSlot(handle_a);
        const i32 ib = FindSlot(handle_b);
        if (ia < 0 || ib < 0)
        {
            return false;
        }
        const WindowSlot tmp = m_windows[static_cast<u32>(ia)];
        m_windows[static_cast<u32>(ia)] = m_windows[static_cast<u32>(ib)];
        m_windows[static_cast<u32>(ib)] = tmp;
        return true;
    }

    [[nodiscard]] constexpr u32 NextFocusHandle(u32 current_handle, i32 delta) const noexcept
    {
        u32 visible[kBspMaxWindows]{};
        const u32 count = CollectActiveWorkspaceWindows(visible, kBspMaxWindows);
        if (count == 0u)
        {
            return kBspInvalidHandle;
        }
        u32 cur_idx = 0u;
        bool found = false;
        for (u32 i = 0u; i < count; ++i)
        {
            if (visible[i] == current_handle)
            {
                cur_idx = i;
                found = true;
                break;
            }
        }
        if (!found)
        {
            return visible[0];
        }
        const i64 n = static_cast<i64>(count);
        i64 next = (static_cast<i64>(cur_idx) + static_cast<i64>(delta)) % n;
        if (next < 0)
        {
            next += n;
        }
        return visible[static_cast<u32>(next)];
    }

    [[nodiscard]] constexpr u32 ComputeActiveLayout(const BspWorkArea& wa, const u32* visible_handles, u32 count,
                                                    BspSlotOut* out_slots, u32 max_out) const noexcept
    {
        return ComputeBspLayout(wa, visible_handles, count, m_gap_px, out_slots, max_out,
                                m_ratio_permille[m_active_workspace]);
    }

    [[nodiscard]] constexpr u32 ComputeActiveManagedLayout(const BspWorkArea& wa, BspSlotOut* out_slots,
                                                           u32 max_out) const noexcept
    {
        u32 handles[kBspMaxTiledWindows]{};
        const u32 count = CollectActiveWorkspaceWindows(handles, kBspMaxTiledWindows);
        return ComputeActiveLayout(wa, handles, count, out_slots, max_out);
    }

  private:
    struct WindowSlot
    {
        bool used = false;
        u32 handle = kBspInvalidHandle;
        u8 workspace = 0u;
        bool pinned = false;
    };

    [[nodiscard]] constexpr i32 FindSlot(u32 handle) const noexcept
    {
        if (handle == kBspInvalidHandle)
        {
            return -1;
        }
        for (u32 i = 0u; i < kBspMaxWindows; ++i)
        {
            if (m_windows[i].used && m_windows[i].handle == handle)
            {
                return static_cast<i32>(i);
            }
        }
        return -1;
    }

    u8 m_active_workspace = 0u;
    u32 m_gap_px = kBspDefaultGapPx;
    bool m_auto_bsp_enabled[kBspMaxWorkspaces] = {false, false, false, false};
    u32 m_ratio_permille[kBspMaxWorkspaces] = {
        kBspDefaultSplitPermille,
        kBspDefaultSplitPermille,
        kBspDefaultSplitPermille,
        kBspDefaultSplitPermille,
    };
    WindowSlot m_windows[kBspMaxWindows]{};
};

} // namespace duetos::drivers::video
