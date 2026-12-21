#pragma once

#include "drivers/video/menu.h"
#include "util/types.h"

/*
 * Popup menu geometry and label rules, shared by the renderer and the
 * hit-test in menu.cpp and pinned by tests/host/test_shell_chrome_layout.cpp.
 *
 * A panel is a column of rows inside a padded, rounded frame:
 *
 *   +-----------------------------------+   <- kMenuPanelPadY
 *   |  [v] Label            Ctrl+C   >  |   <- kMenuRowHeight per item
 *   |  -----------------------------    |   <- kMenuSeparatorHeight
 *   |      Label                        |
 *   +-----------------------------------+   <- kMenuPanelPadY
 *
 * Separators are short rows, so a row's top is a running sum, not
 * `index * height`; every caller goes through MenuRowTop / MenuRowAtOffset
 * so paint and hit-test cannot disagree.
 *
 * A label may carry an accelerator after a TAB ("Copy\tCtrl+C", the Win32
 * convention TrackPopupMenu callers already use). The part before the TAB
 * is the label, the part after is drawn right-aligned in muted ink.
 *
 * Pure: depends only on menu.h's MenuItem. No framebuffer, no theme.
 */

namespace duetos::drivers::video
{

inline constexpr u32 kMenuPanelWidth = 240;
inline constexpr u32 kMenuPanelPadY = 5;       // frame to first / last row
inline constexpr u32 kMenuRowHeight = 28;      // one text row
inline constexpr u32 kMenuSeparatorHeight = 9; // a separator row
inline constexpr u32 kMenuRowInsetX = 5;       // hover pill to frame
inline constexpr u32 kMenuTextPadX = 14;       // label to frame
inline constexpr u32 kMenuCheckGutter = 18;    // extra label inset when a row is checked
inline constexpr u32 kMenuChevronBox = 24;     // right-hand box that holds the submenu chevron
inline constexpr u32 kMenuShortcutGap = 16;    // least space between a label and its shortcut
inline constexpr u32 kMenuMaxRadius = 10;      // panel corner cap; the hover pill uses a smaller one
inline constexpr u32 kMenuSubmenuOverlap = 4;  // a child panel tucks this far under its parent

[[nodiscard]] constexpr bool MenuItemIsSeparator(const MenuItem& item) noexcept
{
    return (item.flags & kMenuItemFlagSeparator) != 0;
}

[[nodiscard]] constexpr u32 MenuItemHeight(const MenuItem& item) noexcept
{
    return MenuItemIsSeparator(item) ? kMenuSeparatorHeight : kMenuRowHeight;
}

/// Offset of row `row`'s top from the panel's top edge. `row == count`
/// gives the offset just past the last row.
[[nodiscard]] constexpr u32 MenuRowTop(const MenuItem* items, u32 count, u32 row) noexcept
{
    u32 y = kMenuPanelPadY;
    for (u32 i = 0; i < count && i < row; ++i)
    {
        y += MenuItemHeight(items[i]);
    }
    return y;
}

/// Outer height of a panel holding `count` items.
[[nodiscard]] constexpr u32 MenuPanelHeightFor(const MenuItem* items, u32 count) noexcept
{
    return MenuRowTop(items, count, count) + kMenuPanelPadY;
}

/// The row under a point `rel_y` pixels below the panel's top edge, or -1
/// for the padding above the first row and below the last.
[[nodiscard]] constexpr i32 MenuRowAtOffset(const MenuItem* items, u32 count, u32 rel_y) noexcept
{
    u32 top = kMenuPanelPadY;
    if (rel_y < top)
    {
        return -1;
    }
    for (u32 i = 0; i < count; ++i)
    {
        const u32 h = MenuItemHeight(items[i]);
        if (rel_y < top + h)
        {
            return static_cast<i32>(i);
        }
        top += h;
    }
    return -1;
}

/// Panel corner radius for a theme whose surfaces use `theme_surface_radius`
/// (0 on the flat palettes, which keep square menus).
[[nodiscard]] constexpr u32 MenuCornerRadius(u32 theme_surface_radius) noexcept
{
    return (theme_surface_radius > kMenuMaxRadius) ? kMenuMaxRadius : theme_surface_radius;
}

/// True when any row carries the Checked flag: the panel then reserves the
/// check gutter for every row so labels stay in one column.
[[nodiscard]] constexpr bool MenuAnyChecked(const MenuItem* items, u32 count) noexcept
{
    for (u32 i = 0; i < count; ++i)
    {
        if ((items[i].flags & kMenuItemFlagChecked) != 0 && !MenuItemIsSeparator(items[i]))
        {
            return true;
        }
    }
    return false;
}

struct MenuLabelSplit
{
    u32 label_len;        // bytes of the label proper (up to the TAB or the NUL)
    const char* shortcut; // text after the TAB, or nullptr when there is none
};

/// Split "Label\tShortcut". An empty shortcut (a trailing TAB) counts as none.
[[nodiscard]] constexpr MenuLabelSplit MenuSplitLabel(const char* label) noexcept
{
    MenuLabelSplit out{0u, nullptr};
    if (label == nullptr)
    {
        return out;
    }
    while (label[out.label_len] != '\0' && label[out.label_len] != '\t')
    {
        ++out.label_len;
    }
    if (label[out.label_len] == '\t' && label[out.label_len + 1u] != '\0')
    {
        out.shortcut = label + out.label_len + 1u;
    }
    return out;
}

/// Copy at most `len` bytes of `src` into `dst` (capacity `cap`), always
/// NUL-terminated. Returns the bytes copied.
constexpr u32 MenuCopyLabel(const char* src, u32 len, char* dst, u32 cap) noexcept
{
    if (dst == nullptr || cap == 0u)
    {
        return 0u;
    }
    u32 n = 0u;
    while (src != nullptr && n < len && n + 1u < cap && src[n] != '\0')
    {
        dst[n] = src[n];
        ++n;
    }
    dst[n] = '\0';
    return n;
}

} // namespace duetos::drivers::video
