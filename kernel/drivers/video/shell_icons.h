#pragma once

#include "util/types.h"

/*
 * Shell icon set: the app and action glyphs the dock and the Duet start
 * menu draw.
 *
 * One glyph per id, drawn from the framebuffer's anti-aliased primitives
 * (rounded rects, arcs, doubled lines) with a 2 px stroke on a 16 unit
 * grid, so the same drawing is crisp at 16 px in the dock and at 20 px in
 * a start menu tile. The ids for the 18 native apps equal their ThemeRole
 * value (theme.h), which lets a caller pass a role straight through.
 *
 * This header is pure (util/types.h only) so the start menu core and its
 * host test can name an icon without the framebuffer.
 *
 * Context: ShellIconDraw runs on the compositor, under CompositorLock.
 * No allocation, no state.
 */

namespace duetos::drivers::video
{

enum class ShellIconId : u8
{
    // 0..17 mirror ThemeRole (static_asserted in shell_icons.cpp).
    Calculator = 0,
    Notes = 1,
    TaskManager = 2,
    LogView = 3,
    Files = 4,
    Clock = 5,
    GfxDemo = 6,
    Settings = 7,
    ImageView = 8,
    About = 9,
    Help = 10,
    Browser = 11,
    Calendar = 12,
    NotifyCenter = 13,
    Sysmon = 14,
    HexView = 15,
    CharMap = 16,
    Terminal = 17,
    // Shell surfaces with no ThemeRole.
    Network = 18,
    Device = 19,
    Shield = 20,
    Inspect = 21,
    Search = 22,
    Speaker = 23,
    Window = 24,
    Action = 25,
    Equals = 26,
    Lock = 27,
    Sleep = 28,
    Restart = 29,
    Power = 30,
    Keyboard = 31,
    App = 32, // an app with no glyph of its own (a /APPS shortcut, an untagged window)
    kCount = 33,
};

/// The icon for a native app role (a ThemeRole value). Out of range gives
/// the generic App glyph.
[[nodiscard]] constexpr ShellIconId ShellIconForRole(u32 role_id) noexcept
{
    return (role_id <= static_cast<u32>(ShellIconId::Terminal)) ? static_cast<ShellIconId>(role_id) : ShellIconId::App;
}

/// Draw `icon` in the `size` x `size` box at (x, y) in `ink` (0x00RRGGBB),
/// blended over whatever is already there. `size` is clamped to 12..48.
/// No-op without a framebuffer.
void ShellIconDraw(ShellIconId icon, u32 x, u32 y, u32 size, u32 ink);

} // namespace duetos::drivers::video
