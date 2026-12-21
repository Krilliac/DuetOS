#pragma once

#include "util/types.h"

/*
 * DuetOS -- body and border of a single-line text field.
 *
 * `WindowPaintFocusGlow` strokes a ring rounded with the theme's window
 * radius. A field that fills a square body and then asks for that ring
 * leaves its square corners sticking out past the ring. This helper keeps
 * the two together: it decides once whether the theme draws that ring, and
 * rounds the body and the resting border with the same radius when it does,
 * so the field has one outline whether or not it has focus.
 *
 * Used by the login password field and by `AppInput`.
 *
 * Context: compositor paint path, under `CompositorLock()`, like the
 * framebuffer primitives it calls. No state.
 */

namespace duetos::drivers::video
{

/// Colours of one field, 0x00RRGGBB.
struct FieldFrameColours
{
    u32 body;   // fill
    u32 border; // 1 px outline while the field does not have focus
    u32 focus;  // 2 px outline with focus, on a theme without a focus ring
};

/// Corner radius a field drawn now gets: the theme's window radius when the
/// theme draws a focus ring (tactility on and a glow colour set), else 0.
u32 FieldFrameRadius();

/// Paint the field at (x, y, w, h): the body, then the focus ring (or the
/// plain `focus` outline) when `focused`, else the `border` outline. The
/// caller draws the text and caret on top. No-op for an empty rect.
void FieldFramePaint(u32 x, u32 y, u32 w, u32 h, const FieldFrameColours& colours, bool focused);

} // namespace duetos::drivers::video
