#include "drivers/video/cursor.h"

#include "drivers/video/framebuffer.h"

namespace duetos::drivers::video
{

namespace
{

// Shaped-mask arrow sprite. 12 columns x 20 rows; '#' = opaque
// white, '.' = opaque black (outline), ' ' = transparent (the
// background pixel shows through). Classic NW-pointing arrow
// silhouette — the shape every Windows / X11 / macOS cursor
// converges on.
constexpr u32 kCursorWidth = 12;
constexpr u32 kCursorHeight = 20;

// Pixel kinds. Packed 2 bits per pixel would save space but the
// full byte-per-pixel form survives easy editing — 240 bytes of
// .rodata isn't worth compressing.
enum : u8
{
    kPxTransparent = 0,
    kPxOutline = 1,     // drawn as opaque outline (black by default)
    kPxFill = 2,        // drawn as opaque fill (white by default)
    kPxAaOutlineHi = 3, // ~68% alpha outline anti-alias fringe
    kPxAaOutlineLo = 4, // ~34% alpha outline anti-alias fringe
    kPxAaShadow = 5,    // ~22% alpha subtle drop-shadow edge
};

// clang-format off
constinit const u8 kArrowMask[kCursorHeight][kCursorWidth] = {
    {1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // row 0  tip + soft AA edge
    {1, 1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0}, //        ##
    {1, 2, 1, 4, 0, 0, 0, 0, 0, 0, 0, 0}, //        #.#
    {1, 2, 2, 1, 4, 0, 0, 0, 0, 0, 0, 0}, //        #..#
    {1, 2, 2, 2, 1, 4, 0, 0, 0, 0, 0, 0},
    {1, 2, 2, 2, 2, 1, 4, 0, 0, 0, 0, 0},
    {1, 2, 2, 2, 2, 2, 1, 4, 0, 0, 0, 0},
    {1, 2, 2, 2, 2, 2, 2, 1, 4, 0, 0, 0},
    {1, 2, 2, 2, 2, 2, 2, 2, 1, 4, 0, 0},
    {1, 2, 2, 2, 2, 2, 2, 2, 2, 1, 4, 0},
    {1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 4}, // widest
    {1, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1}, // elbow — tail starts
    {1, 2, 2, 2, 1, 2, 2, 1, 5, 5, 5, 5},
    {1, 2, 2, 1, 1, 2, 2, 1, 4, 0, 0, 0},
    {1, 2, 1, 4, 1, 2, 2, 1, 4, 0, 0, 0},
    {1, 1, 4, 0, 4, 1, 2, 2, 1, 4, 0, 0},
    {1, 4, 0, 0, 5, 1, 2, 2, 1, 4, 0, 0},
    {4, 0, 0, 0, 0, 4, 1, 2, 2, 1, 4, 0},
    {0, 0, 0, 0, 0, 5, 1, 1, 1, 1, 5, 0},
    {0, 0, 0, 0, 0, 0, 5, 5, 5, 5, 0, 0},
};

// I-beam: vertical bar with serifs top + bottom. Hot spot is
// the middle column (col 5/6); the centre rows define a thin
// fill flanked by outline.
constinit const u8 kIBeamMask[kCursorHeight][kCursorWidth] = {
    {0, 0, 0, 0, 1, 1, 1, 1, 1, 0, 0, 0}, // row 0  serif top
    {0, 0, 0, 0, 1, 2, 2, 2, 1, 0, 0, 0}, //        ###
    {0, 0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0}, //         #
    {0, 0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 2, 2, 1, 0, 0, 0}, //        ###
    {0, 0, 0, 0, 1, 1, 1, 1, 1, 0, 0, 0}, //        serif bot
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
};

// Pointing hand: outlined index finger + thumb stub. Hot spot
// at the fingertip (col 4 row 0). 12×20 is tight for a hand —
// this is a stylised glyph, not a photographic copy.
constinit const u8 kHandMask[kCursorHeight][kCursorWidth] = {
    {0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0}, // row 0   ##
    {0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0}, //         #.#
    {0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 1, 1, 1, 0, 0, 0}, //         #.### (knuckles)
    {0, 0, 0, 0, 1, 2, 2, 2, 2, 1, 0, 0}, //         #....#
    {0, 1, 1, 0, 1, 2, 2, 2, 2, 2, 1, 0}, //        ## #.....#
    {1, 2, 2, 1, 1, 2, 2, 2, 2, 2, 1, 0}, //        #..##.....#
    {1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 0}, //        #.........#
    {1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 0},
    {1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 0},
    {0, 1, 2, 2, 2, 2, 2, 2, 2, 2, 1, 0}, //         #........#
    {0, 1, 2, 2, 2, 2, 2, 2, 2, 1, 0, 0}, //         #.......#
    {0, 0, 1, 2, 2, 2, 2, 2, 2, 1, 0, 0},
    {0, 0, 1, 2, 2, 2, 2, 2, 2, 1, 0, 0},
    {0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
};

// Vertical resize: ↕ arrow with arrowheads top + bottom and a
// thin shaft. Used over top / bottom window borders.
constinit const u8 kResizeNSMask[kCursorHeight][kCursorWidth] = {
    {0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0}, // row 0    ##
    {0, 0, 0, 0, 1, 2, 2, 1, 0, 0, 0, 0}, //         #..#
    {0, 0, 0, 1, 2, 2, 2, 2, 1, 0, 0, 0}, //        #....#
    {0, 0, 1, 2, 2, 2, 2, 2, 2, 1, 0, 0}, //       #......#
    {0, 1, 1, 1, 1, 2, 2, 1, 1, 1, 1, 0},
    {0, 0, 0, 0, 1, 2, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 2, 1, 0, 0, 0, 0},
    {0, 1, 1, 1, 1, 2, 2, 1, 1, 1, 1, 0},
    {0, 0, 1, 2, 2, 2, 2, 2, 2, 1, 0, 0},
    {0, 0, 0, 1, 2, 2, 2, 2, 1, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
};

// Horizontal resize: ↔ arrow. Used over left / right borders.
constinit const u8 kResizeEWMask[kCursorHeight][kCursorWidth] = {
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0},
    {0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0},
    {1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1},
    {1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1},
    {1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1},
    {1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1},
    {0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0},
    {0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
};

// Diagonal NESW resize: ⤢, top-right ↔ bottom-left arrow.
constinit const u8 kResizeNESWMask[kCursorHeight][kCursorWidth] = {
    {0, 0, 0, 0, 0, 0, 4, 1, 1, 1, 1, 0}, // top-right arrowhead
    {0, 0, 0, 0, 0, 0, 4, 1, 2, 2, 1, 0},
    {0, 0, 0, 0, 0, 4, 4, 1, 2, 2, 1, 0},
    {0, 0, 0, 0, 4, 4, 1, 2, 2, 1, 1, 0},
    {0, 0, 0, 4, 4, 1, 2, 2, 1, 4, 1, 0},
    {0, 0, 4, 4, 1, 2, 2, 1, 4, 0, 0, 0},
    {0, 4, 4, 1, 2, 2, 1, 4, 0, 0, 0, 0},
    {4, 4, 1, 2, 2, 1, 4, 0, 0, 0, 0, 0},
    {4, 1, 2, 2, 1, 4, 0, 0, 0, 0, 0, 0},
    {4, 1, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0},
    {4, 1, 1, 4, 1, 1, 0, 0, 0, 0, 0, 0},
    {1, 1, 1, 1, 4, 0, 0, 0, 0, 0, 0, 0}, // bottom-left arrowhead
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
};

// Diagonal NWSE resize: ⤡, top-left ↔ bottom-right arrow.
constinit const u8 kResizeNWSEMask[kCursorHeight][kCursorWidth] = {
    {1, 1, 1, 1, 4, 0, 0, 0, 0, 0, 0, 0}, // top-left arrowhead
    {1, 2, 2, 1, 4, 0, 0, 0, 0, 0, 0, 0},
    {1, 2, 2, 1, 4, 4, 0, 0, 0, 0, 0, 0},
    {1, 1, 2, 2, 1, 4, 4, 0, 0, 0, 0, 0},
    {1, 4, 1, 2, 2, 1, 4, 4, 0, 0, 0, 0},
    {0, 0, 4, 1, 2, 2, 1, 4, 4, 0, 0, 0},
    {0, 0, 0, 4, 1, 2, 2, 1, 4, 4, 0, 0},
    {0, 0, 0, 0, 4, 1, 2, 2, 1, 4, 4, 0},
    {0, 0, 0, 0, 0, 4, 1, 2, 2, 1, 4, 0},
    {0, 0, 0, 0, 0, 0, 1, 1, 2, 1, 4, 0},
    {0, 0, 0, 0, 0, 4, 1, 1, 1, 1, 4, 0}, // bottom-right arrowhead
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
};

// Hourglass / "wait" shape. Two stacked triangles.
constinit const u8 kWaitMask[kCursorHeight][kCursorWidth] = {
    {1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0}, // row 0 — top bar
    {1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 0}, //        full sand
    {0, 1, 2, 2, 2, 2, 2, 2, 2, 1, 0, 0},
    {0, 0, 1, 2, 2, 2, 2, 2, 1, 0, 0, 0}, //        narrowing
    {0, 0, 0, 1, 2, 2, 2, 1, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0}, //        waist
    {0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0}, //        widening
    {0, 0, 0, 1, 2, 2, 2, 1, 0, 0, 0, 0},
    {0, 0, 1, 2, 2, 2, 2, 2, 1, 0, 0, 0},
    {0, 1, 2, 2, 2, 2, 2, 2, 2, 1, 0, 0},
    {1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 0}, //        full sand
    {1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0}, //        bottom bar
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
};

// Active mask is dispatched on every Save / Restore / Draw. The
// pointer is updated by CursorSetShape; the table picks one of
// the four sprites declared above.
constinit const u8 (*g_active_mask)[kCursorWidth] = kArrowMask;
constinit CursorShape g_active_shape = CursorShape::Arrow;

// Custom cursor cache. Each slot holds a 12×20 mask buffer
// plus an "in use" flag and per-slot hotspot coords. Slot
// ids are 256+slot_idx so the public API can't collide with
// the CursorShape enum values (0..7).
constinit u8 g_custom_masks[kCustomCursorMax][kCursorHeight][kCursorWidth] = {};
constinit u8 g_custom_x_hot[kCustomCursorMax] = {};
constinit u8 g_custom_y_hot[kCustomCursorMax] = {};
constinit bool g_custom_in_use[kCustomCursorMax] = {};
constinit u64 g_custom_owner_pid[kCustomCursorMax] = {};
constinit u32 g_active_custom_id = 0; // 0 = none; ≥ kCustomCursorIdBase = active

// Active hotspot — the (x_hot, y_hot) the sprite is currently
// translated by. The cursor's reported position
// (CursorPosition) is the click point; the sprite is painted
// at (g_x - hot_x, g_y - hot_y). Built-in shapes default to
// (0, 0); custom sprites set theirs from the registered
// values.
constinit u8 g_active_x_hot = 0;
constinit u8 g_active_y_hot = 0;
// Wait stack — refcounted. CursorPushWait increments + sets
// shape to Wait; CursorPopWait decrements and restores the
// pre-push shape on the last balance.
constinit u32 g_wait_depth = 0;
constinit CursorShape g_pre_wait_shape = CursorShape::Arrow;
// clang-format on

// Default colours match the v0 hardcoded behaviour (black
// outline, white fill). Theme switches update these via
// `CursorSetColours`.
constinit u32 g_colour_outline = 0x00000000;
constinit u32 g_colour_fill = 0x00FFFFFF;

constinit u32 g_x = 0;
constinit u32 g_y = 0;
constinit u32 g_desktop_rgb = 0;
constinit bool g_ready = false;

// Per-pixel save/restore buffer. The cursor can land on top of any
// pixels (desktop fill today, widgets tomorrow), so "erase by
// painting the desktop colour" stops working the moment something
// non-desktop is under the cursor. Keeping 12x20 = 240 u32s in
// .bss costs nothing and makes the cursor work correctly over any
// future painted content.
constinit u32 g_backing[kCursorHeight][kCursorWidth] = {};
constinit bool g_backing_valid = false;

// Clamp a signed addition of `delta` to `value` into [0, max).
// Required because mouse dx / dy can be much larger than the
// screen (rapid flick) or negative past the origin (cursor at
// x=0, move left).
u32 ClampMove(u32 value, i32 delta, u32 max)
{
    const i64 sum = static_cast<i64>(value) + delta;
    if (sum < 0)
    {
        return 0;
    }
    if (static_cast<u64>(sum) >= max)
    {
        return (max == 0) ? 0 : max - 1;
    }
    return static_cast<u32>(sum);
}

// FramebufferReadPixel used to live here as a static (anon-namespace)
// helper that fell back to g_desktop_rgb on OOR coordinates. The
// chrome-tactility work consolidated the API: the canonical external-
// linkage definition is now in framebuffer.cpp (returns 0 on OOR /
// unavailable). SaveAt uses its compose-aware sibling,
// FramebufferReadComposePixel; the fallback colour difference is
// invisible because RestoreAt for OOR coords no-ops in
// FramebufferPutPixel anyway.

// Post the sprite rect to the compositor's snapshot-invalidation list,
// but ONLY when the sprite writes actually landed on the live surface.
//
// `FramebufferPutPixel` routes to the offscreen shadow whenever a
// compose pass is active, so a sprite painted from
// `CursorOverlayInCompose` never touches live FB — it is already
// covered by the ordinary damage union and the shadow-vs-snapshot
// content diff. Invalidating anyway asks EndCompose for a forced blit
// + snapshot re-sync of the sprite rect on EVERY compose, and (because
// forced rects are published to the present hook by contract) turns an
// idle desktop's pixel-identical recompose into a per-frame backend
// upload of the cursor rect. The invalidation list is for direct-to-
// live writers only; that is exactly what this predicate encodes.
void InvalidateIfDirectWrite(u32 x, u32 y)
{
    if (FramebufferComposeActive())
    {
        return;
    }
    FramebufferInvalidateSnapshot(x, y, kCursorWidth, kCursorHeight);
}

// Save every pixel the cursor sprite covers so a later RestoreAt
// can put them back exactly — even if a widget painted under the
// cursor between move events. Only samples pixels the mask will
// actually overwrite; fully-transparent pixels are skipped. During a
// compose the pixels come from the frame being composed, else from the
// live surface.
void SaveAt(u32 x, u32 y)
{
    for (u32 yi = 0; yi < kCursorHeight; ++yi)
    {
        for (u32 xi = 0; xi < kCursorWidth; ++xi)
        {
            if (g_active_mask[yi][xi] == kPxTransparent)
            {
                continue;
            }
            g_backing[yi][xi] = FramebufferReadComposePixel(x + xi, y + yi);
        }
    }
    g_backing_valid = true;
}

void RestoreAt(u32 x, u32 y)
{
    if (!g_backing_valid)
    {
        return;
    }
    for (u32 yi = 0; yi < kCursorHeight; ++yi)
    {
        for (u32 xi = 0; xi < kCursorWidth; ++xi)
        {
            if (g_active_mask[yi][xi] == kPxTransparent)
            {
                continue;
            }
            FramebufferPutPixel(x + xi, y + yi, g_backing[yi][xi]);
        }
    }
    // Tell the compositor that direct-FB writes happened here so the
    // next EndCompose force-blits offscreen contents over this rect,
    // erasing any stale cursor pixels the snapshot still thinks are
    // valid. Without this, the compose diff-elision masks the change
    // and cursor trails appear (see framebuffer.h docstring).
    InvalidateIfDirectWrite(x, y);
}

void DrawAt(u32 x, u32 y)
{
    for (u32 yi = 0; yi < kCursorHeight; ++yi)
    {
        for (u32 xi = 0; xi < kCursorWidth; ++xi)
        {
            const u8 kind = g_active_mask[yi][xi];
            if (kind == kPxTransparent)
            {
                continue;
            }
            if (kind == kPxOutline)
            {
                FramebufferPutPixel(x + xi, y + yi, g_colour_outline);
            }
            else if (kind == kPxFill)
            {
                FramebufferPutPixel(x + xi, y + yi, g_colour_fill);
            }
            else
            {
                const u32 alpha = (kind == kPxAaOutlineHi) ? 174U : ((kind == kPxAaOutlineLo) ? 88U : 56U);
                FramebufferBlendPixel(x + xi, y + yi, (alpha << 24) | (g_colour_outline & 0x00FFFFFFU));
            }
        }
    }
    // Tell the compositor we touched live-FB pixels here so the next
    // EndCompose force-blits the offscreen content over this rect.
    // Without it, cursor pixels persist on live FB whenever the
    // offscreen at this position matches the snapshot (very common —
    // wallpaper doesn't change everywhere). See framebuffer.h
    // FramebufferInvalidateSnapshot docstring for the full rationale.
    InvalidateIfDirectWrite(x, y);
}

// An adapter with a present hook (virtio-gpu, SVGA II) shows only what it
// was told about, and a sprite drawn between composes is in no frame's
// damage. Tell it once the sprite is complete, so the host never shows a
// restored background with the pointer missing.
void PresentSpriteAt(u32 x, u32 y)
{
    FramebufferPresentRect(x, y, kCursorWidth, kCursorHeight);
}

} // namespace

void CursorInit(u32 desktop_rgb)
{
    if (!FramebufferAvailable())
    {
        return;
    }
    const auto info = FramebufferGet();

    // Remember desktop colour for any later "restore under cursor"
    // that falls back to a flat fill (widget-less regions). Do NOT
    // clear the framebuffer here — callers may already have painted
    // desktop chrome + widgets before invoking this, and we must
    // render on top rather than wipe.
    g_desktop_rgb = desktop_rgb;

    // Centre the cursor. Guard against a framebuffer smaller than
    // the cursor sprite — clamp the starting position so the draw
    // still fits, even if only one row/column is visible.
    const u32 cx = (info.width > kCursorWidth) ? (info.width - kCursorWidth) / 2 : 0;
    const u32 cy = (info.height > kCursorHeight) ? (info.height - kCursorHeight) / 2 : 0;
    g_x = cx;
    g_y = cy;

    SaveAt(g_x, g_y);
    DrawAt(g_x, g_y);
    g_ready = true;
}

void CursorMove(i32 dx, i32 dy)
{
    if (!g_ready)
    {
        return;
    }
    const auto info = FramebufferGet();
    const u32 x_max = (info.width > kCursorWidth) ? info.width - kCursorWidth : 1;
    const u32 y_max = (info.height > kCursorHeight) ? info.height - kCursorHeight : 1;

    const u32 new_x = ClampMove(g_x, dx, x_max);
    const u32 new_y = ClampMove(g_y, dy, y_max);
    if (new_x == g_x && new_y == g_y)
    {
        return;
    }
    const u32 old_x = g_x;
    const u32 old_y = g_y;
    RestoreAt(g_x, g_y);
    g_x = new_x;
    g_y = new_y;
    SaveAt(g_x, g_y);
    DrawAt(g_x, g_y);

    // Usually the two sprite areas overlap: one rectangle is one command.
    // After a jump, the area between them has not changed.
    const u32 dist_x = (new_x > old_x) ? new_x - old_x : old_x - new_x;
    const u32 dist_y = (new_y > old_y) ? new_y - old_y : old_y - new_y;
    if (dist_x < kCursorWidth && dist_y < kCursorHeight)
    {
        FramebufferPresentRect((new_x < old_x) ? new_x : old_x, (new_y < old_y) ? new_y : old_y, kCursorWidth + dist_x,
                               kCursorHeight + dist_y);
        return;
    }
    PresentSpriteAt(new_x, new_y);
    PresentSpriteAt(old_x, old_y);
}

void CursorPosition(u32* x_out, u32* y_out)
{
    // Click point = sprite-top-left + active hotspot. Built-in
    // shapes have a (0, 0) hotspot so this collapses to
    // (g_x, g_y); custom sprites with non-zero hotspots
    // expose the visually meaningful position.
    if (x_out != nullptr)
    {
        *x_out = g_x + g_active_x_hot;
    }
    if (y_out != nullptr)
    {
        *y_out = g_y + g_active_y_hot;
    }
}

void CursorHide()
{
    if (!g_ready)
    {
        return;
    }
    RestoreAt(g_x, g_y);
    g_ready = false;
    // Leave backing_valid true — it's just stale, but the next
    // SaveAt from CursorShow replaces it before it's read.
}

void CursorShow()
{
    if (g_ready)
    {
        return; // already visible
    }
    if (!FramebufferAvailable())
    {
        return;
    }
    SaveAt(g_x, g_y);
    DrawAt(g_x, g_y);
    PresentSpriteAt(g_x, g_y);
    g_ready = true;
}

void CursorOverlayInCompose()
{
    // v6 (post snapshot-invalidation hook): paint the cursor sprite
    // into the offscreen compose buffer at the CURRENT (g_x, g_y).
    // FramebufferPutPixel auto-routes to the offscreen shadow during
    // compose, so DrawAt writes the sprite there. The subsequent
    // EndCompose blit publishes the cursor atomically with the rest
    // of the composed frame — no visual gap, no flash.
    //
    // The trail problem that killed v2-v4 is now fixed by the
    // snapshot-invalidation hook: MouseReader's RestoreAt/DrawAt run
    // OUTSIDE compose, so they write live FB and post a rect via
    // InvalidateIfDirectWrite. That forces EndCompose to blit offscreen
    // contents at the cursor's prior positions (erasing residual cursor
    // pixels left on live FB) and to publish those rects to the present
    // hook. The CURRENT position needs no invalidation of its own: this
    // overlay's sprite goes to the shadow, so the ordinary damage union
    // + content diff carry it, and the cursor visibly relocates
    // atomically with the rest of the frame.
    //
    // The backing is taken again from this frame: the blit replaces what is
    // under the cursor, and the next CursorMove would otherwise put pixels of
    // the previous frame back on live FB until something else composes. It is
    // read from the shadow, which has no cursor in it yet; v2-v4 read live FB
    // here and saved the sprite itself. Motion and composes both hold the
    // compositor lock, so the two never interleave.
    if (!g_ready)
    {
        return;
    }
    if (!FramebufferAvailable())
    {
        return;
    }
    SaveAt(g_x, g_y);
    DrawAt(g_x, g_y);
}

void CursorSetDesktopBackground(u32 rgb)
{
    g_desktop_rgb = rgb;
}

void CursorSetColours(u32 outline_rgb, u32 fill_rgb)
{
    g_colour_outline = outline_rgb;
    g_colour_fill = fill_rgb;
    // Repaint with the new colours if the cursor is currently
    // visible. Otherwise we'd wait for the next motion event,
    // which can be many seconds when the user is mid-task.
    if (g_ready)
    {
        DrawAt(g_x, g_y);
        PresentSpriteAt(g_x, g_y);
    }
}

namespace
{

const u8 (*MaskFor(CursorShape s))[kCursorWidth]
{
    switch (s)
    {
    case CursorShape::IBeam:
        return kIBeamMask;
    case CursorShape::Hand:
        return kHandMask;
    case CursorShape::Wait:
        return kWaitMask;
    case CursorShape::ResizeNS:
        return kResizeNSMask;
    case CursorShape::ResizeEW:
        return kResizeEWMask;
    case CursorShape::ResizeNESW:
        return kResizeNESWMask;
    case CursorShape::ResizeNWSE:
        return kResizeNWSEMask;
    case CursorShape::Arrow:
    default:
        return kArrowMask;
    }
}

} // namespace

void CursorSetShape(CursorShape s)
{
    // The change-gate is special-cased: when a custom cursor
    // is active, the comparison against g_active_shape is
    // meaningless (we always set Arrow as a sentinel). So
    // skip the gate when transitioning OUT of a custom id.
    if (s == g_active_shape && g_active_custom_id == 0)
    {
        return;
    }
    if (g_ready)
    {
        RestoreAt(g_x, g_y);
    }
    g_active_shape = s;
    g_active_mask = MaskFor(s);
    g_active_custom_id = 0;
    // Built-in shapes default to a (0, 0) hotspot — sprite
    // top-left = click point. The Arrow's tip is at (0, 0)
    // so this matches reality; IBeam / Hand are visually
    // off-centre but pre-hotspot v0 already accepted that
    // — landing precision wins is a follow-up that picks
    // a hotspot per built-in shape.
    g_active_x_hot = 0;
    g_active_y_hot = 0;
    if (g_ready)
    {
        SaveAt(g_x, g_y);
        DrawAt(g_x, g_y);
        PresentSpriteAt(g_x, g_y);
    }
}

CursorShape CursorGetShape()
{
    return g_active_shape;
}

void CursorPushWait()
{
    if (g_wait_depth == 0)
    {
        g_pre_wait_shape = g_active_shape;
        CursorSetShape(CursorShape::Wait);
    }
    ++g_wait_depth;
}

void CursorPopWait()
{
    if (g_wait_depth == 0)
    {
        return; // unbalanced — silently ignore
    }
    --g_wait_depth;
    if (g_wait_depth == 0)
    {
        CursorSetShape(g_pre_wait_shape);
    }
}

u32 CursorRegisterCustom(const u8* mask_240, u8 x_hot, u8 y_hot, u64 owner_pid)
{
    if (mask_240 == nullptr)
        return 0;
    if (x_hot >= kCursorWidth || y_hot >= kCursorHeight)
        return 0;
    if (owner_pid != 0)
    {
        u32 owned = 0;
        for (u32 i = 0; i < kCustomCursorMax; ++i)
        {
            if (g_custom_in_use[i] && g_custom_owner_pid[i] == owner_pid)
                ++owned;
        }
        if (owned >= kCustomCursorPerProcessMax)
            return 0;
    }
    for (u32 i = 0; i < kCustomCursorMax; ++i)
    {
        if (g_custom_in_use[i])
            continue;
        for (u32 y = 0; y < kCursorHeight; ++y)
        {
            for (u32 x = 0; x < kCursorWidth; ++x)
            {
                const u8 v = mask_240[y * kCursorWidth + x];
                // Clamp out-of-range values to transparent so a
                // malformed PE upload can't paint garbage.
                g_custom_masks[i][y][x] = (v <= 2) ? v : 0;
            }
        }
        g_custom_x_hot[i] = x_hot;
        g_custom_y_hot[i] = y_hot;
        g_custom_owner_pid[i] = owner_pid;
        g_custom_in_use[i] = true;
        return kCustomCursorIdBase + i;
    }
    return 0; // table full
}

bool CursorCustomOwnedBy(u32 custom_id, u64 pid)
{
    if (custom_id < kCustomCursorIdBase || custom_id >= kCustomCursorIdBase + kCustomCursorMax)
        return false;
    const u32 idx = custom_id - kCustomCursorIdBase;
    if (!g_custom_in_use[idx])
        return false;
    return pid == 0 || g_custom_owner_pid[idx] == 0 || g_custom_owner_pid[idx] == pid;
}

u32 CursorReapByOwner(u64 pid)
{
    if (pid == 0)
        return 0;
    u32 reaped = 0;
    for (u32 i = 0; i < kCustomCursorMax; ++i)
    {
        if (!g_custom_in_use[i] || g_custom_owner_pid[i] != pid)
            continue;
        if (g_active_custom_id == kCustomCursorIdBase + i)
        {
            CursorSetShape(CursorShape::Arrow);
        }
        g_custom_in_use[i] = false;
        g_custom_owner_pid[i] = 0;
        g_custom_x_hot[i] = 0;
        g_custom_y_hot[i] = 0;
        for (u32 y = 0; y < kCursorHeight; ++y)
        {
            for (u32 x = 0; x < kCursorWidth; ++x)
                g_custom_masks[i][y][x] = 0;
        }
        ++reaped;
    }
    return reaped;
}

bool CursorUnregisterCustom(u32 custom_id, u64 owner_pid)
{
    if (custom_id < kCustomCursorIdBase || custom_id >= kCustomCursorIdBase + kCustomCursorMax)
        return false;
    const u32 idx = custom_id - kCustomCursorIdBase;
    if (!g_custom_in_use[idx])
        return false;
    if (g_custom_owner_pid[idx] != owner_pid)
        return false;
    if (g_active_custom_id == custom_id)
    {
        CursorSetShape(CursorShape::Arrow);
    }
    g_custom_in_use[idx] = false;
    g_custom_owner_pid[idx] = 0;
    g_custom_x_hot[idx] = 0;
    g_custom_y_hot[idx] = 0;
    for (u32 y = 0; y < kCursorHeight; ++y)
    {
        for (u32 x = 0; x < kCursorWidth; ++x)
            g_custom_masks[idx][y][x] = 0;
    }
    return true;
}

u32 CursorGetActiveCustomId()
{
    return g_active_custom_id;
}

void CursorSetShapeCustom(u32 custom_id)
{
    if (custom_id < kCustomCursorIdBase || custom_id >= kCustomCursorIdBase + kCustomCursorMax)
    {
        // Not a custom id — fall back to Arrow.
        CursorSetShape(CursorShape::Arrow);
        return;
    }
    const u32 idx = custom_id - kCustomCursorIdBase;
    if (!g_custom_in_use[idx])
    {
        CursorSetShape(CursorShape::Arrow);
        return;
    }
    if (g_active_custom_id == custom_id)
        return; // change-gate
    if (g_ready)
    {
        RestoreAt(g_x, g_y);
    }
    g_active_mask = g_custom_masks[idx];
    g_active_shape = CursorShape::Arrow; // sentinel — MaskFor isn't consulted
    g_active_custom_id = custom_id;
    g_active_x_hot = g_custom_x_hot[idx];
    g_active_y_hot = g_custom_y_hot[idx];
    if (g_ready)
    {
        SaveAt(g_x, g_y);
        DrawAt(g_x, g_y);
        PresentSpriteAt(g_x, g_y);
    }
}

u32 CursorRegisterCustomRgba(const u32* rgba, u32 w, u32 h, u8 x_hot, u8 y_hot, u64 owner_pid)
{
    if (rgba == nullptr || w == 0 || h == 0)
        return 0;
    // Clamp hotspot to source dimensions before scaling into 12x20 space so u8
    // truncation cannot wrap an out-of-range hotspot back into bounds.
    const u32 clamped_x = (static_cast<u32>(x_hot) < w) ? static_cast<u32>(x_hot) : (w - 1u);
    const u32 clamped_y = (static_cast<u32>(y_hot) < h) ? static_cast<u32>(y_hot) : (h - 1u);
    u32 scaled_x = (clamped_x * kCursorWidth) / w;
    u32 scaled_y = (clamped_y * kCursorHeight) / h;
    if (scaled_x >= kCursorWidth)
        scaled_x = kCursorWidth - 1u;
    if (scaled_y >= kCursorHeight)
        scaled_y = kCursorHeight - 1u;
    const u8 scaled_xhot = static_cast<u8>(scaled_x);
    const u8 scaled_yhot = static_cast<u8>(scaled_y);
    // Nearest-neighbour resample to the fixed 12x20 mask format.
    u8 mask[kCursorHeight * kCursorWidth];
    for (u32 dy = 0; dy < kCursorHeight; ++dy)
    {
        const u32 sy = (dy * h) / kCursorHeight;
        for (u32 dx = 0; dx < kCursorWidth; ++dx)
        {
            const u32 sx = (dx * w) / kCursorWidth;
            const u32 pixel = rgba[sy * w + sx]; // BGRA or ARGB — alpha is byte 3
            const u8 alpha = static_cast<u8>(pixel >> 24);
            mask[dy * kCursorWidth + dx] = (alpha > 128) ? 2 : 0; // 2 = fill, 0 = transparent
        }
    }
    // Synthesise outline: any fill pixel adjacent to a transparent pixel
    // gets an outline neighbour (value 1).
    u8 outline[kCursorHeight * kCursorWidth];
    for (u32 i = 0; i < kCursorHeight * kCursorWidth; ++i)
        outline[i] = mask[i];
    for (u32 dy = 0; dy < kCursorHeight; ++dy)
    {
        for (u32 dx = 0; dx < kCursorWidth; ++dx)
        {
            if (mask[dy * kCursorWidth + dx] != 0)
                continue; // only transparent pixels become outline
            bool adj_fill = false;
            if (dx > 0 && mask[dy * kCursorWidth + dx - 1] == 2)
                adj_fill = true;
            if (dx + 1 < kCursorWidth && mask[dy * kCursorWidth + dx + 1] == 2)
                adj_fill = true;
            if (dy > 0 && mask[(dy - 1) * kCursorWidth + dx] == 2)
                adj_fill = true;
            if (dy + 1 < kCursorHeight && mask[(dy + 1) * kCursorWidth + dx] == 2)
                adj_fill = true;
            if (adj_fill)
                outline[dy * kCursorWidth + dx] = 1;
        }
    }
    return CursorRegisterCustom(outline, scaled_xhot, scaled_yhot, owner_pid);
}

} // namespace duetos::drivers::video
