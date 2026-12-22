#pragma once

// DuetOS — 9-slice soft-shadow renderer.
//
// Paints a soft drop-shadow OUTSIDE an axis-aligned rect using the
// 32×32 quadratic-falloff atlas baked at configure time
// (generated_shadow_atlas.h, Task 1) blended onto the live
// framebuffer via FramebufferBlendPixel / FramebufferBlendFill
// (Task 3). The "9-slice" naming is conventional: four corner
// quadrants drawn from the atlas + four edge strips that re-use
// the y=0 / x=0 atlas row for a uniform 1-D falloff along the
// edge. The interior (slot 5) is the unchanged window content
// the caller already painted.
//
// Context: kernel. Drawing is IRQ-safe (writes go through the
// existing framebuffer primitive surface, which is itself IRQ-
// safe at the pixel-write level). Cost is O(radius²) blended
// pixels per shadow — at the chrome's typical radius=16 that's
// 1024 pixels per corner × 4 corners + ~16 × (w+h) edge pixels.

#include "util/types.h"

namespace duetos::drivers::video
{

// The rect is the object that casts the shadow: the surface the caller
// paints, never a strip beside it. These functions fill only what lies
// OUTSIDE the rect, so a rect that is not the object is left as a band of
// untouched background with a dark outline. For a shadow that falls to one
// side, use `RenderShadowProfile` with an `offset_y`; do not move the rect.
//
// Paint a soft drop-shadow OUTSIDE the rect [(x, y) .. (x+w, y+h)].
// `radius` is the bloom distance in pixels (clamped to [4, 48] —
// 0 is a no-op for the "no shadow" case). `opacity` scales the
// atlas alpha (0 = invisible, 255 = full strength). `colour` is
// the shadow tint as 0x00RRGGBB; the alpha channel is supplied by
// the atlas × opacity, not by `colour`'s high byte.
//
// No-op if `opacity == 0`, `radius == 0`, or w/h == 0. Off-screen
// pixels (negative coordinates near the top-left corner of the
// screen) are clipped per-pixel — the corner draws shrink instead
// of failing.
void RenderSoftShadow(i32 x, i32 y, u32 w, u32 h, u32 radius, u8 opacity, u32 colour);

// Rounded-corner sibling of `RenderSoftShadow`. When `corner_radius > 1`,
// hugs the rounded arc matching `FramebufferDrawRoundRect` (`r1 = cr - 1`) so
// rounded windows and frosted gadgets never show square shadow corners.
void RenderSoftShadowRounded(i32 x, i32 y, u32 w, u32 h, u32 radius, u8 opacity, u32 colour, u32 corner_radius);

// Variant that also paints a 1-px inner stroke right at the rect
// edge (focus-glow chrome reads as "shadow + outline"). The
// stroke is opaque; pass the focused accent colour as
// `stroke_colour`. No-op cases match the plain variant.
void RenderSoftShadowWithStroke(i32 x, i32 y, u32 w, u32 h, u32 radius, u8 opacity, u32 colour, u32 stroke_colour);

// Rounded-corner sibling of `RenderSoftShadowWithStroke`. When
// `corner_radius > 0`, strokes the 1-px focus ring with
// `FramebufferDrawRoundRect` so rounded Aurora controls and windows
// receive a continuous focus outline without square corner artefacts.
void RenderSoftShadowWithRoundStroke(i32 x, i32 y, u32 w, u32 h, u32 radius, u8 opacity, u32 colour, u32 stroke_colour,
                                     u32 corner_radius);

// Preset shadow descriptor for multi-depth chrome styles (Duet Aero Studio
// active/inactive deep soft shadows, 18px-28px bloom with subtle downward
// light-source bias). Pure constexpr so host tests validate presets directly.
struct ShadowProfile
{
    u32 radius;        // bloom distance in px (clamped to [4, 48] at render time)
    i32 offset_y;      // subtle downward light-source bias in px (see RenderShadowProfile)
    u8 opacity;        // peak shadow opacity (0..255)
    u32 colour;        // 0x00RRGGBB shadow tint
    u32 corner_radius; // default rounded focus-stroke radius
};

inline constexpr ShadowProfile kAeroActiveShadowProfile = {
    .radius = 28U,
    .offset_y = 4,
    .opacity = 160U,
    .colour = 0x00020612U,
    .corner_radius = 10U,
};

inline constexpr ShadowProfile kAeroInactiveShadowProfile = {
    .radius = 18U,
    .offset_y = 2,
    .opacity = 92U,
    .colour = 0x00020612U,
    .corner_radius = 10U,
};

inline constexpr ShadowProfile kAeroLightActiveShadowProfile = {
    .radius = 26U,
    .offset_y = 4,
    .opacity = 88U,
    .colour = 0x0014305CU,
    .corner_radius = 10U,
};

inline constexpr ShadowProfile kAeroLightInactiveShadowProfile = {
    .radius = 18U,
    .offset_y = 2,
    .opacity = 52U,
    .colour = 0x0014305CU,
    .corner_radius = 10U,
};

[[nodiscard]] constexpr ShadowProfile SelectAeroShadowProfile(bool active, bool light_surface) noexcept
{
    if (light_surface)
    {
        return active ? kAeroLightActiveShadowProfile : kAeroLightInactiveShadowProfile;
    }
    return active ? kAeroActiveShadowProfile : kAeroInactiveShadowProfile;
}

// Render the drop shadow of the object `(x, y, w, h)` using a `ShadowProfile`.
// `profile.offset_y` (clamped to +-48) makes the shadow reach that many rows
// further on the side it falls to: the rows next to the object there carry
// the ring's inner strength and the falloff starts after them, so there is
// no gap between the object and its shadow. Nothing inside the object's
// rounded outline is painted. Any optional `stroke_colour` outline is
// anchored directly onto `(x, y, w, h)`. `theme_intensity` modulates
// `profile.opacity` in [0, 255].
void RenderShadowProfile(i32 x, i32 y, u32 w, u32 h, const ShadowProfile& profile, u8 theme_intensity = 255U,
                         u32 stroke_colour = 0U) noexcept;

// Boot self-test. Verifies atlas size invariant (must be 32),
// opacity scales linearly (alpha at opacity=128 is ~half the
// alpha at opacity=255 within ±2 LSB), and the corner curve is
// rotationally symmetric (atlas(8,0) ~= atlas(0,8) within ±1).
// On PASS emits "[shadow-selftest] PASS (...)" to COM1 and sets
// ShadowSelfTestPassed() = true. On FAIL emits the FAIL sentinel
// + fires KBP_PROBE(kShadowAtlasInvalid).
void ShadowSelfTest();

// Returns true iff the last ShadowSelfTest() call passed. Used by
// the boot bringup's tactility umbrella aggregator to emit a
// single [tactility-selftest] PASS line when every sub-test
// passed (spec §8.2). False until ShadowSelfTest has run.
bool ShadowSelfTestPassed();

} // namespace duetos::drivers::video
