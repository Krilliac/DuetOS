#pragma once

#include "subsystems/graphics/d2d_dwrite.h"
#include "subsystems/graphics/d2d_glyph.h"
#include "subsystems/graphics/vk_depth_rt.h"
#include "util/types.h"

/*
 * DuetOS — Direct2D / DirectWrite Command-List Bridge & Format Blit
 * (freestanding).
 *
 * Records batched D2D/DWrite draw operations into a fixed-capacity
 * `D2dCommandList` (zero heap allocation, zero STL, zero floating-point)
 * with strict draw-session, clip-stack, geometry, and pool-bounds
 * validation, executes them against a `D2dRenderTarget` using caller-owned
 * `D2dBridgeScratch`, and blits the rendered BGRA8 surface into any
 * `vk_depth::PixelFormat` (RGBA8, RGB565, R8, R8G8, R16, RGB8, BGR8, BGRA8).
 *
 * Stack discipline: `D2dCommandList` and `D2dBridgeScratch` exceed 2 KiB and
 * must live in static BSS or caller-owned storage (never on a kernel stack).
 */

namespace duetos::subsystems::graphics::d2d
{

inline constexpr u32 kD2dMaxCmds = 64u;
inline constexpr u32 kD2dMaxTextPool = 1024u;
inline constexpr u32 kD2dMaxPathCmdPool = 256u;

enum class D2dCmdKind : u8
{
    BeginDraw = 0,
    Clear = 1,
    PushClip = 2,
    PopClip = 3,
    FillRect = 4,
    FillRoundedRect = 5,
    DrawLine = 6,
    FillPath = 7,
    DrawText = 8,
    EndDraw = 9,
    DrawRoundedRect = 10,
};

enum class D2dValidationError : u8
{
    Ok = 0,
    NotInDrawSession = 1,
    NestedBeginDraw = 2,
    UnclosedDrawSession = 3,
    UnbalancedClipStack = 4,
    ClipStackOverflow = 5,
    DegenerateRect = 6,
    InvalidLineParams = 7,
    InvalidPath = 8,
    InvalidText = 9,
    CapacityExceeded = 10,
    InvalidRenderTarget = 11,
    CorruptCommandStream = 12,
};

struct D2dCommand
{
    D2dCmdKind kind = D2dCmdKind::BeginDraw;
    D2dBrush brush = D2dBrush::MakeSolid(0u);
    u32 clear_color = 0u;
    D2dRect clip_rect = D2dRect{0, 0, 0, 0};
    Fx16_16 p0 = kFxZero;
    Fx16_16 p1 = kFxZero;
    Fx16_16 p2 = kFxZero;
    Fx16_16 p3 = kFxZero;
    Fx16_16 p4 = kFxZero;
    Fx16_16 p5 = kFxZero;
    Fx16_16 stroke_width = kFxZero; // DrawRoundedRect; DrawLine keeps its own in p4
    u16 pool_offset = 0u;
    u16 pool_length = 0u;
    D2dFillRule fill_rule = D2dFillRule::NonZero;
    DWriteTextAlignment text_align = DWriteTextAlignment::Leading;
    DWriteTrimmingGranularity trimming = DWriteTrimmingGranularity::None;
    Fx16_16 tab_stop_width = kFxZero;
    bool monospace = true;
    bool disable_word_wrap = false;
};

struct D2dCommandList
{
    D2dCommand cmds[kD2dMaxCmds];
    u32 cmd_count = 0u;

    char text_pool[kD2dMaxTextPool];
    u32 text_pool_used = 0u;

    D2dPathCmd path_cmd_pool[kD2dMaxPathCmdPool];
    u32 path_cmd_used = 0u;

    bool in_draw = false;
    u32 clip_depth = 0u;
    D2dValidationError last_error = D2dValidationError::Ok;

    void Reset() noexcept;

    bool BeginDraw() noexcept;
    bool Clear(u32 argb) noexcept;
    bool PushClip(D2dRect rect) noexcept;
    bool PopClip() noexcept;
    bool FillRect(Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h, const D2dBrush& brush) noexcept;
    bool FillRect(Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h, const D2dRadialGradientBrush& radial_brush) noexcept;
    bool FillRoundedRect(Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h, Fx16_16 rx, Fx16_16 ry,
                         const D2dBrush& brush) noexcept;
    bool DrawRoundedRect(Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h, Fx16_16 rx, Fx16_16 ry, const D2dBrush& brush,
                         Fx16_16 stroke_width) noexcept;
    bool DrawLine(Fx16_16 x0, Fx16_16 y0, Fx16_16 x1, Fx16_16 y1, const D2dBrush& brush,
                  Fx16_16 stroke_width = kFxOne) noexcept;
    bool FillPath(const D2dPathBuilder& path, const D2dBrush& brush, D2dFillRule rule = D2dFillRule::NonZero,
                  Fx16_16 flatness_tol = (kFxOne / 4)) noexcept;
    bool DrawText(const char* utf8_text, u32 text_len, Fx16_16 x, Fx16_16 y, Fx16_16 max_width, Fx16_16 max_height,
                  const D2dBrush& brush, Fx16_16 em_size = FxFromInt(12), bool use_monospace = true,
                  DWriteTextAlignment align = DWriteTextAlignment::Leading,
                  DWriteTrimmingGranularity trimming = DWriteTrimmingGranularity::None,
                  Fx16_16 tab_stop_width = kFxZero, bool enable_word_wrap = true) noexcept;
    bool EndDraw() noexcept;
};

/// Bounded clip-rect push/pop helpers for `D2dCommandList`.
bool D2dPushClipRect(D2dCommandList& list, D2dRect rect) noexcept;
bool D2dPopClipRect(D2dCommandList& list) noexcept;

struct D2dBridgeScratch
{
    D2dPathBuilder path;
    D2dPolyline polyline;
    DWriteFontMetrics font_metrics;
    DWriteTextLayout text_layout;
    D2dFontTable font;
    D2dGlyphScratch glyph;
    D2dValidationError last_error = D2dValidationError::Ok;
    u32 commands_executed = 0u;
    u32 glyphs_rendered = 0u;

    void Reset() noexcept;
};

/// Independently validate an entire recorded `D2dCommandList` (draw-session
/// framing, balanced clip stack, non-degenerate rects, valid pool offsets).
D2dValidationError D2dValidateCommandList(const D2dCommandList& list) noexcept;

/// Validate and execute a recorded `D2dCommandList` against `rt` using
/// caller-owned `scratch`. If validation fails, returns false without mutating
/// `rt` and records the failure in `scratch.last_error`.
bool D2dExecuteCommandList(const D2dCommandList& list, D2dRenderTarget& rt, D2dBridgeScratch& scratch) noexcept;

/// Blit `rt`'s BGRA8888 surface into a destination buffer in any supported
/// `vk_depth::PixelFormat` (BGRA8, RGBA8, R8, R8G8, R16, RGB8, BGR8, RGB565)
/// using `vk_depth::ConvertImageSurface`.
bool D2dBlitRenderTargetToFormat(const D2dRenderTarget& rt, vk_depth::PixelFormat dst_fmt, u8* dst,
                                 usize dst_stride) noexcept;

/// Bounds-checked variant of `D2dBlitRenderTargetToFormat` verifying the
/// destination byte span fits within `dst_size`.
bool D2dBlitRenderTargetToFormatChecked(const D2dRenderTarget& rt, vk_depth::PixelFormat dst_fmt, u8* dst,
                                        usize dst_stride, usize dst_size) noexcept;

// ---------------------------------------------------------------------------
// Boot-time Kernel Self-Test (Wave 21 Track 8)
// ---------------------------------------------------------------------------

void D2dVkDepthSelfTest();

} // namespace duetos::subsystems::graphics::d2d
