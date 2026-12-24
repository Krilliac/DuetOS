#include "subsystems/graphics/d2d_bridge.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

namespace duetos::subsystems::graphics::d2d
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define D2D_BRIDGE_NOINLINE __declspec(noinline)
#else
#define D2D_BRIDGE_NOINLINE __attribute__((noinline))
#endif

// Compact 5x7 monochrome glyph bitmaps for printable ASCII 0x21 ('!') through
// 0x7E ('~'). Each glyph has 7 rows; bit 4 is the leftmost pixel, bit 0 is
// the rightmost pixel. Stored in .rodata (zero stack / zero heap).
inline constexpr u8 kGlyph5x7[94][7] = {
    {0x04u, 0x04u, 0x04u, 0x04u, 0x04u, 0x00u, 0x04u}, // '!'
    {0x0Au, 0x0Au, 0x0Au, 0x00u, 0x00u, 0x00u, 0x00u}, // '"'
    {0x0Au, 0x0Au, 0x1Fu, 0x0Au, 0x1Fu, 0x0Au, 0x0Au}, // '#'
    {0x04u, 0x0Fu, 0x14u, 0x0Eu, 0x05u, 0x1Eu, 0x04u}, // '$'
    {0x18u, 0x19u, 0x02u, 0x04u, 0x08u, 0x13u, 0x03u}, // '%'
    {0x0Cu, 0x12u, 0x14u, 0x08u, 0x15u, 0x12u, 0x0Du}, // '&'
    {0x0Cu, 0x04u, 0x08u, 0x00u, 0x00u, 0x00u, 0x00u}, // '''
    {0x02u, 0x04u, 0x08u, 0x08u, 0x08u, 0x04u, 0x02u}, // '('
    {0x08u, 0x04u, 0x02u, 0x02u, 0x02u, 0x04u, 0x08u}, // ')'
    {0x00u, 0x04u, 0x15u, 0x0Eu, 0x15u, 0x04u, 0x00u}, // '*'
    {0x00u, 0x04u, 0x04u, 0x1Fu, 0x04u, 0x04u, 0x00u}, // '+'
    {0x00u, 0x00u, 0x00u, 0x00u, 0x0Cu, 0x04u, 0x08u}, // ','
    {0x00u, 0x00u, 0x00u, 0x1Fu, 0x00u, 0x00u, 0x00u}, // '-'
    {0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0Cu, 0x0Cu}, // '.'
    {0x00u, 0x01u, 0x02u, 0x04u, 0x08u, 0x10u, 0x00u}, // '/'
    {0x0Eu, 0x11u, 0x13u, 0x15u, 0x19u, 0x11u, 0x0Eu}, // '0'
    {0x04u, 0x0Cu, 0x04u, 0x04u, 0x04u, 0x04u, 0x0Eu}, // '1'
    {0x0Eu, 0x11u, 0x01u, 0x02u, 0x04u, 0x08u, 0x1Fu}, // '2'
    {0x1Fu, 0x02u, 0x04u, 0x02u, 0x01u, 0x11u, 0x0Eu}, // '3'
    {0x02u, 0x06u, 0x0Au, 0x12u, 0x1Fu, 0x02u, 0x02u}, // '4'
    {0x1Fu, 0x10u, 0x1Eu, 0x01u, 0x01u, 0x11u, 0x0Eu}, // '5'
    {0x06u, 0x08u, 0x10u, 0x1Eu, 0x11u, 0x11u, 0x0Eu}, // '6'
    {0x1Fu, 0x01u, 0x02u, 0x04u, 0x08u, 0x08u, 0x08u}, // '7'
    {0x0Eu, 0x11u, 0x11u, 0x0Eu, 0x11u, 0x11u, 0x0Eu}, // '8'
    {0x0Eu, 0x11u, 0x11u, 0x0Fu, 0x01u, 0x02u, 0x0Cu}, // '9'
    {0x00u, 0x0Cu, 0x0Cu, 0x00u, 0x0Cu, 0x0Cu, 0x00u}, // ':'
    {0x00u, 0x0Cu, 0x0Cu, 0x00u, 0x0Cu, 0x04u, 0x08u}, // ';'
    {0x02u, 0x04u, 0x08u, 0x10u, 0x08u, 0x04u, 0x02u}, // '<'
    {0x00u, 0x00u, 0x1Fu, 0x00u, 0x1Fu, 0x00u, 0x00u}, // '='
    {0x08u, 0x04u, 0x02u, 0x01u, 0x02u, 0x04u, 0x08u}, // '>'
    {0x0Eu, 0x11u, 0x01u, 0x02u, 0x04u, 0x00u, 0x04u}, // '?'
    {0x0Eu, 0x11u, 0x01u, 0x0Du, 0x15u, 0x15u, 0x0Eu}, // '@'
    {0x0Eu, 0x11u, 0x11u, 0x11u, 0x1Fu, 0x11u, 0x11u}, // 'A'
    {0x1Eu, 0x11u, 0x11u, 0x1Eu, 0x11u, 0x11u, 0x1Eu}, // 'B'
    {0x0Eu, 0x11u, 0x10u, 0x10u, 0x10u, 0x11u, 0x0Eu}, // 'C'
    {0x1Cu, 0x12u, 0x11u, 0x11u, 0x11u, 0x12u, 0x1Cu}, // 'D'
    {0x1Fu, 0x10u, 0x10u, 0x1Eu, 0x10u, 0x10u, 0x1Fu}, // 'E'
    {0x1Fu, 0x10u, 0x10u, 0x1Eu, 0x10u, 0x10u, 0x10u}, // 'F'
    {0x0Eu, 0x11u, 0x10u, 0x17u, 0x11u, 0x11u, 0x0Fu}, // 'G'
    {0x11u, 0x11u, 0x11u, 0x1Fu, 0x11u, 0x11u, 0x11u}, // 'H'
    {0x0Eu, 0x04u, 0x04u, 0x04u, 0x04u, 0x04u, 0x0Eu}, // 'I'
    {0x07u, 0x02u, 0x02u, 0x02u, 0x02u, 0x12u, 0x0Cu}, // 'J'
    {0x11u, 0x12u, 0x14u, 0x18u, 0x14u, 0x12u, 0x11u}, // 'K'
    {0x10u, 0x10u, 0x10u, 0x10u, 0x10u, 0x10u, 0x1Fu}, // 'L'
    {0x11u, 0x1Bu, 0x15u, 0x15u, 0x11u, 0x11u, 0x11u}, // 'M'
    {0x11u, 0x11u, 0x19u, 0x15u, 0x13u, 0x11u, 0x11u}, // 'N'
    {0x0Eu, 0x11u, 0x11u, 0x11u, 0x11u, 0x11u, 0x0Eu}, // 'O'
    {0x1Eu, 0x11u, 0x11u, 0x1Eu, 0x10u, 0x10u, 0x10u}, // 'P'
    {0x0Eu, 0x11u, 0x11u, 0x11u, 0x15u, 0x12u, 0x0Du}, // 'Q'
    {0x1Eu, 0x11u, 0x11u, 0x1Eu, 0x14u, 0x12u, 0x11u}, // 'R'
    {0x0Fu, 0x10u, 0x10u, 0x0Eu, 0x01u, 0x01u, 0x1Eu}, // 'S'
    {0x1Fu, 0x04u, 0x04u, 0x04u, 0x04u, 0x04u, 0x04u}, // 'T'
    {0x11u, 0x11u, 0x11u, 0x11u, 0x11u, 0x11u, 0x0Eu}, // 'U'
    {0x11u, 0x11u, 0x11u, 0x11u, 0x11u, 0x0Au, 0x04u}, // 'V'
    {0x11u, 0x11u, 0x11u, 0x15u, 0x15u, 0x15u, 0x0Au}, // 'W'
    {0x11u, 0x11u, 0x0Au, 0x04u, 0x0Au, 0x11u, 0x11u}, // 'X'
    {0x11u, 0x11u, 0x11u, 0x0Au, 0x04u, 0x04u, 0x04u}, // 'Y'
    {0x1Fu, 0x01u, 0x02u, 0x04u, 0x08u, 0x10u, 0x1Fu}, // 'Z'
    {0x0Eu, 0x08u, 0x08u, 0x08u, 0x08u, 0x08u, 0x0Eu}, // '['
    {0x00u, 0x10u, 0x08u, 0x04u, 0x02u, 0x01u, 0x00u}, // '\'
    {0x0Eu, 0x02u, 0x02u, 0x02u, 0x02u, 0x02u, 0x0Eu}, // ']'
    {0x04u, 0x0Au, 0x11u, 0x00u, 0x00u, 0x00u, 0x00u}, // '^'
    {0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x1Fu}, // '_'
    {0x08u, 0x04u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u}, // '`'
    {0x00u, 0x00u, 0x0Eu, 0x01u, 0x0Fu, 0x11u, 0x0Fu}, // 'a'
    {0x10u, 0x10u, 0x16u, 0x19u, 0x11u, 0x11u, 0x1Eu}, // 'b'
    {0x00u, 0x00u, 0x0Eu, 0x10u, 0x10u, 0x11u, 0x0Eu}, // 'c'
    {0x01u, 0x01u, 0x0Du, 0x13u, 0x11u, 0x11u, 0x0Fu}, // 'd'
    {0x00u, 0x00u, 0x0Eu, 0x11u, 0x1Fu, 0x10u, 0x0Eu}, // 'e'
    {0x06u, 0x09u, 0x08u, 0x1Cu, 0x08u, 0x08u, 0x08u}, // 'f'
    {0x00u, 0x0Fu, 0x11u, 0x11u, 0x0Fu, 0x01u, 0x0Eu}, // 'g'
    {0x10u, 0x10u, 0x16u, 0x19u, 0x11u, 0x11u, 0x11u}, // 'h'
    {0x04u, 0x00u, 0x0Cu, 0x04u, 0x04u, 0x04u, 0x0Eu}, // 'i'
    {0x02u, 0x00u, 0x06u, 0x02u, 0x02u, 0x12u, 0x0Cu}, // 'j'
    {0x10u, 0x10u, 0x12u, 0x14u, 0x18u, 0x14u, 0x12u}, // 'k'
    {0x0Cu, 0x04u, 0x04u, 0x04u, 0x04u, 0x04u, 0x0Eu}, // 'l'
    {0x00u, 0x00u, 0x1Au, 0x15u, 0x15u, 0x11u, 0x11u}, // 'm'
    {0x00u, 0x00u, 0x16u, 0x19u, 0x11u, 0x11u, 0x11u}, // 'n'
    {0x00u, 0x00u, 0x0Eu, 0x11u, 0x11u, 0x11u, 0x0Eu}, // 'o'
    {0x00u, 0x00u, 0x1Eu, 0x11u, 0x1Eu, 0x10u, 0x10u}, // 'p'
    {0x00u, 0x00u, 0x0Du, 0x13u, 0x0Fu, 0x01u, 0x01u}, // 'q'
    {0x00u, 0x00u, 0x16u, 0x19u, 0x10u, 0x10u, 0x10u}, // 'r'
    {0x00u, 0x00u, 0x0Eu, 0x10u, 0x0Eu, 0x01u, 0x1Eu}, // 's'
    {0x08u, 0x08u, 0x1Cu, 0x08u, 0x08u, 0x09u, 0x06u}, // 't'
    {0x00u, 0x00u, 0x11u, 0x11u, 0x11u, 0x13u, 0x0Du}, // 'u'
    {0x00u, 0x00u, 0x11u, 0x11u, 0x11u, 0x0Au, 0x04u}, // 'v'
    {0x00u, 0x00u, 0x11u, 0x11u, 0x15u, 0x15u, 0x0Au}, // 'w'
    {0x00u, 0x00u, 0x11u, 0x0Au, 0x04u, 0x0Au, 0x11u}, // 'x'
    {0x00u, 0x00u, 0x11u, 0x11u, 0x0Fu, 0x01u, 0x0Eu}, // 'y'
    {0x00u, 0x00u, 0x1Fu, 0x02u, 0x04u, 0x08u, 0x1Fu}, // 'z'
    {0x02u, 0x04u, 0x04u, 0x08u, 0x04u, 0x04u, 0x02u}, // '{'
    {0x04u, 0x04u, 0x04u, 0x04u, 0x04u, 0x04u, 0x04u}, // '|'
    {0x08u, 0x04u, 0x04u, 0x02u, 0x04u, 0x04u, 0x08u}, // '}'
    {0x00u, 0x00u, 0x08u, 0x15u, 0x02u, 0x00u, 0x00u}, // '~'
};

inline constexpr u8 kMissingGlyph5x7[7] = {
    0x1Fu, 0x11u, 0x11u, 0x11u, 0x11u, 0x11u, 0x1Fu,
};

static_assert(sizeof(kGlyph5x7) / sizeof(kGlyph5x7[0]) == 94u, "ASCII 0x21..0x7E glyph table size");

const u8* GlyphRowsForByte(u8 ch) noexcept
{
    const u32 code = static_cast<u32>(ch);
    if (code >= 0x21u && code <= 0x7Eu)
    {
        return kGlyph5x7[code - 0x21u];
    }
    return kMissingGlyph5x7;
}

// What is drawn when no font is registered or it has no outline for a byte.
void RenderGlyph5x7(D2dRenderTarget& rt, const D2dRect& clip, const D2dBrush& brush, u8 ch, Fx16_16 gx0, Fx16_16 adv,
                    Fx16_16 gy0, Fx16_16 glyph_h, i32 py_begin, i32 py_end, u32& glyphs_rendered) noexcept
{
    if (adv <= kFxZero)
    {
        return;
    }
    const Fx16_16 gx1 = FxAdd(gx0, adv);
    i32 px_begin = FxFloorToInt(gx0);
    i32 px_end = FxCeilToInt(gx1);
    if (px_begin < clip.left)
    {
        px_begin = clip.left;
    }
    if (px_end > clip.right)
    {
        px_end = clip.right;
    }
    if (px_begin >= px_end)
    {
        return;
    }

    const u8* rows = GlyphRowsForByte(ch);
    ++glyphs_rendered;

    for (i32 py_i = py_begin; py_i < py_end; ++py_i)
    {
        const Fx16_16 py_center = FxAdd(FxFromInt(py_i), kFxHalf);
        const i64 dy = static_cast<i64>(py_center) - static_cast<i64>(gy0);
        if (dy < 0 || dy >= static_cast<i64>(glyph_h))
        {
            continue;
        }
        u32 row_idx = static_cast<u32>((dy * 7LL) / static_cast<i64>(glyph_h));
        if (row_idx >= 7u)
        {
            row_idx = 6u;
        }
        const u32 row_bits = static_cast<u32>(rows[row_idx]);
        if (row_bits == 0u)
        {
            continue;
        }
        // Ends early when the drawing must stop; the caller asks before the next letter.
        if (!rt.Visit(static_cast<u32>(px_end - px_begin)))
        {
            return;
        }

        for (i32 px_i = px_begin; px_i < px_end; ++px_i)
        {
            const Fx16_16 px_center = FxAdd(FxFromInt(px_i), kFxHalf);
            const i64 dx = static_cast<i64>(px_center) - static_cast<i64>(gx0);
            if (dx < 0 || dx >= static_cast<i64>(adv))
            {
                continue;
            }
            // Below 5 pixels a column of the table can fall between two pixel
            // centers, so a pixel shows every column it touches.
            const i64 reach = (adv < FxFromInt(5)) ? static_cast<i64>(kFxHalf) - 1 : 0;
            const i64 from = (dx > reach) ? dx - reach : 0;
            const i64 to = (dx + reach < static_cast<i64>(adv)) ? dx + reach : static_cast<i64>(adv) - 1;
            const u32 first_col = static_cast<u32>((from * 5LL) / static_cast<i64>(adv));
            const u32 last_col = static_cast<u32>((to * 5LL) / static_cast<i64>(adv));
            const u32 mask = (0x1Fu >> first_col) & (0x1Fu << (4u - last_col));
            if ((row_bits & mask) != 0u)
            {
                const u32 col = D2dSampleBrush(brush, px_center, py_center);
                rt.BlendPixel(px_i, py_i, col, 255u);
            }
        }
    }
}

bool RenderTextCommand(const D2dCommandList& list, const D2dCommand& cmd, D2dRenderTarget& rt,
                       D2dBridgeScratch& scratch) noexcept
{
    D2dInitTextMetrics(scratch.font_metrics, scratch.font, cmd.p4, cmd.monospace);

    scratch.text_layout.SetTabStopWidth(cmd.tab_stop_width);
    scratch.text_layout.SetTrimming(cmd.trimming, !cmd.disable_word_wrap);

    const char* text_ptr = list.text_pool + cmd.pool_offset;
    if (!scratch.text_layout.Layout(text_ptr, static_cast<u32>(cmd.pool_length), scratch.font_metrics, cmd.p2, cmd.p3,
                                    cmd.text_align))
    {
        return false;
    }

    const D2dRect clip = rt.CurrentClip();
    if (clip.IsEmpty())
    {
        return true;
    }

    const Fx16_16 origin_x = cmd.p0;
    const Fx16_16 origin_y = cmd.p1;
    const Fx16_16 glyph_h = (scratch.font_metrics.ascent > kFxOne) ? scratch.font_metrics.ascent : kFxOne;
    const Fx16_16 dot_adv = scratch.font_metrics.GlyphAdvance(static_cast<u8>('.'));
    const Fx16_16 em = scratch.font_metrics.em_size;

    for (u32 li = 0u; li < scratch.text_layout.line_count; ++li)
    {
        const DWriteLineMetrics& lm = scratch.text_layout.lines[li];
        // The layout stops counting at the largest coordinate. What it puts there
        // lies further out, so it must not come back with a negative origin, where
        // every such line or letter would cover the same pixels again.
        if (lm.y_top == kFxMax)
        {
            break;
        }
        const Fx16_16 gy0 = FxAdd(origin_y, lm.y_top);
        const Fx16_16 gy1 = FxAdd(gy0, glyph_h);

        i32 py_begin = FxFloorToInt(gy0);
        i32 py_end = FxCeilToInt(gy1);
        if (py_begin < clip.top)
        {
            py_begin = clip.top;
        }
        if (py_end > clip.bottom)
        {
            py_end = clip.bottom;
        }
        // A letter reaches less than an em above and below its baseline.
        if (FxAdd(gy1, em) < FxFromInt(clip.top) || FxSub(gy1, em) > FxFromInt(clip.bottom))
        {
            continue;
        }

        // Whole pixels, so that level strokes stay sharp and lines look alike.
        const i32 baseline = FxFloorToInt(FxAdd(gy1, kFxHalf));

        const auto draw_glyph = [&](u8 ch, Fx16_16 x, Fx16_16 adv) noexcept
        {
            const u64 before = rt.pixels_blended;
            if (D2dFillGlyph(rt, cmd.brush, scratch.font, scratch.glyph, ch, x, baseline, em,
                             cmd.monospace ? adv : kFxZero))
            {
                scratch.glyphs_rendered += (rt.pixels_blended != before) ? 1u : 0u;
                return;
            }
            RenderGlyph5x7(rt, clip, cmd.brush, ch, x, adv, gy0, glyph_h, py_begin, py_end, scratch.glyphs_rendered);
        };

        const u32 line_end = lm.start_index + lm.visible_length;
        for (u32 idx = lm.start_index; idx < line_end && idx < scratch.text_layout.text_length; ++idx)
        {
            const u8 ch = static_cast<u8>(scratch.text_layout.text[idx]);
            if (ch == static_cast<u8>(' ') || ch == static_cast<u8>('\t') || ch == static_cast<u8>('\n') ||
                ch == static_cast<u8>('\r'))
            {
                continue;
            }
            if (rt.Stopped())
            {
                return false;
            }
            if (scratch.text_layout.glyph_x[idx] == kFxMax)
            {
                break;
            }
            const Fx16_16 adv = scratch.text_layout.glyph_advance[idx];
            const Fx16_16 gx0 = FxAdd(origin_x, scratch.text_layout.glyph_x[idx]);
            draw_glyph(ch, gx0, adv);
        }

        if (lm.has_ellipsis && dot_adv > kFxZero)
        {
            Fx16_16 ex = FxAdd(origin_x, lm.ellipsis_x);
            for (u32 d = 0u; d < 3u; ++d)
            {
                draw_glyph(static_cast<u8>('.'), ex, dot_adv);
                ex = FxAdd(ex, dot_adv);
            }
        }
    }

    return true;
}

// ---------------------------------------------------------------------------
// Static BSS Scratch Buffers for D2dVkDepthSelfTest (stack < 2 KiB)
// ---------------------------------------------------------------------------

inline constexpr u32 kStSurfW = 48u;
inline constexpr u32 kStSurfH = 32u;
inline constexpr u32 kStSurfStride = 52u; // 4 guard pixels per row

vk_depth::VkDepthTargetPool g_st_depth_pool;
u16 g_st_ext_depth[64u * 40u];
D2dCommandList g_st_cmd_list;
D2dBridgeScratch g_st_scratch;
u32 g_st_rt_pixels[kStSurfStride * (kStSurfH + 2u)];
u8 g_st_rgba_buf[kStSurfW * kStSurfH * 4u];
u8 g_st_rgb565_buf[kStSurfW * kStSurfH * 2u];
u8 g_st_r8_buf[kStSurfW * kStSurfH];
u8 g_st_conv_a[16u * 4u];
u8 g_st_conv_b[16u * 4u];
u8 g_st_conv_c[16u * 4u];

void EmitSelfTestFail(const char* tag)
{
    arch::SerialWrite("[d2d-vk-depth-selftest] FAIL (");
    arch::SerialWrite(tag);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2108u);
}

D2D_BRIDGE_NOINLINE bool SelfTestVkDepthPool() noexcept
{
    using namespace vk_depth;
    g_st_depth_pool.Reset();

    constexpr u64 kFb1 = 0xB0001ULL;
    constexpr u64 kFb2 = 0xB0002ULL;
    constexpr u64 kFb3 = 0xB0003ULL;

    if (!g_st_depth_pool.BindTargetDepth(kFb1, 32u, 32u, DepthFormat::D16Unorm))
    {
        return false;
    }
    if (!g_st_depth_pool.BindTargetDepth(kFb2, 32u, 32u, DepthFormat::D24Unorm))
    {
        return false;
    }
    const ExternalDepthBuffer ext = ExternalDepthBuffer::FromU16(g_st_ext_depth, 64u * 40u, 64u);
    if (!g_st_depth_pool.BindTargetDepth(kFb3, 60u, 40u, DepthFormat::D16Unorm, &ext))
    {
        return false;
    }

    // Write Z to fb1 and confirm fb2/fb3 are completely isolated.
    if (!g_st_depth_pool.TestAndWriteDepth(kFb1, 5u, 5u, 1000u, static_cast<u32>(VkCompareOp::Less), true))
    {
        return false;
    }
    u32 z1 = 0u;
    u32 z2 = 0u;
    u32 z3 = 0u;
    if (!g_st_depth_pool.ReadDepth(kFb1, 5u, 5u, &z1) || z1 != 1000u)
    {
        return false;
    }
    if (!g_st_depth_pool.ReadDepth(kFb2, 5u, 5u, &z2) || z2 != kDepth24Max)
    {
        return false;
    }
    if (!g_st_depth_pool.ReadDepth(kFb3, 5u, 5u, &z3) || z3 != kDepth16Max)
    {
        return false;
    }

    // Check D24 precision above 16-bit range.
    if (!g_st_depth_pool.TestAndWriteDepth(kFb2, 5u, 5u, 0x00123456u, static_cast<u32>(VkCompareOp::Less), true))
    {
        return false;
    }
    if (g_st_depth_pool.TestAndWriteDepth(kFb2, 5u, 5u, 0x00123457u, static_cast<u32>(VkCompareOp::Less), true))
    {
        return false;
    }
    if (!g_st_depth_pool.TestAndWriteDepth(kFb2, 5u, 5u, 0x00123455u, static_cast<u32>(VkCompareOp::Less), false))
    {
        return false;
    }
    // depth_write_enable == false must preserve stored value.
    if (!g_st_depth_pool.ReadDepth(kFb2, 5u, 5u, &z2) || z2 != 0x00123456u)
    {
        return false;
    }

    // Verify all 8 VkCompareOp modes against stored z1 == 1000u.
    if (g_st_depth_pool.TestAndWriteDepth(kFb1, 5u, 5u, 500u, 0u, false)) // Never
    {
        return false;
    }
    if (!g_st_depth_pool.TestAndWriteDepth(kFb1, 5u, 5u, 500u, 1u, false)) // Less
    {
        return false;
    }
    if (!g_st_depth_pool.TestAndWriteDepth(kFb1, 5u, 5u, 1000u, 2u, false)) // Equal
    {
        return false;
    }
    if (!g_st_depth_pool.TestAndWriteDepth(kFb1, 5u, 5u, 1000u, 3u, false)) // LessOrEqual
    {
        return false;
    }
    if (!g_st_depth_pool.TestAndWriteDepth(kFb1, 5u, 5u, 1500u, 4u, false)) // Greater
    {
        return false;
    }
    if (!g_st_depth_pool.TestAndWriteDepth(kFb1, 5u, 5u, 1500u, 5u, false)) // NotEqual
    {
        return false;
    }
    if (!g_st_depth_pool.TestAndWriteDepth(kFb1, 5u, 5u, 1000u, 6u, false)) // GreaterOrEqual
    {
        return false;
    }
    if (!g_st_depth_pool.TestAndWriteDepth(kFb1, 5u, 5u, 2000u, 7u, false)) // Always
    {
        return false;
    }

    if (!g_st_depth_pool.ClearDepth(kFb1, kDepth16Max))
    {
        return false;
    }
    if (!g_st_depth_pool.ReadDepth(kFb1, 5u, 5u, &z1) || z1 != kDepth16Max)
    {
        return false;
    }
    if (!g_st_depth_pool.ReleaseTargetDepth(kFb1) || !g_st_depth_pool.ReleaseTargetDepth(kFb2) ||
        !g_st_depth_pool.ReleaseTargetDepth(kFb3))
    {
        return false;
    }
    return g_st_depth_pool.ActiveTargetCount() == 0u;
}

D2D_BRIDGE_NOINLINE bool SelfTestFormatConvert() noexcept
{
    using namespace vk_depth;
    // 4x2 sample surface in BGRA8.
    constexpr u32 kW = 4u;
    constexpr u32 kH = 2u;
    const u32 samples[kW * kH] = {
        0xFF112233u, 0x80AABBCCu, 0xFFFF0000u, 0xFF00FF00u, 0xFF0000FFu, 0xFFFFFFFFu, 0xFF000000u, 0xCC7F4020u,
    };
    for (u32 i = 0u; i < kW * kH; ++i)
    {
        if (!PackArgbPixel(PixelFormat::BGRA8, samples[i], g_st_conv_a + static_cast<usize>(i) * 4u))
        {
            return false;
        }
    }

    // BGRA8 -> RGBA8 -> BGRA8 exact round-trip.
    if (!ConvertImageSurface(PixelFormat::BGRA8, g_st_conv_a, PixelFormat::RGBA8, g_st_conv_b, kW, kH, kW * 4u,
                             kW * 4u))
    {
        return false;
    }
    if (!ConvertImageSurface(PixelFormat::RGBA8, g_st_conv_b, PixelFormat::BGRA8, g_st_conv_c, kW, kH, kW * 4u,
                             kW * 4u))
    {
        return false;
    }
    for (u32 i = 0u; i < kW * kH; ++i)
    {
        if (UnpackPixelToArgb(PixelFormat::BGRA8, g_st_conv_c + static_cast<usize>(i) * 4u) != samples[i])
        {
            return false;
        }
    }

    // BGRA8 -> RGB565 -> BGRA8 exact at primary colors (indices 2, 3, 4, 5, 6).
    if (!ConvertImageSurface(PixelFormat::BGRA8, g_st_conv_a, PixelFormat::RGB565, g_st_conv_b, kW, kH, kW * 4u,
                             kW * 2u))
    {
        return false;
    }
    if (!ConvertImageSurface(PixelFormat::RGB565, g_st_conv_b, PixelFormat::BGRA8, g_st_conv_c, kW, kH, kW * 2u,
                             kW * 4u))
    {
        return false;
    }
    for (u32 idx = 2u; idx <= 6u; ++idx)
    {
        if (UnpackPixelToArgb(PixelFormat::BGRA8, g_st_conv_c + static_cast<usize>(idx) * 4u) != samples[idx])
        {
            return false;
        }
    }

    // Undersized stride and overflow must be rejected cleanly.
    if (ConvertImageSurface(PixelFormat::BGRA8, g_st_conv_a, PixelFormat::RGBA8, g_st_conv_b, kW, kH, kW * 4u - 1u,
                            kW * 4u))
    {
        return false;
    }
    if (ConvertImageSurface(PixelFormat::BGRA8, g_st_conv_a, PixelFormat::RGBA8, g_st_conv_b, kW, kH,
                            0xFFFFFFFFFFFFFFF0ULL, kW * 4u))
    {
        return false;
    }
    return true;
}

D2D_BRIDGE_NOINLINE bool SelfTestD2dCommandListAndBlit() noexcept
{
    static constexpr u32 kGuard = 0xDEADBEEFu;
    for (u32 i = 0u; i < kStSurfStride * (kStSurfH + 2u); ++i)
    {
        g_st_rt_pixels[i] = kGuard;
    }

    D2dSurfaceView view{g_st_rt_pixels + kStSurfStride, kStSurfW, kStSurfH, kStSurfStride};
    D2dRenderTarget rt{};
    if (!rt.Init(view))
    {
        return false;
    }

    // Negative validation checks: draw outside session & unbalanced clip.
    g_st_cmd_list.Reset();
    if (g_st_cmd_list.FillRect(FxFromInt(0), FxFromInt(0), FxFromInt(4), FxFromInt(4),
                               D2dBrush::MakeSolid(0xFFFFFFFFu)))
    {
        return false;
    }
    if (g_st_cmd_list.last_error != D2dValidationError::NotInDrawSession)
    {
        return false;
    }
    if (!g_st_cmd_list.BeginDraw() || !g_st_cmd_list.PushClip(D2dRect{2, 2, 20, 20}))
    {
        return false;
    }
    if (g_st_cmd_list.EndDraw() || g_st_cmd_list.last_error != D2dValidationError::UnbalancedClipStack)
    {
        return false;
    }

    // Valid full command batch.
    g_st_cmd_list.Reset();
    const u32 kBg = MakeArgb(255u, 16u, 32u, 48u);
    const u32 kRed = MakeArgb(255u, 255u, 0u, 0u);
    const u32 kGreen = MakeArgb(255u, 0u, 255u, 0u);
    const u32 kWhite = MakeArgb(255u, 255u, 255u, 255u);

    g_st_scratch.path.Reset();
    if (!g_st_scratch.path.AddRect(FxFromInt(24), FxFromInt(4), FxFromInt(8), FxFromInt(8)))
    {
        return false;
    }

    if (!g_st_cmd_list.BeginDraw() || !g_st_cmd_list.Clear(kBg) || !g_st_cmd_list.PushClip(D2dRect{2, 2, 46, 30}) ||
        !g_st_cmd_list.FillRect(FxFromInt(4), FxFromInt(4), FxFromInt(10), FxFromInt(10), D2dBrush::MakeSolid(kRed)) ||
        !g_st_cmd_list.FillRoundedRect(FxFromInt(16), FxFromInt(4), FxFromInt(6), FxFromInt(6), FxFromInt(1),
                                       FxFromInt(1), D2dBrush::MakeSolid(kGreen)) ||
        !g_st_cmd_list.DrawLine(FxFromInt(4), FxFromInt(28), FxFromInt(40), FxFromInt(28), D2dBrush::MakeSolid(kWhite),
                                kFxOne) ||
        !g_st_cmd_list.FillPath(g_st_scratch.path, D2dBrush::MakeSolid(kGreen)) ||
        !g_st_cmd_list.DrawText("HI", 2u, FxFromInt(4), FxFromInt(16), FxFromInt(40), FxFromInt(12),
                                D2dBrush::MakeSolid(kWhite), FxFromInt(10), true) ||
        !g_st_cmd_list.PopClip() || !g_st_cmd_list.EndDraw())
    {
        return false;
    }

    if (!D2dExecuteCommandList(g_st_cmd_list, rt, g_st_scratch))
    {
        return false;
    }
    if (g_st_scratch.commands_executed != g_st_cmd_list.cmd_count || g_st_scratch.glyphs_rendered != 2u)
    {
        return false;
    }

    // Verify rendered red pixel and outside-clip background.
    const u32 red_px = g_st_rt_pixels[static_cast<usize>(6u + 1u) * kStSurfStride + 6u];
    const u32 bg_px = g_st_rt_pixels[static_cast<usize>(0u + 1u) * kStSurfStride + 0u];
    if (red_px != kRed || bg_px != kBg)
    {
        return false;
    }

    // Verify guard rows remained untouched.
    for (u32 i = 0u; i < kStSurfStride; ++i)
    {
        if (g_st_rt_pixels[i] != kGuard ||
            g_st_rt_pixels[static_cast<usize>(kStSurfH + 1u) * kStSurfStride + i] != kGuard)
        {
            return false;
        }
    }

    // Blit into RGBA8, RGB565, and R8 and verify red pixel at (6, 6).
    if (!D2dBlitRenderTargetToFormatChecked(rt, vk_depth::PixelFormat::RGBA8, g_st_rgba_buf, kStSurfW * 4u,
                                            sizeof(g_st_rgba_buf)))
    {
        return false;
    }
    const usize rgba_off = (static_cast<usize>(6u) * kStSurfW + 6u) * 4u;
    if (static_cast<u32>(g_st_rgba_buf[rgba_off + 0u]) != 255u ||
        static_cast<u32>(g_st_rgba_buf[rgba_off + 1u]) != 0u || static_cast<u32>(g_st_rgba_buf[rgba_off + 2u]) != 0u ||
        static_cast<u32>(g_st_rgba_buf[rgba_off + 3u]) != 255u)
    {
        return false;
    }

    if (!D2dBlitRenderTargetToFormatChecked(rt, vk_depth::PixelFormat::RGB565, g_st_rgb565_buf, kStSurfW * 2u,
                                            sizeof(g_st_rgb565_buf)))
    {
        return false;
    }
    const usize r565_off = (static_cast<usize>(6u) * kStSurfW + 6u) * 2u;
    if (vk_depth::UnpackPixelToArgb(vk_depth::PixelFormat::RGB565, g_st_rgb565_buf + r565_off) != kRed)
    {
        return false;
    }

    if (!D2dBlitRenderTargetToFormatChecked(rt, vk_depth::PixelFormat::R8, g_st_r8_buf, kStSurfW, sizeof(g_st_r8_buf)))
    {
        return false;
    }
    if (static_cast<u32>(g_st_r8_buf[static_cast<usize>(6u) * kStSurfW + 6u]) != 255u ||
        static_cast<u32>(g_st_r8_buf[0u]) != 16u)
    {
        return false;
    }

    return true;
}

} // namespace

// ---------------------------------------------------------------------------
// D2dCommandList Recording
// ---------------------------------------------------------------------------

void D2dCommandList::Reset() noexcept
{
    cmd_count = 0u;
    text_pool_used = 0u;
    path_cmd_used = 0u;
    in_draw = false;
    clip_depth = 0u;
    last_error = D2dValidationError::Ok;
}

bool D2dCommandList::BeginDraw() noexcept
{
    if (in_draw)
    {
        last_error = D2dValidationError::NestedBeginDraw;
        return false;
    }
    if (cmd_count >= kD2dMaxCmds)
    {
        last_error = D2dValidationError::CapacityExceeded;
        return false;
    }
    D2dCommand& c = cmds[cmd_count++];
    c = D2dCommand{};
    c.kind = D2dCmdKind::BeginDraw;
    in_draw = true;
    last_error = D2dValidationError::Ok;
    return true;
}

bool D2dCommandList::Clear(u32 argb) noexcept
{
    if (!in_draw)
    {
        last_error = D2dValidationError::NotInDrawSession;
        return false;
    }
    if (cmd_count >= kD2dMaxCmds)
    {
        last_error = D2dValidationError::CapacityExceeded;
        return false;
    }
    D2dCommand& c = cmds[cmd_count++];
    c = D2dCommand{};
    c.kind = D2dCmdKind::Clear;
    c.clear_color = argb;
    last_error = D2dValidationError::Ok;
    return true;
}

bool D2dCommandList::PushClip(D2dRect rect) noexcept
{
    if (!in_draw)
    {
        last_error = D2dValidationError::NotInDrawSession;
        return false;
    }
    if (rect.IsEmpty())
    {
        last_error = D2dValidationError::DegenerateRect;
        return false;
    }
    if (clip_depth >= kMaxClipDepth)
    {
        last_error = D2dValidationError::ClipStackOverflow;
        return false;
    }
    if (cmd_count >= kD2dMaxCmds)
    {
        last_error = D2dValidationError::CapacityExceeded;
        return false;
    }
    D2dCommand& c = cmds[cmd_count++];
    c = D2dCommand{};
    c.kind = D2dCmdKind::PushClip;
    c.clip_rect = rect;
    ++clip_depth;
    last_error = D2dValidationError::Ok;
    return true;
}

bool D2dCommandList::PopClip() noexcept
{
    if (!in_draw)
    {
        last_error = D2dValidationError::NotInDrawSession;
        return false;
    }
    if (clip_depth == 0u)
    {
        last_error = D2dValidationError::UnbalancedClipStack;
        return false;
    }
    if (cmd_count >= kD2dMaxCmds)
    {
        last_error = D2dValidationError::CapacityExceeded;
        return false;
    }
    D2dCommand& c = cmds[cmd_count++];
    c = D2dCommand{};
    c.kind = D2dCmdKind::PopClip;
    --clip_depth;
    last_error = D2dValidationError::Ok;
    return true;
}

bool D2dCommandList::FillRect(Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h, const D2dBrush& brush) noexcept
{
    if (!in_draw)
    {
        last_error = D2dValidationError::NotInDrawSession;
        return false;
    }
    if (w <= kFxZero || h <= kFxZero)
    {
        last_error = D2dValidationError::DegenerateRect;
        return false;
    }
    if (cmd_count >= kD2dMaxCmds)
    {
        last_error = D2dValidationError::CapacityExceeded;
        return false;
    }
    D2dCommand& c = cmds[cmd_count++];
    c = D2dCommand{};
    c.kind = D2dCmdKind::FillRect;
    c.brush = brush;
    c.p0 = x;
    c.p1 = y;
    c.p2 = w;
    c.p3 = h;
    last_error = D2dValidationError::Ok;
    return true;
}

bool D2dCommandList::FillRect(Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h,
                              const D2dRadialGradientBrush& radial_brush) noexcept
{
    return FillRect(x, y, w, h, radial_brush.ToBrush());
}

bool D2dCommandList::FillRoundedRect(Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h, Fx16_16 rx, Fx16_16 ry,
                                     const D2dBrush& brush) noexcept
{
    if (!in_draw)
    {
        last_error = D2dValidationError::NotInDrawSession;
        return false;
    }
    if (w <= kFxZero || h <= kFxZero || rx < kFxZero || ry < kFxZero)
    {
        last_error = D2dValidationError::DegenerateRect;
        return false;
    }
    if (cmd_count >= kD2dMaxCmds)
    {
        last_error = D2dValidationError::CapacityExceeded;
        return false;
    }
    D2dCommand& c = cmds[cmd_count++];
    c = D2dCommand{};
    c.kind = D2dCmdKind::FillRoundedRect;
    c.brush = brush;
    c.p0 = x;
    c.p1 = y;
    c.p2 = w;
    c.p3 = h;
    c.p4 = rx;
    c.p5 = ry;
    last_error = D2dValidationError::Ok;
    return true;
}

bool D2dCommandList::DrawRoundedRect(Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h, Fx16_16 rx, Fx16_16 ry,
                                     const D2dBrush& brush, Fx16_16 stroke_width) noexcept
{
    if (in_draw && stroke_width <= kFxZero)
    {
        last_error = D2dValidationError::InvalidLineParams;
        return false;
    }
    if (!FillRoundedRect(x, y, w, h, rx, ry, brush))
    {
        return false;
    }
    D2dCommand& c = cmds[cmd_count - 1u];
    c.kind = D2dCmdKind::DrawRoundedRect;
    c.stroke_width = stroke_width;
    return true;
}

bool D2dCommandList::DrawLine(Fx16_16 x0, Fx16_16 y0, Fx16_16 x1, Fx16_16 y1, const D2dBrush& brush,
                              Fx16_16 stroke_width) noexcept
{
    if (!in_draw)
    {
        last_error = D2dValidationError::NotInDrawSession;
        return false;
    }
    if (stroke_width <= kFxZero)
    {
        last_error = D2dValidationError::InvalidLineParams;
        return false;
    }
    if (cmd_count >= kD2dMaxCmds)
    {
        last_error = D2dValidationError::CapacityExceeded;
        return false;
    }
    D2dCommand& c = cmds[cmd_count++];
    c = D2dCommand{};
    c.kind = D2dCmdKind::DrawLine;
    c.brush = brush;
    c.p0 = x0;
    c.p1 = y0;
    c.p2 = x1;
    c.p3 = y1;
    c.p4 = stroke_width;
    last_error = D2dValidationError::Ok;
    return true;
}

bool D2dCommandList::FillPath(const D2dPathBuilder& path, const D2dBrush& brush, D2dFillRule rule,
                              Fx16_16 flatness_tol) noexcept
{
    if (!in_draw)
    {
        last_error = D2dValidationError::NotInDrawSession;
        return false;
    }
    if (path.cmd_count == 0u || path.cmd_count > kMaxPathCmds || flatness_tol <= kFxZero)
    {
        last_error = D2dValidationError::InvalidPath;
        return false;
    }
    if (cmd_count >= kD2dMaxCmds || path.cmd_count > (kD2dMaxPathCmdPool - path_cmd_used))
    {
        last_error = D2dValidationError::CapacityExceeded;
        return false;
    }
    const u32 offset = path_cmd_used;
    for (u32 i = 0u; i < path.cmd_count; ++i)
    {
        path_cmd_pool[offset + i] = path.cmds[i];
    }
    path_cmd_used += path.cmd_count;

    D2dCommand& c = cmds[cmd_count++];
    c = D2dCommand{};
    c.kind = D2dCmdKind::FillPath;
    c.brush = brush;
    c.p4 = flatness_tol;
    c.pool_offset = static_cast<u16>(offset);
    c.pool_length = static_cast<u16>(path.cmd_count);
    c.fill_rule = rule;
    last_error = D2dValidationError::Ok;
    return true;
}

bool D2dCommandList::DrawText(const char* utf8_text, u32 text_len, Fx16_16 x, Fx16_16 y, Fx16_16 max_width,
                              Fx16_16 max_height, const D2dBrush& brush, Fx16_16 em_size, bool use_monospace,
                              DWriteTextAlignment align, DWriteTrimmingGranularity trimming, Fx16_16 tab_stop_width,
                              bool enable_word_wrap) noexcept
{
    if (!in_draw)
    {
        last_error = D2dValidationError::NotInDrawSession;
        return false;
    }
    if (utf8_text == nullptr || text_len == 0u || text_len > kMaxTextChars || em_size <= kFxZero)
    {
        last_error = D2dValidationError::InvalidText;
        return false;
    }
    if (cmd_count >= kD2dMaxCmds || text_len > (kD2dMaxTextPool - text_pool_used))
    {
        last_error = D2dValidationError::CapacityExceeded;
        return false;
    }
    const u32 offset = text_pool_used;
    for (u32 i = 0u; i < text_len; ++i)
    {
        text_pool[offset + i] = utf8_text[i];
    }
    text_pool_used += text_len;

    D2dCommand& c = cmds[cmd_count++];
    c = D2dCommand{};
    c.kind = D2dCmdKind::DrawText;
    c.brush = brush;
    c.p0 = x;
    c.p1 = y;
    c.p2 = max_width;
    c.p3 = max_height;
    c.p4 = em_size;
    c.pool_offset = static_cast<u16>(offset);
    c.pool_length = static_cast<u16>(text_len);
    c.text_align = align;
    c.trimming = trimming;
    c.tab_stop_width = tab_stop_width;
    c.monospace = use_monospace;
    c.disable_word_wrap = !enable_word_wrap;
    last_error = D2dValidationError::Ok;
    return true;
}

bool D2dPushClipRect(D2dCommandList& list, D2dRect rect) noexcept
{
    return list.PushClip(rect);
}

bool D2dPopClipRect(D2dCommandList& list) noexcept
{
    return list.PopClip();
}

bool D2dCommandList::EndDraw() noexcept
{
    if (!in_draw)
    {
        last_error = D2dValidationError::NotInDrawSession;
        return false;
    }
    if (clip_depth != 0u)
    {
        last_error = D2dValidationError::UnbalancedClipStack;
        return false;
    }
    if (cmd_count >= kD2dMaxCmds)
    {
        last_error = D2dValidationError::CapacityExceeded;
        return false;
    }
    D2dCommand& c = cmds[cmd_count++];
    c = D2dCommand{};
    c.kind = D2dCmdKind::EndDraw;
    in_draw = false;
    last_error = D2dValidationError::Ok;
    return true;
}

// ---------------------------------------------------------------------------
// Validation, Execution & Format Blit
// ---------------------------------------------------------------------------

void D2dBridgeScratch::Reset() noexcept
{
    path.Reset();
    polyline.Reset();
    last_error = D2dValidationError::Ok;
    commands_executed = 0u;
    glyphs_rendered = 0u;
}

D2dValidationError D2dValidateCommandList(const D2dCommandList& list) noexcept
{
    if (list.cmd_count > kD2dMaxCmds || list.text_pool_used > kD2dMaxTextPool ||
        list.path_cmd_used > kD2dMaxPathCmdPool)
    {
        return D2dValidationError::CorruptCommandStream;
    }

    bool active_draw = false;
    u32 depth = 0u;

    for (u32 i = 0u; i < list.cmd_count; ++i)
    {
        const D2dCommand& c = list.cmds[i];
        switch (c.kind)
        {
        case D2dCmdKind::BeginDraw:
            if (active_draw)
            {
                return D2dValidationError::NestedBeginDraw;
            }
            active_draw = true;
            break;
        case D2dCmdKind::EndDraw:
            if (!active_draw)
            {
                return D2dValidationError::NotInDrawSession;
            }
            if (depth != 0u)
            {
                return D2dValidationError::UnbalancedClipStack;
            }
            active_draw = false;
            break;
        case D2dCmdKind::Clear:
            if (!active_draw)
            {
                return D2dValidationError::NotInDrawSession;
            }
            break;
        case D2dCmdKind::PushClip:
            if (!active_draw)
            {
                return D2dValidationError::NotInDrawSession;
            }
            if (c.clip_rect.IsEmpty())
            {
                return D2dValidationError::DegenerateRect;
            }
            if (depth >= kMaxClipDepth)
            {
                return D2dValidationError::ClipStackOverflow;
            }
            ++depth;
            break;
        case D2dCmdKind::PopClip:
            if (!active_draw)
            {
                return D2dValidationError::NotInDrawSession;
            }
            if (depth == 0u)
            {
                return D2dValidationError::UnbalancedClipStack;
            }
            --depth;
            break;
        case D2dCmdKind::FillRect:
            if (!active_draw)
            {
                return D2dValidationError::NotInDrawSession;
            }
            if (c.p2 <= kFxZero || c.p3 <= kFxZero)
            {
                return D2dValidationError::DegenerateRect;
            }
            break;
        case D2dCmdKind::FillRoundedRect:
        case D2dCmdKind::DrawRoundedRect:
            if (!active_draw)
            {
                return D2dValidationError::NotInDrawSession;
            }
            if (c.p2 <= kFxZero || c.p3 <= kFxZero || c.p4 < kFxZero || c.p5 < kFxZero)
            {
                return D2dValidationError::DegenerateRect;
            }
            if (c.kind == D2dCmdKind::DrawRoundedRect && c.stroke_width <= kFxZero)
            {
                return D2dValidationError::InvalidLineParams;
            }
            break;
        case D2dCmdKind::DrawLine:
            if (!active_draw)
            {
                return D2dValidationError::NotInDrawSession;
            }
            if (c.p4 <= kFxZero)
            {
                return D2dValidationError::InvalidLineParams;
            }
            break;
        case D2dCmdKind::FillPath:
        {
            if (!active_draw)
            {
                return D2dValidationError::NotInDrawSession;
            }
            const u32 off = static_cast<u32>(c.pool_offset);
            const u32 len = static_cast<u32>(c.pool_length);
            if (len == 0u || len > kMaxPathCmds || c.p4 <= kFxZero)
            {
                return D2dValidationError::InvalidPath;
            }
            if (off > list.path_cmd_used || len > (list.path_cmd_used - off))
            {
                return D2dValidationError::CorruptCommandStream;
            }
            break;
        }
        case D2dCmdKind::DrawText:
        {
            if (!active_draw)
            {
                return D2dValidationError::NotInDrawSession;
            }
            const u32 off = static_cast<u32>(c.pool_offset);
            const u32 len = static_cast<u32>(c.pool_length);
            if (len == 0u || len > kMaxTextChars || c.p4 <= kFxZero)
            {
                return D2dValidationError::InvalidText;
            }
            if (off > list.text_pool_used || len > (list.text_pool_used - off))
            {
                return D2dValidationError::CorruptCommandStream;
            }
            break;
        }
        default:
            return D2dValidationError::CorruptCommandStream;
        }
    }

    if (depth != 0u)
    {
        return D2dValidationError::UnbalancedClipStack;
    }
    if (active_draw)
    {
        return D2dValidationError::UnclosedDrawSession;
    }
    return D2dValidationError::Ok;
}

bool D2dExecuteCommandList(const D2dCommandList& list, D2dRenderTarget& rt, D2dBridgeScratch& scratch) noexcept
{
    scratch.commands_executed = 0u;
    scratch.glyphs_rendered = 0u;
    scratch.last_error = D2dValidationError::Ok;

    if (!rt.surface.IsValid())
    {
        scratch.last_error = D2dValidationError::InvalidRenderTarget;
        return false;
    }

    const D2dValidationError err = D2dValidateCommandList(list);
    if (err != D2dValidationError::Ok)
    {
        scratch.last_error = err;
        return false;
    }

    u32 pushed_clips = 0u;
    auto unwind_clips = [&]() noexcept
    {
        while (pushed_clips > 0u)
        {
            (void)rt.PopClip();
            --pushed_clips;
        }
    };

    for (u32 i = 0u; i < list.cmd_count; ++i)
    {
        if (rt.Stopped())
        {
            unwind_clips();
            return false;
        }
        const D2dCommand& c = list.cmds[i];
        bool ok = true;
        switch (c.kind)
        {
        case D2dCmdKind::BeginDraw:
        case D2dCmdKind::EndDraw:
            break;
        case D2dCmdKind::Clear:
            rt.Clear(c.clear_color);
            break;
        case D2dCmdKind::PushClip:
            ok = rt.PushClip(c.clip_rect);
            if (ok)
            {
                ++pushed_clips;
            }
            else
            {
                scratch.last_error = D2dValidationError::ClipStackOverflow;
            }
            break;
        case D2dCmdKind::PopClip:
            ok = rt.PopClip();
            if (ok && pushed_clips > 0u)
            {
                --pushed_clips;
            }
            else if (!ok)
            {
                scratch.last_error = D2dValidationError::UnbalancedClipStack;
            }
            break;
        case D2dCmdKind::FillRect:
            ok = D2dFillRect(rt, c.p0, c.p1, c.p2, c.p3, c.brush);
            if (!ok)
            {
                scratch.last_error = D2dValidationError::InvalidRenderTarget;
            }
            break;
        case D2dCmdKind::FillRoundedRect:
            ok = D2dFillRoundedRect(rt, c.p0, c.p1, c.p2, c.p3, c.p4, c.p5, c.brush);
            if (!ok)
            {
                scratch.last_error = D2dValidationError::InvalidRenderTarget;
            }
            break;
        case D2dCmdKind::DrawRoundedRect:
            ok = D2dDrawRoundedRect(rt, c.p0, c.p1, c.p2, c.p3, c.p4, c.p5, c.brush, c.stroke_width);
            if (!ok)
            {
                scratch.last_error = D2dValidationError::InvalidRenderTarget;
            }
            break;
        case D2dCmdKind::DrawLine:
            ok = D2dDrawLine(rt, c.p0, c.p1, c.p2, c.p3, c.brush, c.p4);
            if (!ok)
            {
                scratch.last_error = D2dValidationError::InvalidRenderTarget;
            }
            break;
        case D2dCmdKind::FillPath:
        {
            scratch.path.Reset();
            const u32 off = static_cast<u32>(c.pool_offset);
            const u32 len = static_cast<u32>(c.pool_length);
            for (u32 k = 0u; k < len; ++k)
            {
                scratch.path.cmds[k] = list.path_cmd_pool[off + k];
            }
            scratch.path.cmd_count = len;
            ok = D2dFillPath(rt, scratch.path, c.brush, c.fill_rule, scratch.polyline, c.p4);
            if (!ok)
            {
                scratch.last_error = D2dValidationError::InvalidPath;
            }
            break;
        }
        case D2dCmdKind::DrawText:
            ok = RenderTextCommand(list, c, rt, scratch);
            if (!ok)
            {
                scratch.last_error = D2dValidationError::InvalidText;
            }
            break;
        default:
            scratch.last_error = D2dValidationError::CorruptCommandStream;
            ok = false;
            break;
        }

        if (!ok)
        {
            unwind_clips();
            return false;
        }
        ++scratch.commands_executed;
    }

    return true;
}

bool D2dBlitRenderTargetToFormat(const D2dRenderTarget& rt, vk_depth::PixelFormat dst_fmt, u8* dst,
                                 usize dst_stride) noexcept
{
    if (!rt.surface.IsValid() || dst == nullptr)
    {
        return false;
    }
    u64 src_stride_u64 = 0u;
    if (!vk_depth::CheckedMulU64(static_cast<u64>(rt.surface.stride_px), 4u, &src_stride_u64))
    {
        return false;
    }
    return vk_depth::ConvertImageSurface(vk_depth::PixelFormat::BGRA8, reinterpret_cast<const u8*>(rt.surface.pixels),
                                         dst_fmt, dst, rt.surface.width, rt.surface.height,
                                         static_cast<usize>(src_stride_u64), dst_stride);
}

bool D2dBlitRenderTargetToFormatChecked(const D2dRenderTarget& rt, vk_depth::PixelFormat dst_fmt, u8* dst,
                                        usize dst_stride, usize dst_size) noexcept
{
    if (!rt.surface.IsValid() || dst == nullptr)
    {
        return false;
    }
    u64 src_stride_u64 = 0u;
    if (!vk_depth::CheckedMulU64(static_cast<u64>(rt.surface.stride_px), 4u, &src_stride_u64))
    {
        return false;
    }
    u64 src_span_u64 = 0u;
    if (!vk_depth::CheckedMulU64(static_cast<u64>(rt.surface.height), src_stride_u64, &src_span_u64))
    {
        return false;
    }
    return vk_depth::ConvertImageSurfaceChecked(
        vk_depth::PixelFormat::BGRA8, reinterpret_cast<const u8*>(rt.surface.pixels), static_cast<usize>(src_span_u64),
        dst_fmt, dst, dst_size, rt.surface.width, rt.surface.height, static_cast<usize>(src_stride_u64), dst_stride);
}

// ---------------------------------------------------------------------------
// Boot-time Kernel Self-Test
// ---------------------------------------------------------------------------

void D2dVkDepthSelfTest()
{
    if (!SelfTestVkDepthPool())
    {
        EmitSelfTestFail("vk-depth-pool");
        return;
    }
    if (!SelfTestFormatConvert())
    {
        EmitSelfTestFail("format-convert");
        return;
    }
    if (!SelfTestD2dCommandListAndBlit())
    {
        EmitSelfTestFail("d2d-cmdlist-blit");
        return;
    }
    arch::SerialWrite("[d2d-vk-depth-selftest] PASS (vk-depth-pool, format-convert, d2d-cmdlist, blit)\n");
}

} // namespace duetos::subsystems::graphics::d2d
