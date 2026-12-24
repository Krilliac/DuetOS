/*
 * DuetOS chrome text — TTF/bitmap dispatcher (implementation).
 *
 * Public API: see drivers/video/chrome_text.h. This TU owns the
 * per-role pixel-size table, the TTF-vs-bitmap dispatch decision,
 * and the boot-time self-test that validates the dispatch math is
 * deterministic + monotone in role.
 *
 * Measurement notes:
 *   - TTF measure routes through `TtfMeasureString` (per-glyph
 *     `hmtx` advances plus `kern` pairs, in 1/64 px, rounded once).
 *     Pen advance matches `TtfDrawString` exactly. Defensive fallback to the
 *     historical `chars * px * 0.55` Liberation-Sans estimate only
 *     when no chrome font is registered (in which case Draw wouldn't
 *     take the TTF path either, so measure stays in lock-step with
 *     paint).
 *   - Bitmap measure is exact: `chars * scale * 8`. The 8x8 ROM
 *     font is fixed-width, integer-scaled.
 *
 * Bold weight notes:
 *   - Bitmap path synthesises bold by double-painting with a 1-px
 *     x-offset (visually thicker stroke without a second font
 *     asset). Cheap and correct for the 8x8 font.
 *   - TTF path dispatches to the registered bold face when
 *     `weight == Bold` and `TtfChromeBoldGet() != nullptr`, via
 *     `TtfDrawStringFont`. When the bold font failed to load
 *     (no asset, parse failure) the dispatcher falls back to the
 *     Regular face — surfaced at boot via the
 *     `chrome font bold load FAILED — Bold weight will degrade
 *     to Regular` advisory.
 *
 * Self-test: validates the role table + dispatch math without
 * touching the framebuffer (so it runs cleanly headless and at
 * boot before the framebuffer is necessarily ready). The
 * structural sentinel is `[chrome-text-selftest] PASS` / `FAIL`
 * on COM1 — CI greps for this line and the Pass C umbrella
 * aggregator reads `ChromeTextSelfTestPassed()`.
 */

#include "drivers/video/chrome_text.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/video/font8x8.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/ttf.h"
#include "drivers/video/ttf_raster.h"
#include "drivers/video/ui_metrics.h"

namespace duetos::drivers::video
{

namespace
{

// Per-role sizes. The TrueType pixel height comes from the UI metrics
// table (the row `UiTextMetrics()` picks), the bitmap scale is fixed. Index by
// static_cast<u32>(ChromeTextRole); keep in lock-step with that enum.
struct RoleSpec
{
    u32 ttf_px;       // TTF pixel height (em-square scale target)
    u32 bitmap_scale; // 8x8 bitmap font integer scale factor
};

// Display, Title, Body, Caption, Heading. Title stays at scale 2 and
// Heading joins it there, so the non-TTF palettes are unaffected.
constexpr u32 kBitmapScale[kChromeTextRoleCount] = {8, 2, 1, 1, 2};

constexpr u32 kRoleCount = kChromeTextRoleCount;

constexpr u32 RoleTtfPx(const UiMetricsRow& row, u32 role_index)
{
    switch (role_index)
    {
    case 1:
        return row.text_title;
    case 2:
        return row.text_body;
    case 3:
        return row.text_caption;
    case 4:
        return row.text_heading;
    default:
        return row.text_display;
    }
}

inline RoleSpec Spec(ChromeTextRole role)
{
    const u32 raw = static_cast<u32>(role);
    const u32 idx = raw < kRoleCount ? raw : 0;
    return RoleSpec{RoleTtfPx(UiTextMetrics(), idx), kBitmapScale[idx]};
}

// Does the active theme + registered fonts support TTF for this call?
// Returns true iff the theme opted into TTF AND a Regular chrome
// font is registered. Bitmap themes (font_kind != Ttf) always take
// the bitmap path even if fonts are loaded; a TTF theme with no
// Regular font registered also falls back to bitmap (TtfDrawString
// would refuse internally, but routing through bitmap here keeps
// the measure math consistent with the actual paint path).
//
// Weight is not consulted here: Bold rides the TTF path whenever
// the theme + Regular registration permit it. `ChromeTextDraw`
// picks the bold face when present and falls back to Regular when
// the bold load failed (advertised at boot).
inline bool UseTtf(ChromeTextWeight /*weight*/)
{
    if (ThemeCurrent().font_kind != Theme::FontKind::Ttf)
    {
        return false;
    }
    if (TtfChromeFontGet() == nullptr)
    {
        return false;
    }
    return true;
}

constinit bool s_passed = false;

} // namespace

namespace
{

constexpr u32 kBitmapCutBytes = 256;

// `text` itself when it has at most `cells` cells, else its first `cells` ones
// copied into `buf`. Text that is cut and does not fit `buf` ends there.
const char* BitmapTextThatFits(const char* text, u32 cells, char (&buf)[kBitmapCutBytes])
{
    if (Font8x8CellCount(text) <= cells)
    {
        return text;
    }
    const char* end = text;
    for (u32 i = 0; i < cells; ++i)
    {
        const char* next = end;
        (void)Font8x8NextCell(next);
        if (static_cast<u64>(next - text) >= kBitmapCutBytes)
        {
            break;
        }
        end = next;
    }
    u32 n = 0;
    for (const char* p = text; p != end; ++p)
    {
        buf[n++] = *p;
    }
    buf[n] = '\0';
    return buf;
}

// The one draw. `clip` is null for an unclipped draw.
void DrawImpl(ChromeTextRole role, u32 x, u32 y, const char* text, u32 fg, u32 bg, ChromeTextWeight weight,
              const ChromeTextClip* clip)
{
    if (text == nullptr || text[0] == '\0')
    {
        return;
    }

    const RoleSpec spec = Spec(role);

    if (UseTtf(weight))
    {
        // Bold dispatches through the bold face when one is
        // registered; otherwise falls back to Regular (surfaced
        // at boot via the bold-load FAILED advisory). Regular
        // always uses the Regular face. `TtfDrawStringFont` lets
        // us pick the face explicitly instead of going through
        // `TtfDrawString`'s implicit `TtfChromeFontGet()` lookup.
        const TtfFont* face = nullptr;
        if (weight == ChromeTextWeight::Bold)
        {
            face = TtfChromeBoldGet();
        }
        if (face == nullptr)
        {
            face = TtfChromeFontGet();
        }
        if (face != nullptr)
        {
            if (clip != nullptr)
            {
                const TtfClipRect rect{static_cast<i32>(clip->x), static_cast<i32>(clip->y),
                                       static_cast<i32>(clip->x + clip->w), static_cast<i32>(clip->y + clip->h)};
                TtfDrawStringFontClipped(*face, x, y, text, fg, spec.ttf_px, rect);
            }
            else
            {
                TtfDrawStringFont(*face, x, y, text, fg, spec.ttf_px);
            }
        }
        (void)bg; // TTF blends src-over; no opaque background fill.
        return;
    }

    char cut[kBitmapCutBytes];
    if (clip != nullptr)
    {
        const u32 right = clip->x + clip->w;
        text = BitmapTextThatFits(text, (right > x) ? (right - x) / (8U * spec.bitmap_scale) : 0U, cut);
    }
    FramebufferDrawStringScaled(x, y, text, fg, bg, spec.bitmap_scale);
    if (weight == ChromeTextWeight::Bold)
    {
        // Synthesise bold on the bitmap path by double-painting
        // with a 1-px x-offset. Visually thicker stroke without a
        // second font asset. Ink only: an opaque second pass would
        // erase the first.
        FramebufferDrawStringScaledTransparent(x + 1, y, text, fg, spec.bitmap_scale);
    }
}

} // namespace

void ChromeTextDraw(ChromeTextRole role, u32 x, u32 y, const char* text, u32 fg, u32 bg, ChromeTextWeight weight)
{
    DrawImpl(role, x, y, text, fg, bg, weight, nullptr);
}

void ChromeTextDrawClippedTo(ChromeTextRole role, u32 x, u32 y, const char* text, u32 fg, u32 bg,
                             ChromeTextWeight weight, const ChromeTextClip& clip)
{
    if (clip.w == 0 || clip.h == 0)
    {
        return;
    }
    DrawImpl(role, x, y, text, fg, bg, weight, &clip);
}

u32 ChromeTextMeasure(ChromeTextRole role, const char* text, ChromeTextWeight weight)
{
    if (text == nullptr || text[0] == '\0')
    {
        return 0;
    }

    const RoleSpec spec = Spec(role);

    if (UseTtf(weight))
    {
        // Route through TtfMeasureString for the real per-glyph
        // advance sum. Pen advance matches what TtfDrawString will
        // commit for the same string + size on the same font, so
        // hit-rects and centring math line up with the rasterizer
        // even on wide ASCII ("Mwwwwww..." runs) that the previous
        // chars * px * 0.55 estimate mis-sized by ~+15%.
        const TtfFont* font = nullptr;
        if (weight == ChromeTextWeight::Bold)
        {
            font = TtfChromeBoldGet();
        }
        if (font == nullptr)
        {
            font = TtfChromeFontGet();
        }
        if (font != nullptr)
        {
            return TtfMeasureString(*font, text, spec.ttf_px);
        }
        // Defensive: UseTtf already gates on TtfChromeFontGet() != nullptr,
        // so this branch is unreachable in normal operation. Fall back to
        // the historical estimate so a future refactor of UseTtf doesn't
        // silently divide by zero or assert. Match the bitmap path's
        // char-counting loop shape.
        return (Font8x8CellCount(text) * spec.ttf_px * 55U) / 100U;
    }

    // Bitmap path is exact: 8x8 ROM font scaled to integer multiple, one
    // cell per UTF-8 code point (the same walk the draw uses).
    return Font8x8CellCount(text) * spec.bitmap_scale * 8U;
}

u32 ChromeTextRoleHeight(ChromeTextRole role)
{
    const RoleSpec spec = Spec(role);
    if (UseTtf(ChromeTextWeight::Regular))
    {
        return spec.ttf_px;
    }
    return spec.bitmap_scale * 8U;
}

void ChromeTextSelfTest()
{
    using duetos::arch::SerialWrite;

    auto mark_fail = [](u32 code, const char* msg)
    {
        SerialWrite(msg);
        SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, code);
    };

    // (1) Every role's ttf_px and bitmap_scale must be non-zero, in both
    //     rows of the metrics table. A zero entry would silently collapse
    //     Measure/RoleHeight to 0 for that role, which would in turn break
    //     the monotonicity check below and confuse the chrome paint sites
    //     whose layout reads RoleHeight as a row stride.
    for (u32 i = 0; i < kRoleCount; ++i)
    {
        if (RoleTtfPx(kUiMetricsRows[0], i) == 0 || RoleTtfPx(kUiMetricsRows[1], i) == 0 || kBitmapScale[i] == 0)
        {
            mark_fail(0xC0, "[chrome-text-selftest] FAIL role-spec table has zero entry");
            return;
        }
    }

    // (2) Measure is deterministic — same call twice returns same
    //     value. Catches a future regression where Measure picks
    //     up implicit state (e.g. accidentally consulting a
    //     mutable per-call cache).
    const char* probe = "Sign in";
    const u32 m1 = ChromeTextMeasure(ChromeTextRole::Body, probe);
    const u32 m2 = ChromeTextMeasure(ChromeTextRole::Body, probe);
    if (m1 != m2)
    {
        mark_fail(0xC1, "[chrome-text-selftest] FAIL Measure not deterministic");
        return;
    }

    // (2b) A UTF-8 accented letter measures as one glyph, not as its two
    //      bytes: an o-acute is at most one and a half plain "o" wide. On
    //      the bitmap path it is one 8x8 cell; on the TTF path it is the
    //      advance of the face that draws it (a fallback font when the
    //      chrome font's glyph is composite, so not exactly the base
    //      letter's). Byte-wise walking measured it as two glyphs, about
    //      twice an "o" on either path.
    if (ChromeTextMeasure(ChromeTextRole::Body, "\xC3\xB3") * 4U > ChromeTextMeasure(ChromeTextRole::Body, "oo") * 3U)
    {
        mark_fail(0xC5, "[chrome-text-selftest] FAIL UTF-8 text measured per byte");
        return;
    }

    // (3) Measure monotone in role: Display >= Title >= Body >= Caption
    //     for the same string. Catches a future regression where the
    //     role table is reordered or sizes are flipped — the design
    //     spec depends on this ordering for chrome layout sanity
    //     (a Caption-sized run must never be wider than a Body run
    //     of the same string).
    const u32 d = ChromeTextMeasure(ChromeTextRole::Display, "X");
    const u32 t = ChromeTextMeasure(ChromeTextRole::Title, "X");
    const u32 b = ChromeTextMeasure(ChromeTextRole::Body, "X");
    const u32 c = ChromeTextMeasure(ChromeTextRole::Caption, "X");
    if (!(d >= t && t >= b && b >= c))
    {
        mark_fail(0xC2, "[chrome-text-selftest] FAIL Measure not monotone in role");
        return;
    }

    // (4) RoleHeight > 0 for every role. Independent check from
    //     (1) because RoleHeight could be made conditional on the
    //     active theme's font_kind in a future refactor.
    for (u32 i = 0; i < kRoleCount; ++i)
    {
        if (ChromeTextRoleHeight(static_cast<ChromeTextRole>(i)) == 0)
        {
            mark_fail(0xC3, "[chrome-text-selftest] FAIL RoleHeight returned 0");
            return;
        }
    }

    SerialWrite("[chrome-text-selftest] PASS\n");
    s_passed = true;
}

bool ChromeTextSelfTestPassed()
{
    return s_passed;
}

} // namespace duetos::drivers::video
