#include "apps/calculator.h"

#include "apps/settings.h"
#include "arch/x86_64/serial.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/video/app_widgets/app_button.h"
#include "drivers/video/app_widgets/app_label.h"
#include "drivers/video/app_widgets/app_palette.h"
#include "drivers/video/app_widgets/app_panel.h"
#include "drivers/video/app_widgets/widget_group.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/ttf.h"
#include "drivers/video/ttf_raster.h"
#include "i18n/live_ui_hooks.h"

namespace duetos::apps::calculator
{

namespace
{

// Logical key value of each button. Index i in this array is the key
// fed into DispatchKey when button i fires. Ordering matches the on-
// screen 4×5 grid row-major, top-to-bottom. Row 0 carries the two
// clear keys (full reset 'C' and clear-entry 'e') plus a backspace
// glyph and the decimal point; the lower four rows are the classic
// digit/operator keypad. 0x08 is ASCII Backspace (routes to
// HandleBackspace); 'e' is the Clear-Entry key (F-012); '.' is the
// decimal-point key (F-010).
constexpr char kButtonKeys[kIdCount] = {
    'C', 'e', static_cast<char>(0x08),
    '/', // row 0: Clear, CE, ⌫, ÷
    '7', '8', '9',
    '*', // row 1
    '4', '5', '6',
    '-', // row 2
    '1', '2', '3',
    '+', // row 3
    '0', '.', '=',
    'n', // row 4: 0, ., =, ±
};

// Per-button labels. The widget stores the label by pointer, so the
// strings live in .rodata and outlive every paint.
constexpr const char* kButtonLabels[kIdCount] = {
    "C", "CE", "<", "/", //
    "7", "8",  "9", "*", //
    "4", "5",  "6", "-", //
    "1", "2",  "3", "+", //
    "0", ".",  "=", "+/-",
};

// Grid layout inside the calculator window. All values are offsets
// from the window's client-area origin (cx, cy as delivered by the
// content-draw callback). The display strip takes the first ~28 px
// of vertical space; the multi-radix preview band takes the next 28
// px; the 4×5 button grid starts at kGridTopOffset and uses 68×36
// buttons separated by 4 px gaps (5 rows now — was 4×4, extended for
// the decimal-point + Clear-Entry keys).
// Display-strip geometry, all offsets from the client origin. The
// design stacks a small expression line over a large right-aligned
// readout over the radix band (README §9 "Calculator"); the grid top
// is unchanged so hit-testing and the widget self-test are untouched.
constexpr u32 kExprY = 6;
constexpr u32 kExprH = 12;
constexpr u32 kReadoutY = 22;
constexpr u32 kReadoutScale = 4; // 8x8 ROM font x4 = 32 px tabular
constexpr u32 kRadixY = 62;

constexpr u32 kGridTopOffset = 100;
constexpr u32 kGridLeftOffset = 8;
constexpr u32 kBtnW = 68;
constexpr u32 kBtnH = 36;
constexpr u32 kBtnGap = 4;
constexpr u32 kGridCols = 4;

constexpr u32 kDisplayCap = 16;

// Fixed-point scale: values are stored as integer × 10^kFracDigits.
// 6 fractional digits give us 1/4 = 0.250000, 0.1 + 0.2 = 0.300000,
// etc. with room to trim trailing zeros for display. No FPU in kernel
// context, so every "fractional" value is really a scaled i64.
constexpr u32 kFracDigits = 6;
constexpr i64 kScale = 1000000; // 10^kFracDigits

// Historical (flat-theme) colour scheme. Light-grey digit keys, orange
// operators, green equals, red clear, amber CE. The label colour rides
// on the AppButton fg field; the background overrides AppButton::bg_rgb.
// Classic / Slate10 / Amber / DuetClassic / HighContrast keep exactly
// this look — only the Aurora palettes take the muted keypad below.
struct KeyColours
{
    u32 normal;
    u32 label;
};
constexpr KeyColours kColDigit = {0x00D0D0D0, 0x00101828};
constexpr KeyColours kColOp = {0x00E08040, 0x00101828};
constexpr KeyColours kColEq = {0x0060A060, 0x00101828};
constexpr KeyColours kColClear = {0x00C04040, 0x00FFFFFF};
constexpr KeyColours kColClearEntry = {0x00B07030, 0x00FFFFFF};

constexpr KeyColours ColoursFor(char k)
{
    if ((k >= '0' && k <= '9') || k == '.')
        return kColDigit;
    if (k == 'C')
        return kColClear;
    if (k == 'e') // Clear-Entry
        return kColClearEntry;
    if (k == '=')
        return kColEq;
    return kColOp; // '+' '-' '*' '/' '±' '⌫'
}

// Aurora keypad (docs/aurora-theme/README.md §9 "Calculator"): three
// key classes instead of five hues.
//
//   function (C / CE / backspace)  — `--glass-3` wash, `--ink-3` label
//   value    (digits, . , ± , ops) — `--recess`,     `--ink` label
//   equals                         — accent-filled,  accent label
//
// The design's operator column is deliberately NOT a separate hue: it
// reads as a value key and the accent is spent solely on `=`, which is
// what stops the keypad looking like a toy.
enum class KeyClass : u8
{
    Function = 0,
    Value = 1,
    Equals = 2,
};

constexpr KeyClass ClassFor(char k)
{
    if (k == '=')
        return KeyClass::Equals;
    if (k == 'C' || k == 'e' || k == static_cast<char>(0x08))
        return KeyClass::Function;
    return KeyClass::Value;
}

struct State
{
    duetos::drivers::video::WindowHandle handle;
    // Displayed string — always NUL-terminated; length <= kDisplayCap.
    // May contain a single '.' for fractional entry (F-010).
    char display[kDisplayCap + 1];
    u32 display_len;
    // Clipped view of `display` actually handed to the on-screen label
    // so a long value never paints past the client rect (F-051). When
    // the value is too wide the most-significant end is shown with a
    // leading '<' overflow indicator.
    char display_view[kDisplayCap + 2];
    // Running evaluation state. When `has_pending` is true,
    // `accumulator` holds the LHS (fixed-point) and `pending_op` the
    // operator; the digits currently being typed will be combined with
    // these on the next operator / '='.
    i64 accumulator; // fixed-point (× kScale)
    char pending_op; // 0 when no pending op
    bool has_pending;
    bool fresh_entry; // true iff next digit starts a new number (post-op or post-=)
    bool error;       // sticky — cleared by 'C'
    // Memory register — survives 'C' (only MC clears it). Fixed-point.
    i64 memory; // fixed-point (× kScale)
    bool memory_set;
    // Expression line rendered above the readout — either the live pending
    // LHS + operator (e.g. "12 +") or the recent completed expression tape
    // line (e.g. "12 + 34 ="). Purely presentational; never an input to
    // evaluation.
    char expr[kExprTapeCap];
    char tape_expr[kExprTapeCap];
    bool has_tape;
};

constinit State g_state = {
    duetos::drivers::video::kWindowInvalid, {}, 0, {}, 0, 0, false, true, false, 0, false, {}, {}, false};

// Copy a literal NUL-terminated string into the display.
void SetDisplayLiteral(const char* s)
{
    u32 n = 0;
    while (n < kDisplayCap && s[n] != '\0')
    {
        g_state.display[n] = s[n];
        ++n;
    }
    g_state.display[n] = '\0';
    g_state.display_len = n;
}

void TripErr()
{
    g_state.error = true;
    SetDisplayLiteral("ERR");
}

// Format a fixed-point value (× kScale) into `out`. Prints the integer
// part, a '.', and the fractional digits with trailing zeros trimmed
// (0.25 not 0.250000; 5 not 5.000000). Returns the written length, or
// 0 (leaving `out` untouched) when the value needs more than `cap`
// characters.
u32 FormatFixed(i64 v, char* out, u32 cap)
{
    const bool neg = v < 0;
    // Magnitude as u64: negating INT64_MIN as i64 is undefined.
    const u64 abs_v = neg ? ~static_cast<u64>(v) + 1 : static_cast<u64>(v);
    const u64 int_part = abs_v / static_cast<u64>(kScale);
    u64 frac_part = abs_v % static_cast<u64>(kScale);

    // Integer-part digits (reversed).
    char itmp[24];
    u32 in = 0;
    if (int_part == 0)
    {
        itmp[in++] = '0';
    }
    else
    {
        u64 t = int_part;
        while (t > 0 && in < sizeof(itmp))
        {
            itmp[in++] = static_cast<char>('0' + (t % 10));
            t /= 10;
        }
    }

    // Fractional digits, fixed kFracDigits wide (leading zeros kept),
    // then trailing zeros trimmed.
    char ftmp[kFracDigits + 1];
    for (i32 i = static_cast<i32>(kFracDigits) - 1; i >= 0; --i)
    {
        ftmp[i] = static_cast<char>('0' + (frac_part % 10));
        frac_part /= 10;
    }
    u32 fn = kFracDigits;
    while (fn > 0 && ftmp[fn - 1] == '0')
        --fn;

    // Assemble: ['-'] int '.' frac
    const u32 total = (neg ? 1u : 0u) + in + (fn > 0 ? 1u + fn : 0u);
    if (total > cap)
        return 0;
    u32 o = 0;
    if (neg)
        out[o++] = '-';
    for (u32 i = 0; i < in; ++i)
        out[o++] = itmp[in - 1 - i];
    if (fn > 0)
    {
        out[o++] = '.';
        for (u32 i = 0; i < fn; ++i)
            out[o++] = ftmp[i];
    }
    out[o] = '\0';
    return o;
}

// Format a fixed-point value into the display. Trips ERR when it
// doesn't fit (mirrors the legacy overflow path).
void SetDisplayFixed(i64 v)
{
    // FormatFixed writes at least one character for every value it can
    // represent, so a 0 return is unambiguously "doesn't fit".
    const u32 n = FormatFixed(v, g_state.display, kDisplayCap);
    if (n == 0)
    {
        TripErr();
        return;
    }
    g_state.display_len = n;
}

// Parse the current display string as a fixed-point value (× kScale).
// Handles an optional sign, an integer part, and an optional '.' plus
// up to kFracDigits fractional digits (extra fractional digits are
// truncated). A blank display reads as zero. Sets `*overflow` if the
// integer magnitude overflows the scaled i64.
i64 ReadDisplayAsFixed(bool* overflow)
{
    if (overflow != nullptr)
        *overflow = false;
    if (g_state.display_len == 0)
        return 0;
    bool neg = false;
    u32 i = 0;
    if (g_state.display[0] == '-')
    {
        neg = true;
        i = 1;
    }
    i64 int_part = 0;
    for (; i < g_state.display_len; ++i)
    {
        const char c = g_state.display[i];
        if (c == '.')
        {
            ++i;
            break;
        }
        if (c < '0' || c > '9')
            return 0; // defensive
        if (__builtin_mul_overflow(int_part, static_cast<i64>(10), &int_part) ||
            __builtin_add_overflow(int_part, static_cast<i64>(c - '0'), &int_part))
        {
            if (overflow != nullptr)
                *overflow = true;
            return 0;
        }
    }
    // Scale the integer part up by kScale, guarding overflow.
    i64 scaled = 0;
    if (__builtin_mul_overflow(int_part, kScale, &scaled))
    {
        if (overflow != nullptr)
            *overflow = true;
        return 0;
    }
    // Fractional digits (up to kFracDigits; extras truncated).
    i64 place = kScale / 10;
    for (; i < g_state.display_len && place > 0; ++i)
    {
        const char c = g_state.display[i];
        if (c < '0' || c > '9')
            break;
        // Guard the fractional accumulation: for a near-ceiling integer
        // part (e.g. `9223372036854.8`) `int_part * kScale` fits but the
        // first fractional digit can still push past i64 max. An
        // unchecked `+=` would be signed-overflow UB — trip ERR instead.
        i64 term = 0;
        if (__builtin_mul_overflow(static_cast<i64>(c - '0'), place, &term) ||
            __builtin_add_overflow(scaled, term, &scaled))
        {
            if (overflow != nullptr)
                *overflow = true;
            return 0;
        }
        place /= 10;
    }
    return neg ? -scaled : scaled;
}

// Integer (truncated) read of the display — used by bitwise / shift /
// factorial ops that are only meaningful on whole numbers, and by the
// multi-radix preview band. Truncates toward zero. An entry the calculator
// cannot hold reads as 0 and sets `*overflow`: a caller that shows or computes
// with the value must pass it.
i64 ReadDisplayAsI64(bool* overflow = nullptr)
{
    bool ovf = false;
    const i64 f = ReadDisplayAsFixed(&ovf);
    if (overflow != nullptr)
        *overflow = ovf;
    if (ovf)
        return 0;
    return f / kScale;
}

// trunc(a * b / d) with the full 128-bit product, so that only a result which
// does not fit i64 fails; the value in between may be far larger. d must not be
// 0. Built from 32-bit halves and a shift-subtract divide: the kernel does not
// link the 128-bit divide of compiler-rt.
bool MulDivTrunc(i64 a, i64 b, i64 d, i64* out)
{
    // Magnitudes as u64: negating INT64_MIN as i64 is undefined.
    const u64 ua = (a < 0) ? 0 - static_cast<u64>(a) : static_cast<u64>(a);
    const u64 ub = (b < 0) ? 0 - static_cast<u64>(b) : static_cast<u64>(b);
    const u64 ud = (d < 0) ? 0 - static_cast<u64>(d) : static_cast<u64>(d);
    const bool neg = ((a < 0) != (b < 0)) != (d < 0);

    const u64 p0 = (ua & 0xFFFFFFFFu) * (ub & 0xFFFFFFFFu);
    const u64 p1 = (ua & 0xFFFFFFFFu) * (ub >> 32);
    const u64 p2 = (ua >> 32) * (ub & 0xFFFFFFFFu);
    const u64 mid = (p0 >> 32) + (p1 & 0xFFFFFFFFu) + (p2 & 0xFFFFFFFFu);
    const u64 lo = (mid << 32) | (p0 & 0xFFFFFFFFu);
    u64 rem = (ua >> 32) * (ub >> 32) + (p1 >> 32) + (p2 >> 32) + (mid >> 32); // high half
    if (rem >= ud)
        return false; // the quotient alone needs more than 64 bits
    u64 q = 0;
    for (i32 bit = 63; bit >= 0; --bit)
    {
        const bool carry = (rem >> 63) != 0;
        rem = (rem << 1) | ((lo >> bit) & 1u);
        q <<= 1;
        if (carry || rem >= ud)
        {
            rem -= ud;
            q |= 1u;
        }
    }
    const u64 limit = (static_cast<u64>(1) << 63) - (neg ? 0u : 1u);
    if (q > limit)
        return false;
    *out = static_cast<i64>(neg ? 0 - q : q);
    return true;
}

// Multiply two fixed-point values: (a x b) / kScale.
bool FixedMul(i64 a, i64 b, i64* out)
{
    return MulDivTrunc(a, b, kScale, out);
}

// Divide two fixed-point values: (a x kScale) / b. Caller guarantees b != 0.
bool FixedDiv(i64 a, i64 b, i64* out)
{
    return MulDivTrunc(a, kScale, b, out);
}

// Commit a pending operation against the given fixed-point RHS, store
// the result in `accumulator`, and write it to the display.
void ApplyPending(i64 rhs)
{
    if (!g_state.has_pending)
    {
        g_state.accumulator = rhs;
        SetDisplayFixed(g_state.accumulator);
        return;
    }
    const i64 lhs = g_state.accumulator;
    i64 result = 0;
    bool ovf = false;
    switch (g_state.pending_op)
    {
    case '+':
        ovf = __builtin_add_overflow(lhs, rhs, &result);
        break;
    case '-':
        ovf = __builtin_sub_overflow(lhs, rhs, &result);
        break;
    case '*':
        ovf = !FixedMul(lhs, rhs, &result);
        break;
    case '/':
        if (rhs == 0)
        {
            TripErr();
            g_state.accumulator = 0;
            g_state.has_pending = false;
            g_state.pending_op = 0;
            g_state.fresh_entry = true;
            return;
        }
        ovf = !FixedDiv(lhs, rhs, &result);
        break;
    // Bitwise / shift ops are integer-only — operate on the truncated
    // integer parts and re-scale the integer result back to fixed-point.
    // The re-scale is checked: an integer result past the fixed-point
    // range (about 9.2e12) trips ERR instead of overflowing i64.
    case '&':
        ovf = __builtin_mul_overflow((lhs / kScale) & (rhs / kScale), kScale, &result);
        break;
    case '|':
        ovf = __builtin_mul_overflow((lhs / kScale) | (rhs / kScale), kScale, &result);
        break;
    case '^':
        ovf = __builtin_mul_overflow((lhs / kScale) ^ (rhs / kScale), kScale, &result);
        break;
    case '<': // shift left (unsigned shift to avoid sign-bit UB)
    {
        const i64 li = lhs / kScale;
        const i64 ri = rhs / kScale;
        if (ri < 0 || li == 0)
        {
            result = 0;
        }
        else if (ri >= 64)
        {
            ovf = true; // every bit of a non-zero value is shifted out
        }
        else
        {
            // Lossless iff shifting back recovers the operand (no value
            // or sign bit fell off the top), then the checked re-scale.
            const i64 shifted = static_cast<i64>(static_cast<u64>(li) << ri);
            ovf = ((shifted >> ri) != li) || __builtin_mul_overflow(shifted, kScale, &result);
        }
        break;
    }
    case '>': // shift right (arithmetic — keeps sign bit)
    {
        const i64 li = lhs / kScale;
        const i64 ri = rhs / kScale;
        if (ri < 0 || ri >= 64)
            result = (li < 0) ? -kScale : 0;
        else
            result = (li >> ri) * kScale;
        break;
    }
    default:
        result = rhs;
        break;
    }
    if (ovf)
    {
        TripErr();
        g_state.accumulator = 0;
        g_state.has_pending = false;
        g_state.pending_op = 0;
        g_state.fresh_entry = true;
        return;
    }
    g_state.accumulator = result;
    g_state.has_pending = false;
    g_state.pending_op = 0;
    SetDisplayFixed(result);
}

void HandleDigit(char d)
{
    if (g_state.error)
        return;
    if (g_state.fresh_entry)
    {
        g_state.display_len = 0;
        g_state.display[0] = '\0';
        g_state.fresh_entry = false;
        if (!g_state.has_pending)
        {
            g_state.has_tape = false;
            g_state.tape_expr[0] = '\0';
        }
    }
    if (g_state.display_len >= kDisplayCap)
        return; // silently ignore over-long entry
    // Cap fractional digits typed at kFracDigits so the scale never
    // silently drops the user's input.
    bool seen_dot = false;
    u32 frac_count = 0;
    for (u32 i = 0; i < g_state.display_len; ++i)
    {
        if (g_state.display[i] == '.')
            seen_dot = true;
        else if (seen_dot)
            ++frac_count;
    }
    if (seen_dot && frac_count >= kFracDigits)
        return;
    g_state.display[g_state.display_len++] = d;
    g_state.display[g_state.display_len] = '\0';
}

// Decimal-point entry (F-010). Inserts a '.' to begin a fractional
// part. A second '.' in the same operand is ignored. On a fresh entry
// the display becomes "0." so the user sees a leading zero.
void HandleDot()
{
    if (g_state.error)
        return;
    if (g_state.fresh_entry)
    {
        g_state.display_len = 0;
        g_state.display[0] = '\0';
        g_state.fresh_entry = false;
        if (!g_state.has_pending)
        {
            g_state.has_tape = false;
            g_state.tape_expr[0] = '\0';
        }
    }
    for (u32 i = 0; i < g_state.display_len; ++i)
    {
        if (g_state.display[i] == '.')
            return; // already fractional
    }
    if (g_state.display_len == 0)
    {
        if (g_state.display_len + 1 >= kDisplayCap)
            return;
        g_state.display[g_state.display_len++] = '0';
    }
    if (g_state.display_len >= kDisplayCap)
        return;
    g_state.display[g_state.display_len++] = '.';
    g_state.display[g_state.display_len] = '\0';
}

void HandleOp(char op)
{
    if (g_state.error)
        return;
    bool ovf = false;
    const i64 rhs = ReadDisplayAsFixed(&ovf);
    if (ovf)
    {
        TripErr();
        return;
    }
    ApplyPending(rhs);
    if (g_state.error)
        return; // ApplyPending may have clamped on divide-by-zero / overflow
    g_state.pending_op = op;
    g_state.has_pending = true;
    g_state.fresh_entry = true;
    g_state.has_tape = false;
    g_state.tape_expr[0] = '\0';
}

void HandleEquals()
{
    if (g_state.error)
        return;
    bool ovf = false;
    const i64 rhs = ReadDisplayAsFixed(&ovf);
    if (ovf)
    {
        TripErr();
        return;
    }
    char lhs_buf[kDisplayCap + 2]{};
    char rhs_buf[kDisplayCap + 2]{};
    const bool had_pending = g_state.has_pending;
    const char op = g_state.pending_op;
    if (had_pending)
    {
        if (FormatFixed(g_state.accumulator, lhs_buf, kDisplayCap + 1U) == 0U)
            lhs_buf[0] = '\0';
        if (FormatFixed(rhs, rhs_buf, kDisplayCap + 1U) == 0U)
            rhs_buf[0] = '\0';
    }
    else
    {
        if (FormatFixed(rhs, rhs_buf, kDisplayCap + 1U) == 0U)
            rhs_buf[0] = '\0';
    }
    ApplyPending(rhs);
    g_state.has_pending = false;
    g_state.pending_op = 0;
    g_state.fresh_entry = true;
    if (!g_state.error && had_pending && lhs_buf[0] != '\0' && rhs_buf[0] != '\0')
    {
        FormatCompletedBinaryExpr(lhs_buf, op, rhs_buf, g_state.tape_expr, kExprTapeCap);
        g_state.has_tape = true;
    }
}

void HandleClear()
{
    g_state.accumulator = 0;
    g_state.pending_op = 0;
    g_state.has_pending = false;
    g_state.fresh_entry = true;
    g_state.error = false;
    g_state.has_tape = false;
    g_state.tape_expr[0] = '\0';
    SetDisplayLiteral("0");
}

// Clear Entry (F-012) — clears only the current operand / display,
// leaving the accumulator + pending operator intact. So
// "5 + 3 CE 4 =" yields 9. Also clears a sticky error without
// discarding the running expression's accumulator.
void HandleClearEntry()
{
    g_state.error = false;
    SetDisplayLiteral("0");
    // Next digit / dot should replace the lone "0", so treat the entry
    // as fresh. The accumulator + pending_op are deliberately left
    // untouched so "5 + 3 CE 4 =" yields 9.
    g_state.fresh_entry = true;
}

void HandleSignToggle()
{
    if (g_state.error)
        return;
    bool ovf = false;
    const i64 cur = ReadDisplayAsFixed(&ovf);
    if (ovf)
    {
        TripErr();
        return;
    }
    if (cur == 0)
        return;
    SetDisplayFixed(-cur);
}

void HandleBackspace()
{
    if (g_state.error)
        return;
    if (g_state.fresh_entry)
    {
        g_state.display_len = 0;
        g_state.display[0] = '\0';
        return;
    }
    if (g_state.display_len == 0)
        return;
    --g_state.display_len;
    g_state.display[g_state.display_len] = '\0';
    if (g_state.display_len == 0 || (g_state.display_len == 1 && g_state.display[0] == '-'))
    {
        g_state.display[0] = '\0';
        g_state.display_len = 0;
    }
}

// Percent: with a pending op, treat display as a percentage OF the
// accumulator and combine via the pending op (Win10-calc convention).
// Without a pending op, divide display by 100. Fixed-point throughout.
void HandlePercent()
{
    if (g_state.error)
        return;
    bool ovf = false;
    const i64 cur = ReadDisplayAsFixed(&ovf);
    if (ovf)
    {
        TripErr();
        return;
    }
    if (g_state.has_pending)
    {
        const i64 lhs = g_state.accumulator;
        // pct = lhs * cur / 100 (fixed-point), in one step: lhs * cur may
        // not fit although a hundredth of it does.
        i64 pct = 0;
        if (!MulDivTrunc(lhs, cur, 100 * kScale, &pct))
        {
            TripErr();
            return;
        }
        SetDisplayFixed(pct);
    }
    else
    {
        SetDisplayFixed(cur / 100);
    }
    g_state.fresh_entry = false;
}

void HandleMemRecall()
{
    if (g_state.error)
        return;
    if (!g_state.memory_set)
        return;
    SetDisplayFixed(g_state.memory);
    g_state.fresh_entry = true;
}

void HandleMemStore()
{
    if (g_state.error)
        return;
    bool ovf = false;
    const i64 v = ReadDisplayAsFixed(&ovf);
    if (ovf)
    {
        TripErr(); // memory keeps its value
        return;
    }
    g_state.memory = v;
    g_state.memory_set = true;
}

void HandleMemClear()
{
    g_state.memory = 0;
    g_state.memory_set = false;
}

void HandleMemAdd()
{
    if (g_state.error)
        return;
    bool ovf = false;
    const i64 v = ReadDisplayAsFixed(&ovf);
    if (ovf)
    {
        TripErr(); // memory keeps its value
        return;
    }
    i64 sum = 0;
    if (__builtin_add_overflow(g_state.memory, v, &sum))
    {
        TripErr(); // memory keeps its value
        return;
    }
    g_state.memory = sum;
    g_state.memory_set = true;
}

void HandleMemSub()
{
    if (g_state.error)
        return;
    bool ovf = false;
    const i64 v = ReadDisplayAsFixed(&ovf);
    if (ovf)
    {
        TripErr(); // memory keeps its value
        return;
    }
    i64 diff = 0;
    if (__builtin_sub_overflow(g_state.memory, v, &diff))
    {
        TripErr(); // memory keeps its value
        return;
    }
    g_state.memory = diff;
    g_state.memory_set = true;
}

// Integer square root via Newton's method. Returns floor(sqrt(v)) for
// non-negative input; returns -1 for negative input.
i64 IntSqrt(i64 v)
{
    if (v < 0)
        return -1;
    if (v < 2)
        return v;
    // Start at a power of two above the root. floor(sqrt(2^63 - 1)) is
    // below 2^32, so 2^32 is always a valid start; the compares divide
    // instead of squaring so no step can overflow i64.
    i64 x = 1;
    while (x < (1ll << 32) && x <= v / x)
        x <<= 1;
    for (u32 i = 0; i < 64; ++i)
    {
        const i64 nx = (x + v / x) / 2;
        if (nx >= x)
            break;
        x = nx;
    }
    while (x > v / x)
        --x;
    return x;
}

// floor(sqrt(v * kScale)) for v >= 0: the square root of a fixed-point value.
// The product may exceed i64 (any v above 9223372.036854); the root never does.
i64 FixedSqrt(i64 v)
{
    i64 radicand = 0;
    if (!__builtin_mul_overflow(v, kScale, &radicand))
        return IntSqrt(radicand);
    // Newton from above: the root is below 2^42 (v < 2^63, kScale < 2^20), so
    // every quotient is at most the root and fits.
    i64 x = 1ll << 42;
    for (;;)
    {
        i64 quotient = 0;
        (void)MulDivTrunc(v, kScale, x, &quotient);
        const i64 next = (x + quotient) / 2;
        if (next >= x)
            return x;
        x = next;
    }
}

void RecordUnaryTape(const char* tag, i64 arg_fixed)
{
    char arg_buf[kDisplayCap + 2]{};
    if (FormatFixed(arg_fixed, arg_buf, kDisplayCap + 1U) == 0U)
        return;
    FormatCompletedUnaryExpr(tag, arg_buf, g_state.tape_expr, kExprTapeCap);
    g_state.has_tape = true;
}

void HandleSqrt()
{
    if (g_state.error)
        return;
    bool ovf = false;
    const i64 cur = ReadDisplayAsFixed(&ovf);
    if (ovf || cur < 0)
    {
        TripErr();
        return;
    }
    SetDisplayFixed(FixedSqrt(cur));
    g_state.fresh_entry = true;
    if (!g_state.error)
        RecordUnaryTape("sqrt", cur);
}

void HandleSquare()
{
    if (g_state.error)
        return;
    bool ovf = false;
    const i64 cur = ReadDisplayAsFixed(&ovf);
    if (ovf)
    {
        TripErr();
        return;
    }
    i64 result = 0;
    if (!FixedMul(cur, cur, &result))
    {
        TripErr();
        return;
    }
    SetDisplayFixed(result);
    g_state.fresh_entry = true;
    if (!g_state.error)
        RecordUnaryTape("sqr", cur);
}

void HandleAbs()
{
    if (g_state.error)
        return;
    bool ovf = false;
    i64 cur = ReadDisplayAsFixed(&ovf);
    if (ovf)
    {
        TripErr();
        return;
    }
    const i64 orig = cur;
    if (cur < 0)
        cur = -cur;
    SetDisplayFixed(cur);
    g_state.fresh_entry = true;
    if (!g_state.error)
        RecordUnaryTape("abs", orig);
}

void HandleFactorial()
{
    if (g_state.error)
        return;
    bool ovf = false;
    const i64 cur = ReadDisplayAsI64(&ovf); // integer-only operation
    if (ovf || cur < 0 || cur > 20)
    {
        TripErr();
        return;
    }
    i64 r = 1;
    for (i64 i = 2; i <= cur; ++i)
        r *= i;
    i64 scaled = 0;
    if (__builtin_mul_overflow(r, kScale, &scaled))
    {
        TripErr();
        return;
    }
    SetDisplayFixed(scaled);
    g_state.fresh_entry = true;
    if (!g_state.error)
        RecordUnaryTape("fact", cur * kScale);
}

void HandleBitwiseNot()
{
    if (g_state.error)
        return;
    bool ovf = false;
    const i64 cur = ReadDisplayAsI64(&ovf); // integer-only operation
    if (ovf)
    {
        TripErr();
        return;
    }
    i64 scaled = 0;
    if (__builtin_mul_overflow(~cur, kScale, &scaled))
    {
        TripErr();
        return;
    }
    SetDisplayFixed(scaled);
    g_state.fresh_entry = true;
    if (!g_state.error)
        RecordUnaryTape("not", cur * kScale);
}

void HandleReciprocal()
{
    if (g_state.error)
        return;
    bool ovf = false;
    const i64 cur = ReadDisplayAsFixed(&ovf);
    if (ovf || cur == 0)
    {
        TripErr();
        return;
    }
    // 1/x in fixed-point: (1×kScale × kScale) / cur = kScale² / cur.
    i64 num = 0;
    if (__builtin_mul_overflow(kScale, kScale, &num))
    {
        TripErr();
        return;
    }
    SetDisplayFixed(num / cur);
    g_state.fresh_entry = true;
    if (!g_state.error)
        RecordUnaryTape("1/", cur);
}

// Accessible id of the display line inside the calculator window.
constexpr u32 kCalcA11yWidgetDisplay = 1u;

// Tell the screen reader what the display now shows. A no-op while
// narrator output is off or before the window exists. Runs on the caller's
// thread (the key loop or the mouse loop, both under CompositorLock); the
// hook only takes leaf spinlocks and drains without blocking.
void ReportDisplayToNarrator()
{
    if (g_state.handle == duetos::drivers::video::kWindowInvalid)
        return;
    (void)duetos::i18n::UiNotifyWidgetValueChanged(duetos::drivers::video::WindowPublicHandle(g_state.handle),
                                                   kCalcA11yWidgetDisplay, duetos::accessibility::A11yRole::Label,
                                                   "Display", g_state.display);
}

void DispatchKeyCore(char k)
{
    if (k >= '0' && k <= '9')
        HandleDigit(k);
    else if (k == '.')
        HandleDot();
    else if (k == '+' || k == '-' || k == '*' || k == '/' || k == '&' || k == '|' || k == '^' || k == '<' || k == '>')
        HandleOp(k);
    else if (k == '~')
        HandleBitwiseNot();
    else if (k == '=')
        HandleEquals();
    else if (k == 'C') // capital C = full reset (button + 'C' keyboard)
        HandleClear();
    else if (k == 'e' || k == 'E') // Clear Entry (F-012)
        HandleClearEntry();
    else if (k == 'c') // lowercase c also full reset (Esc routes here)
        HandleClear();
    else if (k == '%')
        HandlePercent();
    else if (k == 'n' || k == 'N' || k == '_')
        HandleSignToggle();
    else if (static_cast<u8>(k) == 0x08) // ASCII Backspace
        HandleBackspace();
    else if (k == 'm' || k == 'M')
        HandleMemRecall();
    else if (k == 's' || k == 'S')
        HandleMemStore();
    else if (k == 'l' || k == 'L')
        HandleMemClear();
    else if (k == 'a' || k == 'A')
        HandleMemAdd();
    else if (k == 'b' || k == 'B')
        HandleMemSub();
    else if (k == 'q' || k == 'Q')
        HandleSqrt();
    else if (k == 'x' || k == 'X')
        HandleSquare();
    else if (k == 'y' || k == 'Y')
        HandleAbs();
    else if (k == '!')
        HandleFactorial();
    else if (k == 'r' || k == 'R')
        HandleReciprocal();
}

// Every key, typed or clicked, comes through here.
void DispatchKey(char k)
{
    DispatchKeyCore(k);
    ReportDisplayToNarrator();
}

// One free-function per on-screen button. AppButton::on_click is a
// plain `void (*)()`, so we can't pack the key value into the
// callback — each button needs its own trampoline.
void Click0()
{
    DispatchKey('0');
}
void Click1()
{
    DispatchKey('1');
}
void Click2()
{
    DispatchKey('2');
}
void Click3()
{
    DispatchKey('3');
}
void Click4()
{
    DispatchKey('4');
}
void Click5()
{
    DispatchKey('5');
}
void Click6()
{
    DispatchKey('6');
}
void Click7()
{
    DispatchKey('7');
}
void Click8()
{
    DispatchKey('8');
}
void Click9()
{
    DispatchKey('9');
}
void ClickDot()
{
    DispatchKey('.');
}
void ClickPlus()
{
    DispatchKey('+');
}
void ClickMinus()
{
    DispatchKey('-');
}
void ClickMul()
{
    DispatchKey('*');
}
void ClickDiv()
{
    DispatchKey('/');
}
void ClickEq()
{
    DispatchKey('=');
}
void ClickClear()
{
    DispatchKey('C');
}
void ClickClearEntry()
{
    DispatchKey('e');
}
void ClickBackspace()
{
    DispatchKey(static_cast<char>(0x08));
}
void ClickSign()
{
    DispatchKey('n');
}

using ClickFn = void (*)();
constexpr ClickFn kClickFns[kIdCount] = {
    ClickClear, ClickClearEntry, ClickBackspace, ClickDiv,   // row 0
    Click7,     Click8,          Click9,         ClickMul,   // row 1
    Click4,     Click5,          Click6,         ClickMinus, // row 2
    Click1,     Click2,          Click3,         ClickPlus,  // row 3
    Click0,     ClickDot,        ClickEq,        ClickSign,  // row 4
};

// ----- App-widget composition --------------------------------------
//
// The calculator is a panel + a label (display readout) + 20 buttons,
// laid out in declaration order back-to-front so the panel paints
// first and the buttons land on top.

using duetos::drivers::video::ChromeTextRole;
using duetos::drivers::video::ChromeTextWeight;
using duetos::drivers::video::app_widgets::AppButton;
using duetos::drivers::video::app_widgets::AppLabel;
using duetos::drivers::video::app_widgets::AppPanel;
using duetos::drivers::video::app_widgets::Compose;
using duetos::drivers::video::app_widgets::Event;
using duetos::drivers::video::app_widgets::EventKind;
using duetos::drivers::video::app_widgets::MakeWidgetGroup;
using duetos::drivers::video::app_widgets::Rect;

constinit auto g_calc =
    MakeWidgetGroup(AppPanel{}, AppLabel{},
                    // 4×5 button grid, row-major top-to-bottom — order matches
                    // kButtonKeys / kClickFns / kButtonLabels so RebindBounds and
                    // self-test stay table-driven.
                    AppButton{}, AppButton{}, AppButton{}, AppButton{}, AppButton{}, AppButton{}, AppButton{},
                    AppButton{}, AppButton{}, AppButton{}, AppButton{}, AppButton{}, AppButton{}, AppButton{},
                    AppButton{}, AppButton{}, AppButton{}, AppButton{}, AppButton{}, AppButton{});

// Advance `Depth` tails into a heterogeneously-typed WidgetChain and
// return the head at that depth. The chain node type changes at every
// tail step (recursive inheritance), so this MUST be compile-time
// recursion — a runtime pointer walk can't be typed. Used to collect
// the AppButton nodes without hand-spelling a tail.tail.…head chain
// per button (which drifted out of sync when the grid grew).
template <u32 Depth, typename Node> auto& ChainHeadAt(Node& node)
{
    if constexpr (Depth == 0)
        return node.head;
    else
        return ChainHeadAt<Depth - 1>(node.tail);
}

// Fill `buttons` with the kIdCount AppButton pointers in declaration
// order. Chain layout: head = AppPanel, tail.head = AppLabel, then the
// kIdCount AppButton nodes start at tail.tail. Button i is therefore
// the head at chain depth (i + 2). Compile-time recursion over the
// fixed-count grid — no index_sequence helper exists in the kernel.
template <u32 I> void CollectButtonsFrom(AppButton* (&buttons)[kIdCount])
{
    if constexpr (I < kIdCount)
    {
        buttons[I] = &ChainHeadAt<I + 2>(g_calc.chain);
        CollectButtonsFrom<I + 1>(buttons);
    }
}

void CollectButtons(AppButton* (&buttons)[kIdCount])
{
    CollectButtonsFrom<0>(buttons);
}

// Historical panel / display fills, kept for the flat palettes.
constexpr u32 kFlatPanelBg = 0x00101828U;
constexpr u32 kFlatDisplayBg = 0x00202830U;
constexpr u32 kFlatDisplayFg = 0x0080F088U;
constexpr u32 kFlatAuxFg = 0x0060B0E0U;
constexpr u32 kFlatMemFg = 0x00FFC848U;

// Live palette for the calculator's client area. Sampled per paint, not
// cached: Ctrl+Alt+Y switches themes at runtime and a keypad that kept
// the boot theme's colours would be the loudest possible stale-state
// bug.
duetos::drivers::video::app_widgets::AppPalette Palette()
{
    using duetos::drivers::video::ThemeCurrent;
    using duetos::drivers::video::ThemeRole;
    const u32 body = ThemeCurrent().role_client[static_cast<u32>(ThemeRole::Calculator)];
    return duetos::drivers::video::app_widgets::AppPaletteFor(body);
}

duetos::apps::settings::AppThemeSurface CalcSurface()
{
    using duetos::drivers::video::ThemeCurrent;
    using duetos::drivers::video::ThemeRole;
    const auto& th = ThemeCurrent();
    const u32 body = th.role_client[static_cast<u32>(ThemeRole::Calculator)];
    return duetos::apps::settings::ResolveAppThemeSurface(body, th.desktop_bg, th.console_fg, th.taskbar_accent,
                                                          th.accent_peer, th.taskbar_bg, th.glass_alpha,
                                                          th.aurora_wallpaper);
}

// Resolve every widget colour against the active theme. Split out of
// BindButtonsOnce (which only binds the immutable label / callback
// wiring) so a runtime theme switch recolours the keypad.
void ApplyPalette()
{
    using duetos::drivers::video::BlendOver;
    using duetos::drivers::video::app_widgets::HasFlag;
    using duetos::drivers::video::app_widgets::WidgetStateFlags;

    const auto p = Palette();
    const auto surf = CalcSurface();

    auto& panel = g_calc.chain.head;
    panel.bg_rgb = p.aurora ? p.body : kFlatPanelBg;
    panel.border_rgb = p.aurora ? p.body : 0x00081018U;

    auto& label = g_calc.chain.tail.head;
    label.fg_rgb = p.aurora ? surf.fg_muted : kFlatDisplayFg;
    label.bg_rgb = p.aurora ? p.body : kFlatDisplayBg;

    // `=` is the one accent-filled key: stronger wash on light themes so
    // it stands out clearly against recessed value keys.
    const u32 equals_fill = BlendOver(p.body, p.accent, p.aurora ? (surf.is_light ? 120U : 92U) : 92U);

    AppButton* buttons[kIdCount];
    CollectButtons(buttons);
    for (u32 i = 0; i < kIdCount; ++i)
    {
        const char k = kButtonKeys[i];
        const bool hovered = HasFlag(buttons[i]->state.flags, WidgetStateFlags::Hover);
        if (!p.aurora)
        {
            const KeyColours c = ColoursFor(k);
            buttons[i]->bg_rgb = c.normal;
            buttons[i]->fg_rgb = c.label;
            buttons[i]->weight =
                (k == '=' || k == 'C' || k == 'e') ? ChromeTextWeight::Bold : ChromeTextWeight::Regular;
            continue;
        }
        u32 btn_bg = p.recess;
        u32 btn_fg = p.ink;
        switch (ClassFor(k))
        {
        case KeyClass::Function:
            btn_bg = p.wash;
            btn_fg = surf.fg_muted;
            break;
        case KeyClass::Equals:
            btn_bg = equals_fill;
            btn_fg = duetos::apps::settings::PickContrastingInk(equals_fill, p.accent);
            break;
        case KeyClass::Value:
        default:
            btn_bg = p.recess;
            btn_fg = p.ink;
            break;
        }
        if (hovered)
            btn_bg = BlendOver(btn_bg, surf.header_fg, 32U);
        buttons[i]->bg_rgb = btn_bg;
        buttons[i]->fg_rgb = btn_fg;
        buttons[i]->weight = ChromeTextWeight::Regular;
    }
}

// Walk the widget chain to set the per-button label / callback wiring
// once at init, then resolve colours for the boot theme.
void BindButtonsOnce()
{
    auto& panel = g_calc.chain.head;
    panel.shadow_radius = 0; // panel is INSIDE the window, no own shadow

    // The expression line is the design's small muted line above the
    // readout. The hero value is NOT a chrome-text role: at 72 px the
    // Display role overflowed a 300-px window by a factor of two, so
    // the readout paints as scaled tabular mono in DrawFn instead.
    auto& label = g_calc.chain.tail.head;
    label.text = g_state.expr;
    label.role = ChromeTextRole::Caption;
    label.weight = ChromeTextWeight::Regular;
    label.align_left = false;

    AppButton* buttons[kIdCount];
    CollectButtons(buttons);
    for (u32 i = 0; i < kIdCount; ++i)
    {
        buttons[i]->label = kButtonLabels[i];
        buttons[i]->on_click = kClickFns[i];
    }
    ApplyPalette();
}

// Re-anchor widget bounds to the live client rect. Called from
// DrawFn before PaintAll and from CalculatorMouseInput before
// DispatchEvent so hit-tests + visuals stay consistent across
// window moves / resizes.
constexpr u32 kGridTotalW = kGridCols * kBtnW + (kGridCols - 1U) * kBtnGap;

u32 ContentOriginX(u32 cx, u32 cw)
{
    const u32 content_w = kGridTotalW + 2U * kGridLeftOffset;
    return (cw > content_w) ? (cx + (cw - content_w) / 2U) : cx;
}

u32 ContentWidth(u32 cw)
{
    const u32 content_w = kGridTotalW + 2U * kGridLeftOffset;
    return (cw > content_w) ? content_w : cw;
}

void RebindBoundsToClient(u32 cx, u32 cy, u32 cw, u32 ch)
{
    auto& panel = g_calc.chain.head;
    panel.bounds = Rect{cx, cy, cw, (ch > 0u) ? ch : 300u};

    const u32 ox = ContentOriginX(cx, cw);
    const u32 ow = ContentWidth(cw);

    // Expression line sits above the hero readout, right-aligned in the
    // same 8-px gutter the radix band uses.
    auto& label = g_calc.chain.tail.head;
    label.bounds = Rect{ox + 8u, cy + kExprY, (ow >= 16u) ? ow - 16u : ow, kExprH};

    AppButton* buttons[kIdCount];
    CollectButtons(buttons);
    for (u32 i = 0; i < kIdCount; ++i)
    {
        const u32 row = i / kGridCols;
        const u32 col = i % kGridCols;
        buttons[i]->bounds = Rect{ox + kGridLeftOffset + col * (kBtnW + kBtnGap),
                                  cy + kGridTopOffset + row * (kBtnH + kBtnGap), kBtnW, kBtnH};
    }
}

// Build the clipped readout view (F-051). A long value would paint
// past the client rect onto the wallpaper. Cap the rendered string to
// the chars that fit in `strip_w`; when clipped, show the most-
// significant end with a trailing '>' overflow marker.
void BuildDisplayView(u32 strip_w)
{
    const char* src = (g_state.display_len == 0) ? "0" : g_state.display;
    u32 src_len = 0;
    while (src[src_len] != '\0')
        ++src_len;

    // The readout is the 8x8 ROM font at kReadoutScale — tabular by
    // construction, which is what the design's mono result line wants.
    const u32 per_char = 8u * kReadoutScale;
    u32 max_chars = (strip_w > 0) ? strip_w / per_char : src_len;
    if (max_chars == 0)
        max_chars = 1;

    if (src_len <= max_chars)
    {
        u32 i = 0;
        for (; i < src_len && i < kDisplayCap; ++i)
            g_state.display_view[i] = src[i];
        g_state.display_view[i] = '\0';
        return;
    }
    // Clipped: show the most-significant end (leading digits + sign)
    // that fits, with a trailing '>' overflow marker so the value
    // never paints past the client rect.
    const u32 keep = (max_chars >= 1) ? max_chars - 1 : 0;
    u32 o = 0;
    for (u32 i = 0; i < keep && i < src_len && o + 1 < sizeof(g_state.display_view); ++i)
        g_state.display_view[o++] = src[i];
    if (o + 1 < sizeof(g_state.display_view))
        g_state.display_view[o++] = '>';
    g_state.display_view[o] = '\0';
}

// Multi-radix preview formatters — preserved as a carve-out below
// the widget-group paint so the hex / bin / oct strip keeps reading
// alongside the main decimal display.

void FmtHex(i64 v, char* out, u32 width)
{
    if (width < 19)
    {
        if (width > 0)
            out[0] = '\0';
        return;
    }
    out[0] = '0';
    out[1] = 'x';
    u64 u = static_cast<u64>(v);
    bool nonzero = false;
    u32 o = 2;
    for (i32 i = 60; i >= 0; i -= 4)
    {
        const u32 nib = static_cast<u32>((u >> static_cast<u32>(i)) & 0xFu);
        if (nib != 0 || nonzero || i == 0)
        {
            nonzero = true;
            out[o++] = (nib < 10) ? static_cast<char>('0' + nib) : static_cast<char>('A' + nib - 10);
        }
    }
    out[o] = '\0';
}

void FmtBin(i64 v, char* out, u32 width)
{
    if (width < 4)
    {
        if (width > 0)
            out[0] = '\0';
        return;
    }
    u64 u = static_cast<u64>(v);
    out[0] = '0';
    out[1] = 'b';
    u32 o = 2;
    i32 hi = -1;
    for (i32 i = 63; i >= 0; --i)
    {
        if ((u >> static_cast<u32>(i)) & 1ull)
        {
            hi = i;
            break;
        }
    }
    if (hi < 0)
    {
        out[o++] = '0';
        out[o] = '\0';
        return;
    }
    if (hi < 16)
    {
        for (i32 i = hi; i >= 0; --i)
        {
            const u64 b = (u >> static_cast<u32>(i)) & 1ull;
            if (o + 1 < width)
                out[o++] = b ? '1' : '0';
        }
    }
    else
    {
        if (o + 5 < width)
        {
            out[o++] = '1';
            out[o++] = '.';
            out[o++] = '.';
            out[o++] = '.';
        }
        for (i32 i = 15; i >= 0; --i)
        {
            const u64 b = (u >> static_cast<u32>(i)) & 1ull;
            if (o + 1 < width)
                out[o++] = b ? '1' : '0';
        }
    }
    out[o] = '\0';
}

void FmtOct(i64 v, char* out, u32 width)
{
    if (width < 25)
    {
        if (width > 0)
            out[0] = '\0';
        return;
    }
    out[0] = '0';
    out[1] = 'o';
    u64 u = static_cast<u64>(v);
    if (u == 0)
    {
        out[2] = '0';
        out[3] = '\0';
        return;
    }
    char tmp[24];
    u32 n = 0;
    while (u > 0 && n < sizeof(tmp))
    {
        tmp[n++] = static_cast<char>('0' + (u & 0x7));
        u >>= 3;
    }
    u32 o = 2;
    while (n > 0 && o + 1 < width)
        out[o++] = tmp[--n];
    out[o] = '\0';
}

// Rebuild the expression tape line above the readout: shows the live
// pending LHS + operator, or the most recent completed expression
// ("<lhs> <op> <rhs> =") right after '=' / unary evaluation.
void BuildExpr()
{
    g_state.expr[0] = '\0';
    if (g_state.error)
        return;
    if (g_state.has_pending)
    {
        const u32 n = FormatFixed(g_state.accumulator, g_state.expr, kDisplayCap);
        if (n == 0 || n + 3U > kExprTapeCap)
        {
            g_state.expr[0] = '\0';
            return;
        }
        g_state.expr[n] = ' ';
        g_state.expr[n + 1] = g_state.pending_op;
        g_state.expr[n + 2] = '\0';
        return;
    }
    if (g_state.has_tape)
    {
        u32 i = 0;
        for (; i + 1U < kExprTapeCap && g_state.tape_expr[i] != '\0'; ++i)
            g_state.expr[i] = g_state.tape_expr[i];
        g_state.expr[i] = '\0';
    }
}

// Content-draw callback. Paints the app_widgets group (panel +
// expression line + keypad) first, then overlays the hero readout, the
// multi-radix preview band and the "M" memory indicator.
void DrawFn(u32 cx, u32 cy, u32 cw, u32 ch, void* /*cookie*/)
{
    using duetos::drivers::video::FramebufferDrawRect;
    using duetos::drivers::video::FramebufferDrawRoundRect;
    using duetos::drivers::video::FramebufferDrawString;
    using duetos::drivers::video::FramebufferDrawStringScaled;
    using duetos::drivers::video::app_widgets::HasFlag;
    using duetos::drivers::video::app_widgets::WidgetStateFlags;
    if (cw <= 16)
        return;

    const auto p = Palette();
    const auto surf = CalcSurface();
    const u32 body = p.aurora ? p.body : kFlatPanelBg;
    const u32 readout_fg = p.aurora ? p.ink : kFlatDisplayFg;
    const u32 radix_label_fg = p.aurora ? surf.fg_dim : kFlatAuxFg;
    const u32 radix_value_fg = p.aurora ? surf.header_fg : kFlatAuxFg;
    const u32 mem_fg = p.aurora ? surf.warn_fg : kFlatMemFg;

    // 1) Re-anchor widgets, refresh colours for the live theme, then
    //    paint the widget group (panel + expression line + keypad).
    RebindBoundsToClient(cx, cy, cw, ch);
    ApplyPalette();
    BuildExpr();
    g_calc.chain.tail.head.text = g_state.expr;
    Compose c{};
    g_calc.PaintAll(c);

    // Paint subtle hover / press border highlight around hovered keys so both
    // Aurora Dark and Aurora Light read clearly on cursor hover.
    AppButton* buttons[kIdCount];
    CollectButtons(buttons);
    for (u32 i = 0; i < kIdCount; ++i)
    {
        const WidgetStateFlags fl = buttons[i]->state.flags;
        if (HasFlag(fl, WidgetStateFlags::Pressed) || HasFlag(fl, WidgetStateFlags::Hover))
        {
            const Rect& r = buttons[i]->bounds;
            const u32 ring = HasFlag(fl, WidgetStateFlags::Pressed) ? surf.fg : surf.header_fg;
            if (p.aurora)
                FramebufferDrawRoundRect(r.x, r.y, r.w, r.h, 6U, ring);
            else
                FramebufferDrawRect(r.x, r.y, r.w, r.h, ring, 1U);
        }
    }

    const u32 ox = ContentOriginX(cx, cw);
    const u32 ow = ContentWidth(cw);
    const u32 x = ox + 8u;
    const u32 w = (ow >= 16u) ? ow - 16u : ow;

    // 2) Hero readout — right-aligned digits. On TTF-capable themes render
    //    crisp anti-aliased TrueType numerals (stepping down 32 -> 26 -> 20 px
    //    before applying the '>' overflow view) instead of blocky 4x 8x8 ROM
    //    glyphs; bitmap themes keep the classic 4x tabular ROM readout.
    const auto& th = duetos::drivers::video::ThemeCurrent();
    const duetos::drivers::video::TtfFont* hero_font =
        (th.font_kind == duetos::drivers::video::Theme::FontKind::Ttf)
            ? ((duetos::drivers::video::TtfChromeBoldGet() != nullptr) ? duetos::drivers::video::TtfChromeBoldGet()
                                                                       : duetos::drivers::video::TtfChromeFontGet())
            : nullptr;
    if (hero_font != nullptr)
    {
        const char* src = (g_state.display_len == 0) ? "0" : g_state.display;
        u32 px_h = 32U;
        u32 tw = duetos::drivers::video::TtfMeasureString(*hero_font, src, px_h);
        if (tw > w)
        {
            px_h = 26U;
            tw = duetos::drivers::video::TtfMeasureString(*hero_font, src, px_h);
        }
        if (tw > w)
        {
            px_h = 20U;
            tw = duetos::drivers::video::TtfMeasureString(*hero_font, src, px_h);
        }
        const char* drawn = src;
        if (tw > w)
        {
            BuildDisplayView(w);
            drawn = g_state.display_view;
            tw = duetos::drivers::video::TtfMeasureString(*hero_font, drawn, px_h);
        }
        const u32 vx = (tw < w) ? (x + w - tw) : x;
        const u32 strip_h = (kRadixY > kReadoutY + 4U) ? (kRadixY - kReadoutY - 4U) : 32U;
        // TtfDrawStringFont places the baseline at vy + px_h (cap height ~0.72 * px_h),
        // so nudge up by 4 px to center numerals optically between expression and radix rows.
        const u32 pad = (strip_h > px_h) ? (strip_h - px_h) / 2U : 0U;
        const u32 vy = (cy + kReadoutY + pad >= 4U) ? (cy + kReadoutY + pad - 4U) : (cy + kReadoutY);
        (void)duetos::drivers::video::TtfDrawStringFont(*hero_font, vx, vy, drawn, readout_fg, px_h);
    }
    else
    {
        BuildDisplayView(w);
        u32 vlen = 0;
        while (g_state.display_view[vlen] != '\0')
            ++vlen;
        const u32 vw = vlen * 8u * kReadoutScale;
        const u32 vx = (vw < w) ? x + w - vw : x;
        FramebufferDrawStringScaled(vx, cy + kReadoutY, g_state.display_view, readout_fg, body, kReadoutScale);
    }

    // 3) Memory indicator — small "M" at the left of the expression
    //    line when the register holds a non-zero value.
    if (g_state.memory_set && g_state.memory != 0)
        FramebufferDrawString(x, cy + kExprY + 2u, "M", mem_fg, body);

    // 4) Multi-radix preview band — sits between the readout and the
    //    button grid. Skipped in error state. Built from the truncated
    //    integer part (radix views are integer-only).
    if (g_state.error)
        return;
    bool ovf = false;
    const i64 v = ReadDisplayAsI64(&ovf);
    if (ovf)
        return; // no radix view of a number the calculator cannot hold
    char hex_buf[24];
    char bin_buf[28];
    char oct_buf[28];
    FmtHex(v, hex_buf, sizeof(hex_buf));
    FmtBin(v, bin_buf, sizeof(bin_buf));
    FmtOct(v, oct_buf, sizeof(oct_buf));

    // The design labels the radix row and spends the accent only on the
    // value, so the band reads as annotation rather than as a second
    // readout competing with the first.
    FramebufferDrawString(x, cy + kRadixY, "HEX", radix_label_fg, body);
    u32 hlen = 0;
    while (hex_buf[hlen] != '\0')
        ++hlen;
    const u32 hx = (hlen * 8u + 32u < w) ? x + w - hlen * 8u : x + 32u;
    FramebufferDrawString(hx, cy + kRadixY, hex_buf, radix_value_fg, body);

    char low[60];
    u32 lo = 0;
    for (u32 i = 0; bin_buf[i] != '\0' && lo + 1 < sizeof(low); ++i)
        low[lo++] = bin_buf[i];
    if (lo + 3 < sizeof(low))
    {
        low[lo++] = ' ';
        low[lo++] = '|';
        low[lo++] = ' ';
    }
    for (u32 i = 0; oct_buf[i] != '\0' && lo + 1 < sizeof(low); ++i)
        low[lo++] = oct_buf[i];
    low[lo] = '\0';
    FramebufferDrawString(x, cy + kRadixY + 12u, "BIN", radix_label_fg, body);
    const u32 lx = (lo * 8u + 32u < w) ? x + w - lo * 8u : x + 32u;
    FramebufferDrawString(lx, cy + kRadixY + 12u, low, radix_label_fg, body);
}

// Edge-detection state for mouse input.
constinit bool g_prev_left_down = false;

// Self-test result flag for the Pass D umbrella aggregator.
constinit bool g_self_test_passed = false;

} // namespace

void CalculatorInit(duetos::drivers::video::WindowHandle handle)
{
    g_state.handle = handle;
    HandleClear();
    BindButtonsOnce();
    duetos::drivers::video::WindowSetContentDraw(handle, DrawFn, nullptr);
}

duetos::drivers::video::WindowHandle CalculatorWindow()
{
    return g_state.handle;
}

bool CalculatorOnWidgetEvent(u32 /*id*/)
{
    // Legacy widget-table dispatch path — the migrated calculator owns
    // its own hit-testing via g_calc.DispatchEvent. No-op shim.
    return false;
}

void CalculatorMouseInput(u32 cx, u32 cy, u8 button_mask)
{
    using duetos::drivers::input::kMouseButtonLeft;
    if (g_state.handle == duetos::drivers::video::kWindowInvalid)
        return;
    // Anchor the hit-test to the SAME client rect the compositor hands
    // DrawFn. A hardcoded 22-px title bar put every click 8 px out of
    // phase under the Duet family, whose title bar is 30.
    u32 clx = 0, cly = 0, clw = 0, clh = 0;
    if (!duetos::drivers::video::WindowGetClientRect(g_state.handle, &clx, &cly, &clw, &clh))
        return;
    const u32 client_x = cx;
    const u32 client_y = cy;
    RebindBoundsToClient(clx, cly, clw, clh);

    const bool left_down = (button_mask & kMouseButtonLeft) != 0;
    const bool press_edge = left_down && !g_prev_left_down;
    const bool release_edge = !left_down && g_prev_left_down;
    g_prev_left_down = left_down;

    const bool inside_window = (cx >= clx && cx < clx + clw && cy >= cly && cy < cly + clh);
    // Always dispatch MouseMove so any keypad button that was hovered
    // clears its Hover state as soon as the cursor leaves the client rect.
    {
        const Event m{EventKind::MouseMove, client_x, client_y, 0u, 0u};
        g_calc.DispatchEvent(m);
    }
    if (press_edge && inside_window)
    {
        const Event d{EventKind::MouseDown, client_x, client_y, 0u, 0u};
        g_calc.DispatchEvent(d);
    }
    if (release_edge)
    {
        const Event u{EventKind::MouseUp, client_x, client_y, 0u, 0u};
        g_calc.DispatchEvent(u);
    }
}

bool CalculatorFeedChar(char c)
{
    const u8 uc = static_cast<u8>(c);
    if ((c >= '0' && c <= '9') || c == '.' || c == '+' || c == '-' || c == '*' || c == '/' || c == '=' || c == 'c' ||
        c == 'C' || c == 'e' || c == 'E' || c == '%' || c == 'n' || c == 'N' || c == '_' || uc == 0x08 || c == 'm' ||
        c == 'M' || c == 's' || c == 'S' || c == 'l' || c == 'L' || c == 'a' || c == 'A' || c == 'b' || c == 'B' ||
        c == 'q' || c == 'Q' || c == 'x' || c == 'X' || c == 'y' || c == 'Y' || c == '!' || c == 'r' || c == 'R' ||
        c == '&' || c == '|' || c == '^' || c == '<' || c == '>' || c == '~')
    {
        DispatchKey(c);
        return true;
    }
    if (uc == 0x0A || uc == 0x0D) // Enter / Return -> '='
    {
        DispatchKey('=');
        return true;
    }
    if (uc == 0x1B) // Escape -> Clear ('C')
    {
        DispatchKey('C');
        return true;
    }
    if (uc == 0x7F) // Delete -> Backspace
    {
        DispatchKey(static_cast<char>(0x08));
        return true;
    }
    return false;
}

namespace
{

// Drive synthetic mouse events through g_calc and verify the click
// fires the right state mutation. Returns true iff the click chain
// runs end-to-end.
bool ClickViaWidget(u32 button_index)
{
    if (button_index >= kIdCount)
        return false;
    RebindBoundsToClient(0u, 22u, 300u, 300u);

    const u32 row = button_index / kGridCols;
    const u32 col = button_index % kGridCols;
    const u32 bx = 0u + kGridLeftOffset + col * (kBtnW + kBtnGap) + kBtnW / 2u;
    const u32 by = 22u + kGridTopOffset + row * (kBtnH + kBtnGap) + kBtnH / 2u;

    const Event move{EventKind::MouseMove, bx, by, 0u, 0u};
    if (g_calc.DispatchEvent(move) != duetos::drivers::video::app_widgets::EventResult::Consumed)
        return false;
    const Event down{EventKind::MouseDown, bx, by, 0u, 0u};
    if (g_calc.DispatchEvent(down) != duetos::drivers::video::app_widgets::EventResult::Consumed)
        return false;
    const Event up{EventKind::MouseUp, bx, by, 0u, 0u};
    if (g_calc.DispatchEvent(up) != duetos::drivers::video::app_widgets::EventResult::Consumed)
        return false;
    return true;
}

// Look up the button index whose key matches `k`. Returns kIdCount
// (out-of-range) on miss so the caller short-circuits.
u32 IndexOfKey(char k)
{
    for (u32 i = 0; i < kIdCount; ++i)
    {
        if (kButtonKeys[i] == k)
            return i;
    }
    return kIdCount;
}

// Compare the current fixed-point display value against an expected
// scaled value by formatting both and string-comparing — exercises
// the full read→format round-trip the user sees.
bool DisplayEqualsFixed(i64 expected_scaled)
{
    bool ovf = false;
    const i64 got = ReadDisplayAsFixed(&ovf);
    return !ovf && got == expected_scaled;
}

} // namespace

void CalculatorSelfTest()
{
    using duetos::arch::SerialWrite;
    g_self_test_passed = false;
    BindButtonsOnce(); // self-test runs before CalculatorInit on the
                       // boot path is guaranteed to have fired

    struct Case
    {
        const char* keys;
        i64 expect; // truncated integer expectation (ReadDisplayAsI64)
    };
    const Case cases[] = {
        {"2+3=", 5},       {"9-4=", 5},  {"6*7=", 42},      {"5n=", -5},       {"5nn=", 5},
        {"1234\b\b=", 12}, {"200%=", 2}, {"200+15%=", 230}, {"400-10%=", 360},
    };
    bool all_pass = true;
    for (const Case& tc : cases)
    {
        HandleClear();
        for (const char* p = tc.keys; *p != 0; ++p)
            DispatchKey(*p);
        const i64 got = ReadDisplayAsI64();
        if (got != tc.expect || g_state.error)
        {
            all_pass = false;
            break;
        }
    }

    // Decimal / fixed-point cases (F-010). Compared against exact
    // scaled values via DisplayEqualsFixed.
    struct FixedCase
    {
        const char* keys;
        i64 expect_scaled;
    };
    const FixedCase fixed_cases[] = {
        {"1/4=", kScale / 4},          // 0.25
        {".1+.2=", (kScale / 10) * 3}, // 0.1 + 0.2 = 0.3
        {"2.5*2=", kScale * 5},        // 5
        {"3.14=", 3140000},            // entry round-trips
        {"10/4=", (kScale * 10) / 4},  // 2.5
        {"0.5+0.5=", kScale},          // 1
    };
    for (const FixedCase& fc : fixed_cases)
    {
        HandleClear();
        for (const char* p = fc.keys; *p != 0; ++p)
            DispatchKey(*p);
        if (!DisplayEqualsFixed(fc.expect_scaled) || g_state.error)
        {
            all_pass = false;
            break;
        }
    }

    // Decimal-point display formatting: trailing zeros trimmed.
    HandleClear();
    DispatchKey('1');
    DispatchKey('/');
    DispatchKey('4');
    DispatchKey('=');
    if (g_state.display[0] != '0' || g_state.display[1] != '.' || g_state.display[2] != '2' ||
        g_state.display[3] != '5' || g_state.display[4] != '\0')
        all_pass = false;
    HandleClear();
    DispatchKey('2');
    DispatchKey('.');
    DispatchKey('5');
    DispatchKey('*');
    DispatchKey('2');
    DispatchKey('=');
    if (g_state.display[0] != '5' || g_state.display[1] != '\0') // "5", not "5.000000"
        all_pass = false;

    // Clear-Entry (F-012): "5 + 3 CE 4 =" yields 9.
    HandleClear();
    DispatchKey('5');
    DispatchKey('+');
    DispatchKey('3');
    DispatchKey('e'); // CE — clear current operand only
    DispatchKey('4');
    DispatchKey('=');
    if (ReadDisplayAsI64() != 9 || g_state.error)
        all_pass = false;
    // C is a full reset (distinct from CE).
    HandleClear();
    DispatchKey('5');
    DispatchKey('+');
    DispatchKey('3');
    DispatchKey('C'); // full reset
    DispatchKey('4');
    DispatchKey('=');
    if (ReadDisplayAsI64() != 4 || g_state.error)
        all_pass = false;

    // Memory register walk (fixed-point aware).
    HandleClear();
    HandleMemClear();
    if (g_state.memory_set || g_state.memory != 0)
        all_pass = false;
    DispatchKey('5');
    DispatchKey('0');
    DispatchKey('s');
    if (!g_state.memory_set || g_state.memory != 50 * kScale)
        all_pass = false;
    HandleClear();
    DispatchKey('2');
    DispatchKey('5');
    DispatchKey('a');
    if (g_state.memory != 75 * kScale)
        all_pass = false;
    HandleClear();
    DispatchKey('1');
    DispatchKey('0');
    DispatchKey('b');
    if (g_state.memory != 65 * kScale)
        all_pass = false;
    DispatchKey('m');
    if (ReadDisplayAsI64() != 65)
        all_pass = false;
    DispatchKey('l');
    if (g_state.memory_set || g_state.memory != 0)
        all_pass = false;
    DispatchKey('m');
    if (ReadDisplayAsI64() != 65)
        all_pass = false;
    HandleClear();
    HandleMemClear();

    // Scientific.
    HandleClear();
    DispatchKey('1');
    DispatchKey('4');
    DispatchKey('4');
    DispatchKey('q');
    if (ReadDisplayAsI64() != 12 || g_state.error)
        all_pass = false;
    HandleClear();
    DispatchKey('7');
    DispatchKey('x');
    if (ReadDisplayAsI64() != 49 || g_state.error)
        all_pass = false;
    HandleClear();
    DispatchKey('9');
    DispatchKey('n');
    DispatchKey('y');
    if (ReadDisplayAsI64() != 9 || g_state.error)
        all_pass = false;
    HandleClear();
    DispatchKey('6');
    DispatchKey('!');
    if (ReadDisplayAsI64() != 720 || g_state.error)
        all_pass = false;
    HandleClear();
    DispatchKey('2');
    DispatchKey('1');
    DispatchKey('!');
    if (!g_state.error)
        all_pass = false;
    HandleClear();
    DispatchKey('4');
    DispatchKey('n');
    DispatchKey('q');
    if (!g_state.error)
        all_pass = false;

    // Divide-by-zero → ERR (F-013).
    HandleClear();
    DispatchKey('5');
    DispatchKey('/');
    DispatchKey('0');
    DispatchKey('=');
    if (!g_state.error)
        all_pass = false;
    // After ERR, C clears the error state; subsequent ops work normally.
    HandleClear();
    if (g_state.error)
        all_pass = false;
    DispatchKey('7');
    DispatchKey('*');
    DispatchKey('8');
    DispatchKey('=');
    if (ReadDisplayAsI64() != 56 || g_state.error)
        all_pass = false;

    // Bitwise (integer-only — operate on truncated integer part).
    HandleClear();
    DispatchKey('1');
    DispatchKey('2');
    DispatchKey('&');
    DispatchKey('1');
    DispatchKey('0');
    DispatchKey('=');
    if (ReadDisplayAsI64() != 8 || g_state.error)
        all_pass = false;
    HandleClear();
    DispatchKey('1');
    DispatchKey('2');
    DispatchKey('|');
    DispatchKey('1');
    DispatchKey('0');
    DispatchKey('=');
    if (ReadDisplayAsI64() != 14 || g_state.error)
        all_pass = false;
    HandleClear();
    DispatchKey('1');
    DispatchKey('2');
    DispatchKey('^');
    DispatchKey('1');
    DispatchKey('0');
    DispatchKey('=');
    if (ReadDisplayAsI64() != 6 || g_state.error)
        all_pass = false;
    HandleClear();
    DispatchKey('1');
    DispatchKey('<');
    DispatchKey('4');
    DispatchKey('=');
    if (ReadDisplayAsI64() != 16 || g_state.error)
        all_pass = false;
    HandleClear();
    DispatchKey('6');
    DispatchKey('4');
    DispatchKey('>');
    DispatchKey('2');
    DispatchKey('=');
    if (ReadDisplayAsI64() != 16 || g_state.error)
        all_pass = false;
    HandleClear();
    DispatchKey('5');
    DispatchKey('~');
    if (ReadDisplayAsI64() != -6 || g_state.error)
        all_pass = false;
    HandleClear();

    // app_widgets dispatch path — the Pass D acceptance criterion.
    // Drives synthetic Down/Up events through g_calc. "2 + 3 ="
    HandleClear();
    if (!ClickViaWidget(IndexOfKey('2')))
        all_pass = false;
    if (!ClickViaWidget(IndexOfKey('+')))
        all_pass = false;
    if (!ClickViaWidget(IndexOfKey('3')))
        all_pass = false;
    if (!ClickViaWidget(IndexOfKey('=')))
        all_pass = false;
    if (ReadDisplayAsI64() != 5 || g_state.error)
        all_pass = false;
    // ...and the decimal-point button via the widget path: "1 / 4 ="
    HandleClear();
    if (!ClickViaWidget(IndexOfKey('1')))
        all_pass = false;
    if (!ClickViaWidget(IndexOfKey('/')))
        all_pass = false;
    if (!ClickViaWidget(IndexOfKey('4')))
        all_pass = false;
    if (!ClickViaWidget(IndexOfKey('=')))
        all_pass = false;
    if (!DisplayEqualsFixed(kScale / 4) || g_state.error)
        all_pass = false;

    // Recent expression tape line + Enter/Backspace/Esc keyboard routing.
    BuildExpr();
    if (!g_state.has_tape || g_state.expr[0] != '1' || g_state.expr[1] != ' ' || g_state.expr[2] != '/' ||
        g_state.expr[3] != ' ' || g_state.expr[4] != '4' || g_state.expr[5] != ' ' || g_state.expr[6] != '=' ||
        g_state.expr[7] != '\0')
        all_pass = false;
    if (!CalculatorFeedChar(static_cast<char>(0x1B)) || g_state.has_tape || ReadDisplayAsI64() != 0)
        all_pass = false;
    if (!CalculatorFeedChar('7') || !CalculatorFeedChar('+') || !CalculatorFeedChar('3') ||
        !CalculatorFeedChar(static_cast<char>(0x08)) || !CalculatorFeedChar('8') || !CalculatorFeedChar('\n') ||
        ReadDisplayAsI64() != 15)
        all_pass = false;
    HandleClear();

    // Desktop handover scrub: memory register, pending expression and the
    // tape line all go; the live memory register is restored afterwards.
    const i64 saved_memory = g_state.memory;
    const bool saved_memory_set = g_state.memory_set;
    g_state.memory = 5 * kScale;
    g_state.memory_set = true;
    g_state.accumulator = 7 * kScale;
    g_state.has_pending = true;
    g_state.pending_op = '+';
    BuildExpr();
    CalculatorResetForLogout();
    if (g_state.memory_set || g_state.memory != 0 || g_state.has_pending || g_state.accumulator != 0 ||
        g_state.pending_op != 0 || g_state.expr[0] != '\0' || g_state.tape_expr[0] != '\0' ||
        g_state.display[0] != '0' || g_state.display[1] != '\0')
        all_pass = false;
    g_state.memory = saved_memory;
    g_state.memory_set = saved_memory_set;

    g_self_test_passed = all_pass;
    SerialWrite(all_pass ? "[calculator-selftest] PASS\n" : "[calculator-selftest] FAIL\n");
}

bool CalculatorSelfTestPassed()
{
    return g_self_test_passed;
}

i64 CalculatorMemoryValue()
{
    return g_state.memory;
}
void CalculatorResetForLogout()
{
    HandleClear();
    g_state.memory = 0;
    g_state.memory_set = false;
    // Volatile stores: the previous user's entry/expression text must not
    // linger in the buffers HandleClear only terminates.
    volatile char* display = g_state.display;
    for (u32 i = 0; i < sizeof(g_state.display); ++i)
        display[i] = '\0';
    volatile char* view = g_state.display_view;
    for (u32 i = 0; i < sizeof(g_state.display_view); ++i)
        view[i] = '\0';
    volatile char* expr = g_state.expr;
    for (u32 i = 0; i < sizeof(g_state.expr); ++i)
        expr[i] = '\0';
    volatile char* tape = g_state.tape_expr;
    for (u32 i = 0; i < sizeof(g_state.tape_expr); ++i)
        tape[i] = '\0';
    SetDisplayLiteral("0");
}

bool CalculatorMemorySet()
{
    return g_state.memory_set;
}
void CalculatorMemoryRestore(i64 value, bool set)
{
    g_state.memory = set ? value : 0;
    g_state.memory_set = set;
}

} // namespace duetos::apps::calculator
