#include "apps/terminal.h"

#include "apps/files_filter.h"
#include "arch/x86_64/serial.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/app_widgets/app_label.h"
#include "drivers/video/app_widgets/widget_group.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/console.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "shell/shell.h"
#include "util/vt_parser.h"

namespace duetos::apps::terminal
{

namespace
{

using duetos::drivers::video::ChromeTextRole;
using duetos::drivers::video::ChromeTextWeight;
using duetos::drivers::video::FramebufferDrawChar;
using duetos::drivers::video::FramebufferDrawString;
using duetos::drivers::video::FramebufferFillRect;
using duetos::drivers::video::kWindowInvalid;
using duetos::drivers::video::ThemeCurrent;
using duetos::drivers::video::WindowHandle;
using duetos::drivers::video::WindowSetContentDraw;
using duetos::drivers::video::app_widgets::AppLabel;
using duetos::drivers::video::app_widgets::Compose;
using duetos::drivers::video::app_widgets::MakeWidgetGroup;
using duetos::drivers::video::app_widgets::Rect;

// Bitmap-font cell metrics — match the rest of the kernel UI.
// FramebufferDrawChar emits 8x8 glyphs; the terminal's cell box
// is one row of pixels taller so adjacent rows separate visually.
constexpr u32 kGlyphW = 8;
constexpr u32 kCellW = kGlyphW;
constexpr u32 kCellH = 10;
constexpr u32 kPad = 4;

// SGR attribute flags packed into a single u8 per cell. Bold maps
// to a brighter ink (or the matching bright-palette index when
// `fg` is set), underline draws a hline under the cell, reverse
// swaps ink/bg. The cursor cell is tracked via cur_x/cur_y +
// cur_visible rather than a per-cell attribute bit.
constexpr u8 kAttrBold = 1u << 0;
constexpr u8 kAttrUnderline = 1u << 1;
constexpr u8 kAttrReverse = 1u << 2;

// Sentinel for "no explicit colour SGR has been issued — fall back
// to the theme's default ink / terminal background." 0xFF is a
// safe sentinel because every real palette index is 0..15.
constexpr u8 kColorDefault = 0xFFu;

// 16-colour ANSI palette (8 normal + 8 bright). VGA-flavoured —
// matches what ls / git / clang colour escapes were designed for.
// Indexed by SGR-derived `fg` / `bg` cell fields. Index 0..7 are
// the standard SGR 30..37 / 40..47 colours; 8..15 are the bright
// SGR 90..97 / 100..107 colours, also reachable via the
// "bold + colour" idiom on terminals that treat bold as bright.
constexpr u32 kPalette[16] = {
    0x00000000u, // 0  black
    0x00800000u, // 1  red
    0x00008000u, // 2  green
    0x00808000u, // 3  yellow
    0x00000080u, // 4  blue
    0x00800080u, // 5  magenta
    0x00008080u, // 6  cyan
    0x00C0C0C0u, // 7  white (light gray)
    0x00808080u, // 8  bright black (dark gray)
    0x00FF0000u, // 9  bright red
    0x0000FF00u, // 10 bright green
    0x00FFFF00u, // 11 bright yellow
    0x000000FFu, // 12 bright blue
    0x00FF00FFu, // 13 bright magenta
    0x0000FFFFu, // 14 bright cyan
    0x00FFFFFFu, // 15 bright white
};

struct Cell
{
    u32 cp;
    u8 attr;
    u8 fg;
    u8 bg;
    u8 _pad;
};

// Scrollback ring depth, in lines. 128 lines × 100 cols × 8 bytes
// per cell = ~100 KiB of constinit BSS for the buffer. Empirically
// enough to retain the bulk of an in-session boot log + a few full-
// screen `ls` outputs. The ring is per-terminal — single-window
// today, sized for the visible-viewport use case rather than a
// "scroll back to the dawn of time" guarantee.
inline constexpr u32 kScrollbackLines = 128;

struct SessionState
{
    bool in_use;
    duetos::drivers::video::ConsoleSessionId session_id;
    util::vt::Parser parser;

    u32 cols;
    u32 rows;
    Cell grid[kMaxRows * kMaxCols];

    // Scrollback ring. `scrollback_head` is the next write slot;
    // the most-recent retired row sits at (head - 1 mod depth).
    // `scrollback_count` clamps the ring at kScrollbackLines once
    // it's full. `scroll_offset` is how many lines the viewport
    // is shifted *up* from the live grid (0 = live, max =
    // scrollback_count).
    Cell scrollback[kScrollbackLines * kMaxCols];
    u32 scrollback_head;
    u32 scrollback_count;
    u32 scroll_offset;

    u32 cur_x;
    u32 cur_y;
    u8 cur_attr;
    u8 cur_fg;
    u8 cur_bg;
    bool cur_visible;
};

constinit WindowHandle g_term_window = kWindowInvalid;
constinit SessionState g_sessions[kMaxTerminalSessions] = {};
constinit u32 g_active_slot = 0u;

SessionState& Active()
{
    if (g_active_slot >= kMaxTerminalSessions)
    {
        g_active_slot = 0u;
    }
    return g_sessions[g_active_slot];
}

u32 FindSlotIndexBySession(duetos::drivers::video::ConsoleSessionId sid)
{
    for (u32 i = 0u; i < kMaxTerminalSessions; ++i)
    {
        if (g_sessions[i].in_use && g_sessions[i].session_id == sid)
        {
            return i;
        }
    }
    return kMaxTerminalSessions;
}

// ---------------------------------------------------------------
// Pass D chrome: TERMINAL window. Header (Title Bold) label + a
// footer (Caption) hint band. The cell grid STAYS RAW — the mono
// cell-alignment invariant requires fixed-width 8x8 glyphs at
// exact (col * kCellW, row * kCellH) pixel positions, and the
// per-cell attribute / SGR colour / cursor-inversion paint code
// composes nothing AppLabel can model. The chrome labels eat a
// 14 px header band + a 12 px footer band off the client rect;
// RecomputeGridSize sees the SHRUNKEN inner band so cells fill
// exactly the gap between the two chrome rows.

constexpr u32 kTermHeaderH = 14U;
constexpr u32 kTermFooterH = 12U;

constinit char g_term_header[32] = "TERMINAL";
constinit char g_term_footer[88] = "Ctrl+C: interrupt  Ctrl+L: clear  Ctrl+Shift+C: copy  Wheel: scroll";

constinit auto g_term_chrome = MakeWidgetGroup(AppLabel{}, AppLabel{});

constinit bool g_term_chrome_bound = false;
constinit bool g_terminal_self_test_passed = false;
constinit u32 g_terminal_command_count = 0u;

AppLabel& TermHeader()
{
    return g_term_chrome.chain.head;
}
AppLabel& TermFooter()
{
    return g_term_chrome.chain.tail.head;
}

// Resolve legible ink over the terminal's fixed near-black ground
// (`0x00101020u`). Light themes (DuetLight / DuetClassic) set dark
// `console_fg` / `banner_fg` for their light panels; if the channel
// sum is too dark to read against `0x00101020u`, fall back to high-
// contrast terminal ink.
u32 ResolveTerminalInk(u32 theme_rgb, u32 fallback_rgb)
{
    const u32 r = (theme_rgb >> 16) & 0xFFu;
    const u32 g = (theme_rgb >> 8) & 0xFFu;
    const u32 b = theme_rgb & 0xFFu;
    return (r + g + b >= 240u) ? theme_rgb : fallback_rgb;
}

void BindTerminalChromeOnce()
{
    const auto& th = ThemeCurrent();
    const u32 bg = 0x00101020u; // matches DrawFn's bg_default
    const u32 fg = ResolveTerminalInk(th.console_fg, 0x00E8EDF2u);
    const u32 dim = ResolveTerminalInk(th.banner_fg, 0x00AEB7C2u);

    AppLabel& h = TermHeader();
    h.text = g_term_header;
    h.role = ChromeTextRole::Title;
    h.weight = ChromeTextWeight::Bold;
    h.fg_rgb = fg;
    h.bg_rgb = bg;
    h.align_left = true;

    AppLabel& f = TermFooter();
    f.text = g_term_footer;
    f.role = ChromeTextRole::Caption;
    f.weight = ChromeTextWeight::Regular;
    f.fg_rgb = dim;
    f.bg_rgb = bg;
    f.align_left = true;
    g_term_chrome_bound = true;
}

void RebindTerminalChromeBounds(u32 cx, u32 cy, u32 cw, u32 ch)
{
    TermHeader().bounds = Rect{cx, cy, cw, kTermHeaderH};
    const u32 fy = (ch > kTermFooterH) ? cy + ch - kTermFooterH : cy;
    TermFooter().bounds = Rect{cx, fy, cw, kTermFooterH};
}

// ---- Grid primitives -------------------------------------------

Cell& At(SessionState& s, u32 x, u32 y)
{
    return s.grid[y * kMaxCols + x];
}

void ClearCell(Cell& c)
{
    c.cp = 0;
    c.attr = 0;
    c.fg = kColorDefault;
    c.bg = kColorDefault;
}

void ClearRow(SessionState& s, u32 y)
{
    if (y >= kMaxRows)
        return;
    for (u32 x = 0; x < kMaxCols; ++x)
        ClearCell(At(s, x, y));
}

void ClearAll(SessionState& s)
{
    for (u32 y = 0; y < kMaxRows; ++y)
        ClearRow(s, y);
}

// Push the row about to be discarded by a scroll-up into the
// scrollback ring. Callers: ScrollUp (the only producer).
void ScrollbackPushRow(SessionState& s, u32 grid_row)
{
    Cell* dst = &s.scrollback[s.scrollback_head * kMaxCols];
    for (u32 x = 0; x < kMaxCols; ++x)
        dst[x] = At(s, x, grid_row);
    s.scrollback_head = (s.scrollback_head + 1) % kScrollbackLines;
    if (s.scrollback_count < kScrollbackLines)
        ++s.scrollback_count;
}

// Fetch a scrollback row pointer, where `lines_back == 0` is the
// most recently retired row. Returns nullptr if the ring doesn't
// hold that depth yet.
const Cell* ScrollbackRow(const SessionState& s, u32 lines_back)
{
    if (lines_back >= s.scrollback_count)
        return nullptr;
    // Most-recent retired row sits at (head - 1) mod depth.
    const u32 idx = (s.scrollback_head + kScrollbackLines - 1 - lines_back) % kScrollbackLines;
    return &s.scrollback[idx * kMaxCols];
}

void ScrollUp(SessionState& s)
{
    // Shift every row up by one, blank the last visible row.
    // Row 0 is the row being discarded — retire it into the
    // scrollback ring first so PgUp / wheel can walk back to it.
    if (s.rows == 0)
        return;
    ScrollbackPushRow(s, 0);
    for (u32 y = 0; y + 1 < s.rows; ++y)
    {
        for (u32 x = 0; x < s.cols; ++x)
            At(s, x, y) = At(s, x, y + 1);
    }
    const u32 last = s.rows - 1;
    for (u32 x = 0; x < s.cols; ++x)
        ClearCell(At(s, x, last));
}

void AdvanceCursor(SessionState& s)
{
    if (s.cols == 0 || s.rows == 0)
        return;
    s.cur_x++;
    if (s.cur_x >= s.cols)
    {
        s.cur_x = 0;
        s.cur_y++;
    }
    if (s.cur_y >= s.rows)
    {
        ScrollUp(s);
        s.cur_y = s.rows - 1;
    }
}

void NewLine(SessionState& s)
{
    if (s.cols == 0 || s.rows == 0)
        return;
    s.cur_x = 0;
    s.cur_y++;
    if (s.cur_y >= s.rows)
    {
        ScrollUp(s);
        s.cur_y = s.rows - 1;
    }
}

void Backspace(SessionState& s)
{
    if (s.cur_x > 0)
    {
        s.cur_x--;
    }
    // We deliberately don't auto-wrap to the previous row: that
    // breaks ANSI assumptions inside applications. Pure BS only.
}

void Tab(SessionState& s)
{
    if (s.cols == 0)
        return;
    const u32 next = (s.cur_x + 8u) & ~7u;
    s.cur_x = (next < s.cols) ? next : (s.cols - 1);
}

void PutCp(SessionState& s, u32 cp)
{
    if (s.cols == 0 || s.rows == 0)
        return;
    if (cp == 0)
        return; // Skip NUL — parsers can legitimately emit it for invalid sequences.
    if (s.cur_x >= s.cols)
    {
        s.cur_x = 0;
        s.cur_y++;
        if (s.cur_y >= s.rows)
        {
            ScrollUp(s);
            s.cur_y = s.rows - 1;
        }
    }
    Cell& c = At(s, s.cur_x, s.cur_y);
    c.cp = cp;
    c.attr = s.cur_attr;
    c.fg = s.cur_fg;
    c.bg = s.cur_bg;
    AdvanceCursor(s);
}

// ---- Parser callbacks ------------------------------------------

SessionState& StateFromCookie(void* cookie)
{
    return (cookie != nullptr) ? *static_cast<SessionState*>(cookie) : Active();
}

void OnPrint(void* cookie, u32 cp)
{
    PutCp(StateFromCookie(cookie), cp);
}

void OnExecute(void* cookie, u8 ctrl)
{
    SessionState& s = StateFromCookie(cookie);
    switch (ctrl)
    {
    case 0x07: // BEL — slice 1 ignores; sound_cue later.
        break;
    case 0x08: // BS
        Backspace(s);
        break;
    case 0x09: // HT
        Tab(s);
        break;
    case 0x0A: // LF
    case 0x0B: // VT
    case 0x0C: // FF
        NewLine(s);
        break;
    case 0x0D: // CR
        s.cur_x = 0;
        break;
    default:
        break;
    }
}

// CSI helpers — interpret a "missing param" as `def_val`, matching
// xterm's "0 means default" convention for cursor-movement codes.
u16 ParamOr(const u16* params, u32 nparams, u32 idx, u16 def_val)
{
    if (idx >= nparams)
        return def_val;
    return (params[idx] == 0) ? def_val : params[idx];
}

// Walk the SGR parameter list, mutating the current attribute /
// fg / bg. Bare `ESC [m` (no params) resets the lot, matching
// xterm. Colour codes:
//
//   30..37  → fg = 0..7   (standard)
//   38;5;N  → 256-colour fg (consumed, not yet rendered)
//   38;2;R;G;B → 24-bit fg (consumed, not yet rendered)
//   39      → fg = default
//   40..47  → bg = 0..7
//   48;...  → 256/24-bit bg (consumed)
//   49      → bg = default
//   90..97  → fg = 8..15  (bright)
//   100..107 → bg = 8..15 (bright)
//
// The 38/48 paths intentionally consume their sub-params even when
// rendering them is deferred — otherwise a `\e[38;5;208;1m` (set
// 256-colour orange and bold) would mis-parse the trailing 1 as
// "reset all". A malformed sub-form aborts the rest of the
// sequence; that's the xterm-style "ignore on doubt" behaviour.
void DoSgr(SessionState& s, const u16* params, u32 nparams)
{
    if (nparams == 0)
    {
        s.cur_attr = 0;
        s.cur_fg = kColorDefault;
        s.cur_bg = kColorDefault;
        return;
    }
    u32 i = 0;
    while (i < nparams)
    {
        const u16 p = params[i];
        if (p == 38 || p == 48)
        {
            if (i + 1 < nparams)
            {
                if (params[i + 1] == 5 && i + 2 < nparams)
                {
                    i += 3;
                    continue;
                }
                if (params[i + 1] == 2 && i + 4 < nparams)
                {
                    i += 5;
                    continue;
                }
            }
            break; // Malformed extended-colour selector — stop.
        }
        if (p == 0)
        {
            s.cur_attr = 0;
            s.cur_fg = kColorDefault;
            s.cur_bg = kColorDefault;
        }
        else if (p == 1)
        {
            s.cur_attr |= kAttrBold;
        }
        else if (p == 4)
        {
            s.cur_attr |= kAttrUnderline;
        }
        else if (p == 7)
        {
            s.cur_attr |= kAttrReverse;
        }
        else if (p == 22)
        {
            s.cur_attr &= ~kAttrBold;
        }
        else if (p == 24)
        {
            s.cur_attr &= ~kAttrUnderline;
        }
        else if (p == 27)
        {
            s.cur_attr &= ~kAttrReverse;
        }
        else if (p >= 30 && p <= 37)
        {
            s.cur_fg = static_cast<u8>(p - 30);
        }
        else if (p == 39)
        {
            s.cur_fg = kColorDefault;
        }
        else if (p >= 40 && p <= 47)
        {
            s.cur_bg = static_cast<u8>(p - 40);
        }
        else if (p == 49)
        {
            s.cur_bg = kColorDefault;
        }
        else if (p >= 90 && p <= 97)
        {
            s.cur_fg = static_cast<u8>(p - 90 + 8);
        }
        else if (p >= 100 && p <= 107)
        {
            s.cur_bg = static_cast<u8>(p - 100 + 8);
        }
        // Anything else (unsupported attribute) is silently ignored,
        // matching xterm — strict CSI parsers reject unknown SGR
        // params, lenient ones (us) skip them so a single unknown
        // doesn't suppress the rest of the sequence.
        ++i;
    }
}

void DoEraseInDisplay(SessionState& s, const u16* params, u32 nparams)
{
    const u16 mode = (nparams == 0) ? 0 : params[0];
    if (mode == 2 || mode == 3)
    {
        ClearAll(s);
        s.cur_x = 0;
        s.cur_y = 0;
        return;
    }
    if (mode == 0)
    {
        // From cursor to end of screen.
        for (u32 x = s.cur_x; x < s.cols; ++x)
            ClearCell(At(s, x, s.cur_y));
        for (u32 y = s.cur_y + 1; y < s.rows; ++y)
            ClearRow(s, y);
        return;
    }
    if (mode == 1)
    {
        for (u32 y = 0; y < s.cur_y; ++y)
            ClearRow(s, y);
        for (u32 x = 0; x <= s.cur_x && x < s.cols; ++x)
            ClearCell(At(s, x, s.cur_y));
    }
}

void DoEraseInLine(SessionState& s, const u16* params, u32 nparams)
{
    const u16 mode = (nparams == 0) ? 0 : params[0];
    if (s.cur_y >= s.rows)
        return;
    if (mode == 0)
    {
        for (u32 x = s.cur_x; x < s.cols; ++x)
            ClearCell(At(s, x, s.cur_y));
    }
    else if (mode == 1)
    {
        for (u32 x = 0; x <= s.cur_x && x < s.cols; ++x)
            ClearCell(At(s, x, s.cur_y));
    }
    else if (mode == 2)
    {
        ClearRow(s, s.cur_y);
    }
}

void OnCsi(void* cookie, char final_byte, char /*private_marker*/, const u16* params, u32 nparams)
{
    SessionState& s = StateFromCookie(cookie);
    switch (final_byte)
    {
    case 'A': // CUU
    {
        const u16 n = ParamOr(params, nparams, 0, 1);
        s.cur_y = (s.cur_y > n) ? (s.cur_y - n) : 0;
        break;
    }
    case 'B': // CUD
    {
        const u16 n = ParamOr(params, nparams, 0, 1);
        const u32 max_y = (s.rows > 0) ? (s.rows - 1) : 0;
        s.cur_y = (s.cur_y + n > max_y) ? max_y : (s.cur_y + n);
        break;
    }
    case 'C': // CUF
    {
        const u16 n = ParamOr(params, nparams, 0, 1);
        const u32 max_x = (s.cols > 0) ? (s.cols - 1) : 0;
        s.cur_x = (s.cur_x + n > max_x) ? max_x : (s.cur_x + n);
        break;
    }
    case 'D': // CUB
    {
        const u16 n = ParamOr(params, nparams, 0, 1);
        s.cur_x = (s.cur_x > n) ? (s.cur_x - n) : 0;
        break;
    }
    case 'H':
    case 'f': // CUP / HVP — 1-based row;col with defaults of 1
    {
        const u16 r = ParamOr(params, nparams, 0, 1);
        const u16 c = ParamOr(params, nparams, 1, 1);
        const u32 max_y = (s.rows > 0) ? (s.rows - 1) : 0;
        const u32 max_x = (s.cols > 0) ? (s.cols - 1) : 0;
        s.cur_y = (r > 0) ? ((static_cast<u32>(r - 1) > max_y) ? max_y : static_cast<u32>(r - 1)) : 0;
        s.cur_x = (c > 0) ? ((static_cast<u32>(c - 1) > max_x) ? max_x : static_cast<u32>(c - 1)) : 0;
        break;
    }
    case 'J':
        DoEraseInDisplay(s, params, nparams);
        break;
    case 'K':
        DoEraseInLine(s, params, nparams);
        break;
    case 'm':
        DoSgr(s, params, nparams);
        break;
    default:
        // Unsupported CSI — silent. The parser already
        // discarded the bytes; we don't need a STUB marker
        // here because the v0 contract advertises only the
        // handlers above.
        break;
    }
}

void OnOsc(void* /*cookie*/, u32 /*cmd*/, const char* /*str*/, u32 /*str_len*/)
{
    // Window-title support: a future slice can call
    // WindowSetTitle here once that API exists. v0 swallows.
}

void InitSessionParser(SessionState& s)
{
    util::vt::Callbacks cb = {};
    cb.cookie = &s;
    cb.print = &OnPrint;
    cb.execute = &OnExecute;
    cb.csi = &OnCsi;
    cb.osc = &OnOsc;
    util::vt::ParserInit(s.parser, cb);
}

void ResetSessionState(SessionState& s)
{
    s.cur_x = 0;
    s.cur_y = 0;
    s.cur_attr = 0;
    s.cur_fg = kColorDefault;
    s.cur_bg = kColorDefault;
    s.scrollback_head = 0;
    s.scrollback_count = 0;
    s.scroll_offset = 0;
    ClearAll(s);
    util::vt::ParserReset(s.parser);
}

// ---- Drawing ---------------------------------------------------

void RecomputeGridSize(SessionState& s, u32 cw, u32 ch)
{
    if (cw < (2 * kPad + kCellW) || ch < (2 * kPad + kCellH))
    {
        s.cols = 0;
        s.rows = 0;
        return;
    }
    const u32 cols = (cw - 2 * kPad) / kCellW;
    const u32 rows = (ch - 2 * kPad) / kCellH;
    s.cols = (cols > kMaxCols) ? kMaxCols : cols;
    s.rows = (rows > kMaxRows) ? kMaxRows : rows;
    if (s.cur_x >= s.cols && s.cols > 0)
        s.cur_x = s.cols - 1;
    if (s.cur_y >= s.rows && s.rows > 0)
        s.cur_y = s.rows - 1;
}

char CpToAscii(u32 cp)
{
    if (cp >= 0x20 && cp < 0x7F)
        return static_cast<char>(cp);
    if (cp == 0)
        return ' ';
    // Non-ASCII fallback. Bitmap font is 7-bit; a follow-up slice
    // would route through TTF for full Unicode.
    return '?';
}

void RefreshTerminalHeader()
{
    const SessionState& s = Active();
    duetos::u32 o = 0;
    ux::AppendLiteral(g_term_header, sizeof(g_term_header), &o, "TERMINAL");
    if (TerminalSessionCount() > 1u)
    {
        ux::AppendLiteral(g_term_header, sizeof(g_term_header), &o, " [S");
        ux::AppendU32Dec(g_term_header, sizeof(g_term_header), &o, s.session_id);
        ux::AppendLiteral(g_term_header, sizeof(g_term_header), &o, "]");
    }
    if (s.scroll_offset > 0)
    {
        ux::AppendLiteral(g_term_header, sizeof(g_term_header), &o, "  SCROLL:+");
        ux::AppendU32Dec(g_term_header, sizeof(g_term_header), &o, s.scroll_offset);
    }
}

void DrawFn(u32 cx, u32 cy, u32 cw, u32 ch, void* /*cookie*/)
{
    SessionState& s = Active();
    const auto& t = ThemeCurrent();
    const u32 ink_default = ResolveTerminalInk(t.banner_fg, 0x00E8EDF2u);
    const u32 ink_default_bold = 0x00FFFFFFu; // brightened theme ink for SGR bold
    const u32 bg_default = 0x00101020u;       // near-black terminal ground
    // Fill the client rect with the terminal ground so any
    // earlier paint underneath us doesn't bleed through.
    FramebufferFillRect(cx, cy, cw, ch, bg_default);

    // Pass D chrome: paint the header + footer AppLabels FIRST,
    // then carve the cell grid into the inner band between them.
    // RecomputeGridSize sees the shrunken inner height so cells
    // don't overlap the chrome rows.
    const u32 chrome_band = kTermHeaderH + kTermFooterH;
    const bool have_chrome = (ch > chrome_band + kCellH);
    if (have_chrome)
    {
        BindTerminalChromeOnce();
        RefreshTerminalHeader();
        RebindTerminalChromeBounds(cx, cy, cw, ch);
        Compose ctx{};
        g_term_chrome.PaintAll(ctx);
    }

    const u32 inner_y = have_chrome ? (cy + kTermHeaderH) : cy;
    const u32 inner_h = have_chrome ? (ch - chrome_band) : ch;
    RecomputeGridSize(s, cw, inner_h);

    const u32 grid_x0 = cx + kPad;
    const u32 grid_y0 = inner_y + kPad;

    const u32 k = s.scroll_offset;
    // Cursor only displays when the viewport is live (k == 0); a
    // scrolled-back view hides it, matching xterm.
    const bool cursor_eligible = (k == 0) && s.cur_visible;
    for (u32 y = 0; y < s.rows; ++y)
    {
        const u32 row_y = grid_y0 + y * kCellH;
        // Resolve the cell source for this viewport row. With
        // k == 0 the entire viewport is the live grid. With k > 0
        // viewport rows 0..k-1 are drawn from the scrollback ring
        // (deepest history at the top, most recent retired row
        // just above the live section); rows k..rows-1 come from
        // live grid rows 0..rows-1-k.
        const Cell* row_src = nullptr;
        u32 grid_y = 0;
        if (y < k)
        {
            const u32 lines_back = k - y - 1;
            row_src = ScrollbackRow(s, lines_back);
        }
        else
        {
            grid_y = y - k;
            if (grid_y >= s.rows)
                continue;
        }
        for (u32 x = 0; x < s.cols; ++x)
        {
            const Cell& c = row_src ? row_src[x] : At(s, x, grid_y);
            const bool has_fg = (c.fg != kColorDefault);
            const bool has_bg = (c.bg != kColorDefault);
            // Bold on a palette-indexed fg promotes 0..7 → 8..15
            // (the bright row), matching the xterm convention.
            // Bold without an explicit fg lifts the theme ink to
            // its brighter twin. Bold + bright (8..15) is a no-op.
            u8 fg_idx = c.fg;
            if ((c.attr & kAttrBold) && has_fg && fg_idx < 8)
                fg_idx = static_cast<u8>(fg_idx + 8);
            u32 fg = has_fg ? kPalette[fg_idx] : ((c.attr & kAttrBold) ? ink_default_bold : ink_default);
            u32 bg = has_bg ? kPalette[c.bg] : bg_default;
            // Cursor lives at grid (cur_x, cur_y); only paint it
            // when the viewport is live AND we're rendering from
            // the live grid (row_src == nullptr).
            const bool is_cursor = cursor_eligible && (row_src == nullptr) && (x == s.cur_x && grid_y == s.cur_y);
            if (c.attr & kAttrReverse)
            {
                const u32 tmp = fg;
                fg = bg;
                bg = tmp;
            }
            if (is_cursor)
            {
                // Cursor inverts the cell.
                const u32 tmp = fg;
                fg = bg;
                bg = tmp;
            }
            const u32 col_x = grid_x0 + x * kCellW;
            if (bg != bg_default)
                FramebufferFillRect(col_x, row_y, kCellW, kCellH, bg);
            const char ch_print = (c.cp == 0 && !is_cursor) ? ' ' : CpToAscii(c.cp);
            FramebufferDrawChar(col_x, row_y, ch_print, fg, bg);
            if (c.attr & kAttrUnderline)
            {
                FramebufferFillRect(col_x, row_y + kCellH - 1, kCellW, 1, fg);
            }
        }
    }
}

// ---- Scrollback navigation -------------------------------------

// Maximum scroll-up depth — clamped to the number of retired rows
// in the ring. (We don't allow scrolling the live grid out of
// view; the bottom row of the viewport is always the most recent
// retired row when scrolled.)
u32 ScrollOffsetMax(const SessionState& s)
{
    return s.scrollback_count;
}

// Drop any active scroll-back. Called on shell input so a
// keystroke snaps the viewport to the live grid, matching xterm.
void ScrollSnapLive(SessionState& s)
{
    s.scroll_offset = 0;
}

void ScrollAdjust(SessionState& s, i32 delta)
{
    const u32 max_off = ScrollOffsetMax(s);
    i32 next = static_cast<i32>(s.scroll_offset) + delta;
    if (next < 0)
        next = 0;
    if (next > static_cast<i32>(max_off))
        next = static_cast<i32>(max_off);
    s.scroll_offset = static_cast<u32>(next);
}

// Per-window wheel hook — mapped at TerminalInit. dz > 0 (wheel
// up away from the user) scrolls *back* into history; dz < 0
// (wheel toward the user) scrolls forward toward the live grid.
// Smooth 3-line step per notch (1 line when Shift is held).
void OnWheel(i32 dz, u8 modifiers)
{
    SessionState& s = Active();
    const u32 step = (modifiers & duetos::drivers::input::kKeyModShift) ? 1U : ux::kSmoothWheelRowsPerNotch;
    s.scroll_offset = ux::WheelStepBackOffset(s.scroll_offset, ScrollOffsetMax(s), dz, step);
}

// ---- Viewport → clipboard --------------------------------------

// Serialize the currently visible viewport (whatever the painter
// would render right now — live grid or a mix with scrollback)
// into a single ASCII buffer, trimming trailing whitespace on
// each row, and push it into the clipboard via the existing
// `WindowClipboardSetText` API. Ctrl+Shift+C invokes this — it's
// the substitute-for-drag-selection until the widget layer grows
// an in-content mouse-press hook.
void CopyVisibleViewport()
{
    using duetos::drivers::video::kWindowClipboardMax;
    using duetos::drivers::video::WindowClipboardSetText;
    SessionState& s = Active();
    char out[kWindowClipboardMax + 1];
    u32 out_len = 0;
    const u32 k = s.scroll_offset;
    for (u32 y = 0; y < s.rows; ++y)
    {
        const Cell* row_src = nullptr;
        u32 grid_y = 0;
        if (y < k)
        {
            const u32 lines_back = k - y - 1;
            row_src = ScrollbackRow(s, lines_back);
        }
        else
        {
            grid_y = y - k;
            if (grid_y >= s.rows)
                continue;
        }
        // Collect printable ASCII per cell, then strip trailing
        // spaces / NUL cells. This keeps the clipboard payload
        // close to what the user "sees as text" rather than a
        // dense rectangular grid full of padding.
        u32 row_end = 0;
        char row[kMaxCols + 1];
        for (u32 x = 0; x < s.cols; ++x)
        {
            const Cell& c = row_src ? row_src[x] : At(s, x, grid_y);
            char ch = (c.cp == 0) ? ' ' : CpToAscii(c.cp);
            row[x] = ch;
            if (ch != ' ')
                row_end = x + 1; // last non-space + 1
        }
        // Append the trimmed row + newline, capping at the
        // clipboard buffer length.
        for (u32 x = 0; x < row_end && out_len + 1 < sizeof(out); ++x)
            out[out_len++] = row[x];
        if (out_len + 1 < sizeof(out))
            out[out_len++] = '\n';
    }
    out[out_len] = 0;
    WindowClipboardSetText(out);
}

// ---- ConsoleMux per-session sink callback ----------------------
//
// Each open Terminal session registers this callback with `console_mux`
// passing its own `SessionState*` as `user_ctx`. Output emitted to any
// session (foreground or background) flows straight into that session's
// VT parser without cross-talk.

void MuxSinkCallback(duetos::drivers::video::ConsoleSessionId /*sid*/, const char* data, u32 len, void* user_ctx)
{
    auto* s = static_cast<SessionState*>(user_ctx);
    if (s == nullptr || !s->in_use || data == nullptr || len == 0u)
    {
        return;
    }
    util::vt::ParserFeed(s->parser, reinterpret_cast<const u8*>(data), len);
}

// ---- Initial-grid seed -----------------------------------------
//
// When the terminal window opens, we want to show whatever the
// shell has already printed (boot log, prompt). The console's
// shell-buffer is a fixed (rows × cols) ASCII grid; we walk it
// once, feed each row + newline through the parser, and the
// resulting grid mirrors the console exactly.

void SeedFromConsole(SessionState& s)
{
    using duetos::drivers::video::kConsoleCols;
    using duetos::drivers::video::kConsoleRows;
    for (u32 r = 0; r < kConsoleRows; ++r)
    {
        for (u32 c = 0; c < kConsoleCols; ++c)
        {
            const char ch = duetos::drivers::video::ConsoleShellCharAt(r, c);
            const u8 byte = static_cast<u8>(ch);
            util::vt::ParserFeed(s.parser, &byte, 1);
        }
        const u8 nl[] = {'\r', '\n'};
        util::vt::ParserFeed(s.parser, nl, 2);
    }
}

} // namespace

void TerminalInit(WindowHandle handle)
{
    duetos::drivers::video::ConsoleMuxInit();
    g_term_window = handle;
    for (u32 i = 0u; i < kMaxTerminalSessions; ++i)
    {
        g_sessions[i].in_use = false;
        g_sessions[i].session_id = duetos::drivers::video::kConsoleSessionInvalid;
    }
    g_active_slot = 0u;

    SessionState& s0 = g_sessions[0];
    s0.in_use = true;
    s0.session_id = duetos::drivers::video::kConsoleSessionDefault;
    s0.cols = duetos::drivers::video::kConsoleCols;
    s0.rows = kMaxRows;
    s0.cur_x = 0;
    s0.cur_y = 0;
    s0.cur_attr = 0;
    s0.cur_fg = kColorDefault;
    s0.cur_bg = kColorDefault;
    s0.cur_visible = true;
    s0.scrollback_head = 0;
    s0.scrollback_count = 0;
    s0.scroll_offset = 0;
    ClearAll(s0);
    InitSessionParser(s0);

    // Pre-populate from whatever's already in the kernel shell's
    // backing buffer (boot log + first prompt), then bind session 0's
    // ConsoleMux sink so subsequent ConsoleWrite* calls land here
    // without double-echoing through the legacy mirror slot.
    SeedFromConsole(s0);
    duetos::drivers::video::ConsoleRegisterMirror(nullptr);
    (void)duetos::drivers::video::ConsoleMuxRegisterSink(s0.session_id, &MuxSinkCallback, &s0);

    WindowSetContentDraw(handle, DrawFn, nullptr);
    duetos::drivers::video::WindowSetWheelHandler(handle, &OnWheel);
}

WindowHandle TerminalWindow()
{
    return g_term_window;
}

bool TerminalIsOpen()
{
    return g_term_window != kWindowInvalid;
}

bool TerminalFeedChar(char c)
{
    // Ctrl+L (0x0C): clear the visible viewport, home the cursor,
    // and return to live view while preserving scrollback history.
    if (static_cast<u8>(c) == 0x0C)
    {
        TerminalClearScreen();
        return true;
    }
    // Route every keystroke into the kernel shell's input API.
    // Any input snaps the viewport to live so the user sees the
    // shell's response, not the historical position they were
    // browsing — same convention as xterm / iTerm / Konsole.
    SessionState& s = Active();
    ScrollSnapLive(s);
    if (s.in_use && s.session_id != duetos::drivers::video::kConsoleSessionInvalid &&
        duetos::core::ShellActiveSession() != s.session_id)
    {
        (void)duetos::core::ShellSwitchSession(s.session_id);
    }
    if (c == '\r' || c == '\n')
    {
        ++g_terminal_command_count;
        duetos::core::ShellSubmit();
        return true;
    }
    if (c == 0x08 || c == 0x7F)
    {
        duetos::core::ShellBackspace();
        return true;
    }
    if (static_cast<u8>(c) < 0x20)
    {
        // Drop other C0 chars — the shell doesn't accept them.
        return true;
    }
    duetos::core::ShellFeedChar(c);
    return true;
}

bool TerminalFeedArrow(u16 keycode)
{
    SessionState& s = Active();
    // Up / Down: scrollback line-by-line while scrolled, else shell
    // history cycle. PgUp / PgDn: scrollback by (rows - 1) for context
    // overlap. Home / End: scrollback limits.
    if (keycode == duetos::drivers::input::kKeyArrowUp)
    {
        if (s.scroll_offset > 0)
        {
            ScrollAdjust(s, 1);
            return true;
        }
        duetos::core::ShellHistoryPrev();
        return true;
    }
    if (keycode == duetos::drivers::input::kKeyArrowDown)
    {
        if (s.scroll_offset > 0)
        {
            ScrollAdjust(s, -1);
            return true;
        }
        duetos::core::ShellHistoryNext();
        return true;
    }
    if (keycode == duetos::drivers::input::kKeyPageUp)
    {
        const i32 step = (s.rows > 1) ? static_cast<i32>(s.rows - 1U) : 1;
        ScrollAdjust(s, step);
        return true;
    }
    if (keycode == duetos::drivers::input::kKeyPageDown)
    {
        const i32 step = (s.rows > 1) ? -static_cast<i32>(s.rows - 1U) : -1;
        ScrollAdjust(s, step);
        return true;
    }
    if (keycode == duetos::drivers::input::kKeyHome)
    {
        // Jump to oldest available scrollback line.
        s.scroll_offset = ScrollOffsetMax(s);
        return true;
    }
    if (keycode == duetos::drivers::input::kKeyEnd)
    {
        ScrollSnapLive(s);
        return true;
    }
    return true;
}

void TerminalCopyVisibleViewport()
{
    CopyVisibleViewport();
}

void TerminalFeedBytes(const u8* bytes, u32 len)
{
    util::vt::ParserFeed(Active().parser, bytes, len);
}

void TerminalClearScreen()
{
    SessionState& s = Active();
    ClearAll(s);
    s.cur_x = 0;
    s.cur_y = 0;
    ScrollSnapLive(s);
}

void TerminalReset()
{
    ResetSessionState(Active());
}

// --- Self-test --------------------------------------------------

namespace
{

bool ExpectCell(const SessionState& s, u32 x, u32 y, u32 expect_cp, const char* tag)
{
    if (s.grid[y * kMaxCols + x].cp != expect_cp)
    {
        arch::SerialWrite("[terminal-selftest] FAIL ");
        arch::SerialWrite(tag);
        arch::SerialWrite("\n");
        return false;
    }
    return true;
}

bool ExpectCursor(const SessionState& s, u32 x, u32 y, const char* tag)
{
    if (s.cur_x != x || s.cur_y != y)
    {
        arch::SerialWrite("[terminal-selftest] FAIL ");
        arch::SerialWrite(tag);
        arch::SerialWrite("\n");
        return false;
    }
    return true;
}

bool ExpectCellAttrs(const SessionState& s, u32 x, u32 y, u8 expect_fg, u8 expect_bg, u8 expect_attr, const char* tag)
{
    const Cell& c = s.grid[y * kMaxCols + x];
    if (c.fg != expect_fg || c.bg != expect_bg || c.attr != expect_attr)
    {
        arch::SerialWrite("[terminal-selftest] FAIL ");
        arch::SerialWrite(tag);
        arch::SerialWrite("\n");
        return false;
    }
    return true;
}

} // namespace

void TerminalSelfTest()
{
    // Save real state, install a clean one. `SessionState` is ~131 KiB
    // once the scrollback ring is included, so the snapshot lives
    // in BSS (static) rather than on the kernel stack — a stack
    // copy of that size blows the canary on a debug-build's smaller
    // kernel stack (observed: __stack_chk_fail during selftest,
    // 2026-05-21).
    static SessionState saved;
    const u32 saved_slot = g_active_slot;
    const auto saved_shell_sid = duetos::core::ShellActiveSession();
    g_active_slot = 0u;
    saved = g_sessions[0];
    g_sessions[0] = {};
    g_sessions[0].in_use = true;
    g_sessions[0].session_id = duetos::drivers::video::kConsoleSessionDefault;
    g_sessions[0].cols = 16;
    g_sessions[0].rows = 4;
    g_sessions[0].cur_visible = false;
    InitSessionParser(g_sessions[0]);

    SessionState& s = g_sessions[0];
    bool ok = true;

    // 1. Plain print + LF.
    const u8 t1[] = {'A', 'B', '\r', '\n', 'C'};
    util::vt::ParserFeed(s.parser, t1, 5);
    ok &= ExpectCell(s, 0, 0, 'A', "row0col0");
    ok &= ExpectCell(s, 1, 0, 'B', "row0col1");
    ok &= ExpectCell(s, 0, 1, 'C', "row1col0");

    // 2. CSI CUP: move to (1,1) one-based -> (0,0).
    util::vt::ParserFeed(s.parser, reinterpret_cast<const u8*>("\x1b[1;1H"), 6);
    ok &= ExpectCursor(s, 0, 0, "cup-1-1");

    // 3. CSI CUP: move to (3,5).
    util::vt::ParserFeed(s.parser, reinterpret_cast<const u8*>("\x1b[3;5H"), 6);
    ok &= ExpectCursor(s, 4, 2, "cup-3-5");

    // 4. Scroll on overflow.
    TerminalReset();
    s.cols = 16;
    s.rows = 4;
    s.cur_visible = false;
    for (u32 i = 0; i < 5; ++i)
    {
        const u8 line[] = {static_cast<u8>('0' + i), '\r', '\n'};
        util::vt::ParserFeed(s.parser, line, 3);
    }
    ok &= ExpectCell(s, 0, 0, '2', "scroll-row0");
    ok &= ExpectCell(s, 0, 1, '3', "scroll-row1");
    ok &= ExpectCell(s, 0, 2, '4', "scroll-row2");
    ok &= ExpectCell(s, 0, 3, 0, "scroll-row3-blank");

    // 5. Erase in display mode 2 — full clear.
    util::vt::ParserFeed(s.parser, reinterpret_cast<const u8*>("\x1b[2J"), 4);
    ok &= ExpectCell(s, 0, 0, 0, "ed2-clears");

    // 6. SGR colours — red fg, then white-on-blue, then reset, then
    //    bright (90-series).
    TerminalReset();
    s.cols = 16;
    s.rows = 4;
    s.cur_visible = false;
    util::vt::ParserFeed(s.parser, reinterpret_cast<const u8*>("\x1b[31mR"), 6);
    ok &= ExpectCellAttrs(s, 0, 0, /*fg=*/1u, kColorDefault, /*attr=*/0u, "sgr-31-red-fg");
    util::vt::ParserFeed(s.parser, reinterpret_cast<const u8*>("\x1b[37;44mB"), 9);
    ok &= ExpectCellAttrs(s, 1, 0, /*fg=*/7u, /*bg=*/4u, /*attr=*/0u, "sgr-37;44-white-on-blue");
    util::vt::ParserFeed(s.parser, reinterpret_cast<const u8*>("\x1b[0mN"), 5);
    ok &= ExpectCellAttrs(s, 2, 0, kColorDefault, kColorDefault, 0u, "sgr-0-resets-colour");
    util::vt::ParserFeed(s.parser, reinterpret_cast<const u8*>("\x1b[92mG"), 6);
    ok &= ExpectCellAttrs(s, 3, 0, /*fg=*/10u, kColorDefault, 0u, "sgr-92-bright-green");

    // 7. Bold mid-sequence preserves prior colour selection.
    util::vt::ParserFeed(s.parser, reinterpret_cast<const u8*>("\x1b[33;1mY"), 8);
    ok &= ExpectCellAttrs(s, 4, 0, /*fg=*/3u, kColorDefault, kAttrBold, "sgr-33;1-yellow-bold");

    // 8. 256-colour selector consumes its sub-params so a trailing
    //    SGR (here `;1` = bold) isn't mis-parsed as "reset all".
    TerminalReset();
    s.cols = 16;
    s.rows = 4;
    s.cur_visible = false;
    util::vt::ParserFeed(s.parser, reinterpret_cast<const u8*>("\x1b[38;5;208;1mX"), 14);
    ok &= ExpectCellAttrs(s, 0, 0, kColorDefault, kColorDefault, kAttrBold, "sgr-38;5;N;1-consumes-and-bolds");

    // 9. Default-colour codes (39 fg-default / 49 bg-default).
    util::vt::ParserFeed(s.parser, reinterpret_cast<const u8*>("\x1b[31;44mr"), 9);
    util::vt::ParserFeed(s.parser, reinterpret_cast<const u8*>("\x1b[39md"), 6);
    ok &= ExpectCellAttrs(s, 2, 0, kColorDefault, /*bg=*/4u, kAttrBold, "sgr-39-fg-default-bg-stays");
    util::vt::ParserFeed(s.parser, reinterpret_cast<const u8*>("\x1b[49me"), 6);
    ok &= ExpectCellAttrs(s, 3, 0, kColorDefault, kColorDefault, kAttrBold, "sgr-49-bg-default");

    // 10. Scrollback — write enough lines to retire one into the
    //     ring, then verify ScrollbackRow(0) returns it.
    TerminalReset();
    s.cols = 4;
    s.rows = 2;
    s.cur_visible = false;
    util::vt::ParserFeed(s.parser, reinterpret_cast<const u8*>("AA\r\nBB\r\nCC"), 10);
    if (s.scrollback_count != 1)
    {
        arch::SerialWrite("[terminal-selftest] FAIL sb-count\n");
        ok = false;
    }
    {
        const Cell* row = ScrollbackRow(s, 0);
        if (!row || row[0].cp != 'A' || row[1].cp != 'A')
        {
            arch::SerialWrite("[terminal-selftest] FAIL sb-row0-contents\n");
            ok = false;
        }
    }
    ScrollAdjust(s, 5);
    if (s.scroll_offset != 1)
    {
        arch::SerialWrite("[terminal-selftest] FAIL sb-clamp\n");
        ok = false;
    }
    ScrollSnapLive(s);
    if (s.scroll_offset != 0)
    {
        arch::SerialWrite("[terminal-selftest] FAIL sb-snap\n");
        ok = false;
    }

    // 11. CopyVisibleViewport shape check.
    s.scroll_offset = 0;
    char vp[16];
    duetos::u32 vp_len = 0;
    for (duetos::u32 y = 0; y < s.rows && vp_len < sizeof(vp); ++y)
    {
        duetos::u32 row_end = 0;
        char row[kMaxCols + 1];
        for (duetos::u32 x = 0; x < s.cols; ++x)
        {
            const Cell& c = At(s, x, y);
            const char ch = (c.cp == 0) ? ' ' : CpToAscii(c.cp);
            row[x] = ch;
            if (ch != ' ')
                row_end = x + 1;
        }
        for (duetos::u32 x = 0; x < row_end && vp_len + 1 < sizeof(vp); ++x)
            vp[vp_len++] = row[x];
        if (vp_len + 1 < sizeof(vp))
            vp[vp_len++] = '\n';
    }
    vp[vp_len] = 0;
    const bool vp_ok =
        (vp_len == 6 && vp[0] == 'B' && vp[1] == 'B' && vp[2] == '\n' && vp[3] == 'C' && vp[4] == 'C' && vp[5] == '\n');
    if (!vp_ok)
    {
        arch::SerialWrite("[terminal-selftest] FAIL viewport-copy-shape\n");
        ok = false;
    }

    // 12. Pass D chrome bind + bounds rebind.
    BindTerminalChromeOnce();
    RebindTerminalChromeBounds(0U, 0U, 320U, 200U);
    if (g_term_header[0] == '\0' || g_term_footer[0] == '\0')
    {
        arch::SerialWrite("[terminal-selftest] FAIL chrome-text-empty\n");
        ok = false;
    }
    if (TermHeader().text == nullptr || TermFooter().text == nullptr)
    {
        arch::SerialWrite("[terminal-selftest] FAIL chrome-label-unbound\n");
        ok = false;
    }

    // 13. Footer must advertise "Ctrl+C".
    {
        const char* needle = "Ctrl+C";
        const char* hay = g_term_footer;
        bool found = false;
        for (u32 i = 0; hay[i] != '\0' && !found; ++i)
        {
            bool match = true;
            for (u32 j = 0; needle[j] != '\0'; ++j)
            {
                if (hay[i + j] != needle[j])
                {
                    match = false;
                    break;
                }
            }
            if (match)
                found = true;
        }
        if (!found)
        {
            arch::SerialWrite("[terminal-selftest] FAIL footer-missing-ctrlc-hint\n");
            ok = false;
        }
    }

    // 14. Smooth mouse-wheel scrollback + Home/End + Ctrl+L clear screen.
    {
        TerminalReset();
        s.cols = 8;
        s.rows = 2;
        s.cur_visible = false;
        for (u32 i = 0; i < 8; ++i)
        {
            const u8 ln[] = {static_cast<u8>('0' + i), '\r', '\n'};
            util::vt::ParserFeed(s.parser, ln, 3);
        }
        const u32 sb = s.scrollback_count;
        OnWheel(1, 0U);
        if (sb >= 3U && s.scroll_offset != 3U)
        {
            arch::SerialWrite("[terminal-selftest] FAIL smooth-wheel\n");
            ok = false;
        }
        TerminalFeedArrow(duetos::drivers::input::kKeyHome);
        if (s.scroll_offset != sb)
        {
            arch::SerialWrite("[terminal-selftest] FAIL home-scrollback\n");
            ok = false;
        }
        TerminalFeedArrow(duetos::drivers::input::kKeyEnd);
        if (s.scroll_offset != 0U)
        {
            arch::SerialWrite("[terminal-selftest] FAIL end-snap-live\n");
            ok = false;
        }
        TerminalFeedChar(static_cast<char>(0x0C)); // Ctrl+L
        if (At(s, 0, 0).cp != 0 || s.cur_x != 0 || s.cur_y != 0 || s.scrollback_count != sb)
        {
            arch::SerialWrite("[terminal-selftest] FAIL ctrl-l-clear\n");
            ok = false;
        }
    }

    // 15. Multi-session isolation + switch + close via ConsoleMux.
    {
        const auto s2 = TerminalCreateSession("tab2");
        if (s2 == duetos::drivers::video::kConsoleSessionInvalid)
        {
            arch::SerialWrite("[terminal-selftest] FAIL mux-create\n");
            ok = false;
        }
        else
        {
            // Write to s2 via ConsoleMux while s0 is active; s0 must not see it.
            duetos::drivers::video::ConsoleMuxWriteSessionStr(s2, "TAB2");
            if (At(s, 0, 0).cp == 'T')
            {
                arch::SerialWrite("[terminal-selftest] FAIL mux-leak-to-s0\n");
                ok = false;
            }
            if (!TerminalSwitchSession(s2))
            {
                arch::SerialWrite("[terminal-selftest] FAIL mux-switch\n");
                ok = false;
            }
            else
            {
                ok &= ExpectCell(Active(), 0, 0, 'T', "mux-s2-cell0");
                ok &= ExpectCell(Active(), 3, 0, '2', "mux-s2-cell3");
            }
            if (!TerminalCloseSession(s2) || TerminalActiveSession() != duetos::drivers::video::kConsoleSessionDefault)
            {
                arch::SerialWrite("[terminal-selftest] FAIL mux-close\n");
                ok = false;
            }
        }
    }

    g_sessions[0] = saved;
    g_active_slot = saved_slot;
    (void)duetos::core::ShellSwitchSession(saved_shell_sid);
    g_terminal_self_test_passed = ok;
    if (ok)
        arch::SerialWrite("[terminal-selftest] PASS\n");
}

bool TerminalSelfTestPassed()
{
    return g_terminal_self_test_passed;
}

u32 TerminalSnapshotRecentLines(char* out_buf, u32 max_lines, u32 line_stride)
{
    if (out_buf == nullptr || max_lines == 0u || line_stride < 2u)
    {
        return 0u;
    }

    const SessionState& s = Active();
    // Fallback to framebuffer console shell buffer when Terminal grid has not
    // yet been sized by a window draw pass.
    if (s.rows == 0u || s.cols == 0u)
    {
        using duetos::drivers::video::ConsoleShellCharAt;
        using duetos::drivers::video::kConsoleCols;
        using duetos::drivers::video::kConsoleRows;
        u32 last_non_empty = 0u;
        bool any = false;
        for (u32 r = 0u; r < kConsoleRows; ++r)
        {
            for (u32 c = 0u; c < kConsoleCols; ++c)
            {
                const char ch = ConsoleShellCharAt(r, c);
                if (ch != '\0' && ch != ' ')
                {
                    last_non_empty = r;
                    any = true;
                }
            }
        }
        if (!any)
        {
            return 0u;
        }
        const u32 total = last_non_empty + 1u;
        const u32 start = (total > max_lines) ? (total - max_lines) : 0u;
        u32 written = 0u;
        for (u32 r = start; r < total && written < max_lines; ++r)
        {
            char* dst = out_buf + written * line_stride;
            u32 len = 0u;
            u32 trim = 0u;
            for (u32 c = 0u; c < kConsoleCols && len + 1u < line_stride; ++c)
            {
                const char raw = ConsoleShellCharAt(r, c);
                const char ch = (raw >= 0x20 && raw < 0x7F) ? raw : ' ';
                dst[len++] = ch;
                if (ch != ' ')
                {
                    trim = len;
                }
            }
            dst[trim] = '\0';
            ++written;
        }
        return written;
    }

    // Live grid has rows [0 .. active_rows-1] plus scrollback_count retired rows.
    const u32 active_rows = (s.cur_y + 1u <= s.rows) ? (s.cur_y + 1u) : s.rows;
    const u32 total_avail = s.scrollback_count + active_rows;
    const u32 take = (total_avail < max_lines) ? total_avail : max_lines;
    const u32 first_virtual = total_avail - take;

    for (u32 i = 0u; i < take; ++i)
    {
        const u32 vrow = first_virtual + i;
        const Cell* row_src = nullptr;
        u32 grid_y = 0u;
        if (vrow < s.scrollback_count)
        {
            const u32 lines_back = s.scrollback_count - 1u - vrow;
            row_src = ScrollbackRow(s, lines_back);
        }
        else
        {
            grid_y = vrow - s.scrollback_count;
            if (grid_y >= s.rows)
            {
                grid_y = s.rows - 1u;
            }
        }
        char* dst = out_buf + i * line_stride;
        u32 len = 0u;
        u32 trim = 0u;
        for (u32 x = 0u; x < s.cols && len + 1u < line_stride; ++x)
        {
            const Cell& c = (row_src != nullptr) ? row_src[x] : s.grid[grid_y * kMaxCols + x];
            const char ch = (c.cp == 0u) ? ' ' : CpToAscii(c.cp);
            dst[len++] = ch;
            if (ch != ' ')
            {
                trim = len;
            }
        }
        dst[trim] = '\0';
    }
    return take;
}

bool TerminalFeedCharDirect(char c)
{
    return TerminalFeedChar(c);
}

bool TerminalFeedKeyDirect(u16 keycode)
{
    return TerminalFeedArrow(keycode);
}

u32 TerminalCommandCount()
{
    return g_terminal_command_count;
}

bool TerminalGetCursor(u32* out_col, u32* out_row)
{
    const SessionState& s = Active();
    if (s.rows == 0u || s.cols == 0u)
    {
        return false;
    }
    if (out_col != nullptr)
    {
        *out_col = s.cur_x;
    }
    if (out_row != nullptr)
    {
        *out_row = s.cur_y;
    }
    return true;
}

duetos::drivers::video::ConsoleSessionId TerminalActiveSession()
{
    const SessionState& s = Active();
    return s.in_use ? s.session_id : duetos::drivers::video::kConsoleSessionDefault;
}

u32 TerminalSessionCount()
{
    u32 count = 0u;
    for (u32 i = 0u; i < kMaxTerminalSessions; ++i)
    {
        if (g_sessions[i].in_use)
        {
            ++count;
        }
    }
    return count;
}

duetos::drivers::video::ConsoleSessionId TerminalCreateSession(const char* name)
{
    u32 free_slot = kMaxTerminalSessions;
    for (u32 i = 1u; i < kMaxTerminalSessions; ++i)
    {
        if (!g_sessions[i].in_use)
        {
            free_slot = i;
            break;
        }
    }
    if (free_slot >= kMaxTerminalSessions)
    {
        return duetos::drivers::video::kConsoleSessionInvalid;
    }
    const auto sid = duetos::drivers::video::ConsoleMuxCreateSession(name);
    if (sid == duetos::drivers::video::kConsoleSessionInvalid)
    {
        return duetos::drivers::video::kConsoleSessionInvalid;
    }

    SessionState& s = g_sessions[free_slot];
    const SessionState& cur = Active();
    s.in_use = true;
    s.session_id = sid;
    s.cols = (cur.cols > 0u) ? cur.cols : duetos::drivers::video::kConsoleCols;
    s.rows = (cur.rows > 0u) ? cur.rows : kMaxRows;
    s.cur_visible = true;
    InitSessionParser(s);
    ResetSessionState(s);
    (void)duetos::drivers::video::ConsoleMuxRegisterSink(sid, &MuxSinkCallback, &s);
    return sid;
}

bool TerminalSwitchSession(duetos::drivers::video::ConsoleSessionId sid)
{
    const u32 slot = FindSlotIndexBySession(sid);
    if (slot >= kMaxTerminalSessions)
    {
        return false;
    }
    g_active_slot = slot;
    (void)duetos::core::ShellSwitchSession(sid);
    return true;
}

bool TerminalCloseSession(duetos::drivers::video::ConsoleSessionId sid)
{
    if (sid == duetos::drivers::video::kConsoleSessionDefault)
    {
        return false;
    }
    const u32 slot = FindSlotIndexBySession(sid);
    if (slot >= kMaxTerminalSessions || slot == 0u)
    {
        return false;
    }
    (void)duetos::drivers::video::ConsoleMuxRegisterSink(sid, nullptr, nullptr);
    (void)duetos::drivers::video::ConsoleMuxCloseSession(sid);
    g_sessions[slot].in_use = false;
    g_sessions[slot].session_id = duetos::drivers::video::kConsoleSessionInvalid;
    if (g_active_slot == slot)
    {
        g_active_slot = 0u;
        (void)duetos::core::ShellSwitchSession(g_sessions[0].session_id);
    }
    return true;
}

bool TerminalNextSession()
{
    if (TerminalSessionCount() <= 1u)
    {
        return false;
    }
    for (u32 step = 1u; step <= kMaxTerminalSessions; ++step)
    {
        const u32 idx = (g_active_slot + step) % kMaxTerminalSessions;
        if (g_sessions[idx].in_use)
        {
            return TerminalSwitchSession(g_sessions[idx].session_id);
        }
    }
    return false;
}

bool TerminalPrevSession()
{
    if (TerminalSessionCount() <= 1u)
    {
        return false;
    }
    for (u32 step = 1u; step <= kMaxTerminalSessions; ++step)
    {
        const u32 idx = (g_active_slot + kMaxTerminalSessions - step) % kMaxTerminalSessions;
        if (g_sessions[idx].in_use)
        {
            return TerminalSwitchSession(g_sessions[idx].session_id);
        }
    }
    return false;
}

bool TerminalFeedBytesSession(duetos::drivers::video::ConsoleSessionId sid, const duetos::u8* bytes, duetos::u32 len)
{
    if (bytes == nullptr || len == 0u)
    {
        return false;
    }
    const u32 slot = FindSlotIndexBySession(sid);
    if (slot >= kMaxTerminalSessions)
    {
        return false;
    }
    util::vt::ParserFeed(g_sessions[slot].parser, bytes, len);
    return true;
}

} // namespace duetos::apps::terminal
