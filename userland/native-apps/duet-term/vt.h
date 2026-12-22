#ifndef DUET_TERM_VT_H
#define DUET_TERM_VT_H

/*
 * DuetOS -- duet-term VT100 / xterm terminal core.
 *
 * A byte-stream interpreter and a character-cell screen model with no
 * dependency on the window system, the PTY or a libc: the terminal client
 * (duet-term.c) feeds it the bytes it reads from the PTY master and paints
 * the cells; tests/host/test_duet_term_vt_lg.cpp feeds it the same bytes on
 * the build host. Header-only (every function is static) because a native
 * app is one translation unit, and so the host test compiles the exact code
 * that ships. Valid as C11 and as C++.
 *
 * What it implements:
 *   - UTF-8 decoding (malformed input becomes U+FFFD); cells hold a code
 *     point, and the client decides which ones its font can draw.
 *   - C0 controls, ESC and CSI sequences of VT100/VT220 plus the xterm
 *     set full-screen programs use: cursor movement, erase, insert/delete
 *     of characters and lines, scroll regions, origin / autowrap / insert
 *     modes, tab stops, SGR with 16, 256 and (mapped) 24-bit colours, the
 *     alternate screen, cursor save/restore, DEC special graphics, device
 *     status / attributes replies, OSC 0/2 window title, bracketed paste.
 *   - A scrollback ring for lines that leave the top of the primary screen.
 *   - Key encoding (cursor / editing / function keys with xterm modifier
 *     parameters, application cursor mode).
 *
 * What it leaves out (each is ignored, never misparsed -- the sequence is
 * consumed to its terminator):
 *   - GAP: double-width (CJK) and combining characters occupy one cell /
 *     are dropped -- revisit with a wcwidth table when the font has them.
 *   - GAP: mouse reporting modes are tracked (vt->mode_mouse) but no report
 *     is generated -- revisit when the client receives mouse messages.
 *   - GAP: resize does not reflow wrapped lines; it clips and pads.
 *
 * Ownership: the caller owns every buffer (the vt_t itself, both screens'
 * cell arrays and the scrollback array) and passes them to vt_init; the
 * core never allocates. Not thread-safe: one thread drives one vt_t.
 * Every index is bounds-checked against the fixed VT_MAX_* geometry, so no
 * input byte sequence can write outside the caller's arrays.
 */

#include <stddef.h>
#include <stdint.h>

/* The largest geometry. The client allocates its cell arrays and its pixel
 * buffer for this size once, and the kernel copies one pixel buffer per
 * presented frame, so the ceiling is deliberately moderate. */
#define VT_MAX_COLS 160
#define VT_MAX_ROWS 50
#define VT_MIN_COLS 20
#define VT_MIN_ROWS 4
#define VT_MAX_PARAMS 16
#define VT_TITLE_CAP 64
#define VT_REPLY_CAP 128
#define VT_OSC_CAP 96
#define VT_PARAM_MAX 9999U

/* Cells one screen needs: vt_init's `primary` and `alternate` arrays. */
#define VT_SCREEN_CELLS ((size_t)VT_MAX_ROWS * (size_t)VT_MAX_COLS)

#define VT_ATTR_BOLD 0x01U
#define VT_ATTR_DIM 0x02U
#define VT_ATTR_UNDERLINE 0x04U
#define VT_ATTR_REVERSE 0x08U
#define VT_ATTR_FG_DEFAULT 0x10U
#define VT_ATTR_BG_DEFAULT 0x20U
#define VT_ATTR_INVISIBLE 0x40U
#define VT_ATTR_ITALIC 0x80U

#define VT_REPLACEMENT 0xFFFDU

typedef struct vt_cell
{
    uint32_t ch;  /* Unicode code point; ' ' when blank */
    uint8_t fg;   /* 256-colour index, used unless VT_ATTR_FG_DEFAULT */
    uint8_t bg;   /* 256-colour index, used unless VT_ATTR_BG_DEFAULT */
    uint8_t attr; /* VT_ATTR_* */
    uint8_t reserved;
} vt_cell_t;

typedef struct vt_saved_cursor
{
    int row;
    int col;
    uint8_t fg;
    uint8_t bg;
    uint8_t attr;
    uint8_t origin;
    uint8_t autowrap;
    uint8_t charset_g[2];
    uint8_t charset_gl;
    uint8_t valid;
} vt_saved_cursor_t;

typedef struct vt_screen
{
    vt_cell_t* cells;                  /* VT_SCREEN_CELLS, caller-owned */
    uint16_t line_of_row[VT_MAX_ROWS]; /* screen row -> physical line: scrolling rotates this, not the cells */
    vt_saved_cursor_t saved;
} vt_screen_t;

enum
{
    VT_ST_GROUND = 0,
    VT_ST_ESC,
    VT_ST_ESC_INTERMEDIATE, /* ESC followed by 0x20..0x2F: one final byte ends it */
    VT_ST_CSI,
    VT_ST_CSI_IGNORE,
    VT_ST_OSC,
    VT_ST_STRING /* DCS / SOS / PM / APC: discarded up to ST */
};

typedef struct vt
{
    int rows;
    int cols;
    int row; /* cursor, 0-based */
    int col;
    int top; /* scroll region, inclusive rows */
    int bottom;
    uint8_t wrap_pending; /* the cursor sits past the last column; the next glyph wraps first */
    uint8_t fg;
    uint8_t bg;
    uint8_t attr;

    uint8_t mode_insert;          /* IRM */
    uint8_t mode_newline;         /* LNM: LF also returns the carriage */
    uint8_t mode_origin;          /* DECOM */
    uint8_t mode_autowrap;        /* DECAWM */
    uint8_t mode_cursor_visible;  /* DECTCEM */
    uint8_t mode_app_cursor;      /* DECCKM */
    uint8_t mode_app_keypad;      /* DECKPAM */
    uint8_t mode_bracketed_paste; /* xterm 2004 */
    uint8_t mode_reverse_screen;  /* DECSCNM */
    uint8_t mode_mouse;           /* 0, or the xterm tracking mode last enabled (1000 / 1002 / 1003 -> 1 / 2 / 3) */
    uint8_t cursor_style;         /* DECSCUSR parameter, 0..6 */
    uint8_t on_alt;               /* 1 while the alternate screen is shown */
    uint8_t charset_g[2];         /* G0 / G1: 0 = ASCII, 1 = DEC special graphics */
    uint8_t charset_gl;           /* which of G0 / G1 is invoked */

    vt_screen_t screen[2]; /* [0] primary, [1] alternate */

    vt_cell_t* sb_cells; /* sb_cap lines of VT_MAX_COLS cells, caller-owned; may be NULL */
    uint32_t sb_cap;
    uint32_t sb_head;   /* next line to write */
    uint32_t sb_count;  /* lines held, <= sb_cap */
    uint32_t sb_pushed; /* lines pushed since the client last cleared this (keeps a scrolled-back view anchored) */

    uint8_t state;
    uint8_t csi_private;      /* '?', '>', '=', '<' or 0 */
    uint8_t csi_intermediate; /* last 0x20..0x2F byte, or 0 */
    uint8_t esc_intermediate;
    uint8_t nparams;
    uint8_t string_esc; /* inside OSC / string: the previous byte was ESC */
    uint32_t params[VT_MAX_PARAMS];
    uint32_t sub_params; /* bit k: params[k] followed a ':', so it belongs to the parameter before it */

    uint8_t utf8_need;
    uint32_t utf8_cp;
    uint32_t utf8_min;
    uint32_t last_ch; /* last printed code point, for REP */

    uint16_t osc_len;
    char osc[VT_OSC_CAP];
    char title[VT_TITLE_CAP];
    uint8_t title_changed;

    uint16_t reply_len;
    uint8_t reply[VT_REPLY_CAP]; /* bytes the terminal owes the application (DSR, DA) */

    uint8_t tabs[VT_MAX_COLS];
    uint8_t bell;
    uint8_t dirty; /* the visible screen changed since the client last cleared this */
} vt_t;

/* ---------------------------------------------------------------- helpers */

static inline int vti_clampi(int v, int lo, int hi)
{
    return v < lo ? lo : (v > hi ? hi : v);
}

static inline vt_screen_t* vti_scr(vt_t* vt)
{
    return &vt->screen[vt->on_alt ? 1 : 0];
}

static inline vt_cell_t* vti_line(vt_t* vt, int row)
{
    vt_screen_t* s = vti_scr(vt);
    const unsigned line = (unsigned)s->line_of_row[vti_clampi(row, 0, VT_MAX_ROWS - 1)] % (unsigned)VT_MAX_ROWS;
    return s->cells + (size_t)line * (size_t)VT_MAX_COLS;
}

/* The cell an erase leaves behind: a space in the current background
 * (xterm "background colour erase"). */
static inline vt_cell_t vti_blank(const vt_t* vt)
{
    vt_cell_t c;
    c.ch = (uint32_t)' ';
    c.fg = vt->fg;
    c.bg = vt->bg;
    c.attr = (uint8_t)(vt->attr & (VT_ATTR_FG_DEFAULT | VT_ATTR_BG_DEFAULT));
    c.reserved = 0;
    return c;
}

static inline vt_cell_t vti_default_cell(void)
{
    vt_cell_t c;
    c.ch = (uint32_t)' ';
    c.fg = 7;
    c.bg = 0;
    c.attr = (uint8_t)(VT_ATTR_FG_DEFAULT | VT_ATTR_BG_DEFAULT);
    c.reserved = 0;
    return c;
}

static inline void vti_fill(vt_cell_t* cells, int from, int to_exclusive, vt_cell_t value)
{
    from = vti_clampi(from, 0, VT_MAX_COLS);
    to_exclusive = vti_clampi(to_exclusive, 0, VT_MAX_COLS);
    for (int i = from; i < to_exclusive; ++i)
        cells[i] = value;
}

static inline void vti_reply(vt_t* vt, const char* text)
{
    size_t n = 0;
    while (text[n] != '\0')
        ++n;
    if ((size_t)vt->reply_len + n > (size_t)VT_REPLY_CAP)
        return; /* the application is not reading its replies: drop this one whole */
    for (size_t i = 0; i < n; ++i)
        vt->reply[vt->reply_len++] = (uint8_t)text[i];
}

static inline size_t vti_fmt_uint(char* dst, unsigned v)
{
    char tmp[12];
    size_t n = 0;
    do
    {
        tmp[n++] = (char)('0' + (v % 10U));
        v /= 10U;
    } while (v != 0U);
    for (size_t i = 0; i < n; ++i)
        dst[i] = tmp[n - 1U - i];
    return n;
}

static inline void vti_reset_tabs(vt_t* vt)
{
    for (int i = 0; i < VT_MAX_COLS; ++i)
        vt->tabs[i] = (uint8_t)((i % 8) == 0 && i != 0);
}

/* Copy the line leaving the top of the primary screen into the scrollback. */
static inline void vti_push_scrollback(vt_t* vt, const vt_cell_t* line)
{
    if (vt->sb_cells == NULL || vt->sb_cap == 0U)
        return;
    vt_cell_t* dst = vt->sb_cells + (size_t)vt->sb_head * (size_t)VT_MAX_COLS;
    const vt_cell_t blank = vti_default_cell();
    for (int i = 0; i < VT_MAX_COLS; ++i)
        dst[i] = (i < vt->cols) ? line[i] : blank;
    vt->sb_head = (vt->sb_head + 1U) % vt->sb_cap;
    if (vt->sb_count < vt->sb_cap)
        ++vt->sb_count;
    ++vt->sb_pushed;
}

/* Lines [top, bottom] move up by n; n blank lines appear at the bottom. */
static inline void vti_scroll_up(vt_t* vt, int top, int bottom, int n)
{
    if (top < 0 || bottom >= vt->rows || top > bottom)
        return;
    const int span = bottom - top + 1;
    n = vti_clampi(n, 0, span);
    vt_screen_t* s = vti_scr(vt);
    for (int k = 0; k < n; ++k)
    {
        const uint16_t line = s->line_of_row[top];
        if (!vt->on_alt && top == 0)
            vti_push_scrollback(vt, vti_line(vt, top));
        for (int r = top; r < bottom; ++r)
            s->line_of_row[r] = s->line_of_row[r + 1];
        s->line_of_row[bottom] = line;
        vti_fill(vti_line(vt, bottom), 0, VT_MAX_COLS, vti_blank(vt));
    }
    if (n > 0)
        vt->dirty = 1;
}

/* Lines [top, bottom] move down by n; n blank lines appear at the top. */
static inline void vti_scroll_down(vt_t* vt, int top, int bottom, int n)
{
    if (top < 0 || bottom >= vt->rows || top > bottom)
        return;
    const int span = bottom - top + 1;
    n = vti_clampi(n, 0, span);
    vt_screen_t* s = vti_scr(vt);
    for (int k = 0; k < n; ++k)
    {
        const uint16_t line = s->line_of_row[bottom];
        for (int r = bottom; r > top; --r)
            s->line_of_row[r] = s->line_of_row[r - 1];
        s->line_of_row[top] = line;
        vti_fill(vti_line(vt, top), 0, VT_MAX_COLS, vti_blank(vt));
    }
    if (n > 0)
        vt->dirty = 1;
}

static inline void vti_clear_screen(vt_t* vt, int which)
{
    vt_screen_t* s = &vt->screen[which];
    const vt_cell_t blank = vti_default_cell();
    for (size_t i = 0; i < VT_SCREEN_CELLS; ++i)
        s->cells[i] = blank;
    for (int r = 0; r < VT_MAX_ROWS; ++r)
        s->line_of_row[r] = (uint16_t)r;
}

static inline void vti_set_cursor(vt_t* vt, int row, int col)
{
    vt->row = vti_clampi(row, 0, vt->rows - 1);
    vt->col = vti_clampi(col, 0, vt->cols - 1);
    vt->wrap_pending = 0;
    vt->dirty = 1;
}

/* CUP / VPA honour origin mode: rows are relative to, and confined in, the
 * scroll region. */
static inline void vti_set_cursor_origin(vt_t* vt, int row, int col)
{
    if (vt->mode_origin)
        vti_set_cursor(vt, vti_clampi(row + vt->top, vt->top, vt->bottom), col);
    else
        vti_set_cursor(vt, row, col);
}

static inline void vti_linefeed(vt_t* vt)
{
    if (vt->row == vt->bottom)
        vti_scroll_up(vt, vt->top, vt->bottom, 1);
    else if (vt->row < vt->rows - 1)
        ++vt->row;
    vt->wrap_pending = 0;
    vt->dirty = 1;
}

static inline void vti_reverse_index(vt_t* vt)
{
    if (vt->row == vt->top)
        vti_scroll_down(vt, vt->top, vt->bottom, 1);
    else if (vt->row > 0)
        --vt->row;
    vt->wrap_pending = 0;
    vt->dirty = 1;
}

static inline void vti_save_cursor(vt_t* vt)
{
    vt_saved_cursor_t* sv = &vti_scr(vt)->saved;
    sv->row = vt->row;
    sv->col = vt->col;
    sv->fg = vt->fg;
    sv->bg = vt->bg;
    sv->attr = vt->attr;
    sv->origin = vt->mode_origin;
    sv->autowrap = vt->mode_autowrap;
    sv->charset_g[0] = vt->charset_g[0];
    sv->charset_g[1] = vt->charset_g[1];
    sv->charset_gl = vt->charset_gl;
    sv->valid = 1;
}

static inline void vti_restore_cursor(vt_t* vt)
{
    const vt_saved_cursor_t* sv = &vti_scr(vt)->saved;
    if (!sv->valid)
    {
        vt->fg = 7;
        vt->bg = 0;
        vt->attr = (uint8_t)(VT_ATTR_FG_DEFAULT | VT_ATTR_BG_DEFAULT);
        vt->mode_origin = 0;
        vt->charset_g[0] = 0;
        vt->charset_g[1] = 0;
        vt->charset_gl = 0;
        vti_set_cursor(vt, 0, 0);
        return;
    }
    vt->fg = sv->fg;
    vt->bg = sv->bg;
    vt->attr = sv->attr;
    vt->mode_origin = sv->origin;
    vt->mode_autowrap = sv->autowrap;
    vt->charset_g[0] = sv->charset_g[0];
    vt->charset_g[1] = sv->charset_g[1];
    vt->charset_gl = (uint8_t)(sv->charset_gl & 1U);
    vti_set_cursor(vt, sv->row, sv->col);
}

/* DEC special graphics (line drawing) has no glyphs in the 8x8 font: map it
 * to the nearest ASCII so boxes stay boxes. */
static inline uint32_t vti_dec_graphics(uint32_t cp)
{
    switch (cp)
    {
    case 'j':
    case 'k':
    case 'l':
    case 'm':
    case 'n':
    case 't':
    case 'u':
    case 'v':
    case 'w':
        return (uint32_t)'+';
    case 'q':
    case 'o':
    case 'p':
    case 'r':
    case 's':
        return (uint32_t)'-';
    case 'x':
        return (uint32_t)'|';
    case '`':
        return (uint32_t)'*';
    case 'a':
        return (uint32_t)'#';
    case 'f':
        return 0xB0U; /* degree sign */
    case 'g':
        return 0xB1U; /* plus-minus */
    case '~':
        return 0xB7U; /* middle dot */
    case 'y':
        return (uint32_t)'<';
    case 'z':
        return (uint32_t)'>';
    case '{':
        return (uint32_t)'p';
    case '|':
        return (uint32_t)'!';
    case '}':
        return 0xA3U; /* pound sign */
    default:
        return cp;
    }
}

static inline void vti_put(vt_t* vt, uint32_t cp)
{
    if (cp >= 0x300U && cp <= 0x36FU)
        return; /* combining mark: no cell of its own (GAP, see the header) */
    if (vt->charset_g[vt->charset_gl & 1U] == 1U && cp >= 0x5FU && cp <= 0x7EU)
        cp = vti_dec_graphics(cp);
    if (vt->wrap_pending)
    {
        vt->wrap_pending = 0;
        vt->col = 0;
        vti_linefeed(vt);
    }
    vt_cell_t* line = vti_line(vt, vt->row);
    if (vt->mode_insert)
    {
        for (int i = vt->cols - 1; i > vt->col; --i)
            line[i] = line[i - 1];
    }
    vt_cell_t* cell = &line[vt->col];
    cell->ch = cp;
    cell->fg = vt->fg;
    cell->bg = vt->bg;
    cell->attr = vt->attr;
    cell->reserved = 0;
    vt->last_ch = cp;
    if (vt->col >= vt->cols - 1)
        vt->wrap_pending = vt->mode_autowrap;
    else
        ++vt->col;
    vt->dirty = 1;
}

static inline void vti_tab_forward(vt_t* vt, int n)
{
    while (n-- > 0)
    {
        int c = vt->col + 1;
        while (c < vt->cols - 1 && !vt->tabs[c])
            ++c;
        vt->col = vti_clampi(c, 0, vt->cols - 1);
    }
    vt->dirty = 1;
}

static inline void vti_tab_backward(vt_t* vt, int n)
{
    while (n-- > 0)
    {
        int c = vt->col - 1;
        while (c > 0 && !vt->tabs[c])
            --c;
        vt->col = vti_clampi(c, 0, vt->cols - 1);
    }
    vt->wrap_pending = 0;
    vt->dirty = 1;
}

static inline void vti_switch_screen(vt_t* vt, int to_alt, int clear_alt)
{
    if ((vt->on_alt != 0) == (to_alt != 0))
        return;
    vt->on_alt = (uint8_t)(to_alt ? 1 : 0);
    if (to_alt && clear_alt)
        vti_clear_screen(vt, 1);
    vt->top = 0;
    vt->bottom = vt->rows - 1;
    vt->wrap_pending = 0;
    vt->dirty = 1;
}

static inline void vti_soft_reset(vt_t* vt)
{
    vt->fg = 7;
    vt->bg = 0;
    vt->attr = (uint8_t)(VT_ATTR_FG_DEFAULT | VT_ATTR_BG_DEFAULT);
    vt->mode_insert = 0;
    vt->mode_origin = 0;
    vt->mode_autowrap = 1;
    vt->mode_cursor_visible = 1;
    vt->mode_app_cursor = 0;
    vt->mode_app_keypad = 0;
    vt->top = 0;
    vt->bottom = vt->rows - 1;
    vt->charset_g[0] = 0;
    vt->charset_g[1] = 0;
    vt->charset_gl = 0;
    vt->wrap_pending = 0;
    vt->screen[0].saved.valid = 0;
    vt->screen[1].saved.valid = 0;
    vt->dirty = 1;
}

static inline void vti_hard_reset(vt_t* vt)
{
    vt->on_alt = 0;
    vti_clear_screen(vt, 0);
    vti_clear_screen(vt, 1);
    vti_soft_reset(vt);
    vt->mode_newline = 0;
    vt->mode_bracketed_paste = 0;
    vt->mode_reverse_screen = 0;
    vt->mode_mouse = 0;
    vt->cursor_style = 0;
    vt->row = 0;
    vt->col = 0;
    vt->state = VT_ST_GROUND;
    vt->utf8_need = 0;
    vt->last_ch = (uint32_t)' ';
    vti_reset_tabs(vt);
}

/* ------------------------------------------------------------- public API */

/* Bind the caller's buffers and reset to a blank `rows` x `cols` terminal.
 * `primary` and `alternate` hold VT_SCREEN_CELLS cells each; `scrollback`
 * holds `scrollback_lines` * VT_MAX_COLS cells, or is NULL for none. */
static inline void vt_init(vt_t* vt, vt_cell_t* primary, vt_cell_t* alternate, vt_cell_t* scrollback,
                           uint32_t scrollback_lines, int rows, int cols)
{
    unsigned char* raw = (unsigned char*)vt;
    for (size_t i = 0; i < sizeof(*vt); ++i)
        raw[i] = 0;
    vt->screen[0].cells = primary;
    vt->screen[1].cells = alternate;
    vt->sb_cells = scrollback;
    vt->sb_cap = (scrollback != NULL) ? scrollback_lines : 0U;
    vt->rows = vti_clampi(rows, VT_MIN_ROWS, VT_MAX_ROWS);
    vt->cols = vti_clampi(cols, VT_MIN_COLS, VT_MAX_COLS);
    vti_hard_reset(vt);
    vt->title_changed = 0;
}

/* Change the visible geometry. Content keeps its place from the top-left;
 * when the screen gets shorter than the cursor row, the top lines scroll
 * into the scrollback so the cursor line stays on screen. */
static inline void vt_resize(vt_t* vt, int rows, int cols)
{
    rows = vti_clampi(rows, VT_MIN_ROWS, VT_MAX_ROWS);
    cols = vti_clampi(cols, VT_MIN_COLS, VT_MAX_COLS);
    if (rows == vt->rows && cols == vt->cols)
        return;
    if (vt->row >= rows)
    {
        const int excess = vt->row - rows + 1;
        vti_scroll_up(vt, 0, vt->rows - 1, excess);
        vt->row -= excess;
    }
    const vt_cell_t blank = vti_default_cell();
    for (int which = 0; which < 2; ++which)
    {
        vt_screen_t* s = &vt->screen[which];
        for (int r = 0; r < VT_MAX_ROWS; ++r)
        {
            vt_cell_t* line = s->cells + (size_t)(s->line_of_row[r] % VT_MAX_ROWS) * (size_t)VT_MAX_COLS;
            /* Everything outside the new visible box becomes blank, so a
             * later grow never shows stale cells. */
            vti_fill(line, (r < rows) ? cols : 0, VT_MAX_COLS, blank);
        }
        s->saved.row = vti_clampi(s->saved.row, 0, rows - 1);
        s->saved.col = vti_clampi(s->saved.col, 0, cols - 1);
    }
    vt->rows = rows;
    vt->cols = cols;
    vt->top = 0;
    vt->bottom = rows - 1;
    vt->row = vti_clampi(vt->row, 0, rows - 1);
    vt->col = vti_clampi(vt->col, 0, cols - 1);
    vt->wrap_pending = 0;
    vt->dirty = 1;
}

/* Take up to `cap` reply bytes owed to the application (write them to the
 * PTY master). Returns the count; the rest stays queued. */
static inline size_t vt_take_reply(vt_t* vt, uint8_t* out, size_t cap)
{
    size_t n = vt->reply_len;
    if (n > cap)
        n = cap;
    for (size_t i = 0; i < n; ++i)
        out[i] = vt->reply[i];
    for (size_t i = n; i < vt->reply_len; ++i)
        vt->reply[i - n] = vt->reply[i];
    vt->reply_len = (uint16_t)(vt->reply_len - n);
    return n;
}

/* Row `row` of the view that is `view_offset` lines back into the
 * scrollback (0 = the live screen). Returns VT_MAX_COLS cells; only the
 * first vt->cols are meaningful. Never NULL. */
static inline const vt_cell_t* vt_view_row(vt_t* vt, uint32_t view_offset, int row)
{
    row = vti_clampi(row, 0, vt->rows - 1);
    if (vt->on_alt || view_offset == 0U || vt->sb_count == 0U)
        return vti_line(vt, row);
    if (view_offset > vt->sb_count)
        view_offset = vt->sb_count;
    if ((uint32_t)row >= view_offset)
        return vti_line(vt, row - (int)view_offset);
    /* `back` = 1 is the newest scrollback line. */
    const uint32_t back = view_offset - (uint32_t)row;
    const uint32_t index = (vt->sb_head + vt->sb_cap - back) % vt->sb_cap;
    return vt->sb_cells + (size_t)index * (size_t)VT_MAX_COLS;
}

/* xterm's default 256-colour palette as 0x00RRGGBB. */
static inline uint32_t vt_palette_rgb(uint8_t index)
{
    static const uint32_t base16[16] = {
        0x000000U, 0xCD0000U, 0x00CD00U, 0xCDCD00U, 0x0000EEU, 0xCD00CDU, 0x00CDCDU, 0xE5E5E5U,
        0x7F7F7FU, 0xFF0000U, 0x00FF00U, 0xFFFF00U, 0x5C5CFFU, 0xFF00FFU, 0x00FFFFU, 0xFFFFFFU,
    };
    if (index < 16U)
        return base16[index];
    if (index < 232U)
    {
        const unsigned v = (unsigned)index - 16U;
        const unsigned r = v / 36U;
        const unsigned g = (v / 6U) % 6U;
        const unsigned b = v % 6U;
        const unsigned rr = r ? (r * 40U + 55U) : 0U;
        const unsigned gg = g ? (g * 40U + 55U) : 0U;
        const unsigned bb = b ? (b * 40U + 55U) : 0U;
        return (uint32_t)((rr << 16) | (gg << 8) | bb);
    }
    const unsigned level = ((unsigned)index - 232U) * 10U + 8U;
    return (uint32_t)((level << 16) | (level << 8) | level);
}

/* Cube level (0..5, channel values 0, 95, 135, .. 255) nearest to `v`. */
static inline unsigned vti_cube_level(unsigned v)
{
    if (v < 48U)
        return 0U;
    if (v < 115U)
        return 1U;
    return (v - 35U) / 40U;
}

static inline unsigned vti_distance(uint32_t rgb, unsigned r, unsigned g, unsigned b)
{
    const int dr = (int)((rgb >> 16) & 0xFFU) - (int)r;
    const int dg = (int)((rgb >> 8) & 0xFFU) - (int)g;
    const int db = (int)(rgb & 0xFFU) - (int)b;
    return (unsigned)(dr * dr + dg * dg + db * db);
}

/* Nearest palette entry (6x6x6 cube or grey ramp) for a 24-bit colour. */
static inline uint8_t vti_rgb_to_index(unsigned r, unsigned g, unsigned b)
{
    r = r > 255U ? 255U : r;
    g = g > 255U ? 255U : g;
    b = b > 255U ? 255U : b;
    const uint8_t cube = (uint8_t)(16U + 36U * vti_cube_level(r) + 6U * vti_cube_level(g) + vti_cube_level(b));
    /* Grey entry k is the level 8 + 10k; the nearest one is that to the mean. */
    const unsigned mean = (r + g + b) / 3U;
    unsigned k = mean < 8U ? 0U : (mean - 3U) / 10U;
    k = k > 23U ? 23U : k;
    const uint8_t grey = (uint8_t)(232U + k);
    return vti_distance(vt_palette_rgb(grey), r, g, b) < vti_distance(vt_palette_rgb(cube), r, g, b) ? grey : cube;
}

/* ------------------------------------------------------------ CSI handling */

/* Parameter `i`, or `def` when it is absent or 0. */
static inline int vti_param(const vt_t* vt, unsigned i, int def)
{
    if (i >= (unsigned)vt->nparams || vt->params[i] == 0U)
        return def;
    return (int)vt->params[i];
}

static inline void vti_set_colour(vt_t* vt, unsigned target, uint8_t index)
{
    if (target == 38U)
    {
        vt->fg = index;
        vt->attr &= (uint8_t)~VT_ATTR_FG_DEFAULT;
    }
    else
    {
        vt->bg = index;
        vt->attr &= (uint8_t)~VT_ATTR_BG_DEFAULT;
    }
}

/* 38 / 48 with ':' sub-parameters: 5:n, 2:r:g:b, or ITU-T T.416's
 * 2:<colour space>:r:g:b[:..] where the space is often left empty. */
static inline void vti_sgr_sub_colour(vt_t* vt, unsigned target, const uint32_t* sub, unsigned count)
{
    if (sub[0] == 5U && count >= 2U)
        vti_set_colour(vt, target, (uint8_t)(sub[1] & 0xFFU));
    else if (sub[0] == 2U && count >= 4U)
    {
        const uint32_t* rgb = sub + (count >= 5U ? 2U : 1U);
        vti_set_colour(vt, target, vti_rgb_to_index(rgb[0], rgb[1], rgb[2]));
    }
}

static inline void vti_sgr(vt_t* vt)
{
    const unsigned n = vt->nparams == 0U ? 1U : (unsigned)vt->nparams;
    for (unsigned i = 0; i < n; ++i)
    {
        const unsigned p = (i < (unsigned)vt->nparams) ? vt->params[i] : 0U;
        unsigned subs = 0;
        while (i + 1U + subs < (unsigned)vt->nparams && ((vt->sub_params >> (i + 1U + subs)) & 1U) != 0U)
            ++subs;
        if (subs != 0U && (p == 38U || p == 48U || p == 4U))
        {
            if (p != 4U)
                vti_sgr_sub_colour(vt, p, &vt->params[i + 1U], subs);
            else if (vt->params[i + 1U] == 0U) /* 4:0 is off, 4:n an underline style */
                vt->attr &= (uint8_t)~VT_ATTR_UNDERLINE;
            else
                vt->attr |= (uint8_t)VT_ATTR_UNDERLINE;
            i += subs;
            continue;
        }
        if (p == 0U)
        {
            vt->fg = 7;
            vt->bg = 0;
            vt->attr = (uint8_t)(VT_ATTR_FG_DEFAULT | VT_ATTR_BG_DEFAULT);
        }
        else if (p == 1U)
            vt->attr |= (uint8_t)VT_ATTR_BOLD;
        else if (p == 2U)
            vt->attr |= (uint8_t)VT_ATTR_DIM;
        else if (p == 3U)
            vt->attr |= (uint8_t)VT_ATTR_ITALIC;
        else if (p == 4U)
            vt->attr |= (uint8_t)VT_ATTR_UNDERLINE;
        else if (p == 7U)
            vt->attr |= (uint8_t)VT_ATTR_REVERSE;
        else if (p == 8U)
            vt->attr |= (uint8_t)VT_ATTR_INVISIBLE;
        else if (p == 21U || p == 22U)
            vt->attr &= (uint8_t) ~(VT_ATTR_BOLD | VT_ATTR_DIM);
        else if (p == 23U)
            vt->attr &= (uint8_t)~VT_ATTR_ITALIC;
        else if (p == 24U)
            vt->attr &= (uint8_t)~VT_ATTR_UNDERLINE;
        else if (p == 27U)
            vt->attr &= (uint8_t)~VT_ATTR_REVERSE;
        else if (p == 28U)
            vt->attr &= (uint8_t)~VT_ATTR_INVISIBLE;
        else if (p >= 30U && p <= 37U)
        {
            vt->fg = (uint8_t)(p - 30U);
            vt->attr &= (uint8_t)~VT_ATTR_FG_DEFAULT;
        }
        else if (p >= 40U && p <= 47U)
        {
            vt->bg = (uint8_t)(p - 40U);
            vt->attr &= (uint8_t)~VT_ATTR_BG_DEFAULT;
        }
        else if (p >= 90U && p <= 97U)
        {
            vt->fg = (uint8_t)(p - 90U + 8U);
            vt->attr &= (uint8_t)~VT_ATTR_FG_DEFAULT;
        }
        else if (p >= 100U && p <= 107U)
        {
            vt->bg = (uint8_t)(p - 100U + 8U);
            vt->attr &= (uint8_t)~VT_ATTR_BG_DEFAULT;
        }
        else if (p == 39U)
        {
            vt->fg = 7;
            vt->attr |= (uint8_t)VT_ATTR_FG_DEFAULT;
        }
        else if (p == 49U)
        {
            vt->bg = 0;
            vt->attr |= (uint8_t)VT_ATTR_BG_DEFAULT;
        }
        else if (p == 38U || p == 48U)
        {
            /* 38;5;n and 38;2;r;g;b; the ':' forms are handled above. A
             * truncated form consumes what is there and changes nothing. */
            const unsigned kind = (i + 1U < (unsigned)vt->nparams) ? vt->params[i + 1U] : 0U;
            int have = 0;
            uint8_t index = 0;
            if (kind == 5U)
            {
                if (i + 2U < (unsigned)vt->nparams)
                {
                    index = (uint8_t)(vt->params[i + 2U] & 0xFFU);
                    have = 1;
                }
                i += 2U;
            }
            else if (kind == 2U)
            {
                if (i + 4U < (unsigned)vt->nparams)
                {
                    index = vti_rgb_to_index(vt->params[i + 2U], vt->params[i + 3U], vt->params[i + 4U]);
                    have = 1;
                }
                i += 4U;
            }
            else
            {
                i = n; /* unknown colour space: stop, later numbers are its payload */
            }
            if (have)
                vti_set_colour(vt, p, index);
        }
        /* Anything else (blink, fonts, overline, ...) has no rendition here. */
        /* Sub-parameters of any other code are not codes of their own. */
        i += subs;
    }
}

static inline void vti_set_private_mode(vt_t* vt, unsigned mode, int on)
{
    switch (mode)
    {
    case 1U:
        vt->mode_app_cursor = (uint8_t)on;
        break;
    case 5U:
        vt->mode_reverse_screen = (uint8_t)on;
        vt->dirty = 1;
        break;
    case 6U:
        vt->mode_origin = (uint8_t)on;
        vti_set_cursor_origin(vt, 0, 0);
        break;
    case 7U:
        vt->mode_autowrap = (uint8_t)on;
        if (!on)
            vt->wrap_pending = 0;
        break;
    case 25U:
        vt->mode_cursor_visible = (uint8_t)on;
        vt->dirty = 1;
        break;
    case 47U:
        vti_switch_screen(vt, on, 0);
        break;
    case 1047U:
        vti_switch_screen(vt, on, 1);
        break;
    case 1048U:
        if (on)
            vti_save_cursor(vt);
        else
            vti_restore_cursor(vt);
        break;
    case 1049U:
        if (on)
        {
            vti_save_cursor(vt);
            vti_switch_screen(vt, 1, 1);
            vti_set_cursor(vt, 0, 0);
        }
        else
        {
            vti_switch_screen(vt, 0, 0);
            vti_restore_cursor(vt);
        }
        break;
    case 1000U:
        vt->mode_mouse = (uint8_t)(on ? 1 : 0);
        break;
    case 1002U:
        vt->mode_mouse = (uint8_t)(on ? 2 : 0);
        break;
    case 1003U:
        vt->mode_mouse = (uint8_t)(on ? 3 : 0);
        break;
    case 2004U:
        vt->mode_bracketed_paste = (uint8_t)on;
        break;
    default:
        break; /* 3 (132 columns), 12 (blink), 1004..1006, ...: accepted, no effect */
    }
}

static inline void vti_erase_display(vt_t* vt, int mode)
{
    const vt_cell_t blank = vti_blank(vt);
    if (mode == 0)
    {
        vti_fill(vti_line(vt, vt->row), vt->col, vt->cols, blank);
        for (int r = vt->row + 1; r < vt->rows; ++r)
            vti_fill(vti_line(vt, r), 0, vt->cols, blank);
    }
    else if (mode == 1)
    {
        for (int r = 0; r < vt->row; ++r)
            vti_fill(vti_line(vt, r), 0, vt->cols, blank);
        vti_fill(vti_line(vt, vt->row), 0, vt->col + 1, blank);
    }
    else if (mode == 2)
    {
        for (int r = 0; r < vt->rows; ++r)
            vti_fill(vti_line(vt, r), 0, vt->cols, blank);
    }
    else if (mode == 3)
    {
        vt->sb_count = 0;
        vt->sb_head = 0;
    }
    vt->dirty = 1;
}

static inline void vti_csi_dispatch(vt_t* vt, uint8_t final_byte)
{
    const int n1 = vti_param(vt, 0, 1);
    vt_cell_t* line = vti_line(vt, vt->row);

    if (vt->csi_private == (uint8_t)'?')
    {
        if (final_byte == 'h' || final_byte == 'l')
        {
            for (unsigned i = 0; i < (unsigned)vt->nparams; ++i)
                vti_set_private_mode(vt, vt->params[i], final_byte == 'h');
        }
        else if (final_byte == 'n' && vti_param(vt, 0, 0) == 6)
        {
            char buf[32];
            size_t k = 0;
            buf[k++] = '\x1b';
            buf[k++] = '[';
            buf[k++] = '?';
            k += vti_fmt_uint(buf + k, (unsigned)(vt->row - (vt->mode_origin ? vt->top : 0) + 1));
            buf[k++] = ';';
            k += vti_fmt_uint(buf + k, (unsigned)(vt->col + 1));
            buf[k++] = 'R';
            buf[k] = '\0';
            vti_reply(vt, buf);
        }
        return; /* other private sequences: consumed, no effect */
    }
    if (vt->csi_private == (uint8_t)'>')
    {
        if (final_byte == 'c')
            vti_reply(vt, "\x1b[>0;0;0c"); /* secondary DA: a VT100-class terminal, no firmware version */
        return;
    }
    if (vt->csi_private != 0U)
        return;

    if (vt->csi_intermediate != 0U)
    {
        if (vt->csi_intermediate == (uint8_t)' ' && final_byte == 'q')
            vt->cursor_style = (uint8_t)vti_clampi(vti_param(vt, 0, 0), 0, 6);
        else if (vt->csi_intermediate == (uint8_t)'!' && final_byte == 'p')
            vti_soft_reset(vt);
        return;
    }

    switch (final_byte)
    {
    case '@': /* ICH */
    {
        const int n = vti_clampi(n1, 1, vt->cols - vt->col);
        for (int i = vt->cols - 1; i >= vt->col + n; --i)
            line[i] = line[i - n];
        vti_fill(line, vt->col, vt->col + n, vti_blank(vt));
        vt->wrap_pending = 0;
        vt->dirty = 1;
        break;
    }
    case 'A': /* CUU: stops at the top margin when it starts inside the region */
        vti_set_cursor(vt, vti_clampi(vt->row - n1, (vt->row >= vt->top) ? vt->top : 0, vt->rows - 1), vt->col);
        break;
    case 'B': /* CUD */
    case 'e': /* VPR */
        vti_set_cursor(vt, vti_clampi(vt->row + n1, 0, (vt->row <= vt->bottom) ? vt->bottom : vt->rows - 1), vt->col);
        break;
    case 'C': /* CUF */
    case 'a': /* HPR */
        vti_set_cursor(vt, vt->row, vt->col + vti_clampi(n1, 1, VT_MAX_COLS));
        break;
    case 'D': /* CUB */
        vti_set_cursor(vt, vt->row, vt->col - vti_clampi(n1, 1, VT_MAX_COLS));
        break;
    case 'E': /* CNL */
        vti_set_cursor(vt, vti_clampi(vt->row + n1, 0, (vt->row <= vt->bottom) ? vt->bottom : vt->rows - 1), 0);
        break;
    case 'F': /* CPL */
        vti_set_cursor(vt, vti_clampi(vt->row - n1, (vt->row >= vt->top) ? vt->top : 0, vt->rows - 1), 0);
        break;
    case 'G': /* CHA */
    case '`': /* HPA */
        vti_set_cursor(vt, vt->row, n1 - 1);
        break;
    case 'H': /* CUP */
    case 'f': /* HVP */
        vti_set_cursor_origin(vt, n1 - 1, vti_param(vt, 1, 1) - 1);
        break;
    case 'I': /* CHT */
        vti_tab_forward(vt, vti_clampi(n1, 1, VT_MAX_COLS));
        break;
    case 'J': /* ED */
        vti_erase_display(vt, vti_param(vt, 0, 0));
        break;
    case 'K': /* EL */
    {
        const int mode = vti_param(vt, 0, 0);
        if (mode == 0)
            vti_fill(line, vt->col, vt->cols, vti_blank(vt));
        else if (mode == 1)
            vti_fill(line, 0, vt->col + 1, vti_blank(vt));
        else if (mode == 2)
            vti_fill(line, 0, vt->cols, vti_blank(vt));
        vt->dirty = 1;
        break;
    }
    case 'L': /* IL */
        if (vt->row >= vt->top && vt->row <= vt->bottom)
        {
            vti_scroll_down(vt, vt->row, vt->bottom, n1);
            vti_set_cursor(vt, vt->row, 0);
        }
        break;
    case 'M': /* DL */
        if (vt->row >= vt->top && vt->row <= vt->bottom)
        {
            /* Deleted lines are not history: bypass the scrollback push. */
            const uint8_t was_alt = vt->on_alt;
            vt_cell_t* saved_sb = vt->sb_cells;
            vt->sb_cells = NULL;
            vti_scroll_up(vt, vt->row, vt->bottom, n1);
            vt->sb_cells = saved_sb;
            vt->on_alt = was_alt;
            vti_set_cursor(vt, vt->row, 0);
        }
        break;
    case 'P': /* DCH */
    {
        const int n = vti_clampi(n1, 1, vt->cols - vt->col);
        for (int i = vt->col; i + n < vt->cols; ++i)
            line[i] = line[i + n];
        vti_fill(line, vt->cols - n, vt->cols, vti_blank(vt));
        vt->wrap_pending = 0;
        vt->dirty = 1;
        break;
    }
    case 'S': /* SU */
        vti_scroll_up(vt, vt->top, vt->bottom, n1);
        break;
    case 'T': /* SD */
        vti_scroll_down(vt, vt->top, vt->bottom, n1);
        break;
    case 'X': /* ECH */
        vti_fill(line, vt->col, vt->col + vti_clampi(n1, 1, vt->cols - vt->col), vti_blank(vt));
        vt->wrap_pending = 0;
        vt->dirty = 1;
        break;
    case 'Z': /* CBT */
        vti_tab_backward(vt, vti_clampi(n1, 1, VT_MAX_COLS));
        break;
    case 'b': /* REP */
    {
        int n = vti_clampi(n1, 1, VT_MAX_COLS * VT_MAX_ROWS);
        while (n-- > 0)
            vti_put(vt, vt->last_ch);
        break;
    }
    case 'c': /* DA */
        if (vti_param(vt, 0, 0) == 0)
            vti_reply(vt, "\x1b[?1;2c"); /* VT100 with the advanced video option */
        break;
    case 'd': /* VPA */
        vti_set_cursor_origin(vt, n1 - 1, vt->col);
        break;
    case 'g': /* TBC */
    {
        const int mode = vti_param(vt, 0, 0);
        if (mode == 0)
            vt->tabs[vt->col] = 0;
        else if (mode == 3)
        {
            for (int i = 0; i < VT_MAX_COLS; ++i)
                vt->tabs[i] = 0;
        }
        break;
    }
    case 'h': /* SM */
    case 'l': /* RM */
        for (unsigned i = 0; i < (unsigned)vt->nparams; ++i)
        {
            if (vt->params[i] == 4U)
                vt->mode_insert = (uint8_t)(final_byte == 'h');
            else if (vt->params[i] == 20U)
                vt->mode_newline = (uint8_t)(final_byte == 'h');
        }
        break;
    case 'm': /* SGR */
        vti_sgr(vt);
        break;
    case 'n': /* DSR */
    {
        const int what = vti_param(vt, 0, 0);
        if (what == 5)
            vti_reply(vt, "\x1b[0n");
        else if (what == 6)
        {
            char buf[32];
            size_t k = 0;
            buf[k++] = '\x1b';
            buf[k++] = '[';
            k += vti_fmt_uint(buf + k, (unsigned)(vt->row - (vt->mode_origin ? vt->top : 0) + 1));
            buf[k++] = ';';
            k += vti_fmt_uint(buf + k, (unsigned)(vt->col + 1));
            buf[k++] = 'R';
            buf[k] = '\0';
            vti_reply(vt, buf);
        }
        break;
    }
    case 'r': /* DECSTBM */
    {
        const int top = vti_param(vt, 0, 1) - 1;
        const int bottom = vti_param(vt, 1, vt->rows) - 1;
        if (top >= 0 && bottom < vt->rows && top < bottom)
        {
            vt->top = top;
            vt->bottom = bottom;
            vti_set_cursor_origin(vt, 0, 0);
        }
        break;
    }
    case 's': /* SCOSC */
        vti_save_cursor(vt);
        break;
    case 'u': /* SCORC */
        vti_restore_cursor(vt);
        break;
    case 't': /* xterm window operations: only the size report is answered */
        if (vti_param(vt, 0, 0) == 18)
        {
            char buf[32];
            size_t k = 0;
            buf[k++] = '\x1b';
            buf[k++] = '[';
            buf[k++] = '8';
            buf[k++] = ';';
            k += vti_fmt_uint(buf + k, (unsigned)vt->rows);
            buf[k++] = ';';
            k += vti_fmt_uint(buf + k, (unsigned)vt->cols);
            buf[k++] = 't';
            buf[k] = '\0';
            vti_reply(vt, buf);
        }
        break;
    default:
        break; /* unknown final byte: consumed */
    }
}

/* -------------------------------------------------------------- the parser */

static inline void vti_osc_finish(vt_t* vt)
{
    /* "0;title" and "2;title" set the window title. Everything else
     * (colours, clipboard, hyperlinks) is dropped. */
    const size_t n = vt->osc_len;
    if (n >= 2U && (vt->osc[0] == '0' || vt->osc[0] == '2') && vt->osc[1] == ';')
    {
        size_t k = 0;
        for (size_t i = 2U; i < n && k + 1U < (size_t)VT_TITLE_CAP; ++i)
        {
            const unsigned char c = (unsigned char)vt->osc[i];
            vt->title[k++] = (c >= 0x20U && c < 0x7FU) ? (char)c : '?';
        }
        vt->title[k] = '\0';
        vt->title_changed = 1;
    }
    vt->osc_len = 0;
}

static inline void vti_execute(vt_t* vt, uint8_t c)
{
    switch (c)
    {
    case 0x07U:
        vt->bell = 1;
        break;
    case 0x08U:
        if (vt->col > 0)
            --vt->col;
        vt->wrap_pending = 0;
        vt->dirty = 1;
        break;
    case 0x09U:
        vti_tab_forward(vt, 1);
        break;
    case 0x0AU:
    case 0x0BU:
    case 0x0CU:
        vti_linefeed(vt);
        if (vt->mode_newline)
            vt->col = 0;
        break;
    case 0x0DU:
        vt->col = 0;
        vt->wrap_pending = 0;
        vt->dirty = 1;
        break;
    case 0x0EU:
        vt->charset_gl = 1;
        break;
    case 0x0FU:
        vt->charset_gl = 0;
        break;
    default:
        break;
    }
}

static inline void vti_esc_dispatch(vt_t* vt, uint8_t c)
{
    switch (c)
    {
    case '7':
        vti_save_cursor(vt);
        break;
    case '8':
        vti_restore_cursor(vt);
        break;
    case 'D':
        vti_linefeed(vt);
        break;
    case 'E':
        vti_linefeed(vt);
        vt->col = 0;
        break;
    case 'H':
        vt->tabs[vt->col] = 1;
        break;
    case 'M':
        vti_reverse_index(vt);
        break;
    case 'c':
        vti_hard_reset(vt);
        break;
    case '=':
        vt->mode_app_keypad = 1;
        break;
    case '>':
        vt->mode_app_keypad = 0;
        break;
    default:
        break; /* ESC \ (a stray ST) and anything unknown: consumed */
    }
}

static inline void vti_esc_intermediate_dispatch(vt_t* vt, uint8_t c)
{
    if (vt->esc_intermediate == (uint8_t)'(' || vt->esc_intermediate == (uint8_t)')')
    {
        /* Designate G0 / G1: '0' is DEC special graphics, anything else ASCII. */
        vt->charset_g[vt->esc_intermediate == (uint8_t)')' ? 1 : 0] = (uint8_t)(c == '0' ? 1 : 0);
    }
    else if (vt->esc_intermediate == (uint8_t)'#' && c == '8')
    {
        /* DECALN: fill the screen with 'E'. */
        vt_cell_t e = vti_default_cell();
        e.ch = (uint32_t)'E';
        for (int r = 0; r < vt->rows; ++r)
            vti_fill(vti_line(vt, r), 0, vt->cols, e);
        vt->top = 0;
        vt->bottom = vt->rows - 1;
        vti_set_cursor(vt, 0, 0);
    }
}

static inline void vti_csi_start(vt_t* vt)
{
    vt->state = VT_ST_CSI;
    vt->csi_private = 0;
    vt->csi_intermediate = 0;
    vt->nparams = 0;
    vt->sub_params = 0;
    for (unsigned i = 0; i < (unsigned)VT_MAX_PARAMS; ++i)
        vt->params[i] = 0;
}

static inline void vti_feed_byte(vt_t* vt, uint8_t c)
{
    /* String states first: their payload is not interpreted. */
    if (vt->state == VT_ST_OSC || vt->state == VT_ST_STRING)
    {
        if (vt->string_esc)
        {
            vt->string_esc = 0;
            if (c == '\\')
            {
                if (vt->state == VT_ST_OSC)
                    vti_osc_finish(vt);
                vt->state = VT_ST_GROUND;
                return;
            }
            /* ESC not followed by '\': the string is abandoned and the ESC
             * starts a new sequence with this byte. */
            vt->osc_len = 0;
            vt->state = VT_ST_ESC;
        }
        else if (c == 0x1BU)
        {
            vt->string_esc = 1;
            return;
        }
        else if (c == 0x07U)
        {
            if (vt->state == VT_ST_OSC)
                vti_osc_finish(vt);
            vt->state = VT_ST_GROUND;
            return;
        }
        else if (c == 0x18U || c == 0x1AU)
        {
            vt->osc_len = 0;
            vt->state = VT_ST_GROUND;
            return;
        }
        else
        {
            if (vt->state == VT_ST_OSC && vt->osc_len < (uint16_t)VT_OSC_CAP)
                vt->osc[vt->osc_len++] = (char)c;
            return;
        }
    }

    /* C0 controls act in every remaining state (VT100: a control inside an
     * escape sequence is executed and the sequence continues). */
    if (c == 0x1BU)
    {
        vt->state = VT_ST_ESC;
        vt->utf8_need = 0;
        return;
    }
    if (c == 0x18U || c == 0x1AU)
    {
        vt->state = VT_ST_GROUND;
        vt->utf8_need = 0;
        return;
    }
    if (c < 0x20U)
    {
        vt->utf8_need = 0;
        vti_execute(vt, c);
        return;
    }
    if (c == 0x7FU)
        return; /* DEL is ignored on output */

    switch (vt->state)
    {
    case VT_ST_ESC:
        if (c == '[')
            vti_csi_start(vt);
        else if (c == ']')
        {
            vt->state = VT_ST_OSC;
            vt->osc_len = 0;
            vt->string_esc = 0;
        }
        else if (c == 'P' || c == 'X' || c == '^' || c == '_')
        {
            vt->state = VT_ST_STRING;
            vt->string_esc = 0;
        }
        else if (c >= 0x20U && c <= 0x2FU)
        {
            vt->esc_intermediate = c;
            vt->state = VT_ST_ESC_INTERMEDIATE;
        }
        else
        {
            vt->state = VT_ST_GROUND;
            vti_esc_dispatch(vt, c);
        }
        return;
    case VT_ST_ESC_INTERMEDIATE:
        if (c >= 0x20U && c <= 0x2FU)
        {
            vt->esc_intermediate = 0; /* two intermediates: nothing we implement */
            return;
        }
        vt->state = VT_ST_GROUND;
        vti_esc_intermediate_dispatch(vt, c);
        return;
    case VT_ST_CSI:
        if (c >= '0' && c <= '9')
        {
            if (vt->nparams == 0U)
                vt->nparams = 1;
            uint32_t* p = &vt->params[vt->nparams - 1U];
            *p = *p * 10U + (uint32_t)(c - '0');
            if (*p > VT_PARAM_MAX)
                *p = VT_PARAM_MAX;
        }
        else if (c == ';' || c == ':')
        {
            if (vt->nparams == 0U)
                vt->nparams = 1;
            if (vt->nparams < (uint8_t)VT_MAX_PARAMS)
            {
                if (c == ':')
                    vt->sub_params |= 1U << vt->nparams;
                ++vt->nparams;
            }
            else
                vt->state = VT_ST_CSI_IGNORE; /* too many parameters: discard the sequence */
        }
        else if (c >= 0x3CU && c <= 0x3FU)
        {
            if (vt->nparams == 0U && vt->csi_private == 0U)
                vt->csi_private = c;
            else
                vt->state = VT_ST_CSI_IGNORE;
        }
        else if (c >= 0x20U && c <= 0x2FU)
        {
            vt->csi_intermediate = c;
        }
        else if (c >= 0x40U && c <= 0x7EU)
        {
            vt->state = VT_ST_GROUND;
            vti_csi_dispatch(vt, c);
        }
        else
        {
            vt->state = VT_ST_GROUND; /* a byte >= 0x80 cannot be part of a CSI */
        }
        return;
    case VT_ST_CSI_IGNORE:
        if (c >= 0x40U && c <= 0x7EU)
            vt->state = VT_ST_GROUND;
        return;
    default:
        break;
    }

    /* Ground: printable bytes, UTF-8 decoded. */
    if (vt->utf8_need != 0U)
    {
        if ((c & 0xC0U) == 0x80U)
        {
            vt->utf8_cp = (vt->utf8_cp << 6) | (uint32_t)(c & 0x3FU);
            if (--vt->utf8_need == 0U)
            {
                uint32_t cp = vt->utf8_cp;
                if (cp < vt->utf8_min || cp > 0x10FFFFU || (cp >= 0xD800U && cp <= 0xDFFFU))
                    cp = VT_REPLACEMENT;
                if (cp >= 0x80U && cp <= 0x9FU)
                    return; /* C1 controls are not used in UTF-8 mode */
                vti_put(vt, cp);
            }
            return;
        }
        /* The sequence broke off: emit one replacement, then treat this
         * byte on its own. */
        vt->utf8_need = 0;
        vti_put(vt, VT_REPLACEMENT);
    }
    if (c < 0x80U)
    {
        vti_put(vt, (uint32_t)c);
    }
    else if (c >= 0xC2U && c <= 0xDFU)
    {
        vt->utf8_need = 1;
        vt->utf8_cp = (uint32_t)(c & 0x1FU);
        vt->utf8_min = 0x80U;
    }
    else if (c >= 0xE0U && c <= 0xEFU)
    {
        vt->utf8_need = 2;
        vt->utf8_cp = (uint32_t)(c & 0x0FU);
        vt->utf8_min = 0x800U;
    }
    else if (c >= 0xF0U && c <= 0xF4U)
    {
        vt->utf8_need = 3;
        vt->utf8_cp = (uint32_t)(c & 0x07U);
        vt->utf8_min = 0x10000U;
    }
    else
    {
        vti_put(vt, VT_REPLACEMENT); /* stray continuation or an invalid lead byte */
    }
}

/* Interpret `len` bytes of application output. */
static inline void vt_feed(vt_t* vt, const uint8_t* data, size_t len)
{
    for (size_t i = 0; i < len; ++i)
        vti_feed_byte(vt, data[i]);
}

/* ---------------------------------------------------------- key encoding */

enum
{
    VT_KEY_UP = 1,
    VT_KEY_DOWN,
    VT_KEY_RIGHT,
    VT_KEY_LEFT,
    VT_KEY_HOME,
    VT_KEY_END,
    VT_KEY_INSERT,
    VT_KEY_DELETE,
    VT_KEY_PAGE_UP,
    VT_KEY_PAGE_DOWN,
    VT_KEY_F1, /* F1..F12 are consecutive */
    VT_KEY_F2,
    VT_KEY_F3,
    VT_KEY_F4,
    VT_KEY_F5,
    VT_KEY_F6,
    VT_KEY_F7,
    VT_KEY_F8,
    VT_KEY_F9,
    VT_KEY_F10,
    VT_KEY_F11,
    VT_KEY_F12,
    VT_KEY_ENTER,
    VT_KEY_TAB,
    VT_KEY_BACKSPACE,
    VT_KEY_ESCAPE
};

#define VT_MOD_SHIFT 0x1U
#define VT_MOD_ALT 0x2U
#define VT_MOD_CTRL 0x4U

/* Encode a non-character key as xterm does. Returns the byte count written
 * to `out` (0 for an unknown key or when `cap` is too small; 16 bytes is
 * always enough). */
static inline size_t vt_encode_key(const vt_t* vt, int key, unsigned mods, uint8_t* out, size_t cap)
{
    char buf[16];
    size_t n = 0;
    const unsigned mod_param = 1U + (mods & (VT_MOD_SHIFT | VT_MOD_ALT | VT_MOD_CTRL));
    char letter = 0;
    unsigned tilde = 0;

    switch (key)
    {
    case VT_KEY_UP:
        letter = 'A';
        break;
    case VT_KEY_DOWN:
        letter = 'B';
        break;
    case VT_KEY_RIGHT:
        letter = 'C';
        break;
    case VT_KEY_LEFT:
        letter = 'D';
        break;
    case VT_KEY_HOME:
        letter = 'H';
        break;
    case VT_KEY_END:
        letter = 'F';
        break;
    case VT_KEY_F1:
        letter = 'P';
        break;
    case VT_KEY_F2:
        letter = 'Q';
        break;
    case VT_KEY_F3:
        letter = 'R';
        break;
    case VT_KEY_F4:
        letter = 'S';
        break;
    case VT_KEY_INSERT:
        tilde = 2;
        break;
    case VT_KEY_DELETE:
        tilde = 3;
        break;
    case VT_KEY_PAGE_UP:
        tilde = 5;
        break;
    case VT_KEY_PAGE_DOWN:
        tilde = 6;
        break;
    case VT_KEY_F5:
        tilde = 15;
        break;
    case VT_KEY_F6:
        tilde = 17;
        break;
    case VT_KEY_F7:
        tilde = 18;
        break;
    case VT_KEY_F8:
        tilde = 19;
        break;
    case VT_KEY_F9:
        tilde = 20;
        break;
    case VT_KEY_F10:
        tilde = 21;
        break;
    case VT_KEY_F11:
        tilde = 23;
        break;
    case VT_KEY_F12:
        tilde = 24;
        break;
    case VT_KEY_ENTER:
        if ((mods & VT_MOD_ALT) != 0U)
            buf[n++] = '\x1b';
        buf[n++] = '\r';
        break;
    case VT_KEY_TAB:
        if ((mods & VT_MOD_SHIFT) != 0U)
        {
            buf[n++] = '\x1b';
            buf[n++] = '[';
            buf[n++] = 'Z';
        }
        else
        {
            if ((mods & VT_MOD_ALT) != 0U)
                buf[n++] = '\x1b';
            buf[n++] = '\t';
        }
        break;
    case VT_KEY_BACKSPACE:
        if ((mods & VT_MOD_ALT) != 0U)
            buf[n++] = '\x1b';
        buf[n++] = (char)(((mods & VT_MOD_CTRL) != 0U) ? 0x08 : 0x7F);
        break;
    case VT_KEY_ESCAPE:
        if ((mods & VT_MOD_ALT) != 0U)
            buf[n++] = '\x1b';
        buf[n++] = '\x1b';
        break;
    default:
        return 0;
    }

    if (letter != 0)
    {
        const int ss3 = (key >= VT_KEY_F1 && key <= VT_KEY_F4) || vt->mode_app_cursor;
        buf[n++] = '\x1b';
        if (mod_param > 1U)
        {
            /* A modified key is always the CSI form with "1;<mod>". */
            buf[n++] = '[';
            buf[n++] = '1';
            buf[n++] = ';';
            n += vti_fmt_uint(buf + n, mod_param);
        }
        else
        {
            buf[n++] = ss3 ? 'O' : '[';
        }
        buf[n++] = letter;
    }
    else if (tilde != 0U)
    {
        buf[n++] = '\x1b';
        buf[n++] = '[';
        n += vti_fmt_uint(buf + n, tilde);
        if (mod_param > 1U)
        {
            buf[n++] = ';';
            n += vti_fmt_uint(buf + n, mod_param);
        }
        buf[n++] = '~';
    }

    if (n > cap)
        return 0;
    for (size_t i = 0; i < n; ++i)
        out[i] = (uint8_t)buf[i];
    return n;
}

/* Encode a typed character (`ch` is the code point the keyboard produced,
 * already shifted). Ctrl maps letters and @ [ \ ] ^ _ ? to their control
 * codes; Alt prefixes ESC. Returns the byte count (at most 5). */
static inline size_t vt_encode_char(uint32_t ch, unsigned mods, uint8_t* out, size_t cap)
{
    uint8_t buf[8];
    size_t n = 0;
    if ((mods & VT_MOD_ALT) != 0U)
        buf[n++] = 0x1BU;
    if ((mods & VT_MOD_CTRL) != 0U && ch < 0x80U)
    {
        if (ch >= 'a' && ch <= 'z')
            ch = ch - 'a' + 1U;
        else if (ch >= '@' && ch <= '_')
            ch = ch - '@';
        else if (ch == ' ' || ch == '2')
            ch = 0U;
        else if (ch == '?')
            ch = 0x7FU;
        else if (ch >= '3' && ch <= '7')
            ch = ch - '3' + 0x1BU;
        else if (ch == '8')
            ch = 0x7FU;
    }
    if (ch < 0x80U)
        buf[n++] = (uint8_t)ch;
    else if (ch < 0x800U)
    {
        buf[n++] = (uint8_t)(0xC0U | (ch >> 6));
        buf[n++] = (uint8_t)(0x80U | (ch & 0x3FU));
    }
    else if (ch < 0x10000U)
    {
        buf[n++] = (uint8_t)(0xE0U | (ch >> 12));
        buf[n++] = (uint8_t)(0x80U | ((ch >> 6) & 0x3FU));
        buf[n++] = (uint8_t)(0x80U | (ch & 0x3FU));
    }
    else if (ch <= 0x10FFFFU)
    {
        buf[n++] = (uint8_t)(0xF0U | (ch >> 18));
        buf[n++] = (uint8_t)(0x80U | ((ch >> 12) & 0x3FU));
        buf[n++] = (uint8_t)(0x80U | ((ch >> 6) & 0x3FU));
        buf[n++] = (uint8_t)(0x80U | (ch & 0x3FU));
    }
    else
    {
        return 0;
    }
    if (n > cap)
        return 0;
    for (size_t i = 0; i < n; ++i)
        out[i] = buf[i];
    return n;
}

/* Plain text of the view (see vt_view_row), one '\n'-terminated line per
 * row with trailing blanks trimmed; code points above 0x7E become '?'.
 * Always NUL-terminates when cap > 0. Returns the length written. */
static inline size_t vt_copy_view_text(vt_t* vt, uint32_t view_offset, char* out, size_t cap)
{
    size_t n = 0;
    if (cap == 0U)
        return 0;
    for (int r = 0; r < vt->rows; ++r)
    {
        const vt_cell_t* line = vt_view_row(vt, view_offset, r);
        int last = vt->cols - 1;
        while (last >= 0 && (line[last].ch == (uint32_t)' ' || line[last].ch == 0U))
            --last;
        for (int c = 0; c <= last && n + 2U < cap; ++c)
        {
            const uint32_t ch = line[c].ch;
            out[n++] = (ch >= 0x20U && ch <= 0x7EU) ? (char)ch : '?';
        }
        if (n + 1U < cap)
            out[n++] = '\n';
    }
    out[n] = '\0';
    return n;
}

#endif /* DUET_TERM_VT_H */
