/*
 * DuetOS -- duet-term, the ring-3 terminal emulator, v0.
 *
 * A window, a pseudo-terminal and a shell:
 *
 *   keyboard -> WM_KEYDOWN / WM_CHAR -> key encoding -> PTY master
 *   PTY master -> VT100/xterm interpreter (vt.h) -> cell grid
 *   cell grid -> pixel buffer -> one SYS_GDI_BITBLT per changed frame
 *
 * The shell (/bin/usershell.elf) runs as a child with the PTY slave as its
 * stdin, stdout and stderr, so it and every program it starts talk to this
 * window exactly as they would to a real terminal. Nothing here is special
 * to that shell: anything that reads and writes a terminal can be the child.
 *
 * Started on demand with `svc start duet-term` (kernel/core/service.cpp).
 * Exits when the shell exits (the master reads end of file) or the window
 * is closed.
 *
 * Keys beyond plain typing:
 *   Shift+PageUp / Shift+PageDown   scroll through the scrollback
 *   Shift+Insert                    paste the clipboard (never submits a line)
 *   Ctrl+Shift+C                    copy the visible screen to the clipboard
 *
 * Threading / ownership: single-threaded. All state lives in one
 * SYS_VM_ALLOCATE block (a native image is one R+X segment, so there are no
 * writable globals, and the stack is a single 4 KiB page -- nothing large
 * goes on it). The kernel owns the window and the PTY pair; this process
 * holds one handle to each plus the child's process handle, and releases
 * all three on every exit path.
 *
 * Limits, each a real gap rather than a hidden one:
 *   - GAP: no blocking wait across "window message or PTY readable" exists
 *     in the native ABI, so the main loop polls on a 10 ms sleep (two timer
 *     ticks in practice). Revisit when the kernel grows a multi-object wait.
 *   - GAP: the window system delivers no mouse reports this client acts on;
 *     selection is "copy the whole visible screen".
 *   - GAP: closing the window hangs up the PTY (the shell reads end of
 *     file and exits) but a program that ignores its terminal keeps
 *     running: the native ABI has no signal delivery (no SIGHUP / SIGINT).
 *     Ctrl+C is the byte 0x03 for the foreground program to interpret.
 *   - GAP: F1, F3 and several Ctrl chords are claimed by the desktop's
 *     global shortcut table before any window sees them.
 *   - Only code points 0x20..0xFF have glyphs (the kernel's 8x8 font,
 *     font8x8_data.h); anything else draws the placeholder box.
 */

#include "duet/pty.h"
#include "duet/syscall.h"
#include "stdio.h"
#include "string.h"
#include "unistd.h"

#include "font8x8_data.h"
#include "vt.h"

#define TERM_CELL_W 8
#define TERM_CELL_H 12
#define TERM_GLYPH_Y 2 /* the 8-row glyph sits at rows 2..9 of the 12-row cell */

/* The smallest grid the client lays out. 40 x 18 cells is 69,120 pixels:
 * above the 65,536-pixel threshold where SYS_GDI_BITBLT replaces the
 * window's presented surface instead of appending to its display list, so
 * every frame replaces the last one. A smaller window clips the surface. */
#define TERM_MIN_COLS 40
#define TERM_MIN_ROWS 18
#define TERM_START_COLS 80
#define TERM_START_ROWS 25

#define TERM_SCROLLBACK_LINES 1000U
#define TERM_PASTE_CAP 32768U /* the kernel's clipboard limit (clipboard_utf8.h), so no text is ever cut */
#define TERM_OUT_CAP (TERM_PASTE_CAP + 4096U) /* a whole paste, keystrokes and replies waiting for room in the PTY */
#define TERM_IO_CHUNK 1024U                   /* one read from the master */
#define TERM_IO_ROUNDS 16                     /* master reads per loop turn: bounds the work between two frames */
#define TERM_CLIP_CAP ((size_t)VT_MAX_ROWS * ((size_t)VT_MAX_COLS + 1U) + 1U)
#define TERM_LOOP_SLEEP_MS 10UL

#define TERM_DEFAULT_FG 0x00CCCCCCU
#define TERM_DEFAULT_BG 0x000C0C0CU
#define TERM_BOLD_FG 0x00FFFFFFU

#define WM_CLOSE 0x0010UL
#define WM_KEYDOWN 0x0100UL
#define WM_CHAR 0x0102UL
#define WM_SYSKEYDOWN 0x0104UL
#define WM_SYSCHAR 0x0106UL

#define VK_BACK 0x08UL
#define VK_TAB 0x09UL
#define VK_RETURN 0x0DUL
#define VK_SHIFT 0x10UL
#define VK_CONTROL 0x11UL
#define VK_ESCAPE 0x1BUL
#define VK_PRIOR 0x21UL
#define VK_NEXT 0x22UL
#define VK_END 0x23UL
#define VK_HOME 0x24UL
#define VK_LEFT 0x25UL
#define VK_UP 0x26UL
#define VK_RIGHT 0x27UL
#define VK_DOWN 0x28UL
#define VK_INSERT 0x2DUL
#define VK_DELETE 0x2EUL
#define VK_F1 0x70UL
#define VK_F12 0x7BUL

typedef struct term
{
    vt_t vt;
    unsigned long hwnd;
    unsigned long master;
    unsigned long shell_proc;
    uint32_t* pixels; /* VT_MAX_COLS*CELL_W x VT_MAX_ROWS*CELL_H, drawn with stride = cols*CELL_W */
    int client_w;
    int client_h;
    uint32_t view_offset; /* lines scrolled back; 0 = live screen */
    size_t out_len;
    uint8_t out[TERM_OUT_CAP];
    uint8_t io[TERM_IO_CHUNK];
    char clip[TERM_CLIP_CAP];
    char paste[TERM_PASTE_CAP];
    uint8_t need_frame;
    uint8_t said_prompt;
    uint8_t said_frame;
} term_t;

/* Raw six-argument native syscall (rdi, rsi, rdx, r10, r8, r9). */
static long sys6(long nr, long a0, long a1, long a2, long a3, long a4, long a5)
{
    long rv;
    __asm__ volatile("mov %[a3], %%r10\n\t"
                     "mov %[a4], %%r8\n\t"
                     "mov %[a5], %%r9\n\t"
                     "int $0x80"
                     : "=a"(rv)
                     : "a"(nr), "D"(a0), "S"(a1), "d"(a2), [a3] "r"(a3), [a4] "r"(a4), [a5] "r"(a5)
                     : "r10", "r8", "r9", "rcx", "r11", "memory");
    return rv;
}

static void* vm_allocate(size_t bytes)
{
    uint64_t base = 0;
    /* SYS_VM_ALLOCATE(self, no hint, bytes, MEM_COMMIT|MEM_RESERVE,
     * PAGE_READWRITE, &base): a private RW+NX mapping. */
    const long status = sys6((long)DUET_SYS_VM_ALLOCATE, -1L, 0L, (long)bytes, 0x3000L, 0x04L, (long)(uintptr_t)&base);
    return (status == 0 && base != 0) ? (void*)(uintptr_t)base : NULL;
}

static int key_held(unsigned long vk)
{
    /* A process without the input capability gets -1 from the syscall gate:
     * that is "unknown", and must not read as "every modifier is held". */
    const long state = sys6((long)DUET_SYS_WIN_GET_KEYSTATE, (long)vk, 0, 0, 0, 0, 0);
    return state > 0 && (state & 0x8000L) != 0;
}

/* ------------------------------------------------------------ PTY output */

static void queue_bytes(term_t* t, const uint8_t* data, size_t len)
{
    if (len > (size_t)TERM_OUT_CAP - t->out_len)
        return; /* the application is not reading: drop this burst whole rather than half a sequence */
    memcpy(t->out + t->out_len, data, len);
    t->out_len += len;
}

/* Push queued bytes into the PTY. Returns 0 once the terminal has hung up. */
static int flush_out(term_t* t)
{
    while (t->out_len != 0)
    {
        const long n = duet_handle_write(t->master, t->out, t->out_len);
        if (n < 0)
            return 0;
        if (n == 0)
            return 1; /* the slave's input ring is full: keep the rest for the next turn */
        memmove(t->out, t->out + (size_t)n, t->out_len - (size_t)n);
        t->out_len -= (size_t)n;
    }
    return 1;
}

/* ------------------------------------------------------------- rendering */

static void cell_colours(const term_t* t, const vt_cell_t* cell, uint32_t* out_fg, uint32_t* out_bg)
{
    uint32_t fg;
    uint32_t bg;
    if ((cell->attr & VT_ATTR_FG_DEFAULT) != 0)
        fg = ((cell->attr & VT_ATTR_BOLD) != 0) ? TERM_BOLD_FG : TERM_DEFAULT_FG;
    else
        fg =
            vt_palette_rgb((uint8_t)((((cell->attr & VT_ATTR_BOLD) != 0) && cell->fg < 8U) ? cell->fg + 8U : cell->fg));
    bg = ((cell->attr & VT_ATTR_BG_DEFAULT) != 0) ? TERM_DEFAULT_BG : vt_palette_rgb(cell->bg);
    if ((cell->attr & VT_ATTR_DIM) != 0)
        fg = (fg >> 1) & 0x007F7F7FU;
    if (((cell->attr & VT_ATTR_REVERSE) != 0) != (t->vt.mode_reverse_screen != 0))
    {
        const uint32_t swap = fg;
        fg = bg;
        bg = swap;
    }
    if ((cell->attr & VT_ATTR_INVISIBLE) != 0)
        fg = bg;
    *out_fg = fg;
    *out_bg = bg;
}

static void draw_frame(term_t* t)
{
    vt_t* vt = &t->vt;
    const int cols = vt->cols;
    const int rows = vt->rows;
    const size_t stride = (size_t)cols * TERM_CELL_W;
    const int cursor_shown = vt->mode_cursor_visible && t->view_offset == 0U;

    for (int r = 0; r < rows; ++r)
    {
        const vt_cell_t* line = vt_view_row(vt, t->view_offset, r);
        uint32_t* row_px = t->pixels + (size_t)r * TERM_CELL_H * stride;
        for (int c = 0; c < cols; ++c)
        {
            const vt_cell_t* cell = &line[c];
            uint32_t fg;
            uint32_t bg;
            cell_colours(t, cell, &fg, &bg);

            /* Cursor: 0..2 block, 3..4 underline, 5..6 bar (DECSCUSR). */
            int cursor_rows_from = TERM_CELL_H; /* first cell row drawn in the cursor colour */
            int cursor_cols_to = 0;             /* cell columns [0, n) drawn in the cursor colour */
            if (cursor_shown && r == vt->row && c == vt->col)
            {
                if (vt->cursor_style <= 2U)
                {
                    const uint32_t swap = fg;
                    fg = bg;
                    bg = swap;
                    if (fg == bg)
                        fg = bg ^ 0x00FFFFFFU;
                }
                else if (vt->cursor_style <= 4U)
                    cursor_rows_from = TERM_CELL_H - 2;
                else
                    cursor_cols_to = 2;
            }

            const uint32_t cp = cell->ch;
            const uint8_t* glyph = kDuetTermFont8x8[(cp >= 0x20U && cp <= 0xFFU) ? cp : 0x7FU];
            const int underline = (cell->attr & VT_ATTR_UNDERLINE) != 0;
            uint32_t* px = row_px + (size_t)c * TERM_CELL_W;
            for (int y = 0; y < TERM_CELL_H; ++y)
            {
                unsigned bits = 0;
                if (y >= TERM_GLYPH_Y && y < TERM_GLYPH_Y + 8)
                    bits = glyph[y - TERM_GLYPH_Y];
                if ((underline && y == TERM_CELL_H - 2) || y >= cursor_rows_from)
                    bits = 0xFFU;
                for (int x = 0; x < TERM_CELL_W; ++x)
                {
                    const int on = ((bits & (0x80U >> x)) != 0) || x < cursor_cols_to;
                    px[x] = on ? fg : bg;
                }
                px += stride;
            }
        }
    }
}

/* Draw and present. Returns 1 when the window accepted the frame. */
static int present(term_t* t)
{
    draw_frame(t);
    const long w = (long)t->vt.cols * TERM_CELL_W;
    const long h = (long)t->vt.rows * TERM_CELL_H;
    return sys6((long)DUET_SYS_GDI_BITBLT, (long)t->hwnd, 0, 0, w, h, (long)(uintptr_t)t->pixels) == 1;
}

/* --------------------------------------------------------------- geometry */

/* Follow the window's client area. Returns 1 when the grid changed. */
static int sync_geometry(term_t* t)
{
    int32_t rect[4];
    if (sys6((long)DUET_SYS_WIN_GET_RECT, (long)t->hwnd, 1, (long)(uintptr_t)rect, 0, 0, 0) != 1)
        return 0;
    if (rect[2] == t->client_w && rect[3] == t->client_h)
        return 0;
    t->client_w = rect[2];
    t->client_h = rect[3];
    const int cols = vti_clampi(t->client_w / TERM_CELL_W, TERM_MIN_COLS, VT_MAX_COLS);
    const int rows = vti_clampi(t->client_h / TERM_CELL_H, TERM_MIN_ROWS, VT_MAX_ROWS);
    if (cols == t->vt.cols && rows == t->vt.rows)
        return 0;
    vt_resize(&t->vt, rows, cols);
    t->view_offset = 0;
    t->need_frame = 1;

    duet_winsize_t ws;
    ws.ws_row = (uint16_t)rows;
    ws.ws_col = (uint16_t)cols;
    ws.ws_xpixel = (uint16_t)(cols * TERM_CELL_W);
    ws.ws_ypixel = (uint16_t)(rows * TERM_CELL_H);
    (void)duet_pty_ioctl(t->master, DUET_TIOCSWINSZ, &ws, sizeof(ws));
    return 1;
}

/* ------------------------------------------------------------------ input */

static void scroll_view(term_t* t, int lines)
{
    long v = (long)t->view_offset + lines;
    if (v < 0)
        v = 0;
    if (v > (long)t->vt.sb_count)
        v = (long)t->vt.sb_count;
    if ((uint32_t)v != t->view_offset)
    {
        t->view_offset = (uint32_t)v;
        t->need_frame = 1;
    }
}

/* Bytes of the well-formed UTF-8 character at `s` (RFC 3629: no overlong
 * forms, no surrogates, nothing above U+10FFFF); 0 when there is none. */
static size_t utf8_char_len(const unsigned char* s, size_t n)
{
    const unsigned char c = s[0];
    unsigned char lo = 0x80U; /* range of the second byte */
    unsigned char hi = 0xBFU;
    size_t len;
    if (c < 0x80U)
        return 1U;
    if (c >= 0xC2U && c <= 0xDFU)
        len = 2U;
    else if (c >= 0xE0U && c <= 0xEFU)
        len = 3U;
    else if (c >= 0xF0U && c <= 0xF4U)
        len = 4U;
    else
        return 0U;
    if (c == 0xE0U)
        lo = 0xA0U;
    else if (c == 0xEDU)
        hi = 0x9FU;
    else if (c == 0xF0U)
        lo = 0x90U;
    else if (c == 0xF4U)
        hi = 0x8FU;
    if (n < len || s[1] < lo || s[1] > hi)
        return 0U;
    for (size_t i = 2U; i < len; ++i)
        if ((s[i] & 0xC0U) != 0x80U)
            return 0U;
    return len;
}

/* Make clipboard text safe to send, in place; returns its new length.
 *
 * Any program that was in front once can have written it, and the shell on
 * the PTY runs a line on CR with this service's authority. A plain paste
 * therefore never submits: line breaks and tabs become blanks. A program that
 * turned bracketed paste on can tell a paste from typing and gets CR and TAB.
 * Every other control is dropped in both modes, U+0080..U+009F (C1, among them
 * CSI) included: an ESC or CSI in the text could end the bracket early.
 * Malformed UTF-8 is dropped too. The kernel stores what a program gave it, and
 * a raw 0x9B, an overlong form or a cut-off character could be read as one of
 * those controls further on. */
static size_t filter_paste(char* text, size_t n, int bracketed)
{
    size_t out = 0;
    for (size_t i = 0; i < n; ++i)
    {
        const unsigned char c = (unsigned char)text[i];
        const size_t len = utf8_char_len((const unsigned char*)text + i, n - i);
        if (len == 0U)
            continue;
        if (c == '\r' || c == '\n')
        {
            if (c == '\r' && i + 1U < n && text[i + 1U] == '\n')
                ++i; /* one line break, one CR */
            text[out++] = bracketed ? '\r' : ' ';
        }
        else if (c == '\t')
            text[out++] = bracketed ? '\t' : ' ';
        else if (c < 0x20U || c == 0x7FU)
            continue;
        else if (c == 0xC2U && (unsigned char)text[i + 1U] <= 0x9FU)
            ++i; /* a C1 control */
        else
        {
            for (size_t k = 0; k < len; ++k)
                text[out++] = text[i + k];
            i += len - 1U;
        }
    }
    return out;
}

static void paste_clipboard(term_t* t)
{
    const long got =
        sys6((long)DUET_SYS_WIN_CLIP_GET_TEXT, (long)(uintptr_t)t->paste, (long)TERM_PASTE_CAP, 0, 0, 0, 0);
    if (got <= 0 || (size_t)got > (size_t)TERM_PASTE_CAP)
        return;
    const int bracketed = t->vt.mode_bracketed_paste != 0;
    const size_t n = filter_paste(t->paste, (size_t)got, bracketed);
    /* All or nothing: text without its bracket would read as typing. */
    if (n == 0U || n + (bracketed ? 12U : 0U) > (size_t)TERM_OUT_CAP - t->out_len)
        return;
    if (bracketed)
        queue_bytes(t, (const uint8_t*)"\x1b[200~", 6);
    queue_bytes(t, (const uint8_t*)t->paste, n);
    if (bracketed)
        queue_bytes(t, (const uint8_t*)"\x1b[201~", 6);
}

static void copy_screen(term_t* t)
{
    (void)vt_copy_view_text(&t->vt, t->view_offset, t->clip, sizeof(t->clip));
    (void)sys6((long)DUET_SYS_WIN_CLIP_SET_TEXT, (long)(uintptr_t)t->clip, 0, 0, 0, 0, 0);
}

static unsigned current_mods(int alt)
{
    unsigned mods = alt ? VT_MOD_ALT : 0U;
    if (key_held(VK_SHIFT))
        mods |= VT_MOD_SHIFT;
    if (key_held(VK_CONTROL))
        mods |= VT_MOD_CTRL;
    return mods;
}

static void typed(term_t* t, const uint8_t* seq, size_t n)
{
    if (n == 0)
        return;
    queue_bytes(t, seq, n);
    if (t->view_offset != 0U)
    {
        /* Typing returns to the live screen. */
        t->view_offset = 0;
        t->need_frame = 1;
    }
}

static void on_key_down(term_t* t, unsigned long vk, int alt)
{
    int key = 0;
    switch (vk)
    {
    case VK_TAB:
        key = VT_KEY_TAB;
        break;
    case VK_ESCAPE:
        key = VT_KEY_ESCAPE;
        break;
    case VK_UP:
        key = VT_KEY_UP;
        break;
    case VK_DOWN:
        key = VT_KEY_DOWN;
        break;
    case VK_LEFT:
        key = VT_KEY_LEFT;
        break;
    case VK_RIGHT:
        key = VT_KEY_RIGHT;
        break;
    case VK_HOME:
        key = VT_KEY_HOME;
        break;
    case VK_END:
        key = VT_KEY_END;
        break;
    case VK_PRIOR:
        key = VT_KEY_PAGE_UP;
        break;
    case VK_NEXT:
        key = VT_KEY_PAGE_DOWN;
        break;
    case VK_INSERT:
        key = VT_KEY_INSERT;
        break;
    case VK_DELETE:
        key = VT_KEY_DELETE;
        break;
    default:
        if (vk >= VK_F1 && vk <= VK_F12)
            key = VT_KEY_F1 + (int)(vk - VK_F1);
        break;
    }
    if (key == 0)
        return; /* a character key: its WM_CHAR carries it */

    const unsigned mods = current_mods(alt);
    if ((mods & VT_MOD_SHIFT) != 0U && (mods & VT_MOD_CTRL) == 0U)
    {
        /* The terminal's own Shift bindings; they never reach the program. */
        if (key == VT_KEY_PAGE_UP)
        {
            scroll_view(t, t->vt.rows - 1);
            return;
        }
        if (key == VT_KEY_PAGE_DOWN)
        {
            scroll_view(t, -(t->vt.rows - 1));
            return;
        }
        if (key == VT_KEY_INSERT)
        {
            paste_clipboard(t);
            return;
        }
    }
    uint8_t seq[16];
    typed(t, seq, vt_encode_key(&t->vt, key, mods, seq, sizeof(seq)));
}

static void on_char(term_t* t, unsigned long ch, int alt)
{
    const unsigned mods = current_mods(alt);
    uint8_t seq[16];
    if (ch == '\r')
    {
        typed(t, seq, vt_encode_key(&t->vt, VT_KEY_ENTER, mods, seq, sizeof(seq)));
        return;
    }
    if (ch == VK_BACK)
    {
        typed(t, seq, vt_encode_key(&t->vt, VT_KEY_BACKSPACE, mods, seq, sizeof(seq)));
        return;
    }
    if ((mods & VT_MOD_CTRL) != 0U && (mods & VT_MOD_SHIFT) != 0U && (ch == 'C' || ch == 'c'))
    {
        copy_screen(t);
        return;
    }
    /* Shift already chose the character; it is not a modifier of it. */
    typed(t, seq, vt_encode_char((uint32_t)ch, mods & ~VT_MOD_SHIFT, seq, sizeof(seq)));
}

/* ------------------------------------------------------------------ setup */

static int start_session(term_t* t, unsigned* out_index)
{
    unsigned index = 0;
    if (duet_pty_open_master(&t->master, &index) != 0)
        return 0;
    const unsigned long slave = duet_pty_open_slave(index);
    if (slave == 0)
        return 0;

    /* Raw input and no kernel echo: the shell edits and echoes its own
     * line, and full-screen programs want every byte. Output keeps ONLCR so
     * a bare "\n" still returns the carriage. */
    duet_termios_t tio;
    if (duet_pty_ioctl(t->master, DUET_TCGETS, &tio, sizeof(tio)) != 0)
    {
        (void)duet_handle_close(slave);
        return 0;
    }
    tio.iflag = 0;
    tio.oflag = DUET_PTY_ONLCR;
    tio.lflag = 0;
    duet_winsize_t ws;
    ws.ws_row = (uint16_t)t->vt.rows;
    ws.ws_col = (uint16_t)t->vt.cols;
    ws.ws_xpixel = (uint16_t)(t->vt.cols * TERM_CELL_W);
    ws.ws_ypixel = (uint16_t)(t->vt.rows * TERM_CELL_H);
    if (duet_pty_ioctl(t->master, DUET_TCSETS, &tio, sizeof(tio)) != 0 ||
        duet_pty_ioctl(t->master, DUET_TIOCSWINSZ, &ws, sizeof(ws)) != 0)
    {
        (void)duet_handle_close(slave);
        return 0;
    }

    duet_spawn_stdio_t stdio;
    stdio.stdin_handle = slave;
    stdio.stdout_handle = slave;
    stdio.stderr_handle = slave;
    const long pid = duet_spawn_ex("/bin/usershell.elf", 0, &stdio, NULL, &t->shell_proc);
    /* The child holds its own references; keeping ours would hide its
     * exit (the master only reads end of file once every slave is closed). */
    (void)duet_handle_close(slave);
    if (pid <= 0)
        return 0;
    *out_index = index;
    return 1;
}

static int screen_shows_prompt(term_t* t)
{
    const vt_cell_t* line = vt_view_row(&t->vt, 0, t->vt.row);
    static const char prompt[] = "duet$ ";
    for (int i = 0; i < 6; ++i)
    {
        if (line[i].ch != (uint32_t)prompt[i])
            return 0;
    }
    return t->vt.col == 6;
}

static int shut_down(term_t* t, const char* why, int rc)
{
    if (t->master != 0)
        (void)duet_handle_close(t->master); /* hangs up the terminal: the shell reads end of file */
    if (t->hwnd != 0)
        (void)sys6((long)DUET_SYS_WIN_DESTROY, (long)t->hwnd, 0, 0, 0, 0, 0);
    if (t->shell_proc != 0)
        (void)duet_handle_close(t->shell_proc);
    print_fmt("[duet-term] exit (%s)\n", why);
    return rc;
}

int main(void)
{
    const size_t screen_bytes = VT_SCREEN_CELLS * sizeof(vt_cell_t);
    const size_t sb_bytes = (size_t)TERM_SCROLLBACK_LINES * VT_MAX_COLS * sizeof(vt_cell_t);
    const size_t px_bytes = (size_t)VT_MAX_COLS * TERM_CELL_W * (size_t)VT_MAX_ROWS * TERM_CELL_H * sizeof(uint32_t);
    const size_t state_bytes = (sizeof(term_t) + 15U) & ~(size_t)15U;
    uint8_t* block = (uint8_t*)vm_allocate(state_bytes + 2U * screen_bytes + sb_bytes + px_bytes);
    if (block == NULL)
    {
        println("[duet-term] FAIL (memory)");
        return 1;
    }
    term_t* t = (term_t*)(void*)block;
    memset(t, 0, sizeof(*t));
    vt_cell_t* primary = (vt_cell_t*)(void*)(block + state_bytes);
    vt_cell_t* alternate = (vt_cell_t*)(void*)(block + state_bytes + screen_bytes);
    vt_cell_t* scrollback = (vt_cell_t*)(void*)(block + state_bytes + 2U * screen_bytes);
    t->pixels = (uint32_t*)(void*)(block + state_bytes + 2U * screen_bytes + sb_bytes);
    vt_init(&t->vt, primary, alternate, scrollback, TERM_SCROLLBACK_LINES, TERM_START_ROWS, TERM_START_COLS);

    /* Create with a guessed frame, measure the chrome, then size the window
     * so the client area is exactly the starting grid. */
    const long want_w = (long)TERM_START_COLS * TERM_CELL_W;
    const long want_h = (long)TERM_START_ROWS * TERM_CELL_H;
    t->hwnd = (unsigned long)sys6((long)DUET_SYS_WIN_CREATE, 96, 72, want_w + 16, want_h + 40,
                                  (long)(uintptr_t) "Terminal", 0);
    if (t->hwnd == 0)
    {
        println("[duet-term] FAIL (window)");
        return 1;
    }
    int32_t rect[4];
    if (sys6((long)DUET_SYS_WIN_GET_RECT, (long)t->hwnd, 1, (long)(uintptr_t)rect, 0, 0, 0) == 1 && rect[2] > 0 &&
        rect[3] > 0 && (rect[2] != want_w || rect[3] != want_h))
    {
        const long chrome_w = want_w + 16 - rect[2];
        const long chrome_h = want_h + 40 - rect[3];
        if (chrome_w >= 0 && chrome_h >= 0)
            (void)sys6((long)DUET_SYS_WIN_MOVE, (long)t->hwnd, 0, 0, want_w + chrome_w, want_h + chrome_h, 1);
    }

    unsigned pts_index = 0;
    if (!start_session(t, &pts_index))
    {
        println("[duet-term] FAIL (pty session)");
        return shut_down(t, "start failed", 1);
    }
    (void)sync_geometry(t);
    print_fmt("[duet-term] ready cols=%d rows=%d pts=%u\n", t->vt.cols, t->vt.rows, pts_index);
    t->need_frame = 1;

    for (;;)
    {
        /* 1. Window messages. */
        unsigned long msg[4];
        int budget = 64;
        while (budget-- > 0 && sys6((long)DUET_SYS_WIN_PEEK_MSG, (long)(uintptr_t)msg, 0, 1, 0, 0, 0) == 1)
        {
            if (msg[1] == WM_CLOSE)
                return shut_down(t, "window closed", 0);
            if (msg[1] == WM_KEYDOWN || msg[1] == WM_SYSKEYDOWN)
                on_key_down(t, msg[2], msg[1] == WM_SYSKEYDOWN);
            else if (msg[1] == WM_CHAR || msg[1] == WM_SYSCHAR)
                on_char(t, msg[2], msg[1] == WM_SYSCHAR);
        }

        /* 2. Window size. */
        (void)sync_geometry(t);

        /* 3. Program output. */
        int hung_up = 0;
        for (int round = 0; round < TERM_IO_ROUNDS; ++round)
        {
            const long n = duet_handle_read(t->master, t->io, sizeof(t->io));
            if (n == 0)
            {
                hung_up = 1;
                break;
            }
            if (n < 0)
                break; /* nothing waiting */
            vt_feed(&t->vt, t->io, (size_t)n);
        }

        /* 4. Replies the program asked for (cursor position, attributes). */
        uint8_t reply[VT_REPLY_CAP];
        const size_t reply_len = vt_take_reply(&t->vt, reply, sizeof(reply));
        if (reply_len != 0)
            queue_bytes(t, reply, reply_len);
        if (!hung_up && !flush_out(t))
            hung_up = 1;

        /* 5. Presentation. */
        if (t->vt.sb_pushed != 0U)
        {
            /* Keep a scrolled-back view on the same text while new lines arrive. */
            if (t->view_offset != 0U)
                scroll_view(t, (int)(t->vt.sb_pushed > 0x7FFFU ? 0x7FFFU : t->vt.sb_pushed));
            t->vt.sb_pushed = 0;
        }
        if (t->vt.title_changed)
        {
            t->vt.title_changed = 0;
            (void)sys6((long)DUET_SYS_WIN_SET_TEXT, (long)t->hwnd,
                       (long)(uintptr_t)(t->vt.title[0] != '\0' ? t->vt.title : "Terminal"), 0, 0, 0, 0);
        }
        t->vt.bell = 0; /* no audible bell */
        if (t->vt.dirty || t->need_frame)
        {
            t->vt.dirty = 0;
            t->need_frame = 0;
            const int shown = present(t);
            if (shown && !t->said_frame)
            {
                t->said_frame = 1;
                print_fmt("[duet-term] first frame %dx%d\n", t->vt.cols * TERM_CELL_W, t->vt.rows * TERM_CELL_H);
            }
            if (!t->said_prompt && screen_shows_prompt(t))
            {
                t->said_prompt = 1;
                print_fmt("[duet-term] shell prompt on screen row=%d\n", t->vt.row + 1);
            }
        }

        if (hung_up)
        {
            unsigned int shell_rc = 0;
            (void)duet_process_wait(t->shell_proc, &shell_rc);
            return shut_down(t, "shell exited", 0);
        }
        duet_sleep_ms(TERM_LOOP_SLEEP_MS);
    }
}
