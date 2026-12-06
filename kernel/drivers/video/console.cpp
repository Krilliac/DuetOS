#include "drivers/video/console.h"

#include "arch/x86_64/serial.h"
#include "drivers/video/font8x8.h"
#include "drivers/video/framebuffer.h"

namespace duetos::drivers::video
{

namespace
{

// Per-console state. The existing shell console lives in
// slot 0; a secondary "klog" viewer lives in slot 1. Adding
// a third is a matter of bumping kConsoleCount + pointing a
// writer at it.
struct ConsoleState
{
    u32 origin_x;
    u32 origin_y;
    u32 fg;
    u32 bg;
    u32 cursor_col;
    u32 cursor_row;
    bool ready;
    char buffer[kConsoleRows][kConsoleCols];
};

constexpr u32 kConsoleShellIdx = 0;
constexpr u32 kConsoleKlogIdx = 1;
constexpr u32 kConsoleCount = 2;

constinit ConsoleState g_consoles[kConsoleCount] = {};

// Which console the `ConsoleRedraw` path renders. Writes to
// ConsoleWrite / ConsoleWriteChar / ConsoleClear still target
// `kConsoleShellIdx` unconditionally — the shell is the
// canonical interactive surface. ConsoleWriteCharKlog targets
// the klog slot explicitly. Switching render target does not
// move any written content; it only swaps which buffer is
// painted on next recompose.
constinit u32 g_render_target = kConsoleShellIdx;

// Capture-mode state — when set, shell-console writes divert
// into the buffer instead of the scrollback. Klog writes are
// unaffected. Used by the shell's pipe dispatch to route
// segment N's output to segment N+1's input.
constinit char* g_capture_buf = nullptr;

// When non-zero, every shell-slot write is mirrored to COM1
// byte-for-byte. Set by ConsoleEnableSerialMirror once the
// serial-input pump is online so a host terminal connected via
// `-serial stdio` sees the shell's responses (the framebuffer is
// a memory target only under `-display none`). Reads/writes are
// monotonic flag flips — no atomicity required.
constinit u32 g_shell_serial_mirror = 0;
constinit u32 g_capture_cap = 0;
constinit u32* g_capture_len = nullptr;

// Paint toggle. Default ON so the boot log is visible on the
// framebuffer during early bring-up. A later boot phase
// (typically right after the windowed Terminal lands) flips it
// OFF so the 80x40 region is reclaimed for the desktop. Bytes
// keep flowing into the buffer + the mirror regardless.
constinit bool g_paint_enabled = true;

// Mirror callback for shell-slot writes. Single slot — a future
// fan-out (if multiple terminals or a log scope want copies) just
// chains the existing callback. Null until something registers.
constinit ConsoleMirrorFn g_mirror = nullptr;
constinit bool g_console_self_test_passed = false;

ConsoleState& Shell()
{
    return g_consoles[kConsoleShellIdx];
}
ConsoleState& Klog()
{
    return g_consoles[kConsoleKlogIdx];
}

void FillSpaces(ConsoleState& cs)
{
    for (u32 r = 0; r < kConsoleRows; ++r)
    {
        for (u32 c = 0; c < kConsoleCols; ++c)
        {
            cs.buffer[r][c] = ' ';
        }
    }
}

void ScrollUp(ConsoleState& cs)
{
    for (u32 r = 1; r < kConsoleRows; ++r)
    {
        for (u32 c = 0; c < kConsoleCols; ++c)
        {
            cs.buffer[r - 1][c] = cs.buffer[r][c];
        }
    }
    for (u32 c = 0; c < kConsoleCols; ++c)
    {
        cs.buffer[kConsoleRows - 1][c] = ' ';
    }
}

void AdvanceCursor(ConsoleState& cs)
{
    ++cs.cursor_col;
    if (cs.cursor_col >= kConsoleCols)
    {
        cs.cursor_col = 0;
        ++cs.cursor_row;
    }
    if (cs.cursor_row >= kConsoleRows)
    {
        ScrollUp(cs);
        cs.cursor_row = kConsoleRows - 1;
    }
}

void WriteToBuffer(ConsoleState& cs, char c)
{
    if (!cs.ready)
    {
        return;
    }
    if (c == '\n')
    {
        cs.cursor_col = 0;
        ++cs.cursor_row;
        if (cs.cursor_row >= kConsoleRows)
        {
            ScrollUp(cs);
            cs.cursor_row = kConsoleRows - 1;
        }
        return;
    }
    if (c == '\r')
    {
        cs.cursor_col = 0;
        return;
    }
    // Defensive bound before any buffer[] index. ConsoleWrite* take
    // no lock, so the klog slot is written from every CPU
    // concurrently; a racing non-atomic cursor RMW can transiently
    // leave cursor_row/col past the array extent. AdvanceCursor and
    // the \n path each re-clamp, but the window between a torn
    // update and the next clamp is exactly where the write below
    // lands — clamp here so a lost race garbles a valid cell instead
    // of corrupting memory past `buffer` (-fsanitize=bounds OOB).
    if (cs.cursor_row >= kConsoleRows)
        cs.cursor_row = kConsoleRows - 1;
    if (cs.cursor_col >= kConsoleCols)
        cs.cursor_col = 0;
    if (c == '\b')
    {
        if (cs.cursor_col > 0)
        {
            --cs.cursor_col;
            cs.buffer[cs.cursor_row][cs.cursor_col] = ' ';
        }
        return;
    }
    cs.buffer[cs.cursor_row][cs.cursor_col] = c;
    AdvanceCursor(cs);
}

void WriteCharImpl(ConsoleState& cs, char c)
{
    if (&cs == &g_consoles[kConsoleShellIdx])
    {
        const ConsoleSessionId sid = ConsoleMuxActiveSession();
        // Shell-slot writes on session 0 mirror to COM1 when the
        // serial-input pump is online (boot=tty + headless host),
        // matching `ConsoleWriteSessionChar`. Secondary sessions
        // stay isolated in their own mux ring + sink.
        if (sid == kConsoleSessionDefault && g_shell_serial_mirror != 0)
        {
            arch::SerialWriteByte(static_cast<u8>(c));
        }
        // Legacy session-0 mirror callback runs BEFORE capture
        // diversion, preserving exact pre-Wave-19 behaviour for any
        // external caller using ConsoleRegisterMirror.
        if (sid == kConsoleSessionDefault && g_mirror != nullptr)
        {
            g_mirror(c);
        }
        // Shell-slot writes under capture mode divert to the
        // buffer instead of the scrollback or mux sinks. Klog-slot
        // writes always take the normal path so kernel activity
        // still lands in its dedicated console even during a pipe.
        if (g_capture_buf != nullptr)
        {
            if (g_capture_len != nullptr && *g_capture_len + 1 < g_capture_cap)
            {
                g_capture_buf[(*g_capture_len)++] = c;
            }
            return;
        }
        // Route into the active ConsoleMux session ring + sink.
        ConsoleMuxWriteSessionChar(sid, c);
        // Only session 0 mirrors into the legacy 80x40 framebuffer grid.
        if (sid != kConsoleSessionDefault)
        {
            return;
        }
    }
    WriteToBuffer(cs, c);
}

void RedrawImpl(const ConsoleState& cs)
{
    if (!cs.ready)
    {
        return;
    }
    constexpr u32 px_w = kConsoleCols * 8;
    constexpr u32 px_h = kConsoleRows * 8;
    FramebufferFillRect(cs.origin_x, cs.origin_y, px_w, px_h, cs.bg);
    for (u32 r = 0; r < kConsoleRows; ++r)
    {
        for (u32 c = 0; c < kConsoleCols; ++c)
        {
            const char ch = cs.buffer[r][c];
            if (ch == ' ' || ch == '\0')
            {
                continue;
            }
            FramebufferDrawChar(cs.origin_x + c * 8, cs.origin_y + r * 8, ch, cs.fg, cs.bg);
        }
    }
}

} // namespace

void ConsoleInit(u32 x, u32 y, u32 fg, u32 bg)
{
    ConsoleMuxInit();

    ConsoleState& cs = Shell();
    cs.origin_x = x;
    cs.origin_y = y;
    cs.fg = fg;
    cs.bg = bg;
    cs.cursor_col = 0;
    cs.cursor_row = 0;
    FillSpaces(cs);
    cs.ready = true;

    // Klog console shares the shell's origin and size so the
    // Ctrl+Alt+F1/F2 flip renders in the same rectangle without
    // any layout dance. Colour picks a muted blue-grey so the
    // two channels are visually distinct at a glance.
    ConsoleState& k = Klog();
    k.origin_x = x;
    k.origin_y = y;
    k.fg = 0x00A0C8FF;
    k.bg = bg;
    k.cursor_col = 0;
    k.cursor_row = 0;
    FillSpaces(k);
    k.ready = true;
}

void ConsoleClear()
{
    const ConsoleSessionId sid = ConsoleMuxActiveSession();
    (void)ConsoleMuxClearOutput(sid);
    if (sid != kConsoleSessionDefault)
    {
        return;
    }
    ConsoleState& cs = Shell();
    if (!cs.ready)
    {
        return;
    }
    FillSpaces(cs);
    cs.cursor_col = 0;
    cs.cursor_row = 0;
}

void ConsoleWriteChar(char c)
{
    WriteCharImpl(Shell(), c);
}

void ConsoleWrite(const char* s)
{
    if (s == nullptr)
    {
        return;
    }
    ConsoleState& cs = Shell();
    while (*s != '\0')
    {
        WriteCharImpl(cs, *s);
        ++s;
    }
}

void ConsoleWriteln(const char* s)
{
    ConsoleWrite(s);
    ConsoleWriteChar('\n');
}

void ConsoleWriteKlog(const char* s)
{
    if (s == nullptr)
    {
        return;
    }
    ConsoleState& cs = Klog();
    while (*s != '\0')
    {
        WriteCharImpl(cs, *s);
        ++s;
    }
}

void ConsoleRedraw()
{
    if (!g_paint_enabled)
    {
        return;
    }
    if (g_render_target >= kConsoleCount)
    {
        g_render_target = kConsoleShellIdx;
    }
    RedrawImpl(g_consoles[g_render_target]);
}

void ConsoleSetPaintEnabled(bool enabled)
{
    g_paint_enabled = enabled;
}

bool ConsoleIsPaintEnabled()
{
    return g_paint_enabled;
}

void ConsoleRegisterMirror(ConsoleMirrorFn fn)
{
    g_mirror = fn;
}

char ConsoleShellCharAt(u32 row, u32 col)
{
    if (row >= kConsoleRows || col >= kConsoleCols)
    {
        return ' ';
    }
    const ConsoleState& cs = Shell();
    return cs.buffer[row][col];
}

u32 ConsoleShellCursorRow()
{
    return Shell().cursor_row;
}

u32 ConsoleShellCursorCol()
{
    return Shell().cursor_col;
}

void ConsoleSetOrigin(u32 x, u32 y)
{
    // Move BOTH consoles so flipping between them doesn't
    // shuffle layout. TTY mode relocates to (16, 16); desktop
    // mode to (16, 400); both paint in the same spot.
    for (u32 i = 0; i < kConsoleCount; ++i)
    {
        g_consoles[i].origin_x = x;
        g_consoles[i].origin_y = y;
    }
}

void ConsoleSetColours(u32 fg, u32 bg)
{
    // Apply colours to the shell console only — the klog
    // console keeps its own palette so the visual distinction
    // survives a mode flip.
    Shell().fg = fg;
    Shell().bg = bg;
}

void ConsoleSelectShell()
{
    g_render_target = kConsoleShellIdx;
}

void ConsoleSelectKlog()
{
    g_render_target = kConsoleKlogIdx;
}

bool ConsoleIsKlogActive()
{
    return g_render_target == kConsoleKlogIdx;
}

void ConsoleBeginCapture(char* buf, u32 cap, u32* len_out)
{
    g_capture_buf = buf;
    g_capture_cap = cap;
    g_capture_len = len_out;
    if (len_out != nullptr)
    {
        *len_out = 0;
    }
}

void ConsoleEndCapture()
{
    g_capture_buf = nullptr;
    g_capture_cap = 0;
    g_capture_len = nullptr;
}

void ConsoleEnableSerialMirror(bool on)
{
    g_shell_serial_mirror = on ? 1u : 0u;
}

ConsoleSessionId ConsoleActiveSession()
{
    return ConsoleMuxActiveSession();
}

bool ConsoleSetActiveSession(ConsoleSessionId sid)
{
    return ConsoleMuxSetActiveSession(sid);
}

void ConsoleWriteSessionChar(ConsoleSessionId sid, char c)
{
    if (!ConsoleMuxIsSessionOpen(sid))
    {
        return;
    }
    if (g_capture_buf != nullptr && sid == ConsoleMuxActiveSession())
    {
        if (g_capture_len != nullptr && *g_capture_len + 1 < g_capture_cap)
        {
            g_capture_buf[(*g_capture_len)++] = c;
        }
        return;
    }
    if (sid == kConsoleSessionDefault)
    {
        if (g_shell_serial_mirror != 0)
        {
            arch::SerialWriteByte(static_cast<u8>(c));
        }
        if (g_mirror != nullptr)
        {
            g_mirror(c);
        }
        ConsoleMuxWriteSessionChar(sid, c);
        WriteToBuffer(Shell(), c);
        return;
    }
    ConsoleMuxWriteSessionChar(sid, c);
}

void ConsoleWriteSession(ConsoleSessionId sid, const char* s)
{
    if (s == nullptr)
    {
        return;
    }
    while (*s != '\0')
    {
        ConsoleWriteSessionChar(sid, *s);
        ++s;
    }
}

void ConsoleWriteSessionln(ConsoleSessionId sid, const char* s)
{
    ConsoleWriteSession(sid, s);
    ConsoleWriteSessionChar(sid, '\n');
}

void ConsoleSelfTest()
{
    const u32 saved_target = g_render_target;
    const ConsoleSessionId saved_sid = ConsoleMuxActiveSession();
    bool ok = true;

    // 1. Ctrl+Alt+F1/F2 klog/shell render-target toggle.
    ConsoleSelectKlog();
    if (!ConsoleIsKlogActive())
        ok = false;
    ConsoleSelectShell();
    if (ConsoleIsKlogActive())
        ok = false;

    // 2. Capture pipe diverts ConsoleWrite without polluting framebuffer.
    char cap[32] = {};
    u32 cap_len = 0u;
    ConsoleBeginCapture(cap, static_cast<u32>(sizeof(cap)), &cap_len);
    ConsoleWrite("pipe-ok");
    ConsoleEndCapture();
    if (cap_len != 7u || cap[0] != 'p' || cap[6] != 'k')
        ok = false;

    // 3. Per-session multiplex isolation: create a secondary session,
    //    register a sink, write to it, verify history & sink, then close.
    const ConsoleSessionId sid = ConsoleMuxCreateSession("selftest");
    if (sid == kConsoleSessionInvalid || sid == kConsoleSessionDefault)
    {
        ok = false;
    }
    else
    {
        struct SinkProbe
        {
            u32 bytes;
            char first;
            char last;
        };
        SinkProbe probe{0u, '\0', '\0'};
        auto sink_cb = [](ConsoleSessionId /*s*/, const char* data, u32 len, void* ctx)
        {
            auto* p = static_cast<SinkProbe*>(ctx);
            if (len > 0u)
            {
                if (p->bytes == 0u)
                    p->first = data[0];
                p->last = data[len - 1u];
                p->bytes += len;
            }
        };
        ok &= ConsoleMuxRegisterSink(sid, sink_cb, &probe);
        ok &= ConsoleSetActiveSession(sid);
        ConsoleWrite("mux42");
        if (probe.bytes != 5u || probe.first != 'm' || probe.last != '2')
            ok = false;

        char hist[16] = {};
        const u32 hlen = ConsoleMuxReadHistory(sid, hist, static_cast<u32>(sizeof(hist)));
        if (hlen != 5u || hist[0] != 'm' || hist[4] != '2' || hist[5] != '\0')
            ok = false;

        ok &= ConsoleMuxCloseSession(sid);
        if (ConsoleActiveSession() != kConsoleSessionDefault)
            ok = false;
    }

    (void)ConsoleSetActiveSession(saved_sid);
    g_render_target = saved_target;
    g_console_self_test_passed = ok;
    if (ok)
    {
        arch::SerialWrite("[console-selftest] PASS (capture,klog-toggle,mux-sessions)\n");
    }
    else
    {
        arch::SerialWrite("[console-selftest] FAIL\n");
    }
}

bool ConsoleSelfTestPassed()
{
    return g_console_self_test_passed;
}

} // namespace duetos::drivers::video
