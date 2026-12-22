#include "drivers/video/console.h"

#include "arch/x86_64/serial.h"
#include "drivers/video/console_capture.h"
#include "drivers/video/font8x8.h"
#include "drivers/video/framebuffer.h"

#if defined(DUETOS_HOST_TEST)
#include <mutex>
#else
#include "sync/spinlock.h"
#endif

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
constexpr u32 kKlogLockChunkChars = 128;

constinit ConsoleState g_consoles[kConsoleCount] = {};

#if defined(DUETOS_HOST_TEST)
std::mutex g_console_locks[kConsoleCount];

class ConsoleLockGuard
{
  public:
    explicit ConsoleLockGuard(u32 idx) : lock_(g_console_locks[idx]) {}

    ConsoleLockGuard(const ConsoleLockGuard&) = delete;
    ConsoleLockGuard& operator=(const ConsoleLockGuard&) = delete;

  private:
    std::unique_lock<std::mutex> lock_;
};
#else
constinit ::duetos::sync::SpinLock g_console_locks[kConsoleCount] = {};

class ConsoleLockGuard
{
  public:
    explicit ConsoleLockGuard(u32 idx) : guard_(g_console_locks[idx]) {}

    ConsoleLockGuard(const ConsoleLockGuard&) = delete;
    ConsoleLockGuard& operator=(const ConsoleLockGuard&) = delete;

  private:
    ::duetos::sync::SpinLockRecursiveGuard guard_;
};
#endif

// Which console the `ConsoleRedraw` path renders. Writes to
// ConsoleWrite / ConsoleWriteChar / ConsoleClear still target
// `kConsoleShellIdx` unconditionally — the shell is the
// canonical interactive surface. ConsoleWriteCharKlog targets
// the klog slot explicitly. Switching render target does not
// move any written content; it only swaps which buffer is
// painted on next recompose.
constinit u32 g_render_target = kConsoleShellIdx;

// Capture mode (shell-console writes diverted into a buffer) is
// per task: see console_capture.h.

// When non-zero, every shell-slot write is mirrored to COM1
// byte-for-byte. Set by ConsoleEnableSerialMirror once the
// serial-input pump is online so a host terminal connected via
// `-serial stdio` sees the shell's responses (the framebuffer is
// a memory target only under `-display none`). Reads/writes are
// monotonic flag flips — no atomicity required.
constinit u32 g_shell_serial_mirror = 0;

// Paint toggle. Default ON so the boot log is visible on the
// framebuffer during early bring-up. A later boot phase
// (typically right after the windowed Terminal lands) flips it
// OFF so the 80x40 region is reclaimed for the desktop. Bytes
// keep flowing into the buffer + the mirror regardless.
constinit bool g_paint_enabled = true;
// Text mode is on: painted whatever the toggle says.
constinit bool g_text_mode = false;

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

void FillSpacesLocked(ConsoleState& cs)
{
    for (u32 r = 0; r < kConsoleRows; ++r)
    {
        for (u32 c = 0; c < kConsoleCols; ++c)
        {
            cs.buffer[r][c] = ' ';
        }
    }
}

void ScrollUpLocked(ConsoleState& cs)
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

// Caller holds `g_console_locks[idx]`. Uses clamped local coordinates so
// `cs.cursor_row` and `cs.cursor_col` are never stored out of bounds even
// transiently.
void WriteToBufferLocked(ConsoleState& cs, char c)
{
    if (!cs.ready)
    {
        return;
    }
    u32 row = cs.cursor_row;
    u32 col = cs.cursor_col;
    if (row >= kConsoleRows)
    {
        row = kConsoleRows - 1u;
    }
    if (col >= kConsoleCols)
    {
        col = 0u;
    }

    if (c == '\n')
    {
        col = 0u;
        ++row;
        if (row >= kConsoleRows)
        {
            ScrollUpLocked(cs);
            row = kConsoleRows - 1u;
        }
        cs.cursor_row = row;
        cs.cursor_col = col;
        return;
    }
    if (c == '\r')
    {
        cs.cursor_row = row;
        cs.cursor_col = 0u;
        return;
    }
    if (c == '\b')
    {
        if (col > 0u)
        {
            --col;
            cs.buffer[row][col] = ' ';
        }
        cs.cursor_row = row;
        cs.cursor_col = col;
        return;
    }

    cs.buffer[row][col] = c;
    ++col;
    if (col >= kConsoleCols)
    {
        col = 0u;
        ++row;
    }
    if (row >= kConsoleRows)
    {
        ScrollUpLocked(cs);
        row = kConsoleRows - 1u;
    }
    cs.cursor_row = row;
    cs.cursor_col = col;
}

void WriteShellCharImpl(char c)
{
    // Shell-slot writes under capture mode divert to the buffer
    // and go NOWHERE else -- not the scrollback, the mux sinks,
    // the COM1 mirror or the legacy mirror callback -- so a
    // drsh-captured command never shows on local serial, and a
    // pipe stage's output is not echoed. Only the writing task's
    // own capture takes the byte. Klog-slot writes always take the
    // normal path so kernel activity still lands in its console.
    if (capture::CaptureChar(c))
    {
        return;
    }
    const ConsoleSessionId sid = ConsoleMuxActiveSession();
    // Shell-slot writes on session 0 mirror to COM1 when the
    // serial-input pump is online (boot=tty + headless host),
    // matching `ConsoleWriteSessionChar`. Secondary sessions
    // stay isolated in their own mux ring + sink.
    if (sid == kConsoleSessionDefault && __atomic_load_n(&g_shell_serial_mirror, __ATOMIC_ACQUIRE) != 0u)
    {
        arch::SerialWriteByte(static_cast<u8>(c));
    }
    if (sid == kConsoleSessionDefault)
    {
        const ConsoleMirrorFn mirror = __atomic_load_n(&g_mirror, __ATOMIC_ACQUIRE);
        if (mirror != nullptr)
        {
            mirror(c);
        }
    }
    // Route into the active ConsoleMux session ring + sink outside console locks.
    ConsoleMuxWriteSessionChar(sid, c);
    // Only session 0 mirrors into the legacy 80x40 framebuffer grid.
    if (sid != kConsoleSessionDefault)
    {
        return;
    }
    ConsoleLockGuard guard(kConsoleShellIdx);
    WriteToBufferLocked(Shell(), c);
}

// One character for session 0: COM1 mirror, mirror hook, mux ring, grid.
void WriteScreenChar(char c)
{
    if (__atomic_load_n(&g_shell_serial_mirror, __ATOMIC_ACQUIRE) != 0u)
    {
        arch::SerialWriteByte(static_cast<u8>(c));
    }
    const ConsoleMirrorFn mirror = __atomic_load_n(&g_mirror, __ATOMIC_ACQUIRE);
    if (mirror != nullptr)
    {
        mirror(c);
    }
    ConsoleMuxWriteSessionChar(kConsoleSessionDefault, c);
    ConsoleLockGuard guard(kConsoleShellIdx);
    WriteToBufferLocked(Shell(), c);
}

void RedrawSlot(u32 idx)
{
    u32 origin_x = 0u;
    u32 origin_y = 0u;
    u32 fg = 0u;
    u32 bg = 0u;
    bool ready = false;
    {
        ConsoleLockGuard guard(idx);
        const ConsoleState& cs = g_consoles[idx];
        ready = cs.ready;
        origin_x = cs.origin_x;
        origin_y = cs.origin_y;
        fg = cs.fg;
        bg = cs.bg;
    }
    if (!ready)
    {
        return;
    }

    // Never hold `g_console_locks` across framebuffer calls: GPU BLT helpers
    // may emit klog messages that re-enter `ConsoleWriteKlog`.
    constexpr u32 px_w = kConsoleCols * 8;
    constexpr u32 px_h = kConsoleRows * 8;
    FramebufferFillRect(origin_x, origin_y, px_w, px_h, bg);

    char row_buf[kConsoleCols];
    for (u32 r = 0; r < kConsoleRows; ++r)
    {
        {
            ConsoleLockGuard guard(idx);
            const ConsoleState& cs = g_consoles[idx];
            for (u32 c = 0; c < kConsoleCols; ++c)
            {
                row_buf[c] = cs.buffer[r][c];
            }
        }
        for (u32 c = 0; c < kConsoleCols; ++c)
        {
            const char ch = row_buf[c];
            if (ch == ' ' || ch == '\0')
            {
                continue;
            }
            FramebufferDrawChar(origin_x + c * 8, origin_y + r * 8, ch, fg, bg);
        }
    }
}

} // namespace

void ConsoleInit(u32 x, u32 y, u32 fg, u32 bg)
{
    ConsoleMuxInit();

    {
        ConsoleLockGuard guard(kConsoleShellIdx);
        ConsoleState& cs = Shell();
        cs.origin_x = x;
        cs.origin_y = y;
        cs.fg = fg;
        cs.bg = bg;
        cs.cursor_col = 0;
        cs.cursor_row = 0;
        FillSpacesLocked(cs);
        cs.ready = true;
    }

    // Klog console shares the shell's origin and size so the
    // Ctrl+Alt+F1/F2 flip renders in the same rectangle without
    // any layout dance. Colour picks a muted blue-grey so the
    // two channels are visually distinct at a glance.
    {
        ConsoleLockGuard guard(kConsoleKlogIdx);
        ConsoleState& k = Klog();
        k.origin_x = x;
        k.origin_y = y;
        k.fg = 0x00A0C8FF;
        k.bg = bg;
        k.cursor_col = 0;
        k.cursor_row = 0;
        FillSpacesLocked(k);
        k.ready = true;
    }
}

void ConsoleClear()
{
    const ConsoleSessionId sid = ConsoleMuxActiveSession();
    if (sid != kConsoleSessionDefault)
    {
        (void)ConsoleMuxClearOutput(sid);
        return;
    }
    ConsoleResetForLogout();
}

void ConsoleResetForLogout()
{
    (void)ConsoleMuxClearOutput(kConsoleSessionDefault);
    ConsoleLockGuard guard(kConsoleShellIdx);
    ConsoleState& cs = Shell();
    if (!cs.ready)
    {
        return;
    }
    FillSpacesLocked(cs);
    cs.cursor_col = 0;
    cs.cursor_row = 0;
}

void ConsoleWriteChar(char c)
{
    WriteShellCharImpl(c);
}

void ConsoleWrite(const char* s)
{
    if (s == nullptr)
    {
        return;
    }
    while (*s != '\0')
    {
        WriteShellCharImpl(*s);
        ++s;
    }
}

void ConsoleWriteln(const char* s)
{
    ConsoleWrite(s);
    ConsoleWriteChar('\n');
}

void ConsoleWriteScreen(const char* s)
{
    for (; s != nullptr && *s != '\0'; ++s)
    {
        WriteScreenChar(*s);
    }
}

void ConsoleWriteKlog(const char* s)
{
    if (s == nullptr)
    {
        return;
    }
    while (*s != '\0')
    {
        ConsoleLockGuard guard(kConsoleKlogIdx);
        ConsoleState& cs = Klog();
        for (u32 n = 0u; n < kKlogLockChunkChars && *s != '\0'; ++n, ++s)
        {
            WriteToBufferLocked(cs, *s);
        }
    }
}

void ConsoleRedraw()
{
    if (!__atomic_load_n(&g_paint_enabled, __ATOMIC_ACQUIRE) && !__atomic_load_n(&g_text_mode, __ATOMIC_ACQUIRE))
    {
        return;
    }
    u32 target = __atomic_load_n(&g_render_target, __ATOMIC_ACQUIRE);
    if (target >= kConsoleCount)
    {
        target = kConsoleShellIdx;
        __atomic_store_n(&g_render_target, target, __ATOMIC_RELEASE);
    }
    RedrawSlot(target);
}

void ConsoleSetPaintEnabled(bool enabled)
{
    __atomic_store_n(&g_paint_enabled, enabled, __ATOMIC_RELEASE);
}

void ConsoleSetTextMode(bool on)
{
    __atomic_store_n(&g_text_mode, on, __ATOMIC_RELEASE);
}

bool ConsoleIsPaintEnabled()
{
    return __atomic_load_n(&g_paint_enabled, __ATOMIC_ACQUIRE);
}

void ConsoleRegisterMirror(ConsoleMirrorFn fn)
{
    __atomic_store_n(&g_mirror, fn, __ATOMIC_RELEASE);
}

char ConsoleShellCharAt(u32 row, u32 col)
{
    if (row >= kConsoleRows || col >= kConsoleCols)
    {
        return ' ';
    }
    ConsoleLockGuard guard(kConsoleShellIdx);
    const ConsoleState& cs = Shell();
    return cs.buffer[row][col];
}

u32 ConsoleShellCursorRow()
{
    ConsoleLockGuard guard(kConsoleShellIdx);
    return Shell().cursor_row;
}

u32 ConsoleShellCursorCol()
{
    ConsoleLockGuard guard(kConsoleShellIdx);
    return Shell().cursor_col;
}

void ConsoleSetOrigin(u32 x, u32 y)
{
    // Move BOTH consoles so flipping between them doesn't
    // shuffle layout. TTY mode relocates to (16, 16); desktop
    // mode to (16, 400); both paint in the same spot.
    for (u32 i = 0; i < kConsoleCount; ++i)
    {
        ConsoleLockGuard guard(i);
        g_consoles[i].origin_x = x;
        g_consoles[i].origin_y = y;
    }
}

void ConsoleSetColours(u32 fg, u32 bg)
{
    // Apply colours to the shell console only -- the klog
    // console keeps its own palette so the visual distinction
    // survives a mode flip.
    ConsoleLockGuard guard(kConsoleShellIdx);
    Shell().fg = fg;
    Shell().bg = bg;
}

void ConsoleSelectShell()
{
    __atomic_store_n(&g_render_target, kConsoleShellIdx, __ATOMIC_RELEASE);
}

void ConsoleSelectKlog()
{
    __atomic_store_n(&g_render_target, kConsoleKlogIdx, __ATOMIC_RELEASE);
}

bool ConsoleIsKlogActive()
{
    return __atomic_load_n(&g_render_target, __ATOMIC_ACQUIRE) == kConsoleKlogIdx;
}

bool ConsoleBeginCapture(char* buf, u32 cap, u32* len_out)
{
    return capture::Begin(buf, cap, len_out);
}

void ConsoleEndCapture()
{
    capture::End();
}

bool ConsoleCaptureFull()
{
    return capture::Full();
}

void ConsoleEnableSerialMirror(bool on)
{
    __atomic_store_n(&g_shell_serial_mirror, on ? 1u : 0u, __ATOMIC_RELEASE);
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
    // Captured bytes go only to the capture (no COM1 / legacy mirror),
    // matching WriteShellCharImpl.
    if (sid == ConsoleMuxActiveSession() && capture::CaptureChar(c))
    {
        return;
    }
    if (sid == kConsoleSessionDefault)
    {
        WriteScreenChar(c);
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
    const u32 saved_target = __atomic_load_n(&g_render_target, __ATOMIC_ACQUIRE);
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
    __atomic_store_n(&g_render_target, saved_target, __ATOMIC_RELEASE);
    __atomic_store_n(&g_console_self_test_passed, ok, __ATOMIC_RELEASE);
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
    return __atomic_load_n(&g_console_self_test_passed, __ATOMIC_ACQUIRE);
}

} // namespace duetos::drivers::video
