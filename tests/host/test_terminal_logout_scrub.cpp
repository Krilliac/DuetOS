// Desktop Terminal handover scrub: TerminalResetForLogout wipes every
// session's cell grid and scrollback ring (bytes, not only counters) and
// homes the cursor. Includes terminal.cpp directly to read the rings.
#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "sync/spinlock.h"

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0u};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

#include "apps/terminal.cpp"

#include <cstdio>

namespace
{
int g_fail = 0;
void Check(bool ok, const char* what)
{
    if (!ok)
    {
        std::printf("FAIL: %s\n", what);
        ++g_fail;
    }
}

bool AllZero(const void* p, size_t n)
{
    const unsigned char* b = static_cast<const unsigned char*>(p);
    for (size_t i = 0; i < n; ++i)
        if (b[i] != 0)
            return false;
    return true;
}
} // namespace

int main()
{
    using namespace duetos;
    using namespace duetos::apps::terminal;
    TerminalInit(0u);
    // Print enough numbered lines to scroll well past the viewport.
    for (int i = 0; i < 200; ++i)
    {
        char line[48];
        const int n = std::snprintf(line, sizeof(line), "secret line %d\r\n", i);
        TerminalFeedBytes(reinterpret_cast<const u8*>(line), static_cast<u32>(n));
    }
    SessionState& s = Active();
    Check(s.scrollback_count > 0, "premise: text scrolled into the scrollback ring");
    Check(!AllZero(s.scrollback, sizeof(s.scrollback)), "premise: ring holds text bytes");
    Check(s.cur_y > 0 || s.cur_x > 0, "premise: cursor moved");

    // dual:s04:4+1: attach a PTY master, open its slave, write a secret into
    // the slave and feed an unterminated OSC sequence into parser.osc_buf.
    // Logout must detach/close owned PTYs, reset usershell state, zero osc_buf,
    // and ensure TerminalPumpPtySessions() drains nothing from the prior user.
    const u32 base_handles = duetos::drivers::tty::DevPtsActiveHandleCount();
    const u32 base_ptys = duetos::drivers::tty::PtyActiveCount();
    duetos::drivers::tty::DevPtsHandle master_h = duetos::drivers::tty::kInvalidDevPtsHandle;
    u32 pts_id = duetos::drivers::tty::kInvalidPtyId;
    const auto pty_sid = TerminalOpenPtySession("logout-pty", 42u, &master_h, &pts_id);
    Check(pty_sid != duetos::drivers::video::kConsoleSessionInvalid && master_h.IsValid(), "premise: PTY opened");
    duetos::drivers::tty::DevPtsHandle slave_h = duetos::drivers::tty::kInvalidDevPtsHandle;
    if (pty_sid != duetos::drivers::video::kConsoleSessionInvalid)
    {
        Check(duetos::drivers::tty::DevPtsOpenPts(pts_id, 42u, &slave_h) == duetos::drivers::tty::kDevPtsOk,
              "premise: PTY slave opened");
        const u8 secret_osc[] = "\x1b]0;secret-title";
        (void)TerminalFeedBytesSession(pty_sid, secret_osc, static_cast<u32>(sizeof(secret_osc) - 1u));
        const u32 pty_slot = FindSlotIndexBySession(pty_sid);
        Check(pty_slot < kMaxTerminalSessions && g_sessions[pty_slot].parser.osc_len > 0u,
              "premise: osc_buf holds secret bytes");
    }

    // The painter and Ctrl+Shift+C read a copy of the screen. It must not outlive the session either.
    (void)CopyViewport(s);
    Check(!AllZero(g_viewport.cells, sizeof(g_viewport.cells)), "premise: the screen copy holds text");

    TerminalResetForLogout();

    Check(AllZero(&g_viewport, sizeof(g_viewport)), "screen copy bytes are zero");
    for (u32 i = 0; i < kMaxTerminalSessions; ++i)
    {
        Check(AllZero(g_sessions[i].scrollback, sizeof(g_sessions[i].scrollback)), "scrollback ring bytes are zero");
        Check(g_sessions[i].scrollback_count == 0 && g_sessions[i].scroll_offset == 0, "scrollback counters reset");
        Check(!g_sessions[i].pty_master.IsValid() && !g_sessions[i].pty_owned, "PTY master detached and cleared");
        Check(!g_sessions[i].usershell_attached &&
                  g_sessions[i].usershell_pts_id == duetos::drivers::tty::kInvalidPtyId,
              "usershell state reset");
        Check(AllZero(g_sessions[i].parser.osc_buf, sizeof(g_sessions[i].parser.osc_buf)) &&
                  g_sessions[i].parser.osc_len == 0u,
              "parser osc_buf bytes are zero");
        for (u32 c = 0; c < kMaxRows * kMaxCols; ++c)
            if (g_sessions[i].grid[c].cp != 0)
            {
                Check(false, "visible cell is blank");
                break;
            }
    }
    if (slave_h.IsValid())
    {
        const u8 late[] = "AFTER-LOGOUT";
        (void)duetos::drivers::tty::DevPtsWrite(slave_h, late, sizeof(late) - 1u);
        Check(TerminalPumpPtySessions() == 0u, "late PTY output is not pumped after logout");
        (void)duetos::drivers::tty::DevPtsCloseHandle(slave_h);
    }
    Check(duetos::drivers::tty::DevPtsActiveHandleCount() == base_handles &&
              duetos::drivers::tty::PtyActiveCount() == base_ptys,
          "owned PTY master handle closed on logout (no leak)");
    Check(s.cur_x == 0 && s.cur_y == 0, "cursor homed");
    if (g_fail == 0)
        std::printf("test_terminal_logout_scrub: PASS\n");
    return g_fail == 0 ? 0 : 1;
}
