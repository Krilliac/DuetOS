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

    TerminalResetForLogout();

    for (u32 i = 0; i < kMaxTerminalSessions; ++i)
    {
        Check(AllZero(g_sessions[i].scrollback, sizeof(g_sessions[i].scrollback)), "scrollback ring bytes are zero");
        Check(g_sessions[i].scrollback_count == 0 && g_sessions[i].scroll_offset == 0, "scrollback counters reset");
        for (u32 c = 0; c < kMaxRows * kMaxCols; ++c)
            if (g_sessions[i].grid[c].cp != 0)
            {
                Check(false, "visible cell is blank");
                break;
            }
    }
    Check(s.cur_x == 0 && s.cur_y == 0, "cursor homed");
    if (g_fail == 0)
        std::printf("test_terminal_logout_scrub: PASS\n");
    return g_fail == 0 ? 0 : 1;
}
