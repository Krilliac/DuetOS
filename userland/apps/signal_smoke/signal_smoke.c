/*
 * signal_smoke — exercise C signal() and abort() interception.
 *
 *   signal(SIGTERM, SIG_IGN)  (just registers — won't fire)
 *   raise(SIGTERM) (skipped — would terminate)
 *   signal(SIGABRT, SIG_DFL)
 *
 * Pure ABI exercise — does signal() return non-NULL handler?
 */
#include "smoke_common.h"
#include <signal.h>

static void my_handler(int sig)
{
    (void)sig;
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[signal_smoke] starting\r\n");

    /* Install + restore. */
    void (*prev)(int) = signal(SIGTERM, my_handler);
    SmokeOut("[signal_smoke] signal(SIGTERM)      = ");
    SmokeExpect(prev != SIG_ERR, "PASS\r\n", "FAIL\r\n");

    void (*prev2)(int) = signal(SIGTERM, prev);
    SmokeOut("[signal_smoke] signal restore       = ");
    SmokeExpect(prev2 == my_handler, "PASS (round-trip)\r\n", "FAIL\r\n");

    /* SIG_IGN. */
    void (*prev3)(int) = signal(SIGABRT, SIG_IGN);
    SmokeOut("[signal_smoke] signal(SIGABRT, IGN) = ");
    SmokeExpect(prev3 != SIG_ERR, "PASS\r\n", "FAIL\r\n");

    SmokeOut("[signal_smoke] done\r\n");
    SmokeFinish("ring3-signal-smoke");
}
