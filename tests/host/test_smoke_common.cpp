// Hosted test for userland/apps/smoke_common.h: the PE-compat smoke verdict
// must be derived from counted checks, emitted as ONE console write, and the
// exit code must follow it.
#include <cstdio>
#include <string>

#include "smoke_common.h"

static int g_failed = 0;
#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            std::fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, #c);                                           \
            ++g_failed;                                                                                                \
        }                                                                                                              \
    } while (0)

static void Reset()
{
    g_fake_win = FakeWin{};
    g_smoke_failures = 0;
}

int main()
{
    // All steps pass: one verdict write, exit 0.
    Reset();
    CHECK(SmokeExpect(1, "PASS\r\n", "FAIL\r\n") == 1);
    SmokeFinish("ring3-x-smoke");
    CHECK(g_fake_win.writes.size() == 2);
    CHECK(g_fake_win.writes[0] == "PASS\r\n");
    CHECK(g_fake_win.writes.back() == "[ring3-x-smoke] PASS\r\n");
    CHECK(g_fake_win.exit_code == 0);

    // Failing steps: detail line (no "[label]" token), then ONE FAIL write, exit 1.
    Reset();
    SmokeExpect(0, "PASS\r\n", "FAIL\r\n");
    SmokeExpect(1, "PASS\r\n", "FAIL\r\n");
    CHECK(SmokeExpect(0, "PASS\r\n", "FAIL (x)\r\n") == 0);
    SmokeFinish("ring3-x-smoke");
    CHECK(g_fake_win.writes.size() == 5);
    CHECK(g_fake_win.writes[2] == "FAIL (x)\r\n");
    CHECK(g_fake_win.writes[3] == "[pe-smoke-verdict] label=ring3-x-smoke failed_checks=2\r\n");
    CHECK(g_fake_win.writes[4] == "[ring3-x-smoke] FAIL\r\n");
    CHECK(g_fake_win.writes[3].find("[ring3-x-smoke]") == std::string::npos);
    CHECK(g_fake_win.exit_code == 1);

    // Multi-digit failure count.
    Reset();
    for (int i = 0; i < 12; ++i)
        SmokeExpect(0, "PASS\r\n", "FAIL\r\n");
    SmokeFinish("ring3-y-smoke");
    CHECK(g_fake_win.writes[12] == "[pe-smoke-verdict] label=ring3-y-smoke failed_checks=12\r\n");
    CHECK(g_fake_win.writes[13] == "[ring3-y-smoke] FAIL\r\n");
    CHECK(g_fake_win.exit_code == 1);

    // SmokeAbort: ONE "[label] FAIL reason" write, counted, exit 1.
    Reset();
    SmokeAbort("ring3-z-smoke", "bind");
    CHECK(g_fake_win.writes.size() == 1);
    CHECK(g_fake_win.writes[0] == "[ring3-z-smoke] FAIL bind\r\n");
    CHECK(g_fake_win.exit_code == 1);
    CHECK(g_smoke_failures == 1);

    // SmokeSkip: ONE "[label] SKIP reason" write, exit 0.
    Reset();
    SmokeSkip("ring3-s-smoke", "login gate up");
    CHECK(g_fake_win.writes.size() == 1);
    CHECK(g_fake_win.writes[0] == "[ring3-s-smoke] SKIP login gate up\r\n");
    CHECK(g_fake_win.exit_code == 0);

    // A check that failed before the skip is not hidden by it.
    Reset();
    SmokeExpect(0, "PASS\r\n", "FAIL\r\n");
    SmokeSkip("ring3-s-smoke", "login gate up");
    CHECK(g_fake_win.writes.back() == "[ring3-s-smoke] FAIL\r\n");
    CHECK(g_fake_win.exit_code == 1);

    // SmokeFail counts; SmokeVerdict prints without exiting.
    Reset();
    SmokeFail("[t] x FAIL\r\n");
    SmokeVerdict("ring3-w-smoke");
    CHECK(g_fake_win.exit_code == -1);
    CHECK(g_fake_win.writes.back() == "[ring3-w-smoke] FAIL\r\n");
    SmokeExit();
    CHECK(g_fake_win.exit_code == 1);

    if (g_failed == 0)
        std::printf("test_smoke_common: PASS\n");
    return g_failed == 0 ? 0 : 1;
}
