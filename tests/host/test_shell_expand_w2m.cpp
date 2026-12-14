/*
 * Hosted test for the kernel shell's history-recall and alias-expansion
 * helpers (kernel/shell/shell_state.cpp), wave-2 lane w2m.
 *
 * E-B1: alias expansion used to rewrite the caller's line in place,
 *       bounded by kInputMax (256) whatever the real buffer size; a
 *       script line is a 64-byte buffer, so a long alias overran the
 *       kernel stack. AliasExpandInto must honour the capacity it is
 *       given and reject (not truncate) a line that does not fit.
 *       The output buffers below are exact-size heap blocks so ASan
 *       reports any byte written past the capacity.
 * E-B5: `!!` was recorded before dispatch, so the recall named itself
 *       and Dispatch recursed without bound. A recall must never yield
 *       a line that starts with '!'.
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>

#define DUETOS_HOST_TEST 1
#include "shell/shell_internal.h"

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::drivers::video
{
void ConsoleWriteChar(char) {}
} // namespace duetos::drivers::video

namespace
{

using namespace duetos;
using namespace duetos::core::shell::internal;

int g_failures = 0;
int g_checks = 0;

void Check(bool cond, const char* name)
{
    ++g_checks;
    if (!cond)
    {
        std::fprintf(stderr, "FAIL: %s\n", name);
        ++g_failures;
    }
}

void ResetHistory()
{
    g_history_head = 0;
    g_history_count = 0;
    g_history_cursor = 0;
    std::memset(g_history, 0, sizeof(g_history));
}

void TestAliasExpansionHonoursCapacity()
{
    // 90-byte alias body: "echo " + 85 x 'a'.
    char body[kAliasExpansionMax] = {};
    std::memcpy(body, "echo ", 5);
    for (u32 i = 5; i < 90; ++i)
        body[i] = 'a';
    Check(AliasSet("longal", body), "alias-set");

    // A 64-byte (kScriptLineMax) destination: the expansion is ~95
    // bytes, so it must be rejected without writing past byte 63.
    char* small = static_cast<char*>(std::malloc(kScriptLineMax));
    std::memset(small, 'Z', kScriptLineMax);
    const AliasExpandResult r_small = AliasExpandInto("longal tail", small, kScriptLineMax);
    Check(r_small == AliasExpandResult::TooLong, "alias-too-long-rejected");
    Check(small[0] == '\0', "alias-too-long-out-cleared");
    std::free(small);

    // A kInputMax destination fits: alias text + the rest of the line.
    char* big = static_cast<char*>(std::malloc(kInputMax));
    const AliasExpandResult r_big = AliasExpandInto("longal tail", big, kInputMax);
    Check(r_big == AliasExpandResult::Expanded, "alias-fits-expanded");
    Check(std::strlen(big) == 90 + 5 && std::strncmp(big, body, 90) == 0 && std::strcmp(big + 90, " tail") == 0,
          "alias-fits-content");

    // Exact-fit boundary: output of length cap-1 is accepted, cap is not.
    AliasSet("ab", "xyz");
    char* exact = static_cast<char*>(std::malloc(7)); // "xyz q1" + NUL
    Check(AliasExpandInto("ab q1", exact, 7) == AliasExpandResult::Expanded && std::strcmp(exact, "xyz q1") == 0,
          "alias-exact-fit");
    Check(AliasExpandInto("ab q12", exact, 7) == AliasExpandResult::TooLong, "alias-one-over");
    std::free(exact);

    // No alias: output untouched, input never written.
    const char ro_line[] = "notanalias arg";
    char untouched[8] = {'Q', 0};
    Check(AliasExpandInto(ro_line, untouched, sizeof(untouched)) == AliasExpandResult::NoAlias && untouched[0] == 'Q',
          "alias-none-untouched");
    // Over-long first token cannot name an alias (and is not copied).
    char longtok[kEnvNameMax + 8];
    std::memset(longtok, 'n', sizeof(longtok) - 1);
    longtok[sizeof(longtok) - 1] = '\0';
    Check(AliasExpandInto(longtok, big, kInputMax) == AliasExpandResult::NoAlias, "alias-long-token");

    std::free(big);
    AliasUnset("longal");
    AliasUnset("ab");
}

void TestBangRecallNeverNamesItself()
{
    ResetHistory();
    // Pre-fix ShellSubmit order: the raw reference was recorded first.
    // Whatever was recorded, a recall must never yield a '!' line.
    HistoryPush("!!");
    Check(HistoryExpand("!!") == nullptr || HistoryExpand("!!")[0] != '!', "bangbang-not-self");
    Check(g_history_count == 0, "bang-line-not-recorded");

    ResetHistory();
    HistoryPush("ls /tmp");
    HistoryPush("!2");
    const char* r2 = HistoryExpand("!2");
    Check(r2 == nullptr || r2[0] != '!', "bangN-not-self");

    char out[kInputMax];
    Check(HistoryRecallInto("!!", out, sizeof(out)) == HistoryRecallResult::Expanded &&
              std::strcmp(out, "ls /tmp") == 0,
          "recall-bangbang-previous");
    Check(HistoryRecallInto("ls", out, sizeof(out)) == HistoryRecallResult::NotReference, "recall-not-reference");
    Check(HistoryRecallInto("!9", out, sizeof(out)) == HistoryRecallResult::NoSuchEntry, "recall-no-such");

    // Capacity is honoured for the recall copy too.
    char* tiny = static_cast<char*>(std::malloc(4));
    Check(HistoryRecallInto("!!", tiny, 4) == HistoryRecallResult::TooLong && tiny[0] == '\0', "recall-too-long");
    std::free(tiny);

    // A '!' entry planted directly in the ring (bypassing HistoryPush)
    // is still refused by the recall path.
    ResetHistory();
    std::strcpy(g_history[0], "!!");
    g_history_head = 1;
    g_history_count = 1;
    Check(HistoryExpand("!!") == nullptr, "planted-bang-refused");
    Check(HistoryRecallInto("!1", out, sizeof(out)) == HistoryRecallResult::NoSuchEntry, "planted-bang1-refused");

    // `!N` with N past u32 must not wrap into range: 4294967297 mod 2^32
    // is 1, which used to recall the oldest entry.
    ResetHistory();
    HistoryPush("uname -a");
    Check(HistoryExpand("!4294967297") == nullptr, "bangN-u32-wrap-refused");
    Check(HistoryExpand("!99999999999999999999") == nullptr, "bangN-huge-refused");
    Check(HistoryExpand("!1") != nullptr && std::strcmp(HistoryExpand("!1"), "uname -a") == 0, "bangN-1-still-ok");
    ResetHistory();
}

} // namespace

int main()
{
    TestAliasExpansionHonoursCapacity();
    TestBangRecallNeverNamesItself();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "shell_expand_w2m: %d/%d checks failed\n", g_failures, g_checks);
        return 1;
    }
    std::printf("shell_expand_w2m: all %d checks passed\n", g_checks);
    return 0;
}
