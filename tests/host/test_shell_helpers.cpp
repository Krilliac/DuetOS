/*
 * Hosted unit test for kernel/shell/ pure path, parse, state, and line-slicing
 * helpers (shell_pathutil.cpp, shell_state.cpp).
 */

#include <cstdio>

#define DUETOS_HOST_TEST 1
#include "shell/shell.h"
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

// Minimal console-mux fake for the ShellMuxResolveActive / ShellMuxSwitchLive
// inlines. `g_fake_close_after_check` closes that session right after the
// next open-check returns, i.e. a close from another task landing between
// that check and whatever the caller does next.
ConsoleMuxSession g_fake_sessions[kMaxMuxSessions];
ConsoleSessionId g_fake_active = kConsoleSessionDefault;
ConsoleSessionId g_fake_close_after_check = kConsoleSessionInvalid;

bool ConsoleMuxIsSessionOpen(ConsoleSessionId sid)
{
    if (sid >= kMaxMuxSessions)
        return false;
    const bool open = g_fake_sessions[sid].open;
    if (sid == g_fake_close_after_check)
    {
        g_fake_sessions[sid].open = false;
        g_fake_close_after_check = kConsoleSessionInvalid;
    }
    return open;
}

bool ConsoleMuxSetActiveSession(ConsoleSessionId sid)
{
    if (sid >= kMaxMuxSessions || !g_fake_sessions[sid].open)
        return false;
    g_fake_active = sid;
    return true;
}

ConsoleMuxSession* ConsoleMuxGetSession(ConsoleSessionId sid)
{
    return (sid < kMaxMuxSessions && g_fake_sessions[sid].open) ? &g_fake_sessions[sid] : nullptr;
}
} // namespace duetos::drivers::video

namespace
{

using namespace duetos;
using namespace duetos::core::shell::internal;

int g_failures = 0;

void Check(bool cond, const char* name)
{
    if (!cond)
    {
        std::fprintf(stderr, "FAIL: %s\n", name);
        ++g_failures;
    }
}

void TestPathAndParseHelpers()
{
    // TmpLeaf & FatLeaf
    Check(TmpLeaf("/tmp/foo.txt") != nullptr && StrEq(TmpLeaf("/tmp/foo.txt"), "foo.txt"), "TmpLeaf-basic");
    Check(TmpLeaf("/tmp") != nullptr && StrEq(TmpLeaf("/tmp"), ""), "TmpLeaf-root");
    Check(TmpLeaf("tmp/bar") == nullptr && TmpLeaf("/etc/passwd") == nullptr, "TmpLeaf-miss");
    Check(FatLeaf("/fat/dir/file") != nullptr && StrEq(FatLeaf("/fat/dir/file"), "dir/file"), "FatLeaf-basic");
    Check(FatLeaf("/fat") != nullptr && StrEq(FatLeaf("/fat"), ""), "FatLeaf-root");

    // DiskAliasPath
    char aliasBuf[128] = {};
    Check(StrEq(DiskAliasPath("/fat", aliasBuf, sizeof(aliasBuf)), "/disk/0"), "DiskAliasPath-root");
    Check(StrEq(DiskAliasPath("/fat/boot/kernel", aliasBuf, sizeof(aliasBuf)), "/disk/0/boot/kernel"),
          "DiskAliasPath-subpath");
    Check(StrEq(DiskAliasPath("/tmp/x", aliasBuf, sizeof(aliasBuf)), "/tmp/x"), "DiskAliasPath-passthrough");

    // Numeric parsers
    u64 uval = 0;
    Check(ParseU64Str("12345", &uval) && uval == 12345ULL, "ParseU64Str-dec");
    Check(ParseU64Str("0x1a2B", &uval) && uval == 0x1A2BULL, "ParseU64Str-hex");
    Check(!ParseU64Str("", &uval) && !ParseU64Str("12x", &uval), "ParseU64Str-invalid");
    // The 64-bit limit: one past it is refused, not wrapped into a small
    // number that the callers' range checks would accept.
    Check(ParseU64Str("18446744073709551615", &uval) && uval == ~0ULL, "ParseU64Str-max-dec");
    Check(ParseU64Str("0xFFFFFFFFFFFFFFFF", &uval) && uval == ~0ULL, "ParseU64Str-max-hex");
    Check(!ParseU64Str("18446744073709551616", &uval), "ParseU64Str-2^64-dec");
    Check(!ParseU64Str("18446744073709551696", &uval), "ParseU64Str-2^64+80-dec");
    Check(!ParseU64Str("0x10000000000000000", &uval), "ParseU64Str-2^64-hex");
    Check(!ParseU64Str("0x10000000000000010", &uval), "ParseU64Str-2^64+16-hex");
    Check(ParseInt("18446744073709551617") == 0, "ParseInt-overlong");

    i64 ival = 0;
    Check(ParseI64("-42", &ival) && ival == -42 && ParseInt("99") == 99, "ParseI64-signed");

    u16 port = 0;
    Check(ParseU16Decimal("65535", &port) && port == 65535 && !ParseU16Decimal("65536", &port),
          "ParseU16Decimal-bounds");

    u32 hex32 = 0;
    Check(ParseHex32("0xdeadbeef", &hex32) && hex32 == 0xDEADBEEFU, "ParseHex32");
}

void TestShellState()
{
    // Environment table
    Check(EnvSet("PS1", "duet> ") && EnvFind("PS1") != nullptr && StrEq(EnvFind("PS1")->value, "duet> "),
          "EnvSet-and-EnvFind");
    Check(EnvSet("PS1", "$ ") && StrEq(EnvFind("PS1")->value, "$ "), "EnvSet-overwrite");
    Check(EnvUnset("PS1") && EnvFind("PS1") == nullptr, "EnvUnset");

    // Alias table
    Check(AliasSet("ll", "ls /fat") && AliasFind("ll") != nullptr && StrEq(AliasFind("ll")->expansion, "ls /fat"),
          "AliasSet-and-AliasFind");
    Check(AliasUnset("ll") && AliasFind("ll") == nullptr, "AliasUnset");

    // History ring & expansion
    HistoryPush("uname -a");
    HistoryPush("cpufreq");
    Check(HistoryAt(1) != nullptr && StrEq(HistoryAt(1), "cpufreq"), "HistoryAt-most-recent");
    Check(HistoryAt(2) != nullptr && StrEq(HistoryAt(2), "uname -a"), "HistoryAt-second");
    Check(HistoryExpand("!!") != nullptr && StrEq(HistoryExpand("!!"), "cpufreq"), "HistoryExpand-bangbang");
    Check(HistoryExpand("!1") != nullptr && StrEq(HistoryExpand("!1"), "uname -a"), "HistoryExpand-bang1-oldest");
    Check(HistoryExpand("!2") != nullptr && StrEq(HistoryExpand("!2"), "cpufreq"), "HistoryExpand-bang2-newest");
    ReplaceLine("help");
    Check(g_len == 4 && StrEq(g_input, "help"), "ReplaceLine-load");
    ReplaceLine(nullptr);
    Check(g_len == 0 && g_input[0] == '\0', "ReplaceLine-clear");

    // Exit status tracking
    ShellSetExit(127);
    Check(ShellLastExit() == 127, "ShellSetExit-127");
    ShellSetExit(0);
    Check(ShellLastExit() == 0, "ShellSetExit-0");
}

// w2r: each history entry remembers whether COM1 typed it, so a recall
// (arrows, `!!`, `!N`) runs as Serial input again.
void TestHistoryOrigin()
{
    HistoryPush("whoami", /*from_serial=*/true);
    HistoryPush("uptime");
    Check(HistoryEntryFromSerial(HistoryAt(2)), "history-origin-serial-kept");
    Check(!HistoryEntryFromSerial(HistoryAt(1)), "history-origin-local");
    Check(!HistoryEntryFromSerial("whoami"), "history-origin-foreign-pointer");
    char out[64];
    bool serial = true;
    Check(HistoryRecallInto("!!", out, sizeof(out), &serial) == HistoryRecallResult::Expanded && !serial,
          "history-recall-local");
    const u32 whoami_index = g_history_count - 1u; // display index, oldest first
    char ref[8] = {'!', static_cast<char>('0' + whoami_index), '\0'};
    Check(HistoryRecallInto(ref, out, sizeof(out), &serial) == HistoryRecallResult::Expanded && StrEq(out, "whoami") &&
              serial,
          "history-recall-serial");
    Check(HistoryRecallInto("!99", out, sizeof(out), &serial) == HistoryRecallResult::NoSuchEntry && !serial,
          "history-recall-miss-clears");
    // A duplicate of the newest entry keeps the lower trust of the two.
    HistoryPush("uptime", /*from_serial=*/true);
    Check(HistoryEntryFromSerial(HistoryAt(1)), "history-origin-duplicate-serial");
    // A slot reused by a local line drops the old serial mark.
    for (u32 i = 0; i < kHistoryCap; ++i)
    {
        char cmd[8] = {'c', 'm', 'd', static_cast<char>('0' + i), '\0'};
        HistoryPush(cmd);
    }
    bool any_serial = false;
    for (u32 n = 1; n <= g_history_count; ++n)
        any_serial = any_serial || HistoryEntryFromSerial(HistoryAt(n));
    Check(!any_serial, "history-origin-slot-reuse");

    // Marks follow their console session (the mux swaps the rings; here
    // only the bits move). Session 0 has no serial entries.
    auto origin_switch = [](u32 from_sid, u32 to_sid, bool outgoing_line) -> bool
    {
        duetos::sync::SpinLockGuard guard(g_history_lock);
        return HistoryOriginSwitchLocked(from_sid, to_sid, outgoing_line);
    };
    auto origin_fallback = []() -> bool
    {
        duetos::sync::SpinLockGuard guard(g_history_lock);
        return HistoryOriginFallbackLocked();
    };
    g_history_serial = 0;
    Check(!origin_switch(0, 1, /*outgoing_line=*/true), "origin-switch-to-1");
    HistoryPush("id", /*from_serial=*/true); // typed on COM1 in session 1
    Check(g_history_serial != 0, "origin-session1-serial");
    Check(origin_switch(1, 0, false) && g_history_serial == 0, "origin-back-to-0-line-mark");
    Check(!origin_switch(0, 1, false) && g_history_serial != 0, "origin-session1-parked");
    // Session 1 closes externally: the fallback reloads session 0's ring,
    // so session 0's bits come back and session 1's are dropped, never
    // parked as session 0's at the next switch.
    Check(!origin_fallback() && g_history_serial == 0, "origin-fallback-loads-session0");
    (void)origin_switch(0, 2, false);
    (void)origin_switch(2, 0, false);
    Check(g_history_serial == 0, "origin-fallback-no-leak-into-session0");
    // An unknown session id is treated as all-serial (fails safe).
    Check(origin_switch(0, 99, false) && g_history_serial == 0xFF, "origin-unknown-session");
    (void)origin_switch(99, 0, false);
}

// A session closed from another task between an open-check and the mux
// fallback: the fallback must be reported by the resolve's own check, so the
// origin bits are reloaded with session 0's ring (the original I1 race).
void TestFallbackObservedOnce()
{
    using namespace duetos::drivers::video;
    using duetos::core::ShellMuxResolveActive;
    using duetos::core::ShellMuxSwitchLive;
    using duetos::core::ShellSessionLiveView;
    for (u32 i = 0; i < kMaxMuxSessions; ++i)
        g_fake_sessions[i] = ConsoleMuxSession{};
    for (u32 i = 0; i < 3; ++i)
        g_fake_sessions[i].open = true;
    g_fake_sessions[0].history_count = 1;
    g_fake_sessions[0].history[0][0] = 'z';

    char input[kMuxLineEditCap] = {};
    u32 len = 0;
    char history[kMuxHistoryDepth][kMuxLineEditCap] = {};
    u32 head = 0, count = 0, cursor = 0;
    ConsoleSessionId active = 1;
    bool redraw = true;
    const ShellSessionLiveView view{input, &len, history, &head, &count, &cursor, &active, &redraw};

    // Origin bits: session 0 has none parked; session 1's are live.
    auto origin_switch = [](u32 from_sid, u32 to_sid, bool outgoing_line) -> bool
    {
        duetos::sync::SpinLockGuard guard(g_history_lock);
        return HistoryOriginSwitchLocked(from_sid, to_sid, outgoing_line);
    };
    auto origin_fallback = []() -> bool
    {
        duetos::sync::SpinLockGuard guard(g_history_lock);
        return HistoryOriginFallbackLocked();
    };
    g_history_serial = 0;
    (void)origin_switch(0, 1, false);
    g_history_serial = 0x01;

    // A separate pre-check sees session 1 open; the close lands right after.
    g_fake_close_after_check = 1;
    const bool sampled_open = ConsoleMuxIsSessionOpen(active);
    bool fell_back = false;
    const ConsoleSessionId sid = ShellMuxResolveActive(view, &fell_back);
    Check(sampled_open, "fallback-race-presample-saw-open");
    Check(fell_back && sid == kConsoleSessionDefault && count == 1 && history[0][0] == 'z',
          "fallback-race-resolve-reports-own-check");
    if (fell_back)
        (void)origin_fallback();
    Check(g_history_serial == 0, "fallback-race-origin-follows-ring");

    // The same close between ShellActiveSession and the switch: the switch
    // reports its own fallback, so session 0 is the outgoing session.
    (void)origin_switch(0, 1, false);
    g_history_serial = 0x01;
    g_fake_sessions[1].open = true;
    active = 1;
    g_fake_close_after_check = 1;
    (void)ConsoleMuxIsSessionOpen(active); // ShellActiveSession's resolve: open
    Check(ShellMuxSwitchLive(2, view, &fell_back) && fell_back && active == 2, "fallback-race-switch-reports");
    fell_back = true;
    Check(!ShellMuxSwitchLive(1, view, &fell_back) && !fell_back, "fallback-switch-to-closed-not-fallback");
    (void)origin_fallback();
}

} // namespace

int main()
{
    TestPathAndParseHelpers();
    TestShellState();
    TestHistoryOrigin();
    TestFallbackObservedOnce();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_shell_helpers] FAILED (%d failure(s))\n", g_failures);
        return 1;
    }
    std::printf("[test_shell_helpers] PASS\n");
    return 0;
}
