// Shell commands that read their own numbers: a number that does not fit is
// refused (or, for a line count, capped), never wrapped into a small one. The
// functions are cut from kernel/shell/ by tests/host/CMakeLists.txt.

#include "host_test_helper.h"

#define DUETOS_HOST_TEST 1
#include "sched/sched.h"
#include "security/event_ring.h"
#include "shell/shell_internal.h"

#include <initializer_list>
#include <string>

namespace
{
std::string g_out;
duetos::u32 g_kills = 0;
int g_exit_requests = 0;
int g_exit_code = 0;
int g_status = 0;
duetos::u64 g_events_wanted = 0; // what `secevents` asked the event ring for
} // namespace

namespace duetos::security
{
void EventRingDumpRecent(u64 n, EventKind, EventLineSink, void*)
{
    g_events_wanted = n;
}
bool EventKindFromName(const char*, EventKind*)
{
    return false;
}
const char* EventKindName(EventKind)
{
    return "";
}
} // namespace duetos::security

namespace duetos::drivers::video
{
void ConsoleWrite(const char* s)
{
    g_out += s;
}
void ConsoleWriteln(const char* s)
{
    g_out += s;
    g_out += '\n';
}
void ConsoleWriteChar(char c)
{
    g_out += c;
}
} // namespace duetos::drivers::video

namespace duetos::sched
{
KillResult SchedKillByTid(u64, u32)
{
    ++g_kills;
    return KillResult::Signaled;
}
} // namespace duetos::sched

namespace duetos::core::shell::internal
{
using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

void WriteU64Dec(u64 v)
{
    g_out += std::to_string(v);
}
void ShellSetExit(int status)
{
    g_status = status;
}
bool ShellInterruptRequested()
{
    return false;
}
void ScriptRequestExit(i32 code)
{
    ++g_exit_requests;
    g_exit_code = code;
}

bool RequireAdmin(const char*)
{
    return true;
}
duetos::core::AuthChannel ShellLineChannel()
{
    return duetos::core::AuthChannel::Serial; // one dump, to the console
}

#include "shnum_cmd_exit.inc"
#include "shnum_cmd_expr.inc"
#include "shnum_cmd_kill.inc"
#include "shnum_cmd_sec_events.inc"
#include "shnum_cmd_seq.inc"
#include "shnum_line_count.inc"
#include "shnum_parse_bare_hex.inc"
#include "shnum_parse_dec_u64.inc"
#include "shnum_parse_i64.inc"
#include "shnum_parse_tid.inc"
#include "shnum_parse_u32.inc"
#include "shnum_parse_u64_dec.inc"
#include "shnum_write_i64.inc"
} // namespace duetos::core::shell::internal

using namespace duetos;
namespace sh = duetos::core::shell::internal;

namespace
{

// Runs one command with a single argument.
void Run(void (*command)(u32, char**), const char* arg)
{
    std::string name = "cmd";
    std::string value = arg;
    char* argv[] = {name.data(), value.data()};
    g_out.clear();
    command(2, argv);
}

void ParsersRefuseWhatDoesNotFit()
{
    u64 v = 0;
    u32 w = 0;
    for (auto* parse : {&sh::ParseTid, &sh::ParseDecU64, &sh::ParseU64Dec})
    {
        EXPECT_TRUE(parse("18446744073709551615", &v) && v == ~0ull);
        EXPECT_FALSE(parse("18446744073709551616", &v));
        EXPECT_FALSE(parse("18446744073709551617", &v));
    }
    EXPECT_TRUE(sh::ParseU32("4294967295", &w) && w == 0xFFFFFFFFu);
    EXPECT_FALSE(sh::ParseU32("4294967296", &w));
    EXPECT_TRUE(sh::ParseBareHex64("0xFFFFFFFFFFFFFFFF", &v) && v == ~0ull);
    EXPECT_FALSE(sh::ParseBareHex64("10000000000000000", &v));
}

void KillOfAnOverlongTidKillsNothing()
{
    Run(sh::CmdKill, "1");
    EXPECT_EQ(g_kills, 1u);
    Run(sh::CmdKill, "18446744073709551617"); // 2^64 + 1
    EXPECT_EQ(g_kills, 1u);
}

void CountsAreRefusedOrCapped()
{
    Run(sh::CmdSeq, "2");
    EXPECT_TRUE(g_out == "1\n2\n");
    Run(sh::CmdSeq, "4294967298"); // 2^32 + 2
    EXPECT_TRUE(g_out == "SEQ: BAD NUMBER\n");

    std::string name = "head", count = "-4294967297", path = "f";
    char* argv[] = {name.data(), count.data(), path.data()};
    u32 path_idx = 0;
    EXPECT_EQ(sh::ParseLineCount(3, argv, 10, &path_idx), 0xFFFFFFFFu);
    EXPECT_EQ(path_idx, 2u);
}

void ExitCodeOutsideI32IsRefused()
{
    Run(sh::CmdExit, "2147483647");
    EXPECT_EQ(g_exit_code, 2147483647);
    Run(sh::CmdExit, "-2147483648");
    EXPECT_EQ(g_exit_code, -2147483647 - 1);
    EXPECT_EQ(g_exit_requests, 2);
    for (const char* bad : {"2147483648", "-2147483649", "4294967297"})
        Run(sh::CmdExit, bad);
    EXPECT_EQ(g_exit_requests, 2);
}

// `secevents [COUNT]`: 0 and every count past the ring mean "all of it"; a word
// that is no number, or none that fits, is refused and shows nothing.
void SecEventsCountIsRefusedNotWrapped()
{
    Run(sh::CmdSecEvents, "3");
    EXPECT_EQ(g_events_wanted, 3u);
    Run(sh::CmdSecEvents, "18446744073709551615");
    EXPECT_EQ(g_events_wanted, ~0ull);
    // 2^64 + 1, ten times that, and no number at all
    for (const char* bad : {"18446744073709551617", "184467440737095516170", "12x"})
    {
        g_events_wanted = 7;
        Run(sh::CmdSecEvents, bad);
        EXPECT_EQ(g_events_wanted, 7u);
        EXPECT_TRUE(g_out == "SECEVENTS: USAGE: SECEVENTS [COUNT] [kind=NAME]\n");
    }
}

// `expr A OP B`, as typed. Returns what it printed, without the newline.
std::string Expr(const char* a, const char* op, const char* b)
{
    std::string name = "expr", left = a, sign = op, right = b;
    char* argv[] = {name.data(), left.data(), sign.data(), right.data()};
    g_out.clear();
    g_status = 0;
    sh::CmdExpr(4, argv);
    if (!g_out.empty() && g_out.back() == '\n')
        g_out.pop_back();
    return g_out;
}

void ExprAtTheEndsOfTheI64Range()
{
    constexpr const char* kMax = "9223372036854775807";
    constexpr const char* kMin = "-9223372036854775808";
    EXPECT_TRUE(Expr("7", "/", "-2") == "-3");
    EXPECT_TRUE(Expr(kMax, "+", "1") == "EXPR: OVERFLOW");
    EXPECT_EQ(g_status, 2);
    EXPECT_TRUE(Expr("-9223372036854775807", "-", "2") == "EXPR: OVERFLOW");
    EXPECT_TRUE(Expr(kMax, "*", "2") == "EXPR: OVERFLOW");
    EXPECT_TRUE(Expr("-9223372036854775807", "-", "1") == kMin);
    EXPECT_TRUE(Expr(kMin, "+", "0") == kMin);
    EXPECT_TRUE(Expr(kMin, "/", "-1") == "EXPR: OVERFLOW");
    EXPECT_TRUE(Expr(kMin, "%", "-1") == "EXPR: OVERFLOW");
    for (const char* bad : {"9223372036854775808", "-9223372036854775809", "18446744073709551617", "-"})
    {
        EXPECT_TRUE(Expr(bad, "+", "0") == "EXPR: BAD NUMBER");
        EXPECT_EQ(g_status, 2);
    }
}

} // namespace

int main()
{
    ParsersRefuseWhatDoesNotFit();
    KillOfAnOverlongTidKillsNothing();
    CountsAreRefusedOrCapped();
    SecEventsCountIsRefusedNotWrapped();
    ExitCodeOutsideI32IsRefused();
    ExprAtTheEndsOfTheI64Range();
    return duetos_host_test::finish_main("shell_numbers");
}
