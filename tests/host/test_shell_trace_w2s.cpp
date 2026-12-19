/*
 * Hosted test for the shell's crash-trace record (wave-2 lane w2s).
 *
 * Dispatch records one `shell::command` CRTRACE entry per command. It used
 * to record an FNV-1a hash of argv[1], so the old password of
 * `passwd <old> <new>` (and any argument of any command) went into the
 * trace ring as a hash that is cheap to brute-force for short passwords.
 * It also hashed argv[0] for words that are no command at all, so a
 * password typed at the shell prompt by mistake landed there too.
 *
 * TraceShellCommand is compiled verbatim from kernel/shell/shell_dispatch.cpp
 * (host_kernel_function). The record may hold only the hash of a known
 * command name and the argument count: no function of any argument.
 * "Known" is the real command table (kernel/shell/shell_command_table.h).
 *
 * Tokenize (the Dispatch wrapper over shell_tokenize.h) is compiled the same
 * way: it must report a ninth token and an unterminated quote instead of
 * running an altered line, and must flag single-quoted tokens as literal.
 */

#include "host_test_helper.h"
#include "shell/shell_command_table.h"
#include "shell/shell_tokenize.h"
#include "util/types.h"

#include <cstring>
#include <vector>

namespace
{

struct Rec
{
    duetos::u64 a;
    duetos::u64 b;
    duetos::u64 c;
};
std::vector<Rec> g_recs;

duetos::u64 Fnv(const char* s)
{
    if (s == nullptr)
        return 0;
    duetos::u64 h = 14695981039346656037ull;
    for (; *s != '\0'; ++s)
    {
        h ^= static_cast<unsigned char>(*s);
        h *= 1099511628211ull;
    }
    return h;
}

} // namespace

namespace duetos::core
{
void CleanroomTraceRecord(const char* subsystem, const char* event, u64 a, u64 b, u64 c)
{
    EXPECT_TRUE(std::strcmp(subsystem, "shell") == 0);
    EXPECT_TRUE(std::strcmp(event, "command") == 0);
    g_recs.push_back(Rec{a, b, c});
}
u64 CleanroomTraceHashToken(const char* text)
{
    return Fnv(text);
}
} // namespace duetos::core

namespace duetos::core::shell::internal
{
inline bool StrEq(const char* a, const char* b)
{
    return a != nullptr && b != nullptr && std::strcmp(a, b) == 0;
}
constexpr u32 kMaxArgs = 8; // mirrors shell_internal.h

namespace
{
#include "w2s_trace_shell_command.inc"
#include "w2s_tokenize.inc"
} // namespace
} // namespace duetos::core::shell::internal

namespace
{

using duetos::core::shell::internal::Tokenize;
using duetos::core::shell::internal::TraceShellCommand;

// No slot of the record may equal the hash of any argument word.
void ExpectNoArgHash(const Rec& r, duetos::u32 argc, char** argv)
{
    for (duetos::u32 i = 1; i < argc; ++i)
    {
        const duetos::u64 h = Fnv(argv[i]);
        EXPECT_TRUE(r.a != h);
        EXPECT_TRUE(r.b != h);
        EXPECT_TRUE(r.c != h);
    }
}

Rec Trace(duetos::u32 argc, char** argv)
{
    g_recs.clear();
    TraceShellCommand(argc, argv);
    EXPECT_EQ(g_recs.size(), 1u);
    return g_recs.empty() ? Rec{1, 1, 1} : g_recs[0];
}

void TestSecretArgumentsNeverRecorded()
{
    char v0[] = "passwd", v1[] = "oldsecret", v2[] = "newsecret";
    char* passwd[] = {v0, v1, v2};
    const Rec r = Trace(3, passwd);
    ExpectNoArgHash(r, 3, passwd);
    EXPECT_EQ(r.a, Fnv("passwd"));
    EXPECT_EQ(r.b, 3u);
    EXPECT_EQ(r.c, 0u);

    char l0[] = "login", l1[] = "alice", l2[] = "hunter2";
    char* login[] = {l0, l1, l2};
    const Rec rl = Trace(3, login);
    ExpectNoArgHash(rl, 3, login);
    EXPECT_EQ(rl.c, 0u);

    char b0[] = "bt", b1[] = "passkey", b2[] = "3", b3[] = "123456";
    char* bt[] = {b0, b1, b2, b3};
    ExpectNoArgHash(Trace(4, bt), 4, bt);
}

void TestNonSecretCommandsRecordNoArgumentEither()
{
    char a0[] = "ls", a1[] = "/etc";
    char* ls[] = {a0, a1};
    const Rec r = Trace(2, ls);
    EXPECT_EQ(r.a, Fnv("ls"));
    EXPECT_EQ(r.b, 2u);
    EXPECT_EQ(r.c, 0u);
}

void TestUnknownWordIsNotHashed()
{
    // A password typed at the prompt by mistake is "command not found":
    // its hash must not reach the trace ring.
    char w0[] = "hunter2";
    char* typo[] = {w0};
    const Rec r = Trace(1, typo);
    EXPECT_TRUE(r.a != Fnv("hunter2"));
    EXPECT_EQ(r.a, 0u);
    EXPECT_EQ(r.b, 1u);
    EXPECT_EQ(r.c, 0u);
}

} // namespace

// Tokenize reports a token past kMaxArgs instead of silently dropping it,
// so Dispatch can refuse the line rather than run it altered.
void TestTokenizeReportsTruncation()
{
    char* argv[duetos::core::shell::internal::kMaxArgs] = {};
    bool truncated = true;
    duetos::u32 literal = 0xFFu;
    char eight[] = "grep a b c d e f /tmp/__pipe00__  ";
    EXPECT_EQ(Tokenize(eight, argv, &truncated, &literal), 8u);
    EXPECT_FALSE(truncated);
    EXPECT_EQ(literal, 0u);
    EXPECT_TRUE(std::strcmp(argv[7], "/tmp/__pipe00__") == 0);

    char nine[] = "grep a b c d e f g /tmp/__pipe00__";
    truncated = false;
    EXPECT_EQ(Tokenize(nine, argv, &truncated, &literal), 8u);
    EXPECT_TRUE(truncated);

    char empty[] = "   ";
    truncated = true;
    EXPECT_EQ(Tokenize(empty, argv, &truncated, &literal), 0u);
    EXPECT_FALSE(truncated);

    // A quoted span is one token; a single-quoted one is flagged literal so
    // Dispatch leaves its $NAME alone; an open quote is reported.
    char quoted[] = "grep 'a b|c' \"$X\" '$Y' f";
    truncated = true;
    EXPECT_EQ(Tokenize(quoted, argv, &truncated, &literal), 5u);
    EXPECT_FALSE(truncated);
    EXPECT_TRUE(std::strcmp(argv[1], "a b|c") == 0);
    EXPECT_TRUE(std::strcmp(argv[2], "$X") == 0);
    EXPECT_TRUE(std::strcmp(argv[3], "$Y") == 0);
    EXPECT_EQ(literal, (1u << 1) | (1u << 3));

    char open[] = "echo 'never closed";
    truncated = false;
    (void)Tokenize(open, argv, &truncated, &literal);
    EXPECT_TRUE(truncated);
}

int main()
{
    TestTokenizeReportsTruncation();
    TestSecretArgumentsNeverRecorded();
    TestNonSecretCommandsRecordNoArgumentEither();
    TestUnknownWordIsNotHashed();
    return duetos_host_test::finish_main("shell_trace_w2s");
}
