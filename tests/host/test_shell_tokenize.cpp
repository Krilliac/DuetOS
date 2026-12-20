/*
 * Hosted test for the kernel shell's quote rules
 * (kernel/shell/shell_tokenize.h, header-only: the exact code the kernel
 * runs).
 *
 * The shell used to split on blanks only, so `echo "a  b"` printed the
 * quote characters, `grep "a b" f` was three arguments and a quoted '|'
 * split the line into a pipe. These tests pin the rules every splitter now
 * shares: quoted spans keep blanks / '|' / ';', single quotes make a token
 * literal, an open quote and a token past the cap are reported, and
 * ShellJoinQuoted writes a line that tokenizes back to the same argv.
 *
 * Every line is tokenized in a heap buffer of exactly strlen + 1 bytes so
 * ASan catches any write past the line's NUL.
 */

#include "host_test_helper.h"
#include "shell/shell_tokenize.h"
#include "util/types.h"

#include <cstring>
#include <string>
#include <vector>

namespace
{

using duetos::u32;
using namespace duetos::core::shell::internal;

struct Split
{
    std::vector<char> buf; // exact-size line storage the tokens point into
    std::vector<std::string> words;
    ShellTokens t{};
};

Split Tok(const char* line, u32 cap = kMaxLineTokens)
{
    Split s;
    s.buf.assign(line, line + std::strlen(line) + 1);
    std::vector<char*> argv(cap == 0 ? 1 : cap, nullptr);
    s.t = ShellTokenize(s.buf.data(), argv.data(), cap);
    for (u32 i = 0; i < s.t.argc; ++i)
    {
        s.words.emplace_back(argv[i]);
    }
    return s;
}

void ExpectWords(const char* line, const std::vector<std::string>& want)
{
    const Split s = Tok(line);
    EXPECT_FALSE(s.t.overflow);
    EXPECT_FALSE(s.t.unterminated);
    EXPECT_EQ(s.words.size(), want.size());
    for (size_t i = 0; i < want.size() && i < s.words.size(); ++i)
    {
        EXPECT_STREQ(s.words[i].c_str(), want[i].c_str());
    }
}

void TestPlainSplittingIsUnchanged()
{
    ExpectWords("ls /etc", {"ls", "/etc"});
    ExpectWords("  a \t b   c  ", {"a", "b", "c"});
    ExpectWords("", {});
    ExpectWords(" \t ", {});
    const Split s = Tok("a b c");
    EXPECT_EQ(s.t.quoted_mask, 0u);
    EXPECT_EQ(s.t.literal_mask, 0u);
}

void TestQuotedSpansAreOneArgument()
{
    ExpectWords("echo \"a  b\"", {"echo", "a  b"});
    ExpectWords("echo 'a  b'", {"echo", "a  b"});
    ExpectWords("grep 'a|b' /tmp/f", {"grep", "a|b", "/tmp/f"});
    ExpectWords("if echo 'x ; y'", {"if", "echo", "x ; y"});
    ExpectWords("echo '>' \">>\"", {"echo", ">", ">>"});
    // Adjacent spans join one token; "" and '' are empty tokens.
    ExpectWords("x\"y z\"w", {"xy zw"});
    ExpectWords("a\"b\"'c d'e", {"abc de"});
    ExpectWords("set X \"\"", {"set", "X", ""});
    ExpectWords("''", {""});
    // The other quote kind is plain text inside a span; no escapes.
    ExpectWords("echo \"it's\" 'say \"hi\"'", {"echo", "it's", "say \"hi\""});
    ExpectWords("echo a\\ b", {"echo", "a\\", "b"});
    // A quoted command word names the same command.
    ExpectWords("\"ls\" 'l'\"s\"", {"ls", "ls"});
}

void TestMasks()
{
    const Split s = Tok("echo '$A' \"$B\" $C x'y'");
    EXPECT_EQ(s.t.argc, 5u);
    EXPECT_EQ(s.t.quoted_mask, (1u << 1) | (1u << 2) | (1u << 4));
    EXPECT_EQ(s.t.literal_mask, (1u << 1) | (1u << 4));
    EXPECT_STREQ(s.words[1].c_str(), "$A");
    EXPECT_STREQ(s.words[2].c_str(), "$B");
}

void TestUnterminatedQuoteIsReported()
{
    EXPECT_TRUE(Tok("echo \"open").t.unterminated);
    EXPECT_TRUE(Tok("echo 'open").t.unterminated);
    EXPECT_TRUE(Tok("'").t.unterminated);
    EXPECT_TRUE(Tok("echo \"a' b").t.unterminated);
    EXPECT_FALSE(Tok("echo \"a' b\"").t.unterminated);
    EXPECT_FALSE(ShellQuotesBalanced("echo \"open"));
    EXPECT_FALSE(ShellQuotesBalanced("a 'b' 'c"));
    EXPECT_TRUE(ShellQuotesBalanced("a 'b\"' \"c'\""));
    EXPECT_TRUE(ShellQuotesBalanced(""));
}

// Secret arguments go through the same tokenizer as every other argument
// (login / su / passwd / useradd / unlock --auth-store): quote characters in
// a typed password are syntax, not password bytes. Pinned so a change to the
// rules shows up as a change to what the shell stores as a password
// (wiki/reference/Shell-Commands.md, "Secret arguments").
void TestQuoteCharactersInPasswordsAreSyntax()
{
    // A quote pair inside the word is dropped: the stored password is `pwd`.
    ExpectWords("useradd bob p\"w\"d", {"useradd", "bob", "pwd"});
    ExpectWords("passwd old n'e'w", {"passwd", "old", "new"});
    // One quote kind is typed inside the other kind.
    ExpectWords("su root \"pa'ss\"", {"su", "root", "pa'ss"});
    ExpectWords("su root 'pa\"ss'", {"su", "root", "pa\"ss"});
    // A blank needs quotes too.
    ExpectWords("login alice 'two words'", {"login", "alice", "two words"});
    // A lone quote leaves the line open; Dispatch refuses it.
    EXPECT_TRUE(Tok("su root pa'ss").t.unterminated);
    EXPECT_FALSE(ShellQuotesBalanced("su root pa'ss"));
    // Both kinds in one password: adjacent spans, one per kind.
    ExpectWords("su root 'a\"b'\"c'd\"", {"su", "root", "a\"bc'd"});
}

void TestOverflowIsReportedNotDropped()
{
    const Split eight = Tok("c 1 2 3 4 5 6 7", 8);
    EXPECT_EQ(eight.t.argc, 8u);
    EXPECT_FALSE(eight.t.overflow);
    const Split nine = Tok("c 1 2 3 4 5 6 7 8", 8);
    EXPECT_EQ(nine.t.argc, 8u);
    EXPECT_TRUE(nine.t.overflow);
    // Trailing blanks after the last allowed token are not a ninth token.
    EXPECT_FALSE(Tok("c 1 2 3 4 5 6 7   ", 8).t.overflow);
    // A quoted span counts once however many blanks it holds.
    EXPECT_FALSE(Tok("c 'a b c d e f g h i j' 2", 8).t.overflow);

    std::string line;
    for (u32 i = 0; i < kMaxLineTokens; ++i)
    {
        line += "w ";
    }
    EXPECT_FALSE(Tok(line.c_str()).t.overflow);
    EXPECT_EQ(Tok(line.c_str()).t.argc, kMaxLineTokens);
    line += "x";
    EXPECT_TRUE(Tok(line.c_str()).t.overflow);
    EXPECT_TRUE(Tok("a", 0).t.overflow);
}

void TestFindUnquotedAndFirstWordAndCount()
{
    EXPECT_EQ(ShellFindUnquoted("a | b", '|'), 2);
    EXPECT_EQ(ShellFindUnquoted("echo 'a|b' | wc", '|'), 11);
    EXPECT_EQ(ShellFindUnquoted("echo \"a|b\"", '|'), -1);
    EXPECT_EQ(ShellFindUnquoted("echo 'x ; y' ; then", ';'), 13);
    EXPECT_EQ(ShellFindUnquoted("", '|'), -1);

    EXPECT_TRUE(ShellFirstWordIs("echo a", "echo"));
    EXPECT_TRUE(ShellFirstWordIs("  \"echo\" a", "echo"));
    EXPECT_TRUE(ShellFirstWordIs("ec'ho'", "echo"));
    EXPECT_TRUE(ShellFirstWordIs("echo|wc", "echo"));
    EXPECT_FALSE(ShellFirstWordIs("echoes a", "echo"));
    EXPECT_FALSE(ShellFirstWordIs("ech a", "echo"));
    EXPECT_FALSE(ShellFirstWordIs("'echo a'", "echo"));
    EXPECT_FALSE(ShellFirstWordIs("", "echo"));
    EXPECT_FALSE(ShellFirstWordIs("\"echo", "echo"));

    EXPECT_EQ(ShellCountTokens("a b c", 5), 3u);
    EXPECT_EQ(ShellCountTokens("grep 'a b c' f", 14), 3u);
    EXPECT_EQ(ShellCountTokens("x\"y z\"w", 7), 1u);
    EXPECT_EQ(ShellCountTokens("a b c", 1), 1u);
    EXPECT_EQ(ShellCountTokens("  ", 2), 0u);
}

// ShellJoinQuoted output must tokenize back to the same argv, with every
// token that started with '$' or held a metacharacter marked literal.
void ExpectRoundTrip(const std::vector<std::string>& words)
{
    std::vector<std::vector<char>> store;
    std::vector<char*> argv;
    for (const std::string& w : words)
    {
        store.emplace_back(w.c_str(), w.c_str() + w.size() + 1);
    }
    for (auto& v : store)
    {
        argv.push_back(v.data());
    }
    char out[256];
    EXPECT_TRUE(ShellJoinQuoted(argv.data(), 0, static_cast<u32>(argv.size()), out, sizeof(out)));
    const Split s = Tok(out);
    EXPECT_FALSE(s.t.unterminated);
    EXPECT_EQ(s.words.size(), words.size());
    for (size_t i = 0; i < words.size() && i < s.words.size(); ++i)
    {
        EXPECT_STREQ(s.words[i].c_str(), words[i].c_str());
        if (!words[i].empty() && words[i][0] == '$')
        {
            EXPECT_TRUE((s.t.literal_mask & (1u << i)) != 0u);
        }
    }
}

void TestJoinQuotedRoundTrips()
{
    ExpectRoundTrip({"echo", "a  b", "c|d", "x;y", "", "$HOME", "it's", "say \"hi\"", "plain"});
    ExpectRoundTrip({"grep", "a b", "/tmp/f"});
    ExpectRoundTrip({});

    // Plain words are not quoted, so a redirect operator stays one.
    char e0[] = "echo", e1[] = "x", e2[] = ">", e3[] = "/tmp/f";
    char* echo[] = {e0, e1, e2, e3};
    char out[64];
    EXPECT_TRUE(ShellJoinQuoted(echo, 0, 4, out, sizeof(out)));
    EXPECT_STREQ(out, "echo x > /tmp/f");
    EXPECT_TRUE(ShellJoinQuoted(echo, 1, 4, out, sizeof(out)));
    EXPECT_STREQ(out, "x > /tmp/f");

    // Not quotable: both quote kinds, or '$' first plus a single quote.
    char b0[] = "a'b\"c";
    char* both[] = {b0};
    EXPECT_FALSE(ShellJoinQuoted(both, 0, 1, out, sizeof(out)));
    EXPECT_EQ(out[0], '\0');
    char d0[] = "$a'b";
    char* dollar[] = {d0};
    EXPECT_FALSE(ShellJoinQuoted(dollar, 0, 1, out, sizeof(out)));

    // Does not fit: refused, never cut short. "ab cd" needs 7 bytes + NUL.
    char f0[] = "ab cd";
    char* fit[] = {f0};
    std::vector<char> exact(8);
    EXPECT_TRUE(ShellJoinQuoted(fit, 0, 1, exact.data(), 8));
    EXPECT_STREQ(exact.data(), "'ab cd'");
    std::vector<char> small(7);
    EXPECT_FALSE(ShellJoinQuoted(fit, 0, 1, small.data(), 7));
    EXPECT_EQ(small[0], '\0');
    EXPECT_FALSE(ShellJoinQuoted(fit, 0, 1, small.data(), 0));
}

void TestFoldTokens()
{
    char a0[] = "set", a1[] = "X", a2[] = "a", a3[] = "b  c", a4[] = "d";
    char* argv[] = {a0, a1, a2, a3, a4};
    char out[32];
    EXPECT_EQ(ShellFoldTokens(argv, 5, 2, 0, out, sizeof(out)), 3u);
    EXPECT_STREQ(argv[2], "a b  c d");
    EXPECT_STREQ(argv[1], "X");

    // keep_tail keeps the redirect operator and its target as tokens.
    char e0[] = "echo", e1[] = "r1", e2[] = "r2", e3[] = ">", e4[] = "/tmp/f";
    char* echo[] = {e0, e1, e2, e3, e4};
    EXPECT_EQ(ShellFoldTokens(echo, 5, 1, 2, out, sizeof(out)), 4u);
    EXPECT_STREQ(echo[1], "r1 r2");
    EXPECT_STREQ(echo[2], ">");
    EXPECT_STREQ(echo[3], "/tmp/f");

    // Fewer than two tokens to join: untouched.
    char o0[] = "echo", o1[] = "one";
    char* one[] = {o0, o1};
    EXPECT_EQ(ShellFoldTokens(one, 2, 1, 0, out, sizeof(out)), 2u);
    EXPECT_TRUE(one[1] == o1);
    EXPECT_EQ(ShellFoldTokens(one, 1, 1, 0, out, sizeof(out)), 1u);
    EXPECT_EQ(ShellFoldTokens(one, 2, 1, 5, out, sizeof(out)), 2u);

    // Does not fit: 0, never a cut-off value. "ab cd" needs 6 bytes.
    char t0[] = "set", t1[] = "X", t2[] = "ab", t3[] = "cd";
    char* tight[] = {t0, t1, t2, t3};
    std::vector<char> exact(6);
    EXPECT_EQ(ShellFoldTokens(tight, 4, 2, 0, exact.data(), 6), 3u);
    EXPECT_STREQ(tight[2], "ab cd");
    char* tight2[] = {t0, t1, t2, t3};
    std::vector<char> small(5);
    EXPECT_EQ(ShellFoldTokens(tight2, 4, 2, 0, small.data(), 5), 0u);
}

} // namespace

int main()
{
    TestPlainSplittingIsUnchanged();
    TestQuotedSpansAreOneArgument();
    TestMasks();
    TestUnterminatedQuoteIsReported();
    TestQuoteCharactersInPasswordsAreSyntax();
    TestOverflowIsReportedNotDropped();
    TestFindUnquotedAndFirstWordAndCount();
    TestJoinQuotedRoundTrips();
    TestFoldTokens();
    return duetos_host_test::finish_main("shell_tokenize");
}
