/*
 * Hosted test for the kernel shell's secret masking after expansion
 * (wave-2 lane w2s). Real kernel/shell/shell_state.cpp + the header-only
 * kernel/shell/shell_secret_line.h.
 *
 * Typed-input echo, history exclusion and the whole-line echoes (history
 * recall, `assert`, history Prev/Next) mask password arguments of the verbs
 * in kShellSecretVerbs. They used to judge the line as typed, so a secret
 * reached the console and the history ring through:
 *   - $VAR expansion: `set X login` then `time $X alice hunter2`
 *     (Dispatch substitutes $X before `time` re-dispatches `login ...`);
 *   - an alias whose expansion names another alias or a $VAR
 *     (`alias a=login`, `alias t=time a`, then `t alice hunter2`);
 *   - a stored history entry that an alias defined later turns secret,
 *     echoed raw by recall and by Prev/Next (ReplaceLine).
 */

#include "host_test_helper.h"

#define DUETOS_HOST_TEST 1
#include "shell/shell_internal.h"
#include "shell/shell_secret_line.h"
#include "shell/shell_tokenize.h"

#include <cstring>
#include <string>

namespace
{
std::string g_out;
} // namespace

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
void ConsoleWriteChar(char c)
{
    g_out.push_back(c);
}
} // namespace duetos::drivers::video

namespace
{

using namespace duetos;
using namespace duetos::core::shell::internal;
using duetos::core::ShellLineHasSecret;
using duetos::core::ShellSecretArgsStart;

void ResetTables()
{
    for (u32 i = 0; i < kEnvSlotCount; ++i)
        g_env[i] = EnvSlot{};
    for (u32 i = 0; i < kAliasSlotCount; ++i)
        g_aliases[i] = AliasSlot{};
    g_out.clear();
}

bool HasSecret(const char* line)
{
    return ShellLineHasSecret(line, &ShellSecretLookup);
}

std::string Masked(const char* line)
{
    g_out.clear();
    ShellWriteMaskedLine(line);
    return g_out;
}

// Keystroke echo as ShellFeedChar renders it.
std::string Typed(const char* line)
{
    std::string out;
    const u32 n = static_cast<u32>(std::strlen(line));
    for (u32 len = 1; len <= n; ++len)
        out.push_back(len - 1 >= ShellSecretArgsStart(line, len, &ShellSecretLookup) ? '*' : line[len - 1]);
    return out;
}

void TestEnvVarNamingSecretVerb()
{
    ResetTables();
    EXPECT_TRUE(EnvSet("X", "login"));
    EXPECT_TRUE(HasSecret("time $X alice hunter2"));
    EXPECT_EQ(Masked("time $X alice hunter2"), std::string("time $X ") + std::string(13u, '*') + "\n");
    EXPECT_EQ(Typed("time $X alice hunter2"), std::string("time $X ") + std::string(13u, '*'));
    // An env var that is not a secret verb changes nothing.
    EXPECT_TRUE(EnvSet("D", "/tmp"));
    EXPECT_FALSE(HasSecret("ls $D"));
    EXPECT_EQ(Masked("ls $D"), std::string("ls $D\n"));
    // `$?` and unknown vars are not secret.
    EXPECT_FALSE(HasSecret("echo $? $NOPE"));
}

void TestAliasThroughAliasOrVar()
{
    ResetTables();
    EXPECT_TRUE(AliasSet("a", "login"));
    EXPECT_TRUE(AliasSet("t", "time a"));
    EXPECT_TRUE(HasSecret("t alice hunter2"));
    EXPECT_EQ(Masked("t alice hunter2"), std::string("t ") + std::string(13u, '*') + "\n");

    EXPECT_TRUE(EnvSet("V", "su"));
    EXPECT_TRUE(AliasSet("r", "repeat 2 $V"));
    EXPECT_TRUE(HasSecret("r root pw"));
    EXPECT_EQ(Typed("r root pw"), std::string("r ") + std::string(7u, '*'));

    // A self-referencing alias terminates and is not secret.
    EXPECT_TRUE(AliasSet("ls", "ls -la"));
    EXPECT_FALSE(HasSecret("ls /tmp"));
}

void TestDeepChainsFailClosed()
{
    // `time` re-dispatches through alias expansion with no limit, so a
    // chain deeper than the masker follows may still end in `login`.
    ResetTables();
    EXPECT_TRUE(AliasSet("a1", "time a2"));
    EXPECT_TRUE(AliasSet("a2", "time a3"));
    EXPECT_TRUE(AliasSet("a3", "time a4"));
    EXPECT_TRUE(AliasSet("a4", "time a5"));
    EXPECT_TRUE(AliasSet("a5", "login"));
    EXPECT_TRUE(HasSecret("a1 alice hunter2"));
    EXPECT_EQ(Masked("a1 alice hunter2"), std::string("a1 ") + std::string(13u, '*') + "\n");
    EXPECT_EQ(Typed("a1 alice hunter2"), std::string("a1 ") + std::string(13u, '*'));

    // The same through a 5-deep $VAR chain.
    ResetTables();
    EXPECT_TRUE(EnvSet("X1", "$X2"));
    EXPECT_TRUE(EnvSet("X2", "$X3"));
    EXPECT_TRUE(EnvSet("X3", "$X4"));
    EXPECT_TRUE(EnvSet("X4", "$X5"));
    EXPECT_TRUE(EnvSet("X5", "login"));
    EXPECT_TRUE(HasSecret("time $X1 alice hunter2"));

    // Depth exhaustion fails closed even when the end is harmless.
    ResetTables();
    EXPECT_TRUE(AliasSet("n1", "time n2"));
    EXPECT_TRUE(AliasSet("n2", "time n3"));
    EXPECT_TRUE(AliasSet("n3", "time n4"));
    EXPECT_TRUE(AliasSet("n4", "time n5"));
    EXPECT_TRUE(AliasSet("n5", "ls"));
    EXPECT_TRUE(HasSecret("n1 /tmp"));
    // ...but a chain within the depth limit is judged exactly.
    EXPECT_FALSE(HasSecret("n3 /tmp"));
}

void TestLookupBudgetFailsClosed()
{
    // 8 + 64 lookups exceed kSecretLookupBudget (64) at depth 2 < 3, and
    // nothing in the tree is a secret verb: only the budget masks it.
    ResetTables();
    EXPECT_TRUE(AliasSet("b", "c c c c c c c c"));
    EXPECT_TRUE(AliasSet("c", "d d d d d d d d"));
    EXPECT_TRUE(AliasSet("d", "z"));
    EXPECT_TRUE(HasSecret("b x"));
    EXPECT_EQ(Masked("b x"), std::string("b *\n"));
    // A smaller tree within budget is not secret.
    EXPECT_TRUE(AliasSet("b", "c c"));
    EXPECT_TRUE(AliasSet("c", "d d"));
    EXPECT_FALSE(HasSecret("b x"));
}

void TestPlainLinesUnchanged()
{
    ResetTables();
    EXPECT_FALSE(HasSecret("echo hello world"));
    EXPECT_EQ(Masked("echo hello world"), std::string("echo hello world\n"));
    EXPECT_EQ(Masked("passwd old new"), std::string("passwd ") + std::string(7u, '*') + "\n");
}

void TestHistoryReplaceLineMasks()
{
    // An entry stored while `x` meant nothing, recalled after
    // `alias x=login`: Prev/Next must not echo the password.
    ResetTables();
    EXPECT_TRUE(AliasSet("x", "login"));
    g_len = 0;
    g_out.clear();
    ReplaceLine("x bob s3cret");
    EXPECT_EQ(g_out, std::string("x ") + std::string(10u, '*'));
    EXPECT_EQ(std::string(g_input), std::string("x bob s3cret"));
    g_out.clear();
    ReplaceLine(nullptr);
    EXPECT_EQ(g_len, 0u);
}

} // namespace

// `unlock --auth-store <password>` re-enters the caller's password; the
// plain `unlock <user>` form echoes unmasked. (ShellLineHasSecret is the
// coarse any-secret-verb check that keeps a line out of history, so it is
// true for `unlock alice` too, like `drshd status`: over-excluded, harmless.)
void TestUnlockAuthStoreMasked()
{
    ResetTables();
    EXPECT_TRUE(HasSecret("unlock --auth-store hunter2"));
    EXPECT_EQ(Masked("unlock --auth-store hunter2"), std::string("unlock --auth-store ") + std::string(7u, '*') + "\n");
    EXPECT_EQ(Masked("unlock alice"), std::string("unlock alice\n"));
}

// The tokenizer (shell_tokenize.h) strips quote characters, so a quoted
// verb, wrapper argument, "$NAME" or alias name runs the same command as the
// bare word and must be masked and kept out of history like it (L04).
void TestQuotedWordsMaskLikeBareOnes()
{
    ResetTables();
    // The password `pw` starts at 14 / 15; anything earlier only over-masks.
    EXPECT_TRUE(HasSecret("\"login\" alice pw"));
    EXPECT_TRUE(ShellSecretArgsStart("\"login\" alice pw", 16u, &ShellSecretLookup) <= 14u);
    EXPECT_TRUE(HasSecret("lo\"gin\" alice pw"));
    EXPECT_TRUE(ShellSecretArgsStart("lo\"gin\" alice pw", 16u, &ShellSecretLookup) <= 14u);
    EXPECT_TRUE(HasSecret("lo''gin alice pw"));
    EXPECT_TRUE(HasSecret("time \"login\" a pw"));
    EXPECT_TRUE(ShellSecretArgsStart("time \"login\" a pw", 17u, &ShellSecretLookup) <= 15u);
    EXPECT_EQ(Masked("time \"login\" a pw"), std::string("time \"login\" a **\n"));
    // `repeat 1 'login a pw'` re-dispatches the one quoted token as a line.
    EXPECT_TRUE(HasSecret("repeat 1 'login a pw'"));
    EXPECT_TRUE(ShellSecretArgsStart("repeat 1 'login a pw'", 21u, &ShellSecretLookup) <= 18u);
    // A quoted sub-verb: `wifi "connect" ssid psk`.
    EXPECT_EQ(Masked("wifi \"connect\" net psk"), std::string("wifi \"connect\" net ***\n"));

    // "$X" substitutes like $X; a quoted alias name after a wrapper expands
    // when the wrapper re-dispatches it.
    EXPECT_TRUE(EnvSet("X", "login"));
    EXPECT_TRUE(HasSecret("time \"$X\" a pw"));
    EXPECT_EQ(Typed("time \"$X\" a pw"), std::string("time \"$X\" ") + std::string(4u, '*'));
    EXPECT_TRUE(AliasSet("l", "login"));
    EXPECT_TRUE(HasSecret("time \"l\" a pw"));
    EXPECT_EQ(Masked("time 'l' a pw"), std::string("time 'l' ") + std::string(4u, '*') + "\n");

    // Words that merely contain quotes and name no verb stay plain.
    EXPECT_FALSE(HasSecret("echo \"hello world\" 'a b'"));
    EXPECT_EQ(Masked("echo \"a b\""), std::string("echo \"a b\"\n"));
    EXPECT_FALSE(HasSecret("echo \"\" ''"));
}

// The masker looks a word up with every quote dropped, but Dispatch expands
// the RAW first word as an alias and substitutes a "$'X'" token under the
// name 'X'. A name holding a quote, blank or '|' would therefore run a secret
// verb under a spelling the masker never checks (L04 fix cycle 1):
//   A: alias "'l'" login       then  'l' alice hunter2
//   B: set "'X'" login         then  time "$'X'" alice hunter2
// Such names are refused, so neither line can reach `login`; with the bare
// names defined the same lines are masked and kept out of history.
void TestNamesTheMaskerCannotSeeAreRefused()
{
    ResetTables();
    // A: the alias cannot be defined, so Dispatch's raw-word expansion
    // (AliasExpandInto) finds nothing for the typed line.
    EXPECT_FALSE(AliasSet("'l'", "login"));
    char expanded[kInputMax] = {};
    EXPECT_TRUE(AliasExpandInto("'l' alice hunter2", expanded, sizeof(expanded)) == AliasExpandResult::NoAlias);
    EXPECT_TRUE(AliasFind("'l'") == nullptr);
    // B: the variable cannot be defined, so the token Dispatch substitutes
    // ($'X', double-quoted, not literal) resolves to nothing.
    EXPECT_FALSE(EnvSet("'X'", "login"));
    char line_b[] = "time \"$'X'\" alice hunter2";
    char* argv[kMaxLineTokens] = {};
    const ShellTokens toks = ShellTokenize(line_b, argv, kMaxLineTokens);
    EXPECT_EQ(toks.argc, 4u);
    EXPECT_EQ(std::string(argv[1]), std::string("$'X'"));
    EXPECT_EQ(toks.literal_mask & 2u, 0u);
    EXPECT_TRUE(EnvFind(argv[1] + 1) == nullptr);
    // The other bytes the masker splits or drops: blank, tab, '|', '"'.
    EXPECT_FALSE(EnvSet("a b", "login"));
    EXPECT_FALSE(EnvSet("a\tb", "login"));
    EXPECT_FALSE(EnvSet("a|b", "login"));
    EXPECT_FALSE(EnvSet("a\"b", "login"));
    EXPECT_FALSE(AliasSet("a b", "login"));
    EXPECT_FALSE(AliasSet("a|b", "login"));
    EXPECT_FALSE(AliasSet("a\"b", "login"));
    for (u32 i = 0; i < kEnvSlotCount; ++i)
        EXPECT_FALSE(g_env[i].in_use);
    for (u32 i = 0; i < kAliasSlotCount; ++i)
        EXPECT_FALSE(g_aliases[i].in_use);

    // With the bare names defined, both typed lines mask the password and
    // stay out of history (ShellLineHasSecret is the history gate).
    EXPECT_TRUE(AliasSet("l", "login"));
    EXPECT_TRUE(HasSecret("'l' alice hunter2"));
    EXPECT_EQ(Typed("'l' alice hunter2"), std::string("'l' ") + std::string(13u, '*'));
    EXPECT_EQ(Masked("'l' alice hunter2"), std::string("'l' ") + std::string(13u, '*') + "\n");
    EXPECT_TRUE(EnvSet("X", "login"));
    EXPECT_TRUE(HasSecret("time \"$'X'\" alice hunter2"));
    EXPECT_EQ(Typed("time \"$'X'\" alice hunter2"), std::string("time \"$'X'\" ") + std::string(13u, '*'));
    // Ordinary names keep working.
    EXPECT_TRUE(EnvSet("PS1", "duetos> "));
    EXPECT_TRUE(AliasSet("ll", "ls -l"));
    EXPECT_TRUE(AliasSet("..", "cd .."));
}

// A word that starts with '$' is a variable reference to the masker
// (ShellSecretLookup), but Dispatch expands the raw first word as an alias
// before any substitution. A single-quoted name reaches `alias` with its
// quotes dropped, so an alias could be NAMED `$x` (L04 fix cycle 2):
//   alias '$x' login   then  $x alice hunter2
//   alias $ login      then  $ alice hunter2
// ran `login` while the masker looked up the variable `x`, found nothing and
// echoed the password. Alias names that start with '$' are refused.
void TestDollarAliasNamesAreRefused()
{
    ResetTables();
    // The name as `alias` receives it: the tokenizer drops the quotes.
    char def[] = "alias '$x' login";
    char* argv[kMaxLineTokens] = {};
    const ShellTokens toks = ShellTokenize(def, argv, kMaxLineTokens);
    EXPECT_EQ(toks.argc, 3u);
    EXPECT_EQ(std::string(argv[1]), std::string("$x"));
    EXPECT_FALSE(ShellAliasNameValid(argv[1]));
    EXPECT_FALSE(AliasSet(argv[1], "login"));
    EXPECT_FALSE(AliasSet("$", "login"));
    EXPECT_FALSE(AliasSet("$$", "login"));
    EXPECT_FALSE(AliasSet("$?", "login"));
    EXPECT_TRUE(AliasFind("$x") == nullptr);
    EXPECT_TRUE(AliasFind("$") == nullptr);
    for (u32 i = 0; i < kAliasSlotCount; ++i)
        EXPECT_FALSE(g_aliases[i].in_use);
    // So Dispatch's raw-word expansion finds nothing for the typed lines.
    char expanded[kInputMax] = {};
    EXPECT_TRUE(AliasExpandInto("$x alice hunter2", expanded, sizeof(expanded)) == AliasExpandResult::NoAlias);
    EXPECT_TRUE(AliasExpandInto("$ alice hunter2", expanded, sizeof(expanded)) == AliasExpandResult::NoAlias);

    // Whatever the tables hold, a line Dispatch expands to a secret verb is
    // one the masker flags: no '$'-first word expands without masking.
    const char* const lines[] = {"$x alice hunter2", "$ alice hunter2", "time $x alice hunter2"};
    for (const char* line : lines)
    {
        const bool runs_login = AliasExpandInto(line, expanded, sizeof(expanded)) == AliasExpandResult::Expanded &&
                                std::strncmp(expanded, "login", 5) == 0;
        EXPECT_TRUE(!runs_login || HasSecret(line));
    }

    // A '$' elsewhere in an alias name is not a variable reference to
    // either side and stays allowed; a variable named `$x` is consistent
    // (`$$x` is the variable `$x` for Dispatch and for the masker).
    EXPECT_TRUE(ShellAliasNameValid("a$"));
    EXPECT_TRUE(AliasSet("a$", "login"));
    EXPECT_TRUE(HasSecret("a$ alice hunter2"));
    EXPECT_EQ(Typed("a$ alice hunter2"), std::string("a$ ") + std::string(13u, '*'));
    EXPECT_TRUE(EnvSet("$x", "login"));
    EXPECT_TRUE(HasSecret("time $$x alice hunter2"));
    // The variable `x` naming the verb still masks `time $x ...`.
    EXPECT_TRUE(EnvSet("x", "login"));
    EXPECT_TRUE(HasSecret("time $x alice hunter2"));
    EXPECT_EQ(Typed("time $x alice hunter2"), std::string("time $x ") + std::string(13u, '*'));
}

// A sub-verb supplied through a variable: Dispatch substitutes $C after the
// echo, so `wifi $C ssid psk` runs `wifi connect ssid psk`.
void TestSubVerbThroughVariableMasks()
{
    ResetTables();
    EXPECT_TRUE(EnvSet("C", "connect"));
    EXPECT_EQ(Typed("wifi $C net psk"), std::string("wifi $C net ***"));
    EXPECT_EQ(Masked("wifi \"$C\" net psk"), std::string("wifi \"$C\" net ***\n"));
    EXPECT_TRUE(EnvSet("P", "passkey"));
    EXPECT_EQ(Masked("bt $P 3 123456"), std::string("bt $P 3 ******\n"));
    EXPECT_TRUE(EnvSet("A", "--auth-store"));
    EXPECT_EQ(Typed("unlock $A hunter2"), std::string("unlock $A *******"));
    EXPECT_EQ(Masked("drshd $P k3y"), std::string("drshd $P ***\n"));
    // An unset variable substitutes as "" (no sub-verb): nothing to mask.
    EXPECT_EQ(Masked("wifi $NOPE net psk"), std::string("wifi $NOPE net psk\n"));
    EXPECT_EQ(Masked("wifi scan"), std::string("wifi scan\n"));
}

int main()
{
    TestEnvVarNamingSecretVerb();
    TestAliasThroughAliasOrVar();
    TestDeepChainsFailClosed();
    TestLookupBudgetFailsClosed();
    TestPlainLinesUnchanged();
    TestHistoryReplaceLineMasks();
    TestUnlockAuthStoreMasked();
    TestQuotedWordsMaskLikeBareOnes();
    TestNamesTheMaskerCannotSeeAreRefused();
    TestDollarAliasNamesAreRefused();
    TestSubVerbThroughVariableMasks();
    return duetos_host_test::finish_main("shell_secret_w2s");
}
