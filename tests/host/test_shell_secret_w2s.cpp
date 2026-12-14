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

int main()
{
    TestEnvVarNamingSecretVerb();
    TestAliasThroughAliasOrVar();
    TestDeepChainsFailClosed();
    TestLookupBudgetFailsClosed();
    TestPlainLinesUnchanged();
    TestHistoryReplaceLineMasks();
    TestUnlockAuthStoreMasked();
    return duetos_host_test::finish_main("shell_secret_w2s");
}
