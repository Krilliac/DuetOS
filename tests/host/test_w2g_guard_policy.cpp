// Deep-pass wave 2, lane w2g: image guard enforcement (A-S8) and
// block_unsigned (A-S9).
//
// A-S8: the guard booted in Advisory, where a Deny verdict is logged and
// the image loads anyway. GuardResolveBootMode / GuardGateDecision
// (security/guard_boot_policy.h, the code guard.cpp runs) must make the
// boot default refuse a Deny verdict, and keep Advisory only as an
// explicit operator choice.
//
// A-S9: block_unsigned was satisfied by any in-bounds certificate table
// (8 junk bytes were enough). With no Authenticode verifier in the tree,
// it must fail closed.
#include "host_test_helper.h"
#include "security/guard_boot_policy.h"
#include "security/auth_store_read.h"
#include "security/guard_mitigations.h"
#include "shell/shell_secret_line.h"
#include "util/types.h"

#include <cstring>
#include <string>
#include <vector>

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::security;

namespace
{

void Le16(std::vector<u8>& b, size_t off, u16 v)
{
    b[off] = static_cast<u8>(v & 0xFFu);
    b[off + 1] = static_cast<u8>(v >> 8);
}

void Le32(std::vector<u8>& b, size_t off, u32 v)
{
    for (int i = 0; i < 4; ++i)
        b[off + static_cast<size_t>(i)] = static_cast<u8>((v >> (8 * i)) & 0xFFu);
}

// Minimal valid PE32+ with one section; optional junk certificate table.
std::vector<u8> MakePe(bool cert_table)
{
    std::vector<u8> pe(1024u, 0u);
    pe[0] = 'M';
    pe[1] = 'Z';
    constexpr size_t kPeOff = 0x40u;
    Le32(pe, 0x3Cu, static_cast<u32>(kPeOff));
    pe[kPeOff] = 'P';
    pe[kPeOff + 1] = 'E';
    Le16(pe, kPeOff + 6u, 1u);    // NumberOfSections
    Le16(pe, kPeOff + 20u, 240u); // SizeOfOptionalHeader
    constexpr size_t kOpt = kPeOff + 24u;
    Le16(pe, kOpt, kPeOptHdr64Magic);
    Le32(pe, kOpt + 60u, 0x200u); // SizeOfHeaders
    Le16(pe, kOpt + 70u, static_cast<u16>(kImageDllCharacteristicsDynamicBase | kImageDllCharacteristicsNxCompat));
    Le32(pe, kOpt + 108u, 16u); // NumberOfRvaAndSizes
    if (cert_table)
    {
        Le32(pe, kOpt + 112u + kPeDataDirSecurity * 8u, 0x380u); // file offset
        Le32(pe, kOpt + 112u + kPeDataDirSecurity * 8u + 4u, 0x20u);
        // 32 bytes of junk where a WIN_CERTIFICATE + PKCS#7 blob would go.
        for (size_t i = 0; i < 0x20u; ++i)
            pe[0x380u + i] = static_cast<u8>(0xA5u ^ i);
    }
    constexpr size_t kSec = kOpt + 240u;
    Le32(pe, kSec + 8u, 0x200u);
    Le32(pe, kSec + 12u, 0x1000u);
    Le32(pe, kSec + 16u, 0x180u);
    Le32(pe, kSec + 20u, 0x200u);
    Le32(pe, kSec + 36u, kPeScnMemExecute);
    return pe;
}

void TestBlockUnsignedFailsClosed()
{
    ImageMitigationPolicy sig_only = ImageMitigationPolicy::Permissive();
    sig_only.block_unsigned = true;

    const auto with_table = MakePe(/*cert_table=*/true);
    const PeMitigationInfo info = ExtractPeMitigationInfo(with_table.data(), with_table.size());
    EXPECT_TRUE(info.valid);
    const MitigationEvalResult r = EvaluatePeMitigations(info, sig_only);
    EXPECT_FALSE(r.compliant);
    EXPECT_EQ(r.violation_mask, static_cast<u32>(kViolationUnsigned));
    EXPECT_EQ(r.violation_count, 1u);

    const auto no_table = MakePe(/*cert_table=*/false);
    const MitigationEvalResult r2 =
        EvaluatePeMitigations(ExtractPeMitigationInfo(no_table.data(), no_table.size()), sig_only);
    EXPECT_FALSE(r2.compliant);
    EXPECT_EQ(r2.violation_mask, static_cast<u32>(kViolationUnsigned));

    // Without block_unsigned the same images are fine.
    EXPECT_TRUE(EvaluatePeMitigations(info, ImageMitigationPolicy::Permissive()).compliant);
}

void TestBootModeResolution()
{
    // Default: Enforce, whatever else is on the line.
    EXPECT_TRUE(GuardResolveBootMode(nullptr).mode == Mode::Enforce);
    EXPECT_TRUE(GuardResolveBootMode("").mode == Mode::Enforce);
    const GuardBootModeResolution smoke = GuardResolveBootMode("boot=desktop smoke=pe-hello autologin=1");
    EXPECT_TRUE(smoke.mode == Mode::Enforce);
    EXPECT_TRUE(smoke.source == GuardBootModeSource::Default);
    // guard-allow= is a different key.
    EXPECT_TRUE(GuardResolveBootMode("guard-allow=00ff").mode == Mode::Enforce);

    // Explicit operator Advisory is kept.
    const GuardBootModeResolution adv = GuardResolveBootMode("boot=desktop guard=advisory");
    EXPECT_TRUE(adv.mode == Mode::Advisory);
    EXPECT_TRUE(adv.source == GuardBootModeSource::OperatorCmdline);
    EXPECT_TRUE(GuardResolveBootMode("\tguard=advisory\t").mode == Mode::Advisory);

    // Last token wins; unknown values never weaken.
    EXPECT_TRUE(GuardResolveBootMode("guard=advisory guard=enforce").mode == Mode::Enforce);
    EXPECT_TRUE(GuardResolveBootMode("guard=enforce guard=advisory").mode == Mode::Advisory);
    const GuardBootModeResolution bad = GuardResolveBootMode("guard=off");
    EXPECT_TRUE(bad.mode == Mode::Enforce);
    EXPECT_TRUE(bad.source == GuardBootModeSource::RejectedCmdline);
    EXPECT_TRUE(GuardResolveBootMode("guard=advisoryx").mode == Mode::Enforce);
    EXPECT_TRUE(GuardResolveBootMode("guard=").mode == Mode::Enforce);
    EXPECT_TRUE(GuardResolveBootMode("xguard=advisory").mode == Mode::Enforce);
}

void TestGateDecisionTable()
{
    const Mode boot_default = GuardResolveBootMode("").mode;
    // The finding: a Deny verdict under the boot default must not load.
    EXPECT_TRUE(GuardGateDecision(Verdict::Deny, boot_default, false) == GateAction::Prompt);
    EXPECT_TRUE(GuardGateDecision(Verdict::Deny, boot_default, true) == GateAction::Prompt);
    EXPECT_TRUE(GuardGateDecision(Verdict::Warn, boot_default, false) == GateAction::Prompt);
    // Kernel-embedded bytes: a heuristic Warn is not prompted.
    EXPECT_TRUE(GuardGateDecision(Verdict::Warn, boot_default, true) == GateAction::Allow);
    EXPECT_TRUE(GuardGateDecision(Verdict::Allow, boot_default, false) == GateAction::Allow);

    // Operator Advisory keeps the old log-and-allow behaviour.
    EXPECT_TRUE(GuardGateDecision(Verdict::Deny, Mode::Advisory, false) == GateAction::AllowAdvisory);
    EXPECT_TRUE(GuardGateDecision(Verdict::Warn, Mode::Advisory, false) == GateAction::Allow);
    EXPECT_TRUE(GuardGateDecision(Verdict::Deny, Mode::Off, false) == GateAction::Allow);

    // Garbage values fail closed.
    EXPECT_TRUE(GuardGateDecision(static_cast<Verdict>(7), Mode::Enforce, false) == GateAction::Deny);
    EXPECT_TRUE(GuardGateDecision(Verdict::Deny, static_cast<Mode>(9), false) == GateAction::Deny);
    EXPECT_TRUE(GuardGateDecision(Verdict::Warn, static_cast<Mode>(9), true) == GateAction::Deny);
}

void TestBytesWithin()
{
    static u8 region[64];
    const u8* lo = region;
    const u8* hi = region + sizeof(region);
    EXPECT_TRUE(GuardBytesWithin(region, 64u, lo, hi));
    EXPECT_TRUE(GuardBytesWithin(region + 10, 54u, lo, hi));
    EXPECT_FALSE(GuardBytesWithin(region + 10, 55u, lo, hi));
    EXPECT_FALSE(GuardBytesWithin(region, 0u, lo, hi));
    EXPECT_FALSE(GuardBytesWithin(nullptr, 4u, lo, hi));
    EXPECT_FALSE(GuardBytesWithin(region + 64, 1u, lo, hi));
    EXPECT_FALSE(GuardBytesWithin(region + 1, ~0ULL, lo, hi)); // no wrap-around
    EXPECT_FALSE(GuardBytesWithin(region, 4u, hi, lo));        // inverted bounds
}

} // namespace

// Mythos review: the guard prompt reads raw PS/2 + COM1. Only an admin
// session with the login gate down may answer, and only from the console
// that owns it. Allow needs a quiet period (no key at all, >= 1 s) after the
// prompt appears or after any key, then a lone y/a, then Enter with nothing
// in between: ordinary typing never produces that.
namespace
{

constexpr duetos::u64 kIdle = 100; // 1 s at kTickHz=100, as guard.cpp

// Feed `keys` one per `step` ticks starting at `t`; return the first
// non-Pending result (or Pending).
duetos::security::PromptKeyResult FeedStream(duetos::security::GuardPromptKeys& k, const char* keys, duetos::u64 t,
                                             duetos::u64 step)
{
    using duetos::security::PromptKeyResult;
    for (duetos::u32 i = 0; keys[i] != '\0'; ++i)
    {
        const PromptKeyResult r = k.Feed(keys[i], t + i * step);
        if (r != PromptKeyResult::Pending)
            return r;
    }
    return PromptKeyResult::Pending;
}

} // namespace

void TestPromptAuthorityAndKeys()
{
    using duetos::security::GuardPromptAcceptsChannel;
    using duetos::security::GuardPromptAuthorized;
    using duetos::security::GuardPromptKeys;
    using duetos::security::PromptKeyResult;

    EXPECT_TRUE(GuardPromptAuthorized(true, true, false));
    EXPECT_FALSE(GuardPromptAuthorized(false, false, false)); // no session
    EXPECT_FALSE(GuardPromptAuthorized(true, false, false));  // non-admin
    EXPECT_FALSE(GuardPromptAuthorized(true, true, true));    // lock screen / login gate
    EXPECT_FALSE(GuardPromptAuthorized(false, true, false));

    // Channel ownership: a COM1 session answers on COM1 only; a local one
    // on the keyboard only (no approval over IPMI SOL for a local admin).
    EXPECT_TRUE(GuardPromptAcceptsChannel(true, true));
    EXPECT_FALSE(GuardPromptAcceptsChannel(true, false));
    EXPECT_TRUE(GuardPromptAcceptsChannel(false, false));
    EXPECT_FALSE(GuardPromptAcceptsChannel(false, true));

    // Typed streams never approve, early (right after the prompt) or late
    // (after a quiet period), at typing speed (10 ticks per key).
    const char* const streams[] = {"ls -la\n", "today\n", "a\n", "y\n", "ay\n", "okay\n", "yy\n", "aa\n"};
    for (const char* stream : streams)
    {
        GuardPromptKeys early{1000, kIdle};
        EXPECT_TRUE(FeedStream(early, stream, 1001, 10) == PromptKeyResult::Pending);
        GuardPromptKeys late{1000, kIdle};
        const PromptKeyResult r = FeedStream(late, stream, 1000 + kIdle + 50, 10);
        // Late: only a stream that IS the lone y/a + Enter approves, and only
        // because the quiet period came first.
        if (std::strcmp(stream, "a\n") == 0)
            EXPECT_TRUE(r == PromptKeyResult::AllowAlways);
        else if (std::strcmp(stream, "y\n") == 0)
            EXPECT_TRUE(r == PromptKeyResult::AllowOnce);
        else
            EXPECT_TRUE(r == PromptKeyResult::Pending);
    }
    // "...ay<Enter>" late: the 'y' follows 'a' within 10 ticks, so it never
    // arms, and the 'a' armed but was followed by 'y', not Enter.
    {
        GuardPromptKeys k{0, kIdle};
        EXPECT_TRUE(FeedStream(k, "say\n", 500, 10) == PromptKeyResult::Pending);
    }
    // A quiet period counts from the last key, not from the prompt: typing
    // for a while, then y + Enter quickly, does not approve.
    {
        GuardPromptKeys k{0, kIdle};
        EXPECT_TRUE(FeedStream(k, "abcdefgh", 300, 30) == PromptKeyResult::Pending);
        EXPECT_TRUE(k.Feed('y', 300 + 8 * 30 + 20) == PromptKeyResult::Pending);
        EXPECT_TRUE(k.Feed('\n', 300 + 8 * 30 + 25) == PromptKeyResult::Pending);
        // ...a real quiet second, then y, then Enter: approves.
        EXPECT_TRUE(k.Feed('y', 300 + 8 * 30 + 25 + kIdle) == PromptKeyResult::Pending);
        EXPECT_TRUE(k.Feed('\n', 300 + 8 * 30 + 30 + kIdle) == PromptKeyResult::AllowOnce);
    }
    // Exactly at the boundary: kIdle - 1 is too soon, kIdle is enough.
    {
        GuardPromptKeys k{0, kIdle};
        EXPECT_TRUE(k.Feed('y', kIdle - 1) == PromptKeyResult::Pending);
        EXPECT_TRUE(k.Feed('\n', kIdle) == PromptKeyResult::Pending);
        GuardPromptKeys k2{0, kIdle};
        EXPECT_TRUE(k2.Feed('a', kIdle) == PromptKeyResult::Pending);
        EXPECT_TRUE(k2.Feed(0, kIdle + 5) == PromptKeyResult::Pending); // no key: no effect
        EXPECT_TRUE(k2.Feed('\r', kIdle + 500) == PromptKeyResult::AllowAlways);
    }
    // A key between the armed y/a and Enter disarms; Enter alone never allows.
    {
        GuardPromptKeys k{0, kIdle};
        EXPECT_TRUE(k.Feed('y', 200) == PromptKeyResult::Pending);
        EXPECT_TRUE(k.Feed('x', 400) == PromptKeyResult::Pending);
        EXPECT_TRUE(k.Feed('\n', 600) == PromptKeyResult::Pending);
        EXPECT_TRUE(k.Feed('\n', 900) == PromptKeyResult::Pending);
    }
    // A tick counter that appears to go backwards never satisfies quiet.
    {
        GuardPromptKeys k{1000, kIdle};
        EXPECT_TRUE(k.Feed('y', 10) == PromptKeyResult::Pending);
        EXPECT_TRUE(k.Feed('\n', 20) == PromptKeyResult::Pending);
    }
    // 'n' denies immediately, early or late.
    {
        GuardPromptKeys k{0, kIdle};
        EXPECT_TRUE(k.Feed('n', 1) == PromptKeyResult::Deny);
        EXPECT_TRUE(k.Feed('N', 5000) == PromptKeyResult::Deny);
    }
}

// Password / key arguments echo as '*' while typed, per each verb's real
// argument grammar (kShellSecretVerbs), in any pipe stage, behind wrappers
// and through aliases, so they never reach the console grid, mux scrollback
// or COM1 mirror; ShellLineHasSecret keeps such lines out of history.
namespace
{

const char* TestAliasLookup(const char* word, duetos::u32 len)
{
    auto is = [&](const char* name) { return std::strlen(name) == len && std::strncmp(word, name, len) == 0; };
    if (is("la"))
        return "login admin";
    if (is("ll"))
        return "ls -la";
    return nullptr;
}

// Simulate per-key echo exactly as ShellFeedChar does it.
std::string Echo(const char* line)
{
    using duetos::core::ShellSecretArgsStart;
    std::string out;
    const duetos::u32 n = static_cast<duetos::u32>(std::strlen(line));
    for (duetos::u32 len = 1; len <= n; ++len)
        out.push_back(len - 1 >= ShellSecretArgsStart(line, len, &TestAliasLookup) ? '*' : line[len - 1]);
    return out;
}

} // namespace

void TestShellSecretEcho()
{
    using duetos::core::kShellNoSecret;
    using duetos::core::ShellLineHasSecret;
    using duetos::core::ShellSecretArgsStart;

    // Every masked verb with its real syntax (shell_security.cpp,
    // shell_drsh.cpp, shell_network.cpp).
    EXPECT_TRUE(Echo("login admin hunter2") == "login admin *******");
    EXPECT_TRUE(Echo("login admin oldpass1 newpass1") == "login admin *****************");
    EXPECT_TRUE(Echo("su bob s3cret") == "su bob ******");
    EXPECT_TRUE(Echo("passwd oldpw newpw") == "passwd ***********");             // self-service: old masked
    EXPECT_TRUE(Echo("passwd bob newpw --force") == "passwd *****************"); // admin reset
    EXPECT_TRUE(Echo("useradd carol pw user") == "useradd carol *******");
    EXPECT_TRUE(Echo("drshd passwd psk123") == "drshd passwd ******");
    EXPECT_TRUE(Echo("drshd password psk") == "drshd password ***");
    EXPECT_TRUE(Echo("wifi connect HomeNet wpa-secret") == "wifi connect HomeNet **********");
    EXPECT_TRUE(Echo("  LOGIN  admin  pw") == "  LOGIN  admin  **");
    EXPECT_TRUE(Echo("bt passkey 12 123456") == "bt passkey 12 ******");
    EXPECT_TRUE(Echo("bluetooth passkey 3 999999") == "bluetooth passkey 3 ******");
    EXPECT_TRUE(Echo("bt scan 10") == "bt scan 10");

    // Bypasses: pipe stages (with and without spaces), wrappers, aliases.
    EXPECT_TRUE(Echo("ls | login admin pw") == "ls | login admin **");
    EXPECT_TRUE(Echo("ls|su root toor") == "ls|su root ****");
    EXPECT_TRUE(Echo("time login admin pw") == "time login admin **");
    EXPECT_TRUE(Echo("repeat 2 passwd old new") == "repeat 2 passwd *******");
    EXPECT_TRUE(Echo("watch 5 wifi connect net psk") == "watch 5 wifi connect net ***");
    EXPECT_TRUE(Echo("script /tmp/x su a b") == "script /tmp/x su a *");
    EXPECT_TRUE(Echo("la pw1") == "la ***"); // alias expanding to login
    EXPECT_TRUE(Echo("time la pw1") == "time la ***");
    EXPECT_TRUE(Echo("'login' admin pw") == "'login' admin **");

    // Not secret-carrying: echoed verbatim.
    EXPECT_TRUE(Echo("ls -la /disk") == "ls -la /disk");
    EXPECT_TRUE(Echo("ll /tmp") == "ll /tmp"); // alias without a secret verb
    EXPECT_TRUE(Echo("sudo x y") == "sudo x y");
    EXPECT_TRUE(Echo("loginx a b") == "loginx a b");
    EXPECT_TRUE(Echo("drshd start now") == "drshd start now");
    EXPECT_TRUE(Echo("wifi scan now") == "wifi scan now");
    EXPECT_TRUE(Echo("login admin") == "login admin"); // user name only
    EXPECT_EQ(ShellSecretArgsStart("login", 5), kShellNoSecret);
    EXPECT_EQ(ShellSecretArgsStart("login admin ", 12), 12u); // next key is secret
    EXPECT_EQ(ShellSecretArgsStart("passwd ", 7), 7u);
    EXPECT_EQ(ShellSecretArgsStart(nullptr, 3), kShellNoSecret);

    // History redaction covers the same verbs anywhere in the line.
    EXPECT_TRUE(ShellLineHasSecret("passwd old new"));
    EXPECT_TRUE(ShellLineHasSecret("time login a b"));
    EXPECT_TRUE(ShellLineHasSecret("ls | su a b"));
    EXPECT_TRUE(ShellLineHasSecret("wifi connect n p"));
    EXPECT_TRUE(ShellLineHasSecret("la pw", &TestAliasLookup));
    EXPECT_FALSE(ShellLineHasSecret("ls -la"));
    EXPECT_FALSE(ShellLineHasSecret("ll /tmp", &TestAliasLookup));
}

// Default-backend store reads: only a definite "not found" may let AuthInit
// seed and save defaults; an existing store that cannot be read whole is
// Unreadable (kept, persistence blocked), never a silent factory reset.
void TestAuthStoreReadClassification()
{
    using duetos::core::AuthStoreClassifyNode;
    using duetos::core::AuthStoreClassifyRead;
    using duetos::core::AuthStoreRead;
    constexpr duetos::u32 kCap = 8192;
    EXPECT_TRUE(AuthStoreClassifyNode(false, false, 0, kCap) == AuthStoreRead::NotFound);
    EXPECT_TRUE(AuthStoreClassifyNode(true, false, 0, kCap) == AuthStoreRead::Unreadable);        // empty
    EXPECT_TRUE(AuthStoreClassifyNode(true, false, kCap + 1, kCap) == AuthStoreRead::Unreadable); // oversized
    EXPECT_TRUE(AuthStoreClassifyNode(true, true, 512, kCap) == AuthStoreRead::Unreadable);       // directory
    EXPECT_TRUE(AuthStoreClassifyNode(true, false, kCap, kCap) == AuthStoreRead::Ok);
    EXPECT_TRUE(AuthStoreClassifyRead(512, 511) == AuthStoreRead::Unreadable); // short read
    EXPECT_TRUE(AuthStoreClassifyRead(512, -1) == AuthStoreRead::Unreadable);  // read error
    EXPECT_TRUE(AuthStoreClassifyRead(512, 513) == AuthStoreRead::Unreadable);
    EXPECT_TRUE(AuthStoreClassifyRead(512, 512) == AuthStoreRead::Ok);
}

// The console that owns a gate login: COM1 only if every key came from COM1.
void TestLoginSessionChannel()
{
    using duetos::security::LoginSessionOwnedBySerial;
    EXPECT_TRUE(LoginSessionOwnedBySerial(false, true));
    EXPECT_FALSE(LoginSessionOwnedBySerial(true, true)); // mixed: local, COM1 cannot answer
    EXPECT_FALSE(LoginSessionOwnedBySerial(true, false));
    EXPECT_FALSE(LoginSessionOwnedBySerial(false, false));
}

int main()
{
    TestBlockUnsignedFailsClosed();
    TestBootModeResolution();
    TestGateDecisionTable();
    TestBytesWithin();
    TestPromptAuthorityAndKeys();
    TestShellSecretEcho();
    TestLoginSessionChannel();
    TestAuthStoreReadClassification();
    return ::duetos_host_test::finish_main("tests/host/test_w2g_guard_policy.cpp");
}
