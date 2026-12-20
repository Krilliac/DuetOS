// test_compat_shim.cpp -- hosted coverage for the PE app-compat sidecar
// parser (kernel/loader/compat_shim.cpp). The sidecar (<program>.duetcompat
// in ramfs) is file-controlled input; these cases pin the parser's bounds and
// matching rules in host CI. The production TU is compiled into this test
// with DUETOS_HOST_TEST, which drops its Process / ramfs half, so the
// anonymous-namespace parser, JoinSuffix and PackBits are reachable.

#include "host_test_helper.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>

#include "loader/compat_shim.cpp"

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "Panic(%s): %s\n", sub, msg);
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64 v)
{
    std::fprintf(stderr, "Panic(%s): %s 0x%llx\n", sub, msg, static_cast<unsigned long long>(v));
    std::abort();
}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace
{

namespace compat = duetos::core::compat;
namespace bits = duetos::core; // namespace that declares kCompatBit*
using duetos::u64;
using duetos::u8;

struct Parsed
{
    bool ok;
    compat::CompatPolicy policy;
};

// Exact-size heap copy with no terminator: ASan reports any read past
// buf_len (the sidecar bytes are not NUL-terminated in ramfs either).
Parsed ParseSidecar(const std::string& text, u64 len)
{
    const std::size_t alloc = text.empty() ? 1u : text.size();
    auto bytes = std::make_unique<u8[]>(alloc);
    std::memcpy(bytes.get(), text.data(), text.size());
    Parsed out{};
    compat::Reset(&out.policy);
    out.ok = compat::ApplyBufferToPolicy(&out.policy, bytes.get(), len);
    return out;
}

Parsed ParseSidecar(const std::string& text)
{
    return ParseSidecar(text, text.size());
}

u64 Applied(const Parsed& p)
{
    return static_cast<u64>(p.policy.keys_applied);
}

u64 Unknown(const Parsed& p)
{
    return static_cast<u64>(p.policy.keys_unknown);
}

bool NoFlags(const Parsed& p)
{
    return !p.policy.ignore_debugger_present && !p.policy.ignore_etw && !p.policy.fake_ok_stack_guarantee;
}

void TestBootSelfTestStillPasses()
{
    compat::SelfTest(); // the Panic stub aborts on any regression
}

void TestKeysAreCaseInsensitive()
{
    const Parsed p = ParseSidecar("IGNORE_DEBUGGER_PRESENT=1\nIgnore_Etw=1\nFake_OK_Stack_Guarantee=1\n");
    EXPECT_TRUE(p.ok && p.policy.applied);
    EXPECT_TRUE(p.policy.ignore_debugger_present && p.policy.ignore_etw && p.policy.fake_ok_stack_guarantee);
    EXPECT_TRUE(Applied(p) == 3u);
    EXPECT_TRUE(Unknown(p) == 0u);
}

void TestValueSpellings()
{
    const Parsed on = ParseSidecar("ignore_debugger_present=TRUE\nignore_etw=yes\nfake_ok_stack_guarantee=True\n");
    EXPECT_TRUE(on.policy.ignore_debugger_present && on.policy.ignore_etw && on.policy.fake_ok_stack_guarantee);
    const Parsed off = ParseSidecar("ignore_debugger_present=0\nignore_etw=false\nfake_ok_stack_guarantee=no\n");
    EXPECT_TRUE(NoFlags(off)); // only the flags are pinned, not how 0/false/no are counted
}

void TestUnterminatedFinalLine()
{
    // No trailing newline and no NUL: the last line ends at buf_len.
    const Parsed p = ParseSidecar("ignore_etw=1");
    EXPECT_TRUE(p.policy.ignore_etw);
    EXPECT_TRUE(Applied(p) == 1u);
    const Parsed q = ParseSidecar("ignore_debugger_present=1");
    EXPECT_TRUE(q.policy.ignore_debugger_present);
}

void TestBufLenIsTheOnlyBound()
{
    const std::string text = "ignore_etw=1\nignore_debugger_present=1\n";
    const Parsed first = ParseSidecar(text, text.find('\n') + 1);
    EXPECT_TRUE(first.policy.ignore_etw);
    EXPECT_FALSE(first.policy.ignore_debugger_present);
    const Parsed cut = ParseSidecar(text, 6); // "ignore"
    EXPECT_TRUE(cut.ok && NoFlags(cut) && Applied(cut) == 0u);
    const Parsed empty = ParseSidecar(text, 0);
    EXPECT_TRUE(empty.ok && empty.policy.applied && NoFlags(empty));
    EXPECT_TRUE(Applied(empty) == 0u && Unknown(empty) == 0u);
}

void TestKeyMustMatchExactly()
{
    const Parsed p = ParseSidecar("ignore_et=1\nignore_etwx=1\nignore_etw_extra=1\nxignore_etw=1\n");
    EXPECT_FALSE(p.policy.ignore_etw);
    EXPECT_TRUE(Applied(p) == 0u);
    EXPECT_TRUE(Unknown(p) == 4u);
}

void TestEmbeddedNul()
{
    const std::string text("ignore_e\0tw=1\n", 14);
    const Parsed p = ParseSidecar(text);
    EXPECT_TRUE(p.ok);
    EXPECT_FALSE(p.policy.ignore_etw);
}

void TestCommentsAndBlankLines()
{
    const Parsed p = ParseSidecar("# ignore_etw=1\n#ignore_debugger_present=1\n\n\n");
    EXPECT_TRUE(p.ok && p.policy.applied && NoFlags(p));
    EXPECT_TRUE(Applied(p) == 0u && Unknown(p) == 0u);
    // Indented comment / whitespace-only lines never enable a flag and are
    // not unknown keys (keys_unknown is the "sidecar has typos" signal).
    const Parsed q = ParseSidecar("   \n  # ignore_etw=1\n\t# fake_ok_stack_guarantee=1\n");
    EXPECT_TRUE(q.ok && NoFlags(q) && Applied(q) == 0u);
    EXPECT_TRUE(Unknown(q) == 0u);
    // A CRLF file's blank line is "\r": skipped, not an unknown key.
    const Parsed crlf = ParseSidecar("# windows-authored\r\n\r\nignore_etw=1\r\n\r\n");
    EXPECT_TRUE(crlf.policy.ignore_etw && Applied(crlf) == 1u);
    EXPECT_TRUE(Unknown(crlf) == 0u);
    // One real unknown key still counts once.
    const Parsed typo = ParseSidecar("  \n  # c\nignore_etv=1\n");
    EXPECT_TRUE(Unknown(typo) == 1u && Applied(typo) == 0u);
}

void TestOverlongLines()
{
    const Parsed p = ParseSidecar(std::string(64 * 1024, 'a') + "=1\nignore_etw=1\n");
    EXPECT_TRUE(p.policy.ignore_etw);
    EXPECT_TRUE(Applied(p) == 1u);
    const Parsed no_eq = ParseSidecar(std::string(64 * 1024, 'b'));
    EXPECT_TRUE(no_eq.ok && NoFlags(no_eq) && Applied(no_eq) == 0u);
    const Parsed long_value = ParseSidecar("ignore_debugger_present=" + std::string(64 * 1024, 'z') + "\n");
    EXPECT_TRUE(long_value.ok);
}

void TestCrlf()
{
    const Parsed p = ParseSidecar("ignore_etw=1\r\nignore_debugger_present=yes\r\n");
    EXPECT_TRUE(p.policy.ignore_etw && p.policy.ignore_debugger_present);
    EXPECT_TRUE(Applied(p) == 2u);
}

void TestNullInputs()
{
    compat::CompatPolicy policy;
    compat::Reset(&policy);
    const u8 byte = 'x';
    EXPECT_FALSE(compat::ApplyBufferToPolicy(nullptr, &byte, 1));
    EXPECT_FALSE(compat::ApplyBufferToPolicy(&policy, nullptr, 0));
    EXPECT_FALSE(policy.applied);
}

// ApplySidecar derives "<program>.duetcompat" into char buf[96] (line 237):
// base + suffix + NUL must fit, anything longer is refused. Exact-size heap
// buffer so ASan catches an off-by-one write.
void TestJoinSuffixBound()
{
    constexpr u64 kCap = 96;
    const std::string suffix = ".duetcompat";
    auto out = std::make_unique<char[]>(kCap);
    const std::string fits(kCap - 1 - suffix.size(), 'p');
    EXPECT_TRUE(compat::JoinSuffix(out.get(), kCap, fits.c_str(), suffix.c_str()));
    EXPECT_TRUE(std::string(out.get()) == fits + suffix);
    const std::string too_long(fits.size() + 1, 'p');
    EXPECT_FALSE(compat::JoinSuffix(out.get(), kCap, too_long.c_str(), suffix.c_str()));
    EXPECT_FALSE(compat::JoinSuffix(out.get(), 1, "a", suffix.c_str()));
}

// FindChild (kernel-only) matches the sidecar file name with IEq: whole
// string, ASCII case-insensitive, no prefix match either way.
void TestIEqFileNameMatch()
{
    EXPECT_TRUE(compat::IEq("app.exe.duetcompat", "APP.EXE.DUETCOMPAT"));
    EXPECT_TRUE(compat::IEq("", ""));
    EXPECT_FALSE(compat::IEq("app.exe.duetcompat", "app.exe.duetcompa"));
    EXPECT_FALSE(compat::IEq("app.exe.duetcompa", "app.exe.duetcompat"));
    EXPECT_FALSE(compat::IEq("app.exe.duetcompat", "app.exe.duetcompatx"));
    EXPECT_FALSE(compat::IEq("\xC1pp", "\xE1pp")); // only A-Z fold
}

void TestPackBitsAndReset()
{
    compat::CompatPolicy p;
    compat::Reset(&p);
    EXPECT_TRUE(compat::PackBits(p) == 0u);
    p.ignore_debugger_present = true;
    EXPECT_TRUE(compat::PackBits(p) == bits::kCompatBitIgnoreDebugger);
    compat::Reset(&p);
    p.ignore_etw = true;
    EXPECT_TRUE(compat::PackBits(p) == bits::kCompatBitIgnoreEtw);
    compat::Reset(&p);
    p.fake_ok_stack_guarantee = true;
    EXPECT_TRUE(compat::PackBits(p) == bits::kCompatBitFakeOkStackGuarantee);
    compat::Reset(&p);
    p.applied = true;
    EXPECT_TRUE(compat::PackBits(p) == bits::kCompatBitApplied);
    const u64 all[] = {bits::kCompatBitIgnoreDebugger, bits::kCompatBitIgnoreEtw, bits::kCompatBitFakeOkStackGuarantee,
                       bits::kCompatBitApplied};
    for (u64 a : all)
    {
        EXPECT_TRUE(a != 0u);
        for (u64 b : all)
            EXPECT_TRUE(a == b || (a & b) == 0u);
    }
    compat::Reset(&p);
    EXPECT_TRUE(!p.applied && p.keys_applied == 0 && p.keys_unknown == 0 && compat::PackBits(p) == 0u);
}

} // namespace

int main()
{
    TestBootSelfTestStillPasses();
    TestKeysAreCaseInsensitive();
    TestValueSpellings();
    TestUnterminatedFinalLine();
    TestBufLenIsTheOnlyBound();
    TestKeyMustMatchExactly();
    TestEmbeddedNul();
    TestCommentsAndBlankLines();
    TestOverlongLines();
    TestCrlf();
    TestNullInputs();
    TestJoinSuffixBound();
    TestIEqFileNameMatch();
    TestPackBitsAndReset();
    return ::duetos_host_test::finish_main("compat_shim");
}
