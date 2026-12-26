/*
 * Hosted unit test for DuetOS JS RegExp 'y' (sticky) and 'u' (unicode) flags
 * and bounded UTF-8 code-point matching.
 *
 * Covers:
 *   - kernel/web/js/regexp.h
 *   - kernel/web/js/regexp.cpp
 *   - kernel/web/js/regexp_exec.cpp
 *   - kernel/web/js/builtins.cpp (RegExp sticky/unicode/flags/lastIndex + String.*)
 *   - kernel/web/js/selftest.cpp (boot self-test battery)
 */

#include <cstdio>
#include <cstdlib>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/string.h"
#include "web/js/engine.h"
#include "web/js/regexp.h"

static int g_failures = 0;

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    if (!s)
        return;
    for (u32 i = 0; s[i] != '\0'; ++i)
    {
        if (s[i] == 'F' && s[i + 1] == 'A' && s[i + 2] == 'I' && s[i + 3] == 'L')
        {
            std::fprintf(stderr, "SELFTEST FAIL: %s\n", s);
            ++g_failures;
            break;
        }
    }
}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64)
{
    ++g_failures;
}
} // namespace duetos::debug

namespace duetos::core
{
[[noreturn]] void BoundsCheckedFailed(const char*, usize, usize)
{
    std::abort();
}
u64 RandomU64()
{
    return 0x123456789ABCDEF0ULL;
}
} // namespace duetos::core

namespace duetos::time
{
u64 RealtimeFiletime()
{
    return 116444736000000000ULL + 17000000000000000ULL;
}
} // namespace duetos::time

namespace
{

using namespace duetos;
using duetos::core::ErrorCode;
using duetos::core::Result;
using namespace duetos::web::js;

void CheckTrue(bool cond, const char* expr, int line)
{
    if (!cond)
    {
        std::fprintf(stderr, "%s:%d: FAIL: %s\n", __FILE__, line, expr);
        ++g_failures;
    }
}

void CheckStrEq(const char* got, const char* want, const char* label, int line)
{
    if (!got || !want || !core::StrEqual(got, want))
    {
        std::fprintf(stderr, "%s:%d: FAIL: %s — got \"%s\", want \"%s\"\n", __FILE__, line, label, got ? got : "(null)",
                     want ? want : "(null)");
        ++g_failures;
    }
}

#define EXPECT_TRUE(c) CheckTrue(static_cast<bool>(c), #c, __LINE__)
#define EXPECT_FALSE(c) CheckTrue(!static_cast<bool>(c), "!(" #c ")", __LINE__)
#define EXPECT_EQ(a, b) CheckTrue((a) == (b), #a " == " #b, __LINE__)

void ExpectJsVal(const char* src, const char* want, int line)
{
    char resBuf[512] = {};
    char conBuf[256] = {};
    EvalConfig cfg;
    Result<void> r =
        JsEvalToString(src, static_cast<u32>(core::StrLen(src)), resBuf, sizeof(resBuf), conBuf, sizeof(conBuf), cfg);
    if (!r.has_value())
    {
        std::fprintf(stderr, "%s:%d: FAIL: JsEvalToString(%s) error=%u\n", __FILE__, line, src,
                     static_cast<unsigned>(r.error()));
        ++g_failures;
        return;
    }
    CheckStrEq(resBuf, want, src, line);
}

void ExpectJsErr(const char* src, ErrorCode want, int line)
{
    JsValue v = JsValue::Undefined();
    char conBuf[64] = {};
    EvalConfig cfg;
    Result<void> r = JsEval(src, static_cast<u32>(core::StrLen(src)), &v, conBuf, sizeof(conBuf), cfg);
    if (r.has_value() || r.error() != want)
    {
        std::fprintf(stderr, "%s:%d: FAIL: ExpectJsErr(%s) hasVal=%d err=%u want=%u\n", __FILE__, line, src,
                     static_cast<int>(r.has_value()), static_cast<unsigned>(r.error()), static_cast<unsigned>(want));
        ++g_failures;
    }
}

#define CHECK_JS(src, want) ExpectJsVal(src, want, __LINE__)
#define CHECK_JS_ERR(src, want) ExpectJsErr(src, want, __LINE__)

void TestDirectStickyAndFlags()
{
    alignas(16) static u8 s_buf[256 * 1024];
    Arena arena(s_buf, sizeof(s_buf));

    // Duplicate & unknown flag rejections.
    const char* badFlags[] = {"gg", "ii", "mm", "ss", "uu", "yy", "gug", "z", "v", "uyy"};
    for (const char* fl : badFlags)
    {
        auto r = ReCompile(arena, "a", 1, fl, static_cast<u32>(core::StrLen(fl)));
        EXPECT_FALSE(r.has_value());
        if (!r.has_value())
            EXPECT_EQ(r.error(), ErrorCode::InvalidArgument);
    }

    // Sticky exact anchor: never slides forward past startAt.
    auto pr = ReCompile(arena, "foo", 3, "y", 1);
    EXPECT_TRUE(pr.has_value());
    if (!pr.has_value())
        return;
    const ReProgram* prog = pr.value();
    EXPECT_TRUE(prog->sticky);
    EXPECT_FALSE(prog->global);
    EXPECT_FALSE(prog->unicode);

    const char* input = "barfoo";
    ReMatch m0 = ReExec(arena, prog, input, 6, 0, kReDefaultSteps);
    EXPECT_FALSE(m0.matched);

    ReMatch m3 = ReExec(arena, prog, input, 6, 3, kReDefaultSteps);
    EXPECT_TRUE(m3.matched);
    EXPECT_EQ(m3.start, 3u);
    EXPECT_EQ(m3.end, 6u);

    ReMatch m4 = ReExec(arena, prog, input, 6, 4, kReDefaultSteps);
    EXPECT_FALSE(m4.matched);

    // startAt > len fails immediately without scanning.
    ReMatch mOob = ReExec(arena, prog, input, 6, 99, kReDefaultSteps);
    EXPECT_FALSE(mOob.matched);
}

void TestDirectUnicodeMatching()
{
    alignas(16) static u8 s_buf[256 * 1024];
    auto freshArena = [&]() { return Arena(s_buf, sizeof(s_buf)); };

    // \u{1F600} and \u{41}
    {
        Arena arena = freshArena();
        auto pr = ReCompile(arena, "^\\u{1F600}\\u{41}$", 16, "u", 1);
        EXPECT_TRUE(pr.has_value());
        if (pr.has_value())
        {
            const char s[] = "\xF0\x9F\x98\x80"
                             "A";
            ReMatch m = ReExec(arena, pr.value(), s, 5, 0, kReDefaultSteps);
            EXPECT_TRUE(m.matched);
            EXPECT_EQ(m.start, 0u);
            EXPECT_EQ(m.end, 5u);
        }
    }

    // Surrogate pair \uD83D\uDE00 in 'u' mode matches U+1F600.
    {
        Arena arena = freshArena();
        auto pr = ReCompile(arena, "^\\uD83D\\uDE00$", 14, "u", 1);
        EXPECT_TRUE(pr.has_value());
        if (pr.has_value())
        {
            const char s[] = "\xF0\x9F\x98\x80";
            ReMatch m = ReExec(arena, pr.value(), s, 4, 0, kReDefaultSteps);
            EXPECT_TRUE(m.matched);
            EXPECT_EQ(m.end, 4u);
        }
    }

    // '.' matches 2/3/4-byte UTF-8 code points atomically.
    {
        Arena arena = freshArena();
        auto pr = ReCompile(arena, "^...$", 5, "u", 1);
        EXPECT_TRUE(pr.has_value());
        if (pr.has_value())
        {
            // U+00E9 (2B) + U+20AC (3B) + U+1F600 (4B) = 9 bytes, 3 code points.
            const char s[] = "\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80";
            ReMatch m = ReExec(arena, pr.value(), s, 9, 0, kReDefaultSteps);
            EXPECT_TRUE(m.matched);
            EXPECT_EQ(m.start, 0u);
            EXPECT_EQ(m.end, 9u);
        }
    }

    // '.' excludes \n, \r, U+2028, U+2029 unless dotAll ('s').
    {
        Arena progArena = freshArena();
        auto prNoS = ReCompile(progArena, "^.$", 3, "u", 1);
        auto prS = ReCompile(progArena, "^.$", 3, "us", 2);
        EXPECT_TRUE(prNoS.has_value());
        EXPECT_TRUE(prS.has_value());
        if (prNoS.has_value() && prS.has_value())
        {
            alignas(16) static u8 s_execBuf[128 * 1024];
            const char* terms[] = {"\n", "\r", "\xE2\x80\xA8", "\xE2\x80\xA9"};
            const u32 lens[] = {1, 1, 3, 3};
            for (u32 i = 0; i < 4; ++i)
            {
                Arena execArena1(s_execBuf, sizeof(s_execBuf));
                EXPECT_FALSE(ReExec(execArena1, prNoS.value(), terms[i], lens[i], 0, kReDefaultSteps).matched);
                Arena execArena2(s_execBuf, sizeof(s_execBuf));
                ReMatch ms = ReExec(execArena2, prS.value(), terms[i], lens[i], 0, kReDefaultSteps);
                EXPECT_TRUE(ms.matched);
                EXPECT_EQ(ms.end, lens[i]);
            }
        }
    }

    // Multiline ^/$ with U+2028 in 'mu' mode.
    {
        Arena arena = freshArena();
        auto prMu = ReCompile(arena, "^b$", 3, "mu", 2);
        EXPECT_TRUE(prMu.has_value());
        if (prMu.has_value())
        {
            const char s[] = "a\xE2\x80\xA8"
                             "b\xE2\x80\xA9"
                             "c";
            ReMatch m = ReExec(arena, prMu.value(), s, 9, 0, kReDefaultSteps);
            EXPECT_TRUE(m.matched);
            EXPECT_EQ(m.start, 4u);
            EXPECT_EQ(m.end, 5u);
        }
    }

    // Negated class [^a] advances full UTF-8 code points (not 1 byte).
    {
        Arena arena = freshArena();
        auto pr = ReCompile(arena, "^[^a][^a]$", 10, "u", 1);
        EXPECT_TRUE(pr.has_value());
        if (pr.has_value())
        {
            const char s[] = "\xC3\xA9\xF0\x9F\x98\x80"; // é + 😀 = 6 bytes, 2 code points
            ReMatch m = ReExec(arena, pr.value(), s, 6, 0, kReDefaultSteps);
            EXPECT_TRUE(m.matched);
            EXPECT_EQ(m.end, 6u);

            const char sa[] = "a\xF0\x9F\x98\x80";
            EXPECT_FALSE(ReExec(arena, pr.value(), sa, 5, 0, kReDefaultSteps).matched);
        }
    }

    // Quantifiers on multi-byte code points: é+, \u{1F600}{2}.
    {
        Arena arena = freshArena();
        const char patE[] = "^\xC3\xA9+$";
        auto prE = ReCompile(arena, patE, 5, "u", 1);
        EXPECT_TRUE(prE.has_value());
        if (prE.has_value())
        {
            const char ok[] = "\xC3\xA9\xC3\xA9\xC3\xA9";
            const char bad[] = "\xC3\xA9\xA9"; // trailing 0xA9 alone must NOT match é+!
            EXPECT_TRUE(ReExec(arena, prE.value(), ok, 6, 0, kReDefaultSteps).matched);
            EXPECT_FALSE(ReExec(arena, prE.value(), bad, 3, 0, kReDefaultSteps).matched);
        }

        Arena arena2 = freshArena();
        auto pr2 = ReCompile(arena2, "^\\u{1F600}{2}$", 14, "u", 1);
        EXPECT_TRUE(pr2.has_value());
        if (pr2.has_value())
        {
            const char two[] = "\xF0\x9F\x98\x80\xF0\x9F\x98\x80";
            const char one[] = "\xF0\x9F\x98\x80";
            EXPECT_TRUE(ReExec(arena2, pr2.value(), two, 8, 0, kReDefaultSteps).matched);
            EXPECT_FALSE(ReExec(arena2, pr2.value(), one, 4, 0, kReDefaultSteps).matched);
        }
    }

    // Non-ASCII ranges [\u{03B1}-\u{03C9}], mixed ASCII+non-ASCII [a-\u{00FF}],
    // and negated non-ASCII range [^\u{1F600}-\u{1F605}].
    {
        Arena arena1 = freshArena();
        const char* greekPat = "^[\\u{03B1}-\\u{03C9}]+$";
        auto prGreek = ReCompile(arena1, greekPat, static_cast<u32>(core::StrLen(greekPat)), "u", 1);
        EXPECT_TRUE(prGreek.has_value());
        if (prGreek.has_value())
        {
            const char greek[] = "\xCE\xB1\xCE\xB2\xCF\x89"; // αβω
            const char latin[] = "abc";
            EXPECT_TRUE(ReExec(arena1, prGreek.value(), greek, 6, 0, kReDefaultSteps).matched);
            EXPECT_FALSE(ReExec(arena1, prGreek.value(), latin, 3, 0, kReDefaultSteps).matched);
        }

        Arena arena2 = freshArena();
        const char* negEmojiPat = "^[^\\u{1F600}-\\u{1F605}]$";
        auto prNegEmoji = ReCompile(arena2, negEmojiPat, static_cast<u32>(core::StrLen(negEmojiPat)), "u", 1);
        EXPECT_TRUE(prNegEmoji.has_value());
        if (prNegEmoji.has_value())
        {
            const char grin[] = "\xF0\x9F\x98\x80"; // U+1F600 (excluded)
            const char cool[] = "\xF0\x9F\x98\x8E"; // U+1F60E (included)
            EXPECT_FALSE(ReExec(arena2, prNegEmoji.value(), grin, 4, 0, kReDefaultSteps).matched);
            EXPECT_TRUE(ReExec(arena2, prNegEmoji.value(), cool, 4, 0, kReDefaultSteps).matched);
        }

        Arena arena3 = freshArena();
        const char* crossPat = "^[a-\\u{00FF}]+$";
        auto prCross = ReCompile(arena3, crossPat, static_cast<u32>(core::StrLen(crossPat)), "u", 1);
        EXPECT_TRUE(prCross.has_value());
        if (prCross.has_value())
        {
            const char mixed[] = "az\xC3\xA9\xC3\xBF";
            EXPECT_TRUE(ReExec(arena3, prCross.value(), mixed, 6, 0, kReDefaultSteps).matched);
            EXPECT_FALSE(ReExec(arena3, prCross.value(), "A", 1, 0, kReDefaultSteps).matched);
        }
    }

    // Strict 'u' invalid-escape rejections & syntax-escape acceptance.
    {
        const char* badPatterns[] = {
            "\\a",                   // invalid identity escape
            "\\q",                   // invalid identity escape
            "\\u{}",                 // empty unicode code-point escape
            "\\u{110000}",           // > 0x10FFFF
            "\\u{1234567}",          // > 6 hex digits
            "\\u{1F6G}",             // invalid hex digit
            "\\u{1F60",              // unclosed brace
            "\\u123",                // truncated \uHHHH
            "\\x1",                  // truncated \xHH
            "\\c1",                  // non-alpha \c
            "\\01",                  // digit after \0
            "[\\d-z]",               // shorthand as range start
            "[a-\\d]",               // shorthand as range end
            "[\\u{03C9}-\\u{03B1}]", // reversed range
            "\xC3",                  // truncated UTF-8 literal in pattern
        };
        for (const char* pat : badPatterns)
        {
            Arena arena = freshArena();
            auto r = ReCompile(arena, pat, static_cast<u32>(core::StrLen(pat)), "u", 1);
            EXPECT_FALSE(r.has_value());
            if (!r.has_value())
                EXPECT_EQ(r.error(), ErrorCode::InvalidArgument);
        }

        // Valid syntax & standard escapes in 'u' mode.
        Arena arena = freshArena();
        const char* validSyntax = "\\^\\$\\\\\\.\\*\\+\\?\\(\\)\\[\\]\\{\\}\\|\\/[\\-\\b]";
        auto okSyn = ReCompile(arena, validSyntax, static_cast<u32>(core::StrLen(validSyntax)), "u", 1);
        EXPECT_TRUE(okSyn.has_value());
    }
}

void TestMalformedUtf8AndBoundsSafety()
{
    alignas(16) static u8 s_progBuf[256 * 1024];
    alignas(16) static u8 s_execBuf[128 * 1024];
    Arena progArena(s_progBuf, sizeof(s_progBuf));

    // Exact-sized heap buffers so ASan catches ANY 1-byte OOB read!
    struct BadUtf8Case
    {
        const u8 bytes[4];
        u32 len;
    };
    const BadUtf8Case cases[] = {
        {{0xC3, 0, 0, 0}, 1},          // truncated 2-byte lead at end
        {{0xE2, 0x80, 0, 0}, 2},       // truncated 3-byte lead at end
        {{0xF0, 0x9F, 0x98, 0}, 3},    // truncated 4-byte lead at end
        {{0xC0, 0xAF, 0, 0}, 2},       // overlong 2-byte '/'
        {{0xE0, 0x80, 0xAF, 0}, 3},    // overlong 3-byte
        {{0xED, 0xA0, 0x80, 0}, 3},    // UTF-16 high surrogate U+D800
        {{0xF4, 0x90, 0x80, 0x80}, 4}, // > U+10FFFF
        {{0x80, 0xBF, 0xFE, 0xFF}, 4}, // stray continuations & invalid leads
    };

    auto prAny = ReCompile(progArena, ".+", 2, "u", 1);
    auto prCpC3 = ReCompile(progArena, "\\u{00C3}", 8, "u", 1);
    auto prCpFffd = ReCompile(progArena, "\\u{FFFD}", 8, "u", 1);
    auto prNegA = ReCompile(progArena, "[^a]+", 5, "u", 1);
    EXPECT_TRUE(prAny.has_value());
    EXPECT_TRUE(prCpC3.has_value());
    EXPECT_TRUE(prCpFffd.has_value());
    EXPECT_TRUE(prNegA.has_value());

    for (const auto& tc : cases)
    {
        char* exact = static_cast<char*>(std::malloc(tc.len));
        EXPECT_TRUE(exact != nullptr);
        if (!exact)
            continue;
        for (u32 i = 0; i < tc.len; ++i)
            exact[i] = static_cast<char>(tc.bytes[i]);

        u32 cp = 0;
        u32 step = 0;
        EXPECT_FALSE(DecodeUtf8At(exact, tc.len, 0, cp, step));
        EXPECT_EQ(step, 1u);

        // Must never OOB-read under ASan, and must never falsely match U+00C3 or U+FFFD.
        if (prAny.has_value())
        {
            Arena execArena(s_execBuf, sizeof(s_execBuf));
            ReMatch m = ReExec(execArena, prAny.value(), exact, tc.len, 0, kReDefaultSteps);
            EXPECT_TRUE(m.matched);
            EXPECT_EQ(m.end, tc.len);
        }
        if (prCpC3.has_value())
        {
            Arena execArena(s_execBuf, sizeof(s_execBuf));
            EXPECT_FALSE(ReExec(execArena, prCpC3.value(), exact, tc.len, 0, kReDefaultSteps).matched);
        }
        if (prCpFffd.has_value())
        {
            Arena execArena(s_execBuf, sizeof(s_execBuf));
            EXPECT_FALSE(ReExec(execArena, prCpFffd.value(), exact, tc.len, 0, kReDefaultSteps).matched);
        }
        if (prNegA.has_value())
        {
            Arena execArena(s_execBuf, sizeof(s_execBuf));
            ReMatch m = ReExec(execArena, prNegA.value(), exact, tc.len, 0, kReDefaultSteps);
            EXPECT_TRUE(m.matched);
            EXPECT_EQ(m.end, tc.len);
        }
        std::free(exact);
    }

    // Catastrophic backtracking in 'u' mode must terminate cleanly within stepBudget.
    {
        Arena arena(s_progBuf, sizeof(s_progBuf));
        auto prEvil = ReCompile(arena, "(\\u{1F600}+)+$", 14, "u", 1);
        EXPECT_TRUE(prEvil.has_value());
        if (prEvil.has_value())
        {
            char longIn[4 * 28 + 1];
            for (u32 i = 0; i < 28; ++i)
            {
                longIn[4 * i + 0] = static_cast<char>(0xF0);
                longIn[4 * i + 1] = static_cast<char>(0x9F);
                longIn[4 * i + 2] = static_cast<char>(0x98);
                longIn[4 * i + 3] = static_cast<char>(0x80);
            }
            longIn[4 * 28] = '!';
            ReMatch m = ReExec(arena, prEvil.value(), longIn, sizeof(longIn), 0, 50000);
            EXPECT_FALSE(m.matched);
        }
    }

    // A huge count of one character is one instruction; of a group it fails
    // bounded with Overflow, like deep non-capturing group nesting.
    {
        Arena arena0(s_progBuf, sizeof(s_progBuf));
        auto prOne = ReCompile(arena0, "a{99999999999999}", 17, "u", 1);
        EXPECT_TRUE(prOne.has_value());
        if (prOne.has_value())
            EXPECT_FALSE(ReExec(arena0, prOne.value(), "aaaa", 4, 0, 10000).matched);

        Arena arena1(s_progBuf, sizeof(s_progBuf));
        auto prHuge = ReCompile(arena1, "(?:ab){99999999999999}", 22, "u", 1);
        EXPECT_FALSE(prHuge.has_value());
        if (!prHuge.has_value())
            EXPECT_EQ(prHuge.error(), ErrorCode::Overflow);

        Arena arena2(s_progBuf, sizeof(s_progBuf));
        char deep[3 * 80 + 80 + 1];
        u32 p = 0;
        for (u32 i = 0; i < 80; ++i)
        {
            deep[p++] = '(';
            deep[p++] = '?';
            deep[p++] = ':';
        }
        for (u32 i = 0; i < 80; ++i)
            deep[p++] = ')';
        deep[p] = '\0';
        auto prDeep = ReCompile(arena2, deep, p, "u", 1);
        EXPECT_FALSE(prDeep.has_value());
        if (!prDeep.has_value())
            EXPECT_EQ(prDeep.error(), ErrorCode::Overflow);

        // Long alternation chain must not recurse on C++ stack; hits Overflow cleanly.
        Arena arena3(s_progBuf, sizeof(s_progBuf));
        char alts[2001];
        for (u32 i = 0; i < 2000; ++i)
            alts[i] = '|';
        alts[2000] = '\0';
        auto prAlts = ReCompile(arena3, alts, 2000, "u", 1);
        EXPECT_FALSE(prAlts.has_value());
        if (!prAlts.has_value())
            EXPECT_EQ(prAlts.error(), ErrorCode::Overflow);

        // Multi-way alternation preserves left-to-right branch priority.
        Arena arena4(s_progBuf, sizeof(s_progBuf));
        auto prPri = ReCompile(arena4, "foo|foobar|baz", 14, "u", 1);
        EXPECT_TRUE(prPri.has_value());
        if (prPri.has_value())
        {
            ReMatch m = ReExec(arena4, prPri.value(), "foobar", 6, 0, kReDefaultSteps);
            EXPECT_TRUE(m.matched);
            EXPECT_EQ(m.start, 0u);
            EXPECT_EQ(m.end, 3u);
        }

        // Byte-mode \x80..\xFF matches raw byte (consistent with [\xFF]);
        // Unicode mode \xFF matches UTF-8 U+00FF ("\xC3\xBF") and rejects raw 0xFF.
        {
            Arena arenaB(s_progBuf, sizeof(s_progBuf));
            auto prByte = ReCompile(arenaB, "\\xFF", 4, "", 0);
            auto prByteCls = ReCompile(arenaB, "[\\xFF]", 6, "", 0);
            auto prUni = ReCompile(arenaB, "\\xFF", 4, "u", 1);
            EXPECT_TRUE(prByte.has_value());
            EXPECT_TRUE(prByteCls.has_value());
            EXPECT_TRUE(prUni.has_value());
            const char rawFF[1] = {static_cast<char>(0xFF)};
            const char utf8FF[2] = {static_cast<char>(0xC3), static_cast<char>(0xBF)};
            if (prByte.has_value())
            {
                Arena ex(s_execBuf, sizeof(s_execBuf));
                EXPECT_TRUE(ReExec(ex, prByte.value(), rawFF, 1, 0, kReDefaultSteps).matched);
            }
            if (prByteCls.has_value())
            {
                Arena ex(s_execBuf, sizeof(s_execBuf));
                EXPECT_TRUE(ReExec(ex, prByteCls.value(), rawFF, 1, 0, kReDefaultSteps).matched);
            }
            if (prUni.has_value())
            {
                Arena ex1(s_execBuf, sizeof(s_execBuf));
                EXPECT_TRUE(ReExec(ex1, prUni.value(), utf8FF, 2, 0, kReDefaultSteps).matched);
                Arena ex2(s_execBuf, sizeof(s_execBuf));
                EXPECT_FALSE(ReExec(ex2, prUni.value(), rawFF, 1, 0, kReDefaultSteps).matched);
            }
        }
    }
}

void TestJsEngineIntegration()
{
    // Canonical .flags ordering ("gimsuy") & boolean properties.
    CHECK_JS("var r = /abc/yuigms; r.flags + ':' + r.global + ',' + r.ignoreCase + ',' + r.multiline + ',' + "
             "r.dotAll + ',' + r.unicode + ',' + r.sticky;",
             "gimsuy:true,true,true,true,true,true");
    CHECK_JS("var r = new RegExp('abc', 'ysu'); r.flags + ':' + r.sticky + ',' + r.unicode + ',' + r.dotAll;",
             "suy:true,true,true");

    // Sticky 'y' exec & test: exact anchor, lastIndex advance & reset on miss, out-of-range lastIndex.
    CHECK_JS("var r = /foo/y; var a = r.exec('barfoo'); var li0 = r.lastIndex; "
             "r.lastIndex = 3; var b = r.exec('barfoo'); var li1 = r.lastIndex; "
             "var c = r.exec('barfoo'); var li2 = r.lastIndex; "
             "r.lastIndex = 99; var d = r.test('barfoo'); var li3 = r.lastIndex; "
             "(a===null) + ',' + li0 + ',' + b[0] + '@' + b.index + ',' + li1 + ',' + (c===null) + ',' + li2 + ',' "
             "+ d + ',' + li3;",
             "true,0,foo@3,6,true,0,false,0");

    // Bracket assignment re['lastIndex'] = N works identically to re.lastIndex = N.
    CHECK_JS("var r = /foo/y; r['lastIndex'] = 3; var m = r.exec('barfoo'); m[0] + ':' + r.lastIndex;", "foo:6");

    // Global + sticky ('gy'): match, replace, and zero-width non-infinite-loop.
    CHECK_JS("'aabb'.match(/a/gy).join(',');", "a,a");
    CHECK_JS("'aabb'.replace(/a/gy, 'X');", "XXbb");
    CHECK_JS("'ab'.match(/a*/gy).length + ':' + 'ab'.replace(/a*/gy, 'X');", "3:XXbX");

    // Non-global sticky String.prototype.match / replace / search / split.
    CHECK_JS("var r = /foo/y; r.lastIndex = 3; var m = 'barfoo'.match(r); m[0] + ':' + r.lastIndex;", "foo:6");
    CHECK_JS("var r = /a/y; r.lastIndex = 2; var s = 'xxa'.replace(r, 'Z'); s + ':' + r.lastIndex;", "xxZ:3");
    CHECK_JS("var r = /foo/y; r.lastIndex = 3; var a = 'barfoo'.search(r); var b = 'foobar'.search(r); "
             "a + ',' + b + ',' + r.lastIndex;",
             "-1,0,3");
    CHECK_JS("'a,b,c'.split(/,/y).join('|');", "a|b|c");

    // Unicode 'u' end-to-end in JS: zero-width 'gu' does not split 4-byte UTF-8 emoji!
    CHECK_JS("'\xF0\x9F\x98\x80"
             "a'.match(/(?:)/gu).length;",
             "3");
    CHECK_JS("'\xF0\x9F\x98\x80"
             "a'.replace(/(?:)/gu, '-');",
             "-\xF0\x9F\x98\x80-a-");
    CHECK_JS("'a\xF0\x9F\x98\x80"
             "b'.split(/(?:)/u).join('|');",
             "a|\xF0\x9F\x98\x80|b");

    // Unicode 'u' code-point escapes, case-insensitive ASCII \u{41}, negated class, multi-byte quantifiers.
    CHECK_JS("/\\u{41}/iu.test('a') + ',' + /^\\u{1F600}{2}$/u.test('\xF0\x9F\x98\x80\xF0\x9F\x98\x80') + ',' + "
             "/^[^a]$/u.test('\xF0\x9F\x98\x80') + ',' + /^[\\u{03B1}-\\u{03C9}]+$/u.test('\xCE\xB1\xCF\x89');",
             "true,true,true,true");

    // Zero-width global replace scanning ahead past `pos` must not duplicate replacements.
    CHECK_JS("'ab'.replace(/$/g, '-');", "ab-");
    CHECK_JS("'ab cd'.replace(/\\b/g, '|');", "|ab| |cd|");
    CHECK_JS("'\xF0\x9F\x98\x80'.replace(/$/gu, '-');", "\xF0\x9F\x98\x80-");

    // \xFF is the character U+00FF in a string and in a pattern, with and without `u`.
    CHECK_JS("/\\xFF/.test('\\xFF') + ',' + /\\xFF/u.test('\xC3\xBF') + ',' + /\\xFF/u.test('\\xFF');",
             "true,true,true");
    CHECK_JS("/^\\u00e9+$/.test('\xC3\xA9\xC3\xA9') + ',' + /\\xE9/.test('caf\xC3\xA9') + ',' + "
             "/^\\\xC3\xA9$/.test('\xC3\xA9') + ',' + /\\xE9/.test('\xC3\xA8');",
             "true,true,true,false");
    // A byte in the middle of a character is not a character, seen from either side.
    CHECK_JS(
        "/\\xA0/.test('\\u00e0') + ',' + ('\\u00e0'.replace(/\\xA0/g, ' ') === '\\u00e0') + ',' + "
        "'caf\\u00e9'.split(/\\xA9/).length + ',' + /\\x82/.test('\\u20ac') + ',' + /\\xAC/.test('\\u20ac') + ',' + "
        "/\\x9F/.test('\\u{1F600}');",
        "false,true,1,false,false,false");
    CHECK_JS("/(?<=\\xC3)/.test('\\u00e9') + ',' + /(?<=\\xA9)/.test('\\u00e9') + ',' + /(?<=\\xE9)$/.test('\\u00e9');",
             "false,false,true");
    CHECK_JS("/\\xA0/.test('\\ud800') + ',' + /\\xED/.test('\\ud800');", "false,false");
    CHECK_JS("'a\\xA0b'.replace(/\\xA0/g, ' ') + ',' + /\\xFF/.test('\xFF') + ',' + "
             "/\\xA9/.test('\xC3\xA9\xA9') + ',' + /(?<=\\xFF)$/.test('\xFF');",
             "a b,true,true,true");

    // Long alternation chain via RegExp constructor fails cleanly with Overflow (no stack overflow).
    CHECK_JS_ERR("new RegExp('|'.repeat(2000), 'u');", ErrorCode::Overflow);

    // Invalid escapes and duplicate flags rejected through JS eval.
    CHECK_JS_ERR("/\\a/u;", ErrorCode::InvalidArgument);
    CHECK_JS_ERR("/\\u{110000}/u;", ErrorCode::InvalidArgument);
    CHECK_JS_ERR("/\\u{}/u;", ErrorCode::InvalidArgument);
    CHECK_JS_ERR("/a/yy;", ErrorCode::InvalidArgument);
    CHECK_JS_ERR("/a/uu;", ErrorCode::InvalidArgument);
    // A runtime-built RegExp with bad flags is a catchable SyntaxError (JS ES6
    // lane: builtins.cpp kRegExpCtor), unlike the parse-time literal cases above.
    CHECK_JS("let r = 'none'; try { new RegExp('a', 'gg'); } catch (e) { r = e.name; } r;", "SyntaxError");
}

} // namespace

int main()
{
    JsSelfTest();
    TestDirectStickyAndFlags();
    TestDirectUnicodeMatching();
    TestMalformedUtf8AndBoundsSafety();
    TestJsEngineIntegration();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "[test_js_regexp_uy] FAILED (%d failure(s))\n", g_failures);
        return 1;
    }
    std::printf("[test_js_regexp_uy] PASS (all RegExp 'y' sticky + 'u' unicode + UTF-8 bounds tests passed)\n");
    return 0;
}
