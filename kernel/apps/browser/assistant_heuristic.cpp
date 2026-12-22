#include "apps/browser/assistant_backend.h"

#include "apps/browser/omnibox_classify.h"
#include "crypto/wipe.h"
#include "util/utf8.h"

/*
 * DuetOS browser — Assistant on-device engine & conversation model.
 *
 * Pure freestanding C++23 (zero floating-point, zero heap, zero kernel-only
 * globals) so both bare-metal x86_64/aarch64 kernel builds (`-mgeneral-regs-only
 * -mno-sse -Werror`) and hosted ASan+UBSan / MSVC `/W4 /WX` tests exercise the
 * exact same implementation.
 */

namespace duetos::apps::browser
{
namespace
{
namespace heur
{
using duetos::i32;
using duetos::i64;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

constexpr i64 kMaxI64 = 0x7FFFFFFFFFFFFFFFLL;
constexpr i64 kMinI64 = static_cast<i64>(0x8000000000000000ULL);

// The same text for both modes, so it stays true when a remote model is configured
// after it was written into the transcript.
constexpr const char kWelcomeBanner[] =
    "Page summaries, links, status, math and DuetOS help run on this device.\n"
    "With a remote model configured (badge REMOTE) other questions are sent to it: only the question, "
    "unless you start it with `@page ` to include this page's title, address and an excerpt.";

constexpr const char kMathOverflow[] = "Math error: 64-bit integer overflow.";
constexpr const char kThinking[] = "Thinking...";

char LowerCh(char c)
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool IsSpace(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool IsAlpha(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool IsDigit(char c)
{
    return c >= '0' && c <= '9';
}

u32 StrLen32(const char* s)
{
    if (s == nullptr)
    {
        return 0u;
    }
    u32 n = 0u;
    while (s[n] != '\0')
    {
        ++n;
    }
    return n;
}

// A byte-bounded copy can stop inside a UTF-8 sequence; drop the partial tail.
void DropPartialUtf8(char* s, u32* len)
{
    u32 p = *len;
    u32 cont = 0u;
    while (p > 0u && cont < 3u && duetos::util::Utf8IsContinuation(s[p - 1u]))
    {
        --p;
        ++cont;
    }
    if (p == 0u)
    {
        return;
    }
    const u8 lead = static_cast<u8>(s[p - 1u]);
    const u32 need = (lead >= 0xF0u) ? 3u : ((lead >= 0xE0u) ? 2u : ((lead >= 0xC2u) ? 1u : 0u));
    if (need > cont)
    {
        *len = p - 1u;
        s[*len] = '\0';
    }
}

void CopyZ(char* dst, u32 cap, const char* src)
{
    if (dst == nullptr || cap == 0u)
    {
        return;
    }
    u32 i = 0u;
    if (src != nullptr)
    {
        for (; src[i] != '\0' && i + 1u < cap; ++i)
        {
            dst[i] = src[i];
        }
    }
    dst[i] = '\0';
    if (src != nullptr && src[i] != '\0')
    {
        DropPartialUtf8(dst, &i);
    }
}

void AppendLit(char* out, u32 cap, u32* pos, const char* s)
{
    if (out == nullptr || pos == nullptr || cap == 0u || s == nullptr)
    {
        return;
    }
    while (*s != '\0' && *pos + 1u < cap)
    {
        out[(*pos)++] = *s++;
    }
    if (*pos < cap)
    {
        out[*pos] = '\0';
    }
    if (*s != '\0')
    {
        DropPartialUtf8(out, pos);
    }
}

void AppendChar(char* out, u32 cap, u32* pos, char c)
{
    if (out == nullptr || pos == nullptr || *pos + 1u >= cap)
    {
        return;
    }
    out[(*pos)++] = c;
    out[*pos] = '\0';
}

void AppendSlice(char* out, u32 cap, u32* pos, const char* s, u32 len)
{
    if (out == nullptr || pos == nullptr || s == nullptr || cap == 0u)
    {
        return;
    }
    u32 i = 0u;
    for (; i < len && s[i] != '\0' && *pos + 1u < cap; ++i)
    {
        out[(*pos)++] = s[i];
    }
    if (*pos < cap)
    {
        out[*pos] = '\0';
    }
    // `i >= len` is tested first: `s` need not be readable past the slice.
    if (i >= len || s[i] != '\0')
    {
        DropPartialUtf8(out, pos);
    }
}

void AppendU64Dec(char* out, u32 cap, u32* pos, u64 val)
{
    char tmp[24];
    u32 n = 0u;
    if (val == 0ULL)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (val > 0ULL && n < static_cast<u32>(sizeof(tmp)))
        {
            tmp[n++] = static_cast<char>('0' + static_cast<u32>(val % 10ULL));
            val /= 10ULL;
        }
    }
    while (n > 0u)
    {
        AppendChar(out, cap, pos, tmp[--n]);
    }
}

void AppendU64Grouped(char* out, u32 cap, u32* pos, u64 val)
{
    char digits[24];
    u32 n = 0u;
    if (val == 0ULL)
    {
        digits[n++] = '0';
    }
    else
    {
        while (val > 0ULL && n < static_cast<u32>(sizeof(digits)))
        {
            digits[n++] = static_cast<char>('0' + static_cast<u32>(val % 10ULL));
            val /= 10ULL;
        }
    }
    for (u32 i = 0u; i < n; ++i)
    {
        const u32 rem = n - i;
        if (i > 0u && (rem % 3u) == 0u)
        {
            AppendChar(out, cap, pos, ',');
        }
        AppendChar(out, cap, pos, digits[n - 1u - i]);
    }
}

void AppendI64Dec(char* out, u32 cap, u32* pos, i64 val)
{
    if (val < 0)
    {
        AppendChar(out, cap, pos, '-');
        const u64 mag = (val == kMinI64) ? 0x8000000000000000ULL : static_cast<u64>(-val);
        AppendU64Dec(out, cap, pos, mag);
    }
    else
    {
        AppendU64Dec(out, cap, pos, static_cast<u64>(val));
    }
}

void AppendU64Hex(char* out, u32 cap, u32* pos, u64 val)
{
    static constexpr char kHex[] = "0123456789ABCDEF";
    AppendLit(out, cap, pos, "0x");
    char tmp[20];
    u32 n = 0u;
    if (val == 0ULL)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (val > 0ULL && n < static_cast<u32>(sizeof(tmp)))
        {
            tmp[n++] = kHex[val & 0xFULL];
            val >>= 4u;
        }
    }
    while (n > 0u)
    {
        AppendChar(out, cap, pos, tmp[--n]);
    }
}

void AppendU64Oct(char* out, u32 cap, u32* pos, u64 val)
{
    AppendLit(out, cap, pos, "0o");
    char tmp[24];
    u32 n = 0u;
    if (val == 0ULL)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (val > 0ULL && n < static_cast<u32>(sizeof(tmp)))
        {
            tmp[n++] = static_cast<char>('0' + static_cast<u32>(val & 7ULL));
            val >>= 3u;
        }
    }
    while (n > 0u)
    {
        AppendChar(out, cap, pos, tmp[--n]);
    }
}

void AppendU64Bin(char* out, u32 cap, u32* pos, u64 val)
{
    AppendLit(out, cap, pos, "0b");
    char tmp[68];
    u32 n = 0u;
    if (val == 0ULL)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (val > 0ULL && n < static_cast<u32>(sizeof(tmp)))
        {
            tmp[n++] = (val & 1ULL) ? '1' : '0';
            val >>= 1u;
        }
    }
    while (n > 0u)
    {
        AppendChar(out, cap, pos, tmp[--n]);
    }
}

bool StrEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
    {
        return a == b;
    }
    while (*a != '\0' && *b != '\0')
    {
        if (*a != *b)
        {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == *b;
}

bool StrEqCi(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
    {
        return a == b;
    }
    while (*a != '\0' && *b != '\0')
    {
        if (LowerCh(*a) != LowerCh(*b))
        {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == *b;
}

bool StartsWith(const char* s, const char* prefix)
{
    if (s == nullptr || prefix == nullptr)
    {
        return false;
    }
    while (*prefix != '\0')
    {
        if (*s != *prefix)
        {
            return false;
        }
        ++s;
        ++prefix;
    }
    return true;
}

bool StartsWithCi(const char* s, const char* prefix)
{
    if (s == nullptr || prefix == nullptr)
    {
        return false;
    }
    while (*prefix != '\0')
    {
        if (LowerCh(*s) != LowerCh(*prefix))
        {
            return false;
        }
        ++s;
        ++prefix;
    }
    return true;
}

bool ContainsCi(const char* hay, const char* needle)
{
    if (hay == nullptr || needle == nullptr)
    {
        return false;
    }
    const u32 nlen = StrLen32(needle);
    if (nlen == 0u)
    {
        return true;
    }
    const u32 hlen = StrLen32(hay);
    if (nlen > hlen)
    {
        return false;
    }
    for (u32 i = 0u; i + nlen <= hlen; ++i)
    {
        bool ok = true;
        for (u32 j = 0u; j < nlen; ++j)
        {
            if (LowerCh(hay[i + j]) != LowerCh(needle[j]))
            {
                ok = false;
                break;
            }
        }
        if (ok)
        {
            return true;
        }
    }
    return false;
}

void TrimCopy(const char* src, char* dst, u32 cap)
{
    if (dst == nullptr || cap == 0u)
    {
        return;
    }
    dst[0] = '\0';
    if (src == nullptr)
    {
        return;
    }
    while (IsSpace(*src))
    {
        ++src;
    }
    u32 len = StrLen32(src);
    while (len > 0u && IsSpace(src[len - 1u]))
    {
        --len;
    }
    u32 o = 0u;
    for (u32 i = 0u; i < len && o + 1u < cap; ++i)
    {
        dst[o++] = src[i];
    }
    dst[o] = '\0';
}

void WriteReply(char* out, u32 cap, const char* reply)
{
    if (out == nullptr || cap == 0u)
    {
        return;
    }
    u32 pos = 0u;
    AppendLit(out, cap, &pos, reply);
}

// ============================================================================
// Portable UBSan-clean 64-bit checked arithmetic (no __int128, no FPU).
// ============================================================================

u64 AbsI64ToU64(i64 v)
{
    if (v >= 0)
    {
        return static_cast<u64>(v);
    }
    return (v == kMinI64) ? 0x8000000000000000ULL : static_cast<u64>(-v);
}

bool CheckedMulU64(u64 a, u64 b, u64* out)
{
    if (a == 0ULL || b == 0ULL)
    {
        *out = 0ULL;
        return true;
    }
    if (a > (~0ULL / b))
    {
        return false;
    }
    *out = a * b;
    return true;
}

bool CheckedAddI64(i64 a, i64 b, i64* out)
{
    if ((b > 0 && a > kMaxI64 - b) || (b < 0 && a < kMinI64 - b))
    {
        return false;
    }
    *out = a + b;
    return true;
}

bool CheckedSubI64(i64 a, i64 b, i64* out)
{
    if ((b < 0 && a > kMaxI64 + b) || (b > 0 && a < kMinI64 + b))
    {
        return false;
    }
    *out = a - b;
    return true;
}

bool CheckedMulI64(i64 a, i64 b, i64* out)
{
    const bool neg = (a < 0) != (b < 0);
    u64 mag = 0ULL;
    if (!CheckedMulU64(AbsI64ToU64(a), AbsI64ToU64(b), &mag))
    {
        return false;
    }
    if (!neg)
    {
        if (mag > static_cast<u64>(kMaxI64))
        {
            return false;
        }
        *out = static_cast<i64>(mag);
        return true;
    }
    if (mag > 0x8000000000000000ULL)
    {
        return false;
    }
    if (mag == 0x8000000000000000ULL)
    {
        *out = kMinI64;
        return true;
    }
    *out = -static_cast<i64>(mag);
    return true;
}

// ============================================================================
// Number, Base, Unit & Expression Evaluators
// ============================================================================

// With `outOverflow` an out-of-range literal is consumed and flagged; without it
// the call fails.
bool ParseUnsignedLiteral(const char* s, u32* ioPos, u64* outVal, u32* outBase, bool* outOverflow = nullptr)
{
    u32 p = *ioPos;
    u32 base = 10u;
    if (s[p] == '0' && (s[p + 1u] == 'x' || s[p + 1u] == 'X'))
    {
        base = 16u;
        p += 2u;
    }
    else if (s[p] == '0' && (s[p + 1u] == 'b' || s[p + 1u] == 'B'))
    {
        base = 2u;
        p += 2u;
    }
    else if (s[p] == '0' && (s[p + 1u] == 'o' || s[p + 1u] == 'O'))
    {
        base = 8u;
        p += 2u;
    }

    u64 acc = 0ULL;
    u32 digits = 0u;
    while (s[p] != '\0')
    {
        const char c = s[p];
        if (c == '_' && digits > 0u)
        {
            ++p;
            continue;
        }
        u32 d = 99u;
        if (c >= '0' && c <= '9')
        {
            d = static_cast<u32>(c - '0');
        }
        else if (c >= 'a' && c <= 'f')
        {
            d = 10u + static_cast<u32>(c - 'a');
        }
        else if (c >= 'A' && c <= 'F')
        {
            d = 10u + static_cast<u32>(c - 'A');
        }
        if (d >= base)
        {
            break;
        }
        if (acc > (~0ULL - static_cast<u64>(d)) / static_cast<u64>(base))
        {
            if (outOverflow == nullptr)
            {
                return false;
            }
            *outOverflow = true;
            ++digits;
            ++p;
            continue;
        }
        acc = acc * static_cast<u64>(base) + static_cast<u64>(d);
        ++digits;
        ++p;
    }
    if (digits == 0u)
    {
        return false;
    }
    *ioPos = p;
    *outVal = acc;
    if (outBase != nullptr)
    {
        *outBase = base;
    }
    return true;
}

bool TryFormatBaseConversion(const char* query, char* out, u32 cap)
{
    const char* p = query;
    if (StartsWithCi(p, "convert "))
    {
        p += 8;
    }
    else if (StartsWithCi(p, "hex "))
    {
        p += 4;
        while (*p == ' ')
        {
            ++p;
        }
        u32 pos = 0u;
        u64 v = 0ULL;
        if (ParseUnsignedLiteral(p, &pos, &v, nullptr) && p[pos] == '\0')
        {
            u32 o = 0u;
            AppendU64Dec(out, cap, &o, v);
            AppendLit(out, cap, &o, " = ");
            AppendU64Hex(out, cap, &o, v);
            AppendLit(out, cap, &o, " | ");
            AppendU64Bin(out, cap, &o, v);
            AppendLit(out, cap, &o, " | ");
            AppendU64Oct(out, cap, &o, v);
            return true;
        }
        return false;
    }
    else if (StartsWithCi(p, "bin "))
    {
        p += 4;
        while (*p == ' ')
        {
            ++p;
        }
        u32 pos = 0u;
        u64 v = 0ULL;
        if (ParseUnsignedLiteral(p, &pos, &v, nullptr) && p[pos] == '\0')
        {
            u32 o = 0u;
            AppendU64Dec(out, cap, &o, v);
            AppendLit(out, cap, &o, " = ");
            AppendU64Bin(out, cap, &o, v);
            AppendLit(out, cap, &o, " | ");
            AppendU64Hex(out, cap, &o, v);
            return true;
        }
        return false;
    }
    else if (StartsWithCi(p, "dec "))
    {
        p += 4;
    }

    while (*p == ' ')
    {
        ++p;
    }
    u32 pos = 0u;
    u64 val = 0ULL;
    u32 base = 10u;
    if (!ParseUnsignedLiteral(p, &pos, &val, &base))
    {
        return false;
    }
    const u32 litEnd = pos;
    while (p[pos] == ' ')
    {
        ++pos;
    }

    bool explicitBaseTarget = false;
    if (StartsWithCi(p + pos, "in ") || StartsWithCi(p + pos, "to ") || StartsWithCi(p + pos, "as "))
    {
        pos += 3u;
        while (p[pos] == ' ')
        {
            ++pos;
        }
        if (StrEqCi(p + pos, "hex") || StrEqCi(p + pos, "hexadecimal") || StrEqCi(p + pos, "dec") ||
            StrEqCi(p + pos, "decimal") || StrEqCi(p + pos, "bin") || StrEqCi(p + pos, "binary") ||
            StrEqCi(p + pos, "oct") || StrEqCi(p + pos, "octal") || StrEqCi(p + pos, "base?"))
        {
            explicitBaseTarget = true;
        }
        else
        {
            return false;
        }
    }
    else if (p[pos] == '?' && p[pos + 1u] == '\0' && base != 10u)
    {
        explicitBaseTarget = true;
    }
    else if (p[pos] == '\0' && base != 10u)
    {
        explicitBaseTarget = true;
    }

    if (!explicitBaseTarget)
    {
        return false;
    }

    u32 o = 0u;
    AppendSlice(out, cap, &o, p, litEnd);
    AppendLit(out, cap, &o, " = ");
    AppendU64Grouped(out, cap, &o, val);
    AppendLit(out, cap, &o, " (dec)\nHex: ");
    AppendU64Hex(out, cap, &o, val);
    AppendLit(out, cap, &o, "  |  Oct: ");
    AppendU64Oct(out, cap, &o, val);
    AppendLit(out, cap, &o, "\nBin: ");
    AppendU64Bin(out, cap, &o, val);
    return true;
}

bool ParseScaledDecimal(const char* s, u32* ioPos, u64* outWhole, u64* outMilli, bool* outHasDot, bool* outOverflow)
{
    u32 p = *ioPos;
    if (!IsDigit(s[p]))
    {
        return false;
    }
    u64 whole = 0ULL;
    while (IsDigit(s[p]) || s[p] == '_')
    {
        if (s[p] == '_')
        {
            ++p;
            continue;
        }
        const u32 d = static_cast<u32>(s[p] - '0');
        if (whole > (~0ULL - d) / 10ULL)
        {
            *outOverflow = true;
            ++p;
            continue;
        }
        whole = whole * 10ULL + d;
        ++p;
    }
    u64 milli = 0ULL;
    bool hasDot = false;
    if (s[p] == '.' && IsDigit(s[p + 1u]))
    {
        hasDot = true;
        ++p;
        u32 scale = 100u;
        while (IsDigit(s[p]))
        {
            if (scale > 0u)
            {
                milli += static_cast<u64>(s[p] - '0') * scale;
                scale /= 10u;
            }
            ++p;
        }
    }
    *ioPos = p;
    *outWhole = whole;
    *outMilli = milli;
    *outHasDot = hasDot;
    return true;
}

u64 ByteUnitFactor(const char* unit, u32 unitLen)
{
    char u[12] = {};
    if (unitLen == 0u || unitLen >= sizeof(u))
    {
        return 0ULL;
    }
    for (u32 i = 0u; i < unitLen; ++i)
    {
        u[i] = LowerCh(unit[i]);
    }
    u[unitLen] = '\0';

    if (StrEq(u, "b") || StrEq(u, "byte") || StrEq(u, "bytes"))
    {
        return 1ULL;
    }
    if (StrEq(u, "kib"))
    {
        return 1024ULL;
    }
    if (StrEq(u, "mib"))
    {
        return 1024ULL * 1024ULL;
    }
    if (StrEq(u, "gib"))
    {
        return 1024ULL * 1024ULL * 1024ULL;
    }
    if (StrEq(u, "tib"))
    {
        return 1024ULL * 1024ULL * 1024ULL * 1024ULL;
    }
    if (StrEq(u, "kb"))
    {
        return 1000ULL;
    }
    if (StrEq(u, "mb"))
    {
        return 1000ULL * 1000ULL;
    }
    if (StrEq(u, "gb"))
    {
        return 1000ULL * 1000ULL * 1000ULL;
    }
    return 0ULL;
}

void AppendFixed2(char* out, u32 cap, u32* pos, u64 num, u64 den)
{
    if (den == 0ULL)
    {
        return;
    }
    const u64 whole = num / den;
    const u64 rem = num % den;
    const u64 hund = (rem * 100ULL + den / 2ULL) / den;
    if (hund >= 100ULL)
    {
        AppendU64Dec(out, cap, pos, whole + 1ULL);
        return;
    }
    AppendU64Dec(out, cap, pos, whole);
    if (hund > 0ULL)
    {
        AppendChar(out, cap, pos, '.');
        AppendChar(out, cap, pos, static_cast<char>('0' + static_cast<u32>(hund / 10ULL)));
        if ((hund % 10ULL) != 0ULL)
        {
            AppendChar(out, cap, pos, static_cast<char>('0' + static_cast<u32>(hund % 10ULL)));
        }
    }
}

bool TryFormatUnitConversion(const char* query, char* out, u32 cap)
{
    const char* p = query;
    if (StartsWithCi(p, "convert "))
    {
        p += 8;
    }
    else if (StartsWithCi(p, "what is "))
    {
        p += 8;
    }
    while (*p == ' ')
    {
        ++p;
    }

    bool neg = false;
    u32 pos = 0u;
    if (p[0] == '-')
    {
        neg = true;
        pos = 1u;
    }
    u64 whole = 0ULL;
    u64 milli = 0ULL;
    bool hasDot = false;
    bool tooBig = false;
    if (!ParseScaledDecimal(p, &pos, &whole, &milli, &hasDot, &tooBig))
    {
        return false;
    }
    const auto overflow = [&]()
    {
        WriteReply(out, cap, kMathOverflow);
        return true;
    };
    const u32 numEnd = pos;
    while (p[pos] == ' ')
    {
        ++pos;
    }
    const u32 unitStart = pos;
    while (IsAlpha(p[pos]))
    {
        ++pos;
    }
    const u32 unitLen = pos - unitStart;
    if (unitLen == 0u)
    {
        return false;
    }

    // Temperature conversions ("100 C to F", "72 F in C").
    if ((unitLen == 1u && (p[unitStart] == 'c' || p[unitStart] == 'C' || p[unitStart] == 'f' || p[unitStart] == 'F')))
    {
        const bool fromC = (p[unitStart] == 'c' || p[unitStart] == 'C');
        while (p[pos] == ' ')
        {
            ++pos;
        }
        if (StartsWithCi(p + pos, "to ") || StartsWithCi(p + pos, "in "))
        {
            pos += 3u;
            while (p[pos] == ' ')
            {
                ++pos;
            }
            // The target is one whole word, the other scale, and the line
            // ends there: "100 f in california" is a search, not 37.8 C.
            char target[12] = {};
            u32 targetLen = 0u;
            while (IsAlpha(p[pos]))
            {
                if (targetLen + 1u < sizeof(target))
                {
                    target[targetLen] = LowerCh(p[pos]);
                }
                ++targetLen;
                ++pos;
            }
            while (p[pos] == ' ' || p[pos] == '?')
            {
                ++pos;
            }
            const bool wholeLine = p[pos] == '\0' && targetLen < sizeof(target);
            const bool toF = StrEq(target, "f") || StrEq(target, "fahrenheit");
            const bool toC = StrEq(target, "c") || StrEq(target, "celsius");
            if (wholeLine && ((fromC && toF) || (!fromC && toC)))
            {
                // The input in thousandths of a degree; every step is checked.
                if (tooBig || whole > static_cast<u64>(kMaxI64 - 999) / 1000ULL)
                {
                    return overflow();
                }
                const i64 magnitude = static_cast<i64>(whole * 1000ULL + milli);
                const i64 mVal = neg ? -magnitude : magnitude;
                i64 scaled = 0;
                const bool ok = fromC ? CheckedMulI64(mVal, 9, &scaled)
                                      : (CheckedSubI64(mVal, 32000, &scaled) && CheckedMulI64(scaled, 5, &scaled));
                if (!ok)
                {
                    return overflow();
                }
                const i64 resMilli = fromC ? (scaled / 5 + 32000) : (scaled / 9);
                u32 o = 0u;
                AppendSlice(out, cap, &o, p, numEnd);
                AppendLit(out, cap, &o, fromC ? " C = " : " F = ");
                if (resMilli < 0)
                {
                    AppendChar(out, cap, &o, '-');
                }
                const u64 absRes = AbsI64ToU64(resMilli);
                const u64 tenths = (absRes + 50ULL) / 100ULL;
                AppendU64Dec(out, cap, &o, tenths / 10ULL);
                if ((tenths % 10ULL) != 0ULL)
                {
                    AppendChar(out, cap, &o, '.');
                    AppendChar(out, cap, &o, static_cast<char>('0' + static_cast<u32>(tenths % 10ULL)));
                }
                AppendLit(out, cap, &o, fromC ? " F" : " C");
                return true;
            }
        }
    }

    if (neg)
    {
        return false;
    }

    // Time conversions ("2500 ms", "2500 ms to s", "5 s in ms").
    if ((unitLen == 2u && LowerCh(p[unitStart]) == 'm' && LowerCh(p[unitStart + 1u]) == 's') ||
        (unitLen == 1u && LowerCh(p[unitStart]) == 's'))
    {
        const bool fromMs = (unitLen == 2u);
        while (p[pos] == ' ')
        {
            ++pos;
        }
        if (StartsWithCi(p + pos, "to ") || StartsWithCi(p + pos, "in "))
        {
            pos += 3u;
            while (p[pos] == ' ')
            {
                ++pos;
            }
            if ((fromMs && StrEqCi(p + pos, "s")) || (!fromMs && StrEqCi(p + pos, "ms")))
            {
                if (tooBig || whole > (~0ULL - milli) / 1000ULL)
                {
                    return overflow();
                }
                u32 o = 0u;
                AppendSlice(out, cap, &o, p, unitStart + unitLen);
                AppendLit(out, cap, &o, " = ");
                if (fromMs)
                {
                    AppendFixed2(out, cap, &o, whole * 1000ULL + milli, 1000ULL * 1000ULL);
                    AppendLit(out, cap, &o, " s");
                }
                else
                {
                    AppendU64Grouped(out, cap, &o, whole * 1000ULL + milli);
                    AppendLit(out, cap, &o, " ms");
                }
                return true;
            }
        }
    }

    // Byte & IEC storage conversions ("256 KiB", "256 KiB in bytes", "4 GiB to MiB").
    const u64 factor = ByteUnitFactor(p + unitStart, unitLen);
    if (factor == 0ULL)
    {
        return false;
    }

    while (p[pos] == ' ')
    {
        ++pos;
    }
    u64 targetFactor = 0ULL;
    char targetLabel[12] = {};
    if (p[pos] != '\0' && p[pos] != '?')
    {
        if (!(StartsWithCi(p + pos, "in ") || StartsWithCi(p + pos, "to ") || StartsWithCi(p + pos, "as ")))
        {
            return false;
        }
        pos += 3u;
        while (p[pos] == ' ')
        {
            ++pos;
        }
        const u32 tStart = pos;
        while (IsAlpha(p[pos]))
        {
            ++pos;
        }
        const u32 tLen = pos - tStart;
        while (p[pos] == ' ' || p[pos] == '?')
        {
            ++pos;
        }
        if (p[pos] != '\0')
        {
            return false;
        }
        targetFactor = ByteUnitFactor(p + tStart, tLen);
        if (targetFactor == 0ULL)
        {
            return false;
        }
        for (u32 i = 0u; i < tLen && i + 1u < sizeof(targetLabel); ++i)
        {
            targetLabel[i] = p[tStart + i];
        }
    }

    u64 totalBytes = 0ULL;
    if (tooBig || !CheckedMulU64(whole, factor, &totalBytes))
    {
        return overflow();
    }
    if (hasDot && milli > 0ULL)
    {
        u64 fracPart = 0ULL;
        if (!CheckedMulU64(factor, milli, &fracPart) || totalBytes > ~0ULL - fracPart / 1000ULL)
        {
            return overflow();
        }
        totalBytes += fracPart / 1000ULL;
    }

    u32 o = 0u;
    AppendSlice(out, cap, &o, p, numEnd);
    AppendChar(out, cap, &o, ' ');
    AppendSlice(out, cap, &o, p + unitStart, unitLen);
    AppendLit(out, cap, &o, " = ");
    AppendU64Grouped(out, cap, &o, totalBytes);
    AppendLit(out, cap, &o, " bytes (");
    AppendU64Hex(out, cap, &o, totalBytes);
    AppendLit(out, cap, &o, ")");

    if (targetFactor > 1ULL)
    {
        AppendLit(out, cap, &o, " | ");
        AppendFixed2(out, cap, &o, totalBytes, targetFactor);
        AppendChar(out, cap, &o, ' ');
        AppendLit(out, cap, &o, targetLabel);
    }
    else
    {
        if (totalBytes >= 1024ULL * 1024ULL * 1024ULL)
        {
            AppendLit(out, cap, &o, "\nIEC: ");
            AppendFixed2(out, cap, &o, totalBytes, 1024ULL * 1024ULL * 1024ULL);
            AppendLit(out, cap, &o, " GiB (");
            AppendFixed2(out, cap, &o, totalBytes, 1024ULL * 1024ULL);
            AppendLit(out, cap, &o, " MiB)");
        }
        else if (totalBytes >= 1024ULL * 1024ULL)
        {
            AppendLit(out, cap, &o, "\nIEC: ");
            AppendFixed2(out, cap, &o, totalBytes, 1024ULL * 1024ULL);
            AppendLit(out, cap, &o, " MiB (");
            AppendFixed2(out, cap, &o, totalBytes, 1024ULL);
            AppendLit(out, cap, &o, " KiB)");
        }
        else if (totalBytes >= 1024ULL && factor != 1024ULL)
        {
            AppendLit(out, cap, &o, " | ");
            AppendFixed2(out, cap, &o, totalBytes, 1024ULL);
            AppendLit(out, cap, &o, " KiB");
        }
        else if (factor == 1024ULL && totalBytes >= 256ULL * 1024ULL)
        {
            AppendLit(out, cap, &o, " | ");
            AppendFixed2(out, cap, &o, totalBytes, 1024ULL * 1024ULL);
            AppendLit(out, cap, &o, " MiB");
        }
    }
    return true;
}

enum class ExprErr : u8
{
    None = 0,
    DivZero = 1,
    Overflow = 2,
    NotInteger = 3,
};

// The one value the calculator computes with: an integer (den == 1), an exact
// reduced fraction (den > 1), or an error that every later operation keeps.
struct CalcValue
{
    i64 num = 0;
    i64 den = 1;
    ExprErr err = ExprErr::None;
};

CalcValue CalcError(ExprErr e)
{
    return CalcValue{0, 1, e};
}

u64 Gcd(u64 a, u64 b)
{
    while (b != 0ULL)
    {
        const u64 t = a % b;
        a = b;
        b = t;
    }
    return a;
}

CalcValue MakeRatio(bool neg, u64 num, u64 den)
{
    if (den == 0ULL)
    {
        return CalcError(ExprErr::DivZero);
    }
    const u64 g = Gcd(num, den); // > 0 because den > 0
    num /= g;
    den /= g;
    const u64 numMax = neg ? 0x8000000000000000ULL : static_cast<u64>(kMaxI64);
    if (den > static_cast<u64>(kMaxI64) || num > numMax)
    {
        return CalcError(ExprErr::Overflow);
    }
    i64 n = static_cast<i64>(num);
    if (neg && num != 0ULL)
    {
        n = (num == 0x8000000000000000ULL) ? kMinI64 : -static_cast<i64>(num);
    }
    return CalcValue{n, static_cast<i64>(den), ExprErr::None};
}

CalcValue CalcAdd(const CalcValue& a, const CalcValue& b, bool subtract)
{
    if (a.err != ExprErr::None || b.err != ExprErr::None)
    {
        return (a.err != ExprErr::None) ? a : b;
    }
    const i64 g = static_cast<i64>(Gcd(static_cast<u64>(a.den), static_cast<u64>(b.den)));
    i64 left = 0;
    i64 right = 0;
    i64 num = 0;
    i64 den = 0;
    if (!CheckedMulI64(a.num, b.den / g, &left) || !CheckedMulI64(b.num, a.den / g, &right) ||
        !(subtract ? CheckedSubI64(left, right, &num) : CheckedAddI64(left, right, &num)) ||
        !CheckedMulI64(a.den, b.den / g, &den))
    {
        return CalcError(ExprErr::Overflow);
    }
    return MakeRatio(num < 0, AbsI64ToU64(num), static_cast<u64>(den));
}

// a * b, or a / b when `divide`. Common factors cancel first, so only a result
// that really is out of range overflows.
CalcValue CalcMulDiv(const CalcValue& a, const CalcValue& b, bool divide)
{
    if (a.err != ExprErr::None || b.err != ExprErr::None)
    {
        return (a.err != ExprErr::None) ? a : b;
    }
    if (divide && b.num == 0)
    {
        return CalcError(ExprErr::DivZero);
    }
    const u64 an = AbsI64ToU64(a.num);
    const u64 bn = divide ? static_cast<u64>(b.den) : AbsI64ToU64(b.num);
    const u64 ad = static_cast<u64>(a.den);
    const u64 bd = divide ? AbsI64ToU64(b.num) : static_cast<u64>(b.den);
    const u64 g1 = Gcd(an, bd);
    const u64 g2 = Gcd(bn, ad);
    u64 num = 0ULL;
    u64 den = 0ULL;
    if (!CheckedMulU64(an / g1, bn / g2, &num) || !CheckedMulU64(ad / g2, bd / g1, &den))
    {
        return CalcError(ExprErr::Overflow);
    }
    return MakeRatio((a.num < 0) != (b.num < 0), num, den);
}

enum class IntOp : u8
{
    Mod,
    Shl,
    Shr,
    And,
    Xor,
    Or,
};

// Operators that only mean something on whole numbers.
CalcValue CalcIntOp(const CalcValue& a, const CalcValue& b, IntOp op)
{
    if (a.err != ExprErr::None || b.err != ExprErr::None)
    {
        return (a.err != ExprErr::None) ? a : b;
    }
    if (a.den != 1 || b.den != 1)
    {
        return CalcError(ExprErr::NotInteger);
    }
    const i64 x = a.num;
    const i64 y = b.num;
    const u64 ux = static_cast<u64>(x);
    const u64 uy = static_cast<u64>(y);
    switch (op)
    {
    case IntOp::Mod:
        if (y == 0)
        {
            return CalcError(ExprErr::DivZero);
        }
        return CalcValue{(y == -1) ? 0 : (x % y)};
    case IntOp::Shl:
        if (y < 0 || y > 63 || x > (kMaxI64 >> y) || x < (kMinI64 >> y))
        {
            return CalcError(ExprErr::Overflow);
        }
        return CalcValue{static_cast<i64>(ux << uy)};
    case IntOp::Shr:
        if (y < 0 || y > 63)
        {
            return CalcError(ExprErr::Overflow);
        }
        return CalcValue{x >> y}; // arithmetic: -8 >> 1 == -4
    case IntOp::And:
        return CalcValue{static_cast<i64>(ux & uy)};
    case IntOp::Xor:
        return CalcValue{static_cast<i64>(ux ^ uy)};
    case IntOp::Or:
        return CalcValue{static_cast<i64>(ux | uy)};
    }
    return CalcError(ExprErr::Overflow);
}

// Recursive descent over the whole line. A syntax error stops the parse; value
// errors (CalcValue::err) do not, so "1/0 + 2" still parses as an expression.
struct ExprParser
{
    const char* src = nullptr;
    u32 pos = 0;
    u32 depth = 0;
    bool sawOperator = false;
    bool sawBinaryOp = false;
    bool sawHexOrBin = false;
    bool bad = false;

    void SkipWs()
    {
        while (src[pos] == ' ' || src[pos] == '\t')
        {
            ++pos;
        }
    }

    void TakeBinary(u32 width)
    {
        pos += width;
        sawOperator = true;
        sawBinaryOp = true;
    }

    CalcValue ParseBitOr()
    {
        CalcValue v = ParseBitXor();
        while (!bad)
        {
            SkipWs();
            if (src[pos] != '|' || src[pos + 1u] == '|')
            {
                break;
            }
            TakeBinary(1u);
            const CalcValue rhs = ParseBitXor();
            v = CalcIntOp(v, rhs, IntOp::Or);
        }
        return v;
    }

    CalcValue ParseBitXor()
    {
        CalcValue v = ParseBitAnd();
        while (!bad)
        {
            SkipWs();
            if (src[pos] != '^')
            {
                break;
            }
            TakeBinary(1u);
            const CalcValue rhs = ParseBitAnd();
            v = CalcIntOp(v, rhs, IntOp::Xor);
        }
        return v;
    }

    CalcValue ParseBitAnd()
    {
        CalcValue v = ParseShift();
        while (!bad)
        {
            SkipWs();
            if (src[pos] != '&' || src[pos + 1u] == '&')
            {
                break;
            }
            TakeBinary(1u);
            const CalcValue rhs = ParseShift();
            v = CalcIntOp(v, rhs, IntOp::And);
        }
        return v;
    }

    CalcValue ParseShift()
    {
        CalcValue v = ParseAddSub();
        while (!bad)
        {
            SkipWs();
            const char c = src[pos];
            if ((c != '<' && c != '>') || src[pos + 1u] != c)
            {
                break;
            }
            TakeBinary(2u);
            const CalcValue rhs = ParseAddSub();
            v = CalcIntOp(v, rhs, (c == '<') ? IntOp::Shl : IntOp::Shr);
        }
        return v;
    }

    CalcValue ParseAddSub()
    {
        CalcValue v = ParseMulDiv();
        while (!bad)
        {
            SkipWs();
            const char op = src[pos];
            if (op != '+' && op != '-')
            {
                break;
            }
            TakeBinary(1u);
            const CalcValue rhs = ParseMulDiv();
            v = CalcAdd(v, rhs, op == '-');
        }
        return v;
    }

    CalcValue ParseMulDiv()
    {
        CalcValue v = ParseUnary();
        while (!bad)
        {
            SkipWs();
            const char op = src[pos];
            if (op != '*' && op != '/' && op != '%')
            {
                break;
            }
            TakeBinary(1u);
            const CalcValue rhs = ParseUnary();
            v = (op == '%') ? CalcIntOp(v, rhs, IntOp::Mod) : CalcMulDiv(v, rhs, op == '/');
        }
        return v;
    }

    CalcValue ParseUnary()
    {
        // Bounds the recursion (parentheses and prefix operators) on the kernel stack.
        if (bad || depth >= 24u)
        {
            bad = true;
            return CalcValue{};
        }
        SkipWs();
        const char c = src[pos];
        if (c != '+' && c != '-' && c != '~')
        {
            return ParsePrimary();
        }
        ++pos;
        ++depth;
        const CalcValue v = ParseUnary();
        --depth;
        if (c == '+')
        {
            return v;
        }
        sawOperator = true;
        if (v.err != ExprErr::None)
        {
            return v;
        }
        if (c == '-')
        {
            return MakeRatio(v.num > 0, AbsI64ToU64(v.num), static_cast<u64>(v.den));
        }
        if (v.den != 1)
        {
            return CalcError(ExprErr::NotInteger);
        }
        return CalcValue{static_cast<i64>(~static_cast<u64>(v.num))};
    }

    CalcValue ParsePrimary()
    {
        SkipWs();
        if (src[pos] == '(')
        {
            ++pos;
            ++depth;
            const CalcValue v = ParseBitOr();
            --depth;
            SkipWs();
            if (src[pos] != ')')
            {
                bad = true;
                return CalcValue{};
            }
            ++pos;
            return v;
        }
        u64 raw = 0ULL;
        u32 base = 10u;
        bool tooBig = false;
        if (!ParseUnsignedLiteral(src, &pos, &raw, &base, &tooBig))
        {
            bad = true;
            return CalcValue{};
        }
        if (base != 10u)
        {
            sawHexOrBin = true;
        }
        // A 64-bit hex / binary / octal literal is a bit pattern; a decimal one is a value.
        if (tooBig || (base == 10u && raw > static_cast<u64>(kMaxI64)))
        {
            return CalcError(ExprErr::Overflow);
        }
        return CalcValue{static_cast<i64>(raw)};
    }

    // Parse all of `src`; false when it is not one expression.
    bool Parse(CalcValue* out)
    {
        *out = ParseBitOr();
        SkipWs();
        return !bad && src[pos] == '\0';
    }
};

// Copy without the trailing spaces and '?' of "what is 12*34 ?".
void CopyExpression(const char* text, char (&cleaned)[kAssistantInputMax])
{
    CopyZ(cleaned, sizeof(cleaned), text);
    u32 len = StrLen32(cleaned);
    while (len > 0u && (cleaned[len - 1u] == ' ' || cleaned[len - 1u] == '?'))
    {
        cleaned[--len] = '\0';
    }
}

// True when all of `text` is an expression with at least one two-operand operator.
bool ParsesAsBinaryExpression(const char* text)
{
    char cleaned[kAssistantInputMax] = {};
    CopyExpression(text, cleaned);
    ExprParser parser{};
    parser.src = cleaned;
    CalcValue value{};
    return parser.Parse(&value) && parser.sawBinaryOp;
}

// Exact fraction as a decimal to 3 places ('~' when rounded), then the fraction
// with its truncated quotient and remainder.
void AppendFraction(char* out, u32 cap, u32* pos, const CalcValue& v)
{
    const u64 den = static_cast<u64>(v.den);
    const u64 mag = AbsI64ToU64(v.num);
    u64 whole = mag / den;
    u64 rem = mag % den;
    u32 frac = 0u;
    for (u32 place = 0u; place < 3u; ++place)
    {
        // rem * 10 / den by repeated addition: acc and rem stay below den < 2^63.
        u64 acc = 0ULL;
        u32 digit = 0u;
        for (u32 k = 0u; k < 10u; ++k)
        {
            acc += rem;
            if (acc >= den)
            {
                acc -= den;
                ++digit;
            }
        }
        rem = acc;
        frac = frac * 10u + digit;
    }
    const bool inexact = rem != 0ULL;
    if (rem >= den - rem)
    {
        ++frac;
    }
    if (frac >= 1000u)
    {
        frac = 0u;
        ++whole;
    }
    if (inexact)
    {
        AppendChar(out, cap, pos, '~');
    }
    if (v.num < 0 && (whole != 0ULL || frac != 0u))
    {
        AppendChar(out, cap, pos, '-');
    }
    AppendU64Dec(out, cap, pos, whole);
    if (frac != 0u)
    {
        AppendChar(out, cap, pos, '.');
        for (u32 scale = 100u; frac != 0u; scale /= 10u)
        {
            AppendChar(out, cap, pos, static_cast<char>('0' + frac / scale));
            frac %= scale;
        }
    }
    AppendLit(out, cap, pos, " (exact ");
    AppendI64Dec(out, cap, pos, v.num);
    AppendChar(out, cap, pos, '/');
    AppendI64Dec(out, cap, pos, v.den);
    AppendLit(out, cap, pos, ", quot ");
    AppendI64Dec(out, cap, pos, v.num / v.den);
    AppendLit(out, cap, pos, ", rem ");
    AppendI64Dec(out, cap, pos, v.num % v.den);
    AppendChar(out, cap, pos, ')');
}

bool TryFormatMathExpression(const char* query, char* out, u32 cap)
{
    const char* p = query;
    bool hadExplicitPrefix = false;
    if (p[0] == '=')
    {
        ++p;
        hadExplicitPrefix = true;
    }
    else if (StartsWithCi(p, "calc "))
    {
        p += 5;
        hadExplicitPrefix = true;
    }
    else if (StartsWithCi(p, "calculate "))
    {
        p += 10;
        hadExplicitPrefix = true;
    }
    else if (StartsWithCi(p, "eval "))
    {
        p += 5;
        hadExplicitPrefix = true;
    }
    else if (StartsWithCi(p, "what is "))
    {
        p += 8;
    }
    while (*p == ' ')
    {
        ++p;
    }

    char cleaned[kAssistantInputMax] = {};
    CopyExpression(p, cleaned);
    if (cleaned[0] == '\0')
    {
        return false;
    }

    ExprParser parser{};
    parser.src = cleaned;
    CalcValue value{};
    if (!parser.Parse(&value) || (!hadExplicitPrefix && !parser.sawOperator))
    {
        return false;
    }

    switch (value.err)
    {
    case ExprErr::DivZero:
        WriteReply(out, cap, "Math error: division by zero.");
        return true;
    case ExprErr::Overflow:
        WriteReply(out, cap, kMathOverflow);
        return true;
    case ExprErr::NotInteger:
        WriteReply(out, cap, "Math error: bitwise, shift and % operators need whole numbers.");
        return true;
    case ExprErr::None:
        break;
    }

    // The output form depends only on the final value.
    u32 o = 0u;
    AppendLit(out, cap, &o, cleaned);
    AppendLit(out, cap, &o, " = ");
    if (value.den != 1)
    {
        AppendFraction(out, cap, &o, value);
    }
    else if (value.num >= 0)
    {
        AppendU64Grouped(out, cap, &o, static_cast<u64>(value.num));
        if (value.num >= 10 || parser.sawHexOrBin)
        {
            AppendLit(out, cap, &o, " (");
            AppendU64Hex(out, cap, &o, static_cast<u64>(value.num));
            AppendChar(out, cap, &o, ')');
        }
    }
    else
    {
        AppendI64Dec(out, cap, &o, value.num);
    }
    return true;
}

// ============================================================================
// Bounded Freestanding HTML Analyzer (Title, Headings, Excerpt, Links)
// ============================================================================

struct HtmlDigest
{
    char title[80] = {};
    char headings[4][64] = {};
    u32 headingCount = 0;
    char linkLabels[8][40] = {};
    char linkHrefs[8][192] = {};
    u32 linkExtracted = 0;
    u32 totalLinksFound = 0;
    char excerpt[260] = {};
    u32 excerptLen = 0;
    bool excerptCut = false;
    u32 wordCount = 0;
};

bool TagMatchesBounded(const char* html, u32 start, u32 end, const char* tagLit)
{
    u32 i = 0u;
    while (tagLit[i] != '\0')
    {
        if (start + i >= end || LowerCh(html[start + i]) != tagLit[i])
        {
            return false;
        }
        ++i;
    }
    return (start + i == end);
}

u32 EncodeUtf8(u32 cp, char (&out)[4])
{
    if (cp < 0x80u)
    {
        out[0] = static_cast<char>(cp);
        return 1u;
    }
    if (cp < 0x800u)
    {
        out[0] = static_cast<char>(0xC0u | (cp >> 6u));
        out[1] = static_cast<char>(0x80u | (cp & 0x3Fu));
        return 2u;
    }
    if (cp < 0x10000u)
    {
        out[0] = static_cast<char>(0xE0u | (cp >> 12u));
        out[1] = static_cast<char>(0x80u | ((cp >> 6u) & 0x3Fu));
        out[2] = static_cast<char>(0x80u | (cp & 0x3Fu));
        return 3u;
    }
    out[0] = static_cast<char>(0xF0u | (cp >> 18u));
    out[1] = static_cast<char>(0x80u | ((cp >> 12u) & 0x3Fu));
    out[2] = static_cast<char>(0x80u | ((cp >> 6u) & 0x3Fu));
    out[3] = static_cast<char>(0x80u | (cp & 0x3Fu));
    return 4u;
}

// Controls and the Unicode spaces.
bool IsTextSeparator(u32 cp)
{
    return cp <= 0x20u || (cp >= 0x7Fu && cp <= 0xA0u) || (cp >= 0x2000u && cp <= 0x200Bu) || cp == 0x2028u ||
           cp == 0x2029u || cp == 0x202Fu || cp == 0x205Fu || cp == 0x3000u || cp == 0xFEFFu;
}

// Kana and CJK ideographs are written without spaces: each counts as a word.
bool IsIdeograph(u32 cp)
{
    return (cp >= 0x3041u && cp <= 0x30FFu) || (cp >= 0x3400u && cp <= 0x4DBFu) || (cp >= 0x4E00u && cp <= 0x9FFFu) ||
           (cp >= 0xF900u && cp <= 0xFAFFu) || (cp >= 0x20000u && cp <= 0x3FFFFu);
}

bool IsWidePunct(u32 cp)
{
    return (cp >= 0x3001u && cp <= 0x303Fu) || (cp >= 0xFF01u && cp <= 0xFF0Fu) || (cp >= 0xFF1Au && cp <= 0xFF20u);
}

// Whitespace-collapsing UTF-8 writer over a fixed, zero-filled buffer. Once a
// code point does not fit the sink stays cut, so no later text follows a gap.
struct TextSink
{
    char* buf = nullptr;
    u32 cap = 0;
    u32 len = 0;
    bool cut = false;

    void Put(u32 cp)
    {
        if (cut || buf == nullptr)
        {
            return;
        }
        if (IsTextSeparator(cp))
        {
            if (len == 0u || buf[len - 1u] == ' ')
            {
                return;
            }
            cp = ' ';
        }
        char enc[4] = {};
        const u32 n = EncodeUtf8(cp, enc);
        if (len + n + 1u > cap)
        {
            cut = true;
            return;
        }
        for (u32 i = 0u; i < n; ++i)
        {
            buf[len++] = enc[i];
        }
        buf[len] = '\0';
    }

    void Trim()
    {
        while (len > 0u && buf[len - 1u] == ' ')
        {
            buf[--len] = '\0';
        }
    }
};

// html[*ioIdx] == '&'. For a recognised reference returns its code point and
// leaves *ioIdx on the ';'; anything else is a literal '&' and *ioIdx stays.
u32 DecodeHtmlEntity(const char* html, u32 len, u32* ioIdx)
{
    const u32 start = *ioIdx;
    u32 end = start + 1u;
    while (end < len && end - start < 12u && html[end] != ';' && html[end] != '<' && !IsSpace(html[end]))
    {
        ++end;
    }
    if (end >= len || html[end] != ';')
    {
        return '&';
    }
    const u32 bodyStart = start + 1u;
    const u32 bodyLen = end - bodyStart;

    struct Named
    {
        const char* name;
        u32 cp;
    };
    static constexpr Named kNamed[] = {
        {"amp", '&'},   {"lt", '<'},    {"gt", '>'},   {"quot", '"'},   {"apos", '\''}, {"nbsp", ' '},
        {"mdash", '-'}, {"ndash", '-'}, {"bull", '*'}, {"middot", '*'}, {"rarr", '>'},
    };
    for (const Named& named : kNamed)
    {
        if (TagMatchesBounded(html, bodyStart, end, named.name))
        {
            *ioIdx = end;
            return named.cp;
        }
    }
    if (bodyLen < 2u || html[bodyStart] != '#')
    {
        return '&';
    }
    const bool hex = html[bodyStart + 1u] == 'x' || html[bodyStart + 1u] == 'X';
    const u32 base = hex ? 16u : 10u;
    u32 code = 0u;
    for (u32 k = bodyStart + (hex ? 2u : 1u); k < end; ++k)
    {
        const char c = LowerCh(html[k]);
        u32 digit = 99u;
        if (c >= '0' && c <= '9')
        {
            digit = static_cast<u32>(c - '0');
        }
        else if (c >= 'a' && c <= 'f')
        {
            digit = 10u + static_cast<u32>(c - 'a');
        }
        if (digit >= base)
        {
            return '&';
        }
        if (code <= 0x10FFFFu)
        {
            code = code * base + digit;
        }
    }
    *ioIdx = end;
    if (code == 0x2013u || code == 0x2014u)
    {
        return '-';
    }
    if (code > 0x10FFFFu || (code >= 0xD800u && code <= 0xDFFFu))
    {
        return ' ';
    }
    return code;
}

// Next code point of page text: a character reference or one UTF-8 sequence (a
// byte that is not UTF-8 reads as Latin-1). `*ioIdx < len`; advances past it.
u32 NextTextCodePoint(const char* html, u32 len, u32* ioIdx)
{
    if (html[*ioIdx] == '&')
    {
        const u32 cp = DecodeHtmlEntity(html, len, ioIdx);
        ++*ioIdx;
        return cp;
    }
    u32 used = 1u;
    const u32 cp = duetos::util::Utf8DecodeNext(html + *ioIdx, len - *ioIdx, &used);
    *ioIdx += used;
    return cp;
}

struct HtmlTag
{
    u32 nameStart = 0;
    u32 nameEnd = 0;
    u32 end = 0; // the closing '>' or the end of input
    bool closing = false;
    bool selfClosing = false;
};

// html[at] == '<'. False when it does not start a tag (then it is text).
bool ScanTag(const char* html, u32 len, u32 at, HtmlTag* tag)
{
    u32 p = at + 1u;
    tag->closing = p < len && html[p] == '/';
    if (tag->closing)
    {
        ++p;
    }
    if (p >= len || !IsAlpha(html[p]))
    {
        return false;
    }
    tag->nameStart = p;
    while (p < len && !IsSpace(html[p]) && html[p] != '/' && html[p] != '>')
    {
        ++p;
    }
    tag->nameEnd = p;
    // A '>' inside a quoted attribute value does not end the tag.
    bool afterEquals = false;
    while (p < len && html[p] != '>')
    {
        const char c = html[p];
        if (afterEquals && (c == '"' || c == '\''))
        {
            ++p;
            while (p < len && html[p] != c)
            {
                ++p;
            }
            if (p < len)
            {
                ++p;
            }
            afterEquals = false;
            continue;
        }
        if (c == '=')
        {
            afterEquals = true;
        }
        else if (!IsSpace(c))
        {
            afterEquals = false;
        }
        ++p;
    }
    tag->end = p;
    tag->selfClosing = p > tag->nameEnd && html[p - 1u] == '/';
    return true;
}

// Elements whose content is not markup: nothing but their own end tag ends it.
const char* RawTextName(const char* html, const HtmlTag& tag)
{
    static constexpr const char* kRaw[] = {
        "script", "style", "textarea", "title", "noscript", "iframe", "xmp", "noembed", "noframes",
    };
    for (const char* name : kRaw)
    {
        if (TagMatchesBounded(html, tag.nameStart, tag.nameEnd, name))
        {
            return name;
        }
    }
    return nullptr;
}

// Index of the "</name" (followed by space, '/', '>' or the end) that closes a
// raw-text element, or `len`.
u32 FindRawTextEnd(const char* html, u32 len, u32 from, const char* name)
{
    for (u32 i = from; i + 1u < len; ++i)
    {
        if (html[i] != '<' || html[i + 1u] != '/')
        {
            continue;
        }
        u32 p = i + 2u;
        u32 k = 0u;
        while (name[k] != '\0' && p < len && LowerCh(html[p]) == name[k])
        {
            ++p;
            ++k;
        }
        if (name[k] == '\0' && (p >= len || IsSpace(html[p]) || html[p] == '/' || html[p] == '>'))
        {
            return i;
        }
    }
    return len;
}

// The href of an <a> tag with character references decoded; "" when there is
// none or it does not fit (a cut URL would name a different resource).
void ExtractHrefAttr(const char* html, u32 attrStart, u32 tagEnd, char* outHref, u32 outCap)
{
    outHref[0] = '\0';
    u32 i = attrStart;
    while (i < tagEnd)
    {
        while (i < tagEnd && (IsSpace(html[i]) || html[i] == '/'))
        {
            ++i;
        }
        const u32 nameStart = i;
        while (i < tagEnd && !IsSpace(html[i]) && html[i] != '=' && html[i] != '/')
        {
            ++i;
        }
        const u32 nameEnd = i;
        while (i < tagEnd && IsSpace(html[i]))
        {
            ++i;
        }
        if (i >= tagEnd || html[i] != '=')
        {
            continue;
        }
        ++i;
        while (i < tagEnd && IsSpace(html[i]))
        {
            ++i;
        }
        char quote = '\0';
        if (i < tagEnd && (html[i] == '"' || html[i] == '\''))
        {
            quote = html[i++];
        }
        const u32 valStart = i;
        while (i < tagEnd && ((quote != '\0') ? (html[i] != quote) : !IsSpace(html[i])))
        {
            ++i;
        }
        const u32 valEnd = i;
        if (quote != '\0' && i < tagEnd)
        {
            ++i;
        }
        if (!TagMatchesBounded(html, nameStart, nameEnd, "href"))
        {
            continue;
        }
        u32 o = 0u;
        for (u32 k = valStart; k < valEnd; ++k)
        {
            char enc[4] = {html[k]};
            u32 n = 1u;
            if (html[k] == '&')
            {
                const u32 before = k;
                const u32 cp = DecodeHtmlEntity(html, valEnd, &k);
                if (k != before)
                {
                    n = EncodeUtf8(cp, enc);
                }
            }
            const u8 first = static_cast<u8>(enc[0]);
            if (first <= 0x20u || first == 0x7Fu)
            {
                continue;
            }
            if (o + n + 1u > outCap)
            {
                outHref[0] = '\0';
                return;
            }
            for (u32 b = 0u; b < n; ++b)
            {
                outHref[o++] = enc[b];
            }
        }
        outHref[o] = '\0';
        return;
    }
}

// Collapse "." and ".." path segments of an absolute URL in place.
void NormalizeDotSegments(char* url)
{
    u32 i = 0u;
    while (url[i] != '\0' && !(url[i] == ':' && url[i + 1u] == '/' && url[i + 2u] == '/'))
    {
        ++i;
    }
    if (url[i] == '\0')
    {
        return;
    }
    i += 3u;
    while (url[i] != '\0' && url[i] != '/' && url[i] != '?')
    {
        ++i;
    }
    const u32 root = i;
    u32 w = i;
    u32 r = i;
    while (url[r] == '/')
    {
        u32 end = r + 1u;
        while (url[end] != '\0' && url[end] != '/' && url[end] != '?')
        {
            ++end;
        }
        const bool dot = end - r == 2u && url[r + 1u] == '.';
        const bool dotDot = end - r == 3u && url[r + 1u] == '.' && url[r + 2u] == '.';
        if (dotDot)
        {
            while (w > root && url[--w] != '/')
            {
            }
        }
        if (dot || dotDot)
        {
            if (url[end] != '/')
            {
                url[w++] = '/';
            }
        }
        else
        {
            for (u32 k = r; k < end; ++k)
            {
                url[w++] = url[k];
            }
        }
        r = end;
    }
    while (url[r] != '\0')
    {
        url[w++] = url[r++];
    }
    url[w] = '\0';
}

// Resolve `rawHref` against the page URL for listing, following browser.cpp's
// ResolveUrl: non-web schemes are dropped, "?q" keeps the path, "#..." is
// removed and dot segments collapse. `out` is "" when there is nothing to list.
void ResolveHrefSimple(const char* baseUrl, const char* rawHref, char* out, u32 cap)
{
    if (out == nullptr || cap == 0u)
    {
        return;
    }
    out[0] = '\0';
    if (rawHref == nullptr)
    {
        return;
    }
    char ref[192] = {};
    for (u32 n = 0u; rawHref[n] != '\0' && rawHref[n] != '#' && n + 1u < sizeof(ref); ++n)
    {
        ref[n] = rawHref[n];
    }
    if (ref[0] == '\0')
    {
        return;
    }

    u32 colon = 0u;
    while (IsAlpha(ref[colon]) ||
           (colon > 0u && (IsDigit(ref[colon]) || ref[colon] == '+' || ref[colon] == '-' || ref[colon] == '.')))
    {
        ++colon;
    }
    const bool hasScheme = colon > 0u && ref[colon] == ':';
    if (hasScheme && !StartsWithCi(ref, "http://") && !StartsWithCi(ref, "https://") && !StartsWithCi(ref, "duet://"))
    {
        return;
    }

    u32 schemeEnd = 0u;
    while (baseUrl != nullptr && baseUrl[schemeEnd] != '\0' &&
           !(baseUrl[schemeEnd] == ':' && baseUrl[schemeEnd + 1u] == '/' && baseUrl[schemeEnd + 2u] == '/'))
    {
        ++schemeEnd;
    }
    u32 pos = 0u;
    if (hasScheme || baseUrl == nullptr || baseUrl[schemeEnd] == '\0')
    {
        AppendLit(out, cap, &pos, ref);
    }
    else if (ref[0] == '/' && ref[1] == '/')
    {
        AppendSlice(out, cap, &pos, baseUrl, schemeEnd + 1u); // "https:"
        AppendLit(out, cap, &pos, ref);
    }
    else
    {
        u32 pathStart = schemeEnd + 3u;
        while (baseUrl[pathStart] != '\0' && baseUrl[pathStart] != '/' && baseUrl[pathStart] != '?' &&
               baseUrl[pathStart] != '#')
        {
            ++pathStart;
        }
        u32 pathEnd = pathStart;
        u32 lastSlash = pathStart;
        while (baseUrl[pathEnd] != '\0' && baseUrl[pathEnd] != '?' && baseUrl[pathEnd] != '#')
        {
            if (baseUrl[pathEnd] == '/')
            {
                lastSlash = pathEnd;
            }
            ++pathEnd;
        }
        if (ref[0] == '/')
        {
            AppendSlice(out, cap, &pos, baseUrl, pathStart);
        }
        else if (ref[0] == '?')
        {
            AppendSlice(out, cap, &pos, baseUrl, pathEnd);
            if (pathEnd == pathStart)
            {
                AppendChar(out, cap, &pos, '/');
            }
        }
        else
        {
            // Same directory: the base up to its last '/', or "/" for a bare host.
            AppendSlice(out, cap, &pos, baseUrl, lastSlash);
            AppendChar(out, cap, &pos, '/');
        }
        AppendLit(out, cap, &pos, ref);
    }
    if (pos + 1u >= cap)
    {
        out[0] = '\0';
        return;
    }
    NormalizeDotSegments(out);
}

bool IsHeadingTag(const char* html, const HtmlTag& tag)
{
    return tag.nameEnd - tag.nameStart == 2u && LowerCh(html[tag.nameStart]) == 'h' &&
           html[tag.nameStart + 1u] >= '1' && html[tag.nameStart + 1u] <= '4';
}

// One pass over `html[0, htmlLen)`; never reads past it (no NUL needed).
void DigestHtml(const char* html, u32 htmlLen, const char* pageUrl, HtmlDigest* out)
{
    *out = HtmlDigest{};
    if (html == nullptr || htmlLen == 0u)
    {
        return;
    }

    TextSink excerpt{out->excerpt, sizeof(out->excerpt)};
    TextSink title{out->title, sizeof(out->title)};
    TextSink heading{};
    TextSink anchor{};
    const char* skipName = nullptr; // inside <template> / <svg>
    u32 skipDepth = 0u;
    bool inHeading = false;
    bool inAnchor = false;
    bool inWord = false;

    u32 i = 0u;
    while (i < htmlLen)
    {
        if (html[i] == '<' && i + 1u < htmlLen)
        {
            const char next = html[i + 1u];
            if (next == '!' && i + 3u < htmlLen && html[i + 2u] == '-' && html[i + 3u] == '-')
            {
                // Comment: only "-->" ends it ("<!-->" is a whole one).
                u32 p = i + 2u;
                while (p + 2u < htmlLen && !(html[p] == '-' && html[p + 1u] == '-' && html[p + 2u] == '>'))
                {
                    ++p;
                }
                i = (p + 2u < htmlLen) ? (p + 3u) : htmlLen;
                inWord = false;
                continue;
            }
            HtmlTag tag{};
            const bool isTag = ScanTag(html, htmlLen, i, &tag);
            if (!isTag && (next == '!' || next == '?' || next == '/'))
            {
                while (i < htmlLen && html[i] != '>')
                {
                    ++i;
                }
                i = (i < htmlLen) ? (i + 1u) : htmlLen;
                continue;
            }
            if (isTag)
            {
                inWord = false;
                i = (tag.end < htmlLen) ? (tag.end + 1u) : htmlLen;
                const auto is = [&](const char* name)
                { return TagMatchesBounded(html, tag.nameStart, tag.nameEnd, name); };

                const char* raw = tag.closing ? nullptr : RawTextName(html, tag);
                if (raw != nullptr && !(skipDepth != 0u && tag.selfClosing))
                {
                    const u32 rawEnd = FindRawTextEnd(html, htmlLen, i, raw);
                    if (skipDepth == 0u && title.len == 0u && is("title"))
                    {
                        while (i < rawEnd)
                        {
                            title.Put(NextTextCodePoint(html, rawEnd, &i));
                        }
                    }
                    i = rawEnd;
                    continue;
                }
                if (skipDepth != 0u)
                {
                    if (is(skipName))
                    {
                        if (tag.closing)
                        {
                            --skipDepth;
                        }
                        else if (!tag.selfClosing)
                        {
                            ++skipDepth;
                        }
                    }
                    continue;
                }
                if (!tag.closing && (is("template") || is("svg")))
                {
                    // HTML ignores "/" on <template>; only foreign <svg/> is empty.
                    if (!(tag.selfClosing && is("svg")))
                    {
                        skipName = is("svg") ? "svg" : "template";
                        skipDepth = 1u;
                    }
                    continue;
                }

                if (IsHeadingTag(html, tag))
                {
                    if (!tag.closing && out->headingCount < 4u)
                    {
                        inHeading = true;
                        out->headings[out->headingCount][0] = '\0';
                        heading = TextSink{out->headings[out->headingCount], sizeof(out->headings[0])};
                    }
                    else if (tag.closing && inHeading)
                    {
                        heading.Trim();
                        if (heading.len > 0u)
                        {
                            ++out->headingCount;
                        }
                        inHeading = false;
                    }
                    excerpt.Put(' ');
                }
                else if (is("a"))
                {
                    if (tag.closing)
                    {
                        if (inAnchor)
                        {
                            anchor.Trim();
                            inAnchor = false;
                        }
                        continue;
                    }
                    char rawHref[192] = {};
                    char href[192] = {};
                    ExtractHrefAttr(html, tag.nameEnd, tag.end, rawHref, sizeof(rawHref));
                    ResolveHrefSimple(pageUrl, rawHref, href, sizeof(href));
                    if (href[0] != '\0')
                    {
                        ++out->totalLinksFound;
                        if (out->linkExtracted < 8u)
                        {
                            inAnchor = true;
                            const u32 idx = out->linkExtracted++;
                            CopyZ(out->linkHrefs[idx], sizeof(out->linkHrefs[idx]), href);
                            anchor = TextSink{out->linkLabels[idx], sizeof(out->linkLabels[0])};
                        }
                    }
                }
                else if (is("p") || is("br") || is("li") || is("div") || is("tr"))
                {
                    excerpt.Put(' ');
                }
                continue;
            }
        }

        const u32 cp = NextTextCodePoint(html, htmlLen, &i);
        if (skipDepth != 0u)
        {
            continue;
        }
        if (IsTextSeparator(cp) || IsWidePunct(cp))
        {
            inWord = false;
        }
        else if (IsIdeograph(cp))
        {
            ++out->wordCount;
            inWord = false;
        }
        else if (!inWord)
        {
            inWord = true;
            ++out->wordCount;
        }
        if (inHeading)
        {
            heading.Put(cp);
        }
        if (inAnchor)
        {
            anchor.Put(cp);
        }
        excerpt.Put(cp);
    }

    title.Trim();
    excerpt.Trim();
    out->excerptLen = excerpt.len;
    out->excerptCut = excerpt.cut;
}

// ============================================================================
// Grounded Error Diagnostics & DuetOS OS / Browser Knowledge Base
// ============================================================================

void FormatPageErrorDiagnosis(const AssistantPageContext& ctx, char* out, u32 cap)
{
    u32 o = 0u;
    const char* st = (ctx.status != nullptr) ? ctx.status : "";
    const char* url = (ctx.url != nullptr && ctx.url[0] != '\0') ? ctx.url : "(no URL)";

    AppendLit(out, cap, &o, "Page failed to load: ");
    AppendLit(out, cap, &o, url);
    if (st[0] != '\0')
    {
        AppendLit(out, cap, &o, "\nStatus: ");
        AppendLit(out, cap, &o, st);
    }

    // browser.cpp starts the status with a fixed message and appends a host name
    // or detail; only the fixed part may choose the diagnosis.
    if (StartsWith(st, "[S] "))
    {
        st += 4;
    }
    struct Cause
    {
        const char* prefix;
        const char* text;
    };
    static constexpr Cause kCauses[] = {
        {"DNS resolve failed",
         "DNS name lookup returned no A record (NXDOMAIN or offline resolver).\n"
         "Fix: Check domain spelling, or open Quake Shell (Win+`) and run `ifconfig`, `route`, or "
         "`nslookup example.com`."},
        {"TCP connect failed", "Remote host refused or timed out on the TCP handshake.\n"
                               "Fix: Verify host/port and check `firewall stats` or `nic` in Terminal."},
        {"TLS cert error", "The server's certificate was not trusted (chain or revocation check).\n"
                           "Note: DuetOS verifies real Mozilla NSS roots + OCSP/CRL and never falls back to HTTP."},
        {"TLS failed", "The HTTPS TLS handshake with the server failed.\n"
                       "Note: DuetOS never downgrades HTTPS to HTTP."},
        {"Bad URL", "Malformed URL. Try `https://example.com` or `open welcome`."},
        {"OOM", "The browser ran out of memory for this page. Close tabs and reload."},
        {"Stopped", "The load was stopped before the page was shown."},
        {"Page too complex", "The server answered, but the browser could not lay it out: the page is too "
                             "large or complex."},
        {"Fetch failed", "The browser could not start its fetch worker. Reload to try again."},
        {"HTTP error: connection reset", "The connection was reset or timed out before the response arrived."},
        {"HTTP error: connection write", "The connection broke while the request was being sent."},
        {"HTTP error: connection failed", "The connection to the server could not be opened."},
        {"HTTP error: too many redirects", "The site sent too many redirects."},
        {"HTTP error: invalid redirect", "The site sent a redirect the browser cannot follow."},
        {"HTTP error: page exceeds", "The response is larger than the browser accepts."},
        {"HTTP error: response headers", "The server's response headers are too large."},
        {"HTTP error: invalid chunked", "The server sent a malformed HTTP response."},
        {"HTTP error: malformed", "The server sent a malformed HTTP response."},
    };
    for (const Cause& cause : kCauses)
    {
        if (StartsWithCi(st, cause.prefix))
        {
            AppendLit(out, cap, &o, "\nCause: ");
            AppendLit(out, cap, &o, cause.text);
            return;
        }
    }

    if (ctx.statusCode >= 400u)
    {
        AppendLit(out, cap, &o, "\nCause: Server returned HTTP ");
        AppendU64Dec(out, cap, &o, ctx.statusCode);
        if (ctx.statusCode == 403u)
        {
            AppendLit(out, cap, &o, " Forbidden (access or User-Agent blocked).");
        }
        else if (ctx.statusCode == 404u)
        {
            AppendLit(out, cap, &o, " Not Found (check path).");
        }
        else if (ctx.statusCode == 429u)
        {
            AppendLit(out, cap, &o, " Too Many Requests (rate-limited).");
        }
        else if (ctx.statusCode >= 500u)
        {
            AppendLit(out, cap, &o, " Server Error (upstream outage).");
        }
        else
        {
            AppendChar(out, cap, &o, '.');
        }
    }
    else
    {
        AppendLit(out, cap, &o, "\nCause: Connection closed or HTTP transfer failed before a valid response arrived.");
    }
}

void FormatPageSummary(const AssistantPageContext& ctx, char* out, u32 cap)
{
    if (ctx.fetchInFlight)
    {
        u32 o = 0u;
        AppendLit(out, cap, &o, "Loading ");
        AppendLit(out, cap, &o, (ctx.url != nullptr && ctx.url[0] != '\0') ? ctx.url : "page");
        AppendLit(out, cap, &o, "... ask again once fetch completes.");
        return;
    }
    if (ctx.lastFetchFailed)
    {
        FormatPageErrorDiagnosis(ctx, out, cap);
        return;
    }
    if (ctx.onStartPage && (ctx.html == nullptr || ctx.htmlLen == 0u))
    {
        WriteReply(out, cap,
                   "Start Page (New Tab) - no web page loaded yet.\n"
                   "Pins: Home (built-in welcome page), Docs (DuetOS wiki on GitHub), GitHub, Wiki (Wikipedia).\n"
                   "Tip: Type `open welcome` for the built-in HTML/CSS/JS demo page, or `open example.com`.");
        return;
    }

    HtmlDigest d{};
    DigestHtml(ctx.html, ctx.htmlLen, ctx.url, &d);

    const char* title =
        (d.title[0] != '\0') ? d.title : ((ctx.title != nullptr && ctx.title[0] != '\0') ? ctx.title : "Untitled Page");
    const u32 totalLinks = (ctx.linkCount > d.totalLinksFound) ? ctx.linkCount : d.totalLinksFound;

    u32 o = 0u;
    AppendLit(out, cap, &o, "Title: ");
    AppendLit(out, cap, &o, title);
    if (ctx.url != nullptr && ctx.url[0] != '\0')
    {
        AppendLit(out, cap, &o, "\nURL: ");
        AppendLit(out, cap, &o, ctx.url);
    }
    AppendLit(out, cap, &o, "\nStats: ");
    AppendU64Dec(out, cap, &o, d.wordCount);
    AppendLit(out, cap, &o, " words, ");
    AppendU64Dec(out, cap, &o, totalLinks);
    AppendLit(out, cap, &o, (totalLinks == 1u) ? " link" : " links");
    if (ctx.statusCode > 0u)
    {
        AppendLit(out, cap, &o, ctx.isHttps ? ", HTTPS " : ", HTTP ");
        AppendU64Dec(out, cap, &o, ctx.statusCode);
    }
    if (ctx.truncated)
    {
        AppendLit(out, cap, &o, " (page truncated");
        if (ctx.truncatedKib > 0u)
        {
            AppendLit(out, cap, &o, " at ");
            AppendU64Dec(out, cap, &o, ctx.truncatedKib);
            AppendLit(out, cap, &o, " KiB");
        }
        AppendChar(out, cap, &o, ')');
    }

    if (d.headingCount > 0u)
    {
        AppendLit(out, cap, &o, "\nHeadings: ");
        for (u32 i = 0u; i < d.headingCount; ++i)
        {
            if (i > 0u)
            {
                AppendLit(out, cap, &o, " | ");
            }
            AppendLit(out, cap, &o, d.headings[i]);
        }
    }

    if (d.excerptLen > 0u)
    {
        AppendLit(out, cap, &o, "\nSummary: ");
        AppendLit(out, cap, &o, d.excerpt);
        if (d.excerptCut)
        {
            AppendLit(out, cap, &o, "...");
        }
    }
    else
    {
        AppendLit(out, cap, &o, "\n(Page has no visible body text.)");
    }
}

void FormatPageLinks(const AssistantPageContext& ctx, char* out, u32 cap)
{
    if (ctx.lastFetchFailed)
    {
        FormatPageErrorDiagnosis(ctx, out, cap);
        return;
    }
    if (ctx.onStartPage && (ctx.html == nullptr || ctx.htmlLen == 0u))
    {
        u32 pos = 0u;
        AppendLit(out, cap, &pos,
                  "Start Page shortcuts:\n"
                  "1. [Home] duet://welcome\n"
                  "2. [Docs] ");
        AppendLit(out, cap, &pos, kBrowserDocsUrl);
        AppendLit(out, cap, &pos,
                  "\n"
                  "3. [GitHub] https://github.com/Krilliac/DuetOS\n"
                  "4. [Wiki] https://en.wikipedia.org/wiki/Main_Page");
        return;
    }

    HtmlDigest d{};
    DigestHtml(ctx.html, ctx.htmlLen, ctx.url, &d);

    u32 o = 0u;
    u32 shown = 0u;
    for (u32 i = 0u; i < d.linkExtracted && shown < 6u; ++i)
    {
        if (shown > 0u)
        {
            AppendChar(out, cap, &o, '\n');
        }
        AppendU64Dec(out, cap, &o, shown + 1u);
        AppendLit(out, cap, &o, ". ");
        if (d.linkLabels[i][0] != '\0')
        {
            AppendChar(out, cap, &o, '[');
            AppendLit(out, cap, &o, d.linkLabels[i]);
            AppendLit(out, cap, &o, "] ");
        }
        AppendLit(out, cap, &o, d.linkHrefs[i]);
        ++shown;
    }

    // Supplement with live rendered `ctx.links` (e.g. DOM-script-generated links).
    if (ctx.links != nullptr)
    {
        for (u32 i = 0u; i < ctx.linkItemsCount && shown < 6u; ++i)
        {
            const char* href = ctx.links[i].href;
            if (href == nullptr || href[0] == '\0')
            {
                continue;
            }
            bool dup = false;
            for (u32 k = 0u; k < d.linkExtracted; ++k)
            {
                if (StrEqCi(d.linkHrefs[k], href))
                {
                    dup = true;
                    break;
                }
            }
            if (dup)
            {
                continue;
            }
            if (shown > 0u)
            {
                AppendChar(out, cap, &o, '\n');
            }
            AppendU64Dec(out, cap, &o, shown + 1u);
            AppendLit(out, cap, &o, ". ");
            if (ctx.links[i].label != nullptr && ctx.links[i].label[0] != '\0')
            {
                AppendChar(out, cap, &o, '[');
                AppendLit(out, cap, &o, ctx.links[i].label);
                AppendLit(out, cap, &o, "] ");
            }
            AppendLit(out, cap, &o, href);
            ++shown;
        }
    }

    if (shown == 0u)
    {
        WriteReply(out, cap, "No clickable links found on the current page.");
        return;
    }

    const u32 total = (ctx.linkCount > d.totalLinksFound) ? ctx.linkCount : d.totalLinksFound;
    if (total > shown)
    {
        AppendLit(out, cap, &o, "\n(+");
        AppendU64Dec(out, cap, &o, total - shown);
        AppendLit(out, cap, &o, " more - press n/N in page view to cycle links)");
    }
}

void FormatPageHeadings(const AssistantPageContext& ctx, char* out, u32 cap)
{
    HtmlDigest d{};
    DigestHtml(ctx.html, ctx.htmlLen, ctx.url, &d);
    if (d.headingCount == 0u)
    {
        WriteReply(out, cap, "No H1-H4 headings found on the current page.");
        return;
    }
    u32 o = 0u;
    AppendLit(out, cap, &o, "Page headings:");
    for (u32 i = 0u; i < d.headingCount; ++i)
    {
        AppendLit(out, cap, &o, "\n- ");
        AppendLit(out, cap, &o, d.headings[i]);
    }
}

void FormatPageStatus(const AssistantPageContext& ctx, char* out, u32 cap)
{
    if (ctx.lastFetchFailed)
    {
        FormatPageErrorDiagnosis(ctx, out, cap);
        return;
    }
    u32 o = 0u;
    AppendLit(out, cap, &o, "Assistant: ");
    AppendLit(out, cap, &o, ctx.remoteConfigured ? "Remote HTTPS LLM (sealed key)" : "Local on-device heuristic");
    AppendLit(out, cap, &o, "\nTab: ");
    if (ctx.fetchInFlight)
    {
        AppendLit(out, cap, &o, "Fetching ");
        AppendLit(out, cap, &o, (ctx.url != nullptr) ? ctx.url : "");
    }
    else if (ctx.onStartPage && (ctx.url == nullptr || ctx.url[0] == '\0'))
    {
        AppendLit(out, cap, &o, "DuetOS Start Page (ready)");
    }
    else
    {
        AppendLit(out, cap, &o, (ctx.url != nullptr && ctx.url[0] != '\0') ? ctx.url : "(blank)");
    }
    AppendLit(out, cap, &o, "\nTransport: ");
    if (ctx.url != nullptr && StartsWithCi(ctx.url, "duet://"))
    {
        AppendLit(out, cap, &o, "Built-in local kernel page");
    }
    else if (ctx.isHttps)
    {
        AppendLit(out, cap, &o, "HTTPS (TLS 1.2 + Mozilla NSS root verify)");
    }
    else if (ctx.url != nullptr && ctx.url[0] != '\0')
    {
        AppendLit(out, cap, &o, "HTTP (unencrypted cleartext)");
    }
    else
    {
        AppendLit(out, cap, &o, "Idle");
    }
    if (ctx.status != nullptr && ctx.status[0] != '\0')
    {
        AppendLit(out, cap, &o, "\nStatus: ");
        AppendLit(out, cap, &o, ctx.status);
    }
    AppendLit(out, cap, &o, "\nPrivilege: ");
    AppendLit(out, cap, &o, ctx.privArmed ? "ARMED (Ctrl+Shift+Esc revokes immediately)" : "Sandboxed (unprivileged)");
}

bool ResolveOpenTarget(const char* rawTarget, char* out, u32 cap)
{
    char target[kAssistantInputMax] = {};
    TrimCopy(rawTarget, target, sizeof(target));
    if (target[0] == '\0')
    {
        return false;
    }

    const char* mapped = nullptr;
    if (StrEqCi(target, "home"))
    {
        mapped = "duet://welcome";
    }
    else if (StrEqCi(target, "example"))
    {
        mapped = "https://example.com";
    }
    else if (StrEqCi(target, "docs") || StrEqCi(target, "doc"))
    {
        mapped = kBrowserDocsUrl;
    }
    else if (StrEqCi(target, "search"))
    {
        mapped = "https://lite.duckduckgo.com/lite/";
    }
    else if (StrEqCi(target, "github") || StrEqCi(target, "repo"))
    {
        mapped = "https://github.com/Krilliac/DuetOS";
    }
    else if (StrEqCi(target, "wiki") || StrEqCi(target, "wikipedia"))
    {
        mapped = "https://en.wikipedia.org/wiki/Main_Page";
    }
    else if (StrEqCi(target, "welcome") || StrEqCi(target, "demo") || StrEqCi(target, "duet://welcome"))
    {
        mapped = "duet://welcome";
    }

    u32 o = 0u;
    AppendLit(out, cap, &o, "navigate:");
    AppendLit(out, cap, &o, (mapped != nullptr) ? mapped : target);
    return true;
}

bool IsStrictTypedDomainOrUrl(const char* s)
{
    if (!OmniboxLooksLikeUrl(s))
    {
        return false;
    }
    if (StartsWithCi(s, "http://") || StartsWithCi(s, "https://") || StartsWithCi(s, "duet://") ||
        StartsWithCi(s, "localhost"))
    {
        return true;
    }
    // Require at least 2 ASCII letters after the last dot in the host so
    // decimal numbers like "3.14" are never misread as bare domains.
    u32 hostEnd = 0u;
    u32 lastDot = 0xFFFFFFFFu;
    while (s[hostEnd] != '\0' && s[hostEnd] != '/' && s[hostEnd] != ':' && s[hostEnd] != '?')
    {
        if (s[hostEnd] == '.')
        {
            lastDot = hostEnd;
        }
        ++hostEnd;
    }
    if (lastDot == 0xFFFFFFFFu || lastDot + 2u >= hostEnd)
    {
        return false;
    }
    for (u32 i = lastDot + 1u; i < hostEnd; ++i)
    {
        if (!IsAlpha(s[i]))
        {
            return false;
        }
    }
    return true;
}

bool IsTopicWordMatch(const char* q, const char* word)
{
    return ContainsCi(q, word);
}

bool EqualsAnyCi(const char* q, const char* const* list, u32 count)
{
    for (u32 i = 0u; i < count; ++i)
    {
        if (StrEqCi(q, list[i]))
        {
            return true;
        }
    }
    return false;
}

// Whole-line requests about the page or DuetOS that only this device can answer.
bool IsLocalCommand(const char* q)
{
    static constexpr const char* kCommands[] = {
        "summarize",
        "summarize page",
        "summarize this page",
        "summary",
        "tldr",
        "tl;dr",
        "read page",
        "what is this page",
        "what's on this page",
        "about this page",
        "links",
        "list links",
        "extract links",
        "show links",
        "page links",
        "anchors",
        "headings",
        "outline",
        "page headings",
        "page status",
        "diagnose",
        "explain error",
        "duetos shortcuts",
        "browser shortcuts",
        "shell commands",
        "duetos commands",
        "terminal commands",
        "commands",
        "themes",
        "keys",
    };
    return EqualsAnyCi(q, kCommands, static_cast<u32>(sizeof(kCommands) / sizeof(kCommands[0])));
}

// Drop a leading "?", "ask " or "@ask ": they address the Assistant and are not
// part of the question.
void StripAskPrefix(const char* src, char (&q)[kAssistantInputMax])
{
    TrimCopy(src, q, sizeof(q));
    u32 skip = 0u;
    if (q[0] == '?' && q[1] != '\0')
    {
        skip = 1u;
    }
    else if (StartsWithCi(q, "ask "))
    {
        skip = 4u;
    }
    else if (StartsWithCi(q, "@ask "))
    {
        skip = 5u;
    }
    if (skip != 0u)
    {
        char rest[kAssistantInputMax] = {};
        TrimCopy(q + skip, rest, sizeof(rest));
        CopyZ(q, sizeof(q), rest);
    }
}

// The question of an "@page <question>" line -- the user asking for the page to
// be sent to the remote model -- else nullptr.
const char* PageRequestQuestion(const char* q)
{
    if (!StartsWithCi(q, "@page "))
    {
        return nullptr;
    }
    q += 6;
    while (*q == ' ')
    {
        ++q;
    }
    return (*q != '\0') ? q : nullptr;
}

bool CanSendPage(const AssistantPageContext& ctx)
{
    return !ctx.onStartPage && ctx.url != nullptr && ctx.url[0] != '\0' && !ctx.lastFetchFailed && !ctx.fetchInFlight;
}

// scheme://host[:port]/path only: userinfo, query and fragment can carry tokens.
void AppendPublicUrl(char* out, u32 cap, u32* pos, const char* url)
{
    u32 start = 0u;
    while (url[start] != '\0' && !(url[start] == ':' && url[start + 1u] == '/' && url[start + 2u] == '/'))
    {
        ++start;
    }
    if (url[start] != '\0')
    {
        start += 3u;
        AppendSlice(out, cap, pos, url, start);
        for (u32 i = start; url[i] != '\0' && url[i] != '/' && url[i] != '?' && url[i] != '#'; ++i)
        {
            if (url[i] == '@')
            {
                start = i + 1u;
            }
        }
    }
    else
    {
        start = 0u;
    }
    for (u32 i = start; url[i] != '\0' && url[i] != '?' && url[i] != '#'; ++i)
    {
        AppendChar(out, cap, pos, url[i]);
    }
}

// The line is `count` plain numbers of one to four digits, joined by one and
// the same '-' or '/', spaced any way, and nothing else but a '?' at the end.
struct JoinedNumbers
{
    u32 count = 0u; // 0: the line is not of that form
    char joint = '\0';
    u32 value[3] = {};
    u32 digits[3] = {};
};

JoinedNumbers ReadJoinedNumbers(const char* q)
{
    JoinedNumbers r{};
    u32 i = 0u;
    for (u32 n = 0u; n < 3u; ++n)
    {
        while (q[i] == ' ')
        {
            ++i;
        }
        for (; IsDigit(q[i]); ++i)
        {
            if (++r.digits[n] > 4u)
            {
                return {};
            }
            r.value[n] = r.value[n] * 10u + static_cast<u32>(q[i] - '0');
        }
        if (r.digits[n] == 0u)
        {
            return {};
        }
        while (q[i] == ' ')
        {
            ++i;
        }
        r.count = n + 1u;
        if (n == 2u || (q[i] != '-' && q[i] != '/') || (r.joint != '\0' && q[i] != r.joint))
        {
            break;
        }
        r.joint = q[i++];
    }
    while (q[i] == '?' || q[i] == ' ')
    {
        ++i;
    }
    return (q[i] == '\0') ? r : JoinedNumbers{};
}

bool IsYear(const JoinedNumbers& n, u32 at)
{
    return n.digits[at] == 4u && n.value[at] >= 1000u && n.value[at] < 3000u;
}

// "2020 - 2024": two years, the earlier one first, are a range to look up. The
// later one first ("2024 - 1990", an age) is a sum.
bool IsYearRange(const JoinedNumbers& n)
{
    return n.count == 2u && n.joint == '-' && IsYear(n, 0u) && IsYear(n, 1u) && n.value[0] < n.value[1];
}

// "2024 - 12 - 25", "25 / 12 / 2024", "12 / 25 / 2024": a year at one end and
// a day and a month in either order.
bool IsDate(const JoinedNumbers& n)
{
    if (n.count != 3u || IsYear(n, 0u) == IsYear(n, 2u))
    {
        return false;
    }
    const u32 a = IsYear(n, 0u) ? n.value[1] : n.value[0];
    const u32 b = IsYear(n, 0u) ? n.value[2] : n.value[1];
    return a >= 1u && b >= 1u && a <= 31u && b <= 31u && (a <= 12u || b <= 12u);
}

// The omnibox hands a line to the Assistant unasked only when the whole line is
// a sum or a conversion. Dates, ranges, ratios ("24/7"), phone numbers, model
// names and bare literals (error codes) stay web searches.
bool IsOmniboxCalculation(const char* q)
{
    char probe[128] = {};
    if (q[0] == '=')
    {
        return TryFormatMathExpression(q, probe, sizeof(probe));
    }
    if (StartsWithCi(q, "what is "))
    {
        return false;
    }
    if ((ContainsCi(q, " to ") || ContainsCi(q, " in ") || ContainsCi(q, " as ")) &&
        (TryFormatBaseConversion(q, probe, sizeof(probe)) || TryFormatUnitConversion(q, probe, sizeof(probe))))
    {
        return true;
    }
    const JoinedNumbers joined = ReadJoinedNumbers(q);
    if (IsYearRange(joined) || IsDate(joined))
    {
        return false;
    }
    // Digits joined only by - / . : (or a leading +) read as a number, not a sum.
    bool compact = true;
    for (u32 i = 0u; compact && q[i] != '\0'; ++i)
    {
        const char c = q[i];
        compact = IsDigit(c) || c == '-' || c == '/' || c == '.' || c == ':' || c == '?' || (c == '+' && i == 0u);
    }
    return !compact && ParsesAsBinaryExpression(q);
}

} // namespace heur
} // namespace

// Legacy 3-arg contract preserved for boot self-tests and context-free callers.
bool AssistantRespond(const char* userMsg, char* out, duetos::u32 cap)
{
    using namespace heur;
    if (out == nullptr || cap == 0u)
    {
        return true;
    }

    char trimmed[kAssistantInputMax] = {};
    TrimCopy(userMsg, trimmed, sizeof(trimmed));

    if (trimmed[0] == '\0' || StrEqCi(trimmed, "help") || StrEq(trimmed, "?"))
    {
        WriteReply(out, cap,
                   "I can: open <url>, summarize page, list links, report page status, convert 0xFF / 256 KiB / 12*34, "
                   "and show DuetOS shortcuts & commands. (local mode - no cloud LLM)");
        return true;
    }

    if (StartsWithCi(trimmed, "open "))
    {
        const char* url = trimmed + 5;
        while (*url == ' ')
        {
            ++url;
        }
        // Preserve exact verbatim URL pass-through when it already looks like a URL/host,
        // while also mapping friendly pin names like `open docs` / `open welcome`.
        if (OmniboxLooksLikeUrl(url))
        {
            u32 pos = 0u;
            AppendLit(out, cap, &pos, "navigate:");
            AppendLit(out, cap, &pos, url);
            return true;
        }
        if (ResolveOpenTarget(url, out, cap))
        {
            return true;
        }
    }

    if (StrEqCi(trimmed, "status") || StrEqCi(trimmed, "arm?"))
    {
        WriteReply(out, cap, "status:requested");
        return true;
    }

    AssistantPageContext emptyCtx{};
    return AssistantRespondWithContext(trimmed, emptyCtx, out, cap);
}

bool AssistantRespondWithContext(const char* userMsg, const AssistantPageContext& ctx, char* out, duetos::u32 cap)
{
    using namespace heur;
    if (out == nullptr || cap == 0u)
    {
        return true;
    }
    out[0] = '\0';

    char q[kAssistantInputMax] = {};
    StripAskPrefix(userMsg, q);
    // "@page" asks for the page to be sent; on this device the page is already here.
    if (const char* page = PageRequestQuestion(q))
    {
        char rest[kAssistantInputMax] = {};
        CopyZ(rest, sizeof(rest), page);
        CopyZ(q, sizeof(q), rest);
    }

    // 1. Help / capabilities summary.
    if (q[0] == '\0' || StrEqCi(q, "help") || StrEq(q, "?") || ContainsCi(q, "what can you do") ||
        StrEqCi(q, "capabilities"))
    {
        u32 o = 0u;
        AppendLit(out, cap, &o,
                  "Assistant capabilities:\n"
                  "- Page: `summarize`, `links`, `headings`, `status`, `diagnose`\n"
                  "- Math & data: `12*34`, `(16+8)*4`, `0xFF`, `0b1010`, `256 KiB`\n"
                  "- DuetOS help: `shortcuts`, `browser shortcuts`, `commands`, `themes`\n"
                  "- Navigate: `open <url|docs|wiki|welcome>`, `search <query>`\n");
        AppendLit(out, cap, &o,
                  ctx.remoteConfigured
                      ? "Remote model on: other questions are sent to it, the question only. Start one with "
                        "`@page ` to send this page's title, address and excerpt with it."
                      : "(Local mode: nothing is sent anywhere unless you open or search.)");
        return true;
    }

    // 2. Navigation & Web Search intents (`open`, `go to`, `visit`, `search`, bare URLs).
    if (StartsWithCi(q, "open "))
    {
        if (ResolveOpenTarget(q + 5, out, cap))
        {
            return true;
        }
    }
    if (StartsWithCi(q, "go to "))
    {
        if (ResolveOpenTarget(q + 6, out, cap))
        {
            return true;
        }
    }
    if (StartsWithCi(q, "visit "))
    {
        if (ResolveOpenTarget(q + 6, out, cap))
        {
            return true;
        }
    }
    if (StartsWithCi(q, "navigate to "))
    {
        if (ResolveOpenTarget(q + 12, out, cap))
        {
            return true;
        }
    }
    if (StartsWithCi(q, "search for ") || StartsWithCi(q, "search ") || StartsWithCi(q, "ddg "))
    {
        const char* term = StartsWithCi(q, "search for ") ? (q + 11) : (StartsWithCi(q, "ddg ") ? (q + 4) : (q + 7));
        while (*term == ' ')
        {
            ++term;
        }
        if (*term != '\0')
        {
            char searchUrl[256] = {};
            u32 o = 0u;
            if (!OmniboxBuildSearchUrl(term, searchUrl, sizeof(searchUrl)))
            {
                AppendLit(out, cap, &o, "That search text is too long.");
                return true;
            }
            AppendLit(out, cap, &o, "navigate:");
            AppendLit(out, cap, &o, searchUrl);
            return true;
        }
    }

    // 3. Base, Unit & Arithmetic/Bitwise expressions (pure integer math, zero FPU).
    if (TryFormatBaseConversion(q, out, cap))
    {
        return true;
    }
    if (TryFormatUnitConversion(q, out, cap))
    {
        return true;
    }
    if (TryFormatMathExpression(q, out, cap))
    {
        return true;
    }

    // Bare typed URL (e.g. `https://example.com` or `example.com`) -> direct navigate intent.
    if (IsStrictTypedDomainOrUrl(q))
    {
        u32 o = 0u;
        AppendLit(out, cap, &o, "navigate:");
        AppendLit(out, cap, &o, q);
        return true;
    }

    // 4. Current-page awareness: Summarize, Links, Headings, Status & Error Diagnosis.
    if (StrEqCi(q, "summarize") || ContainsCi(q, "summarize") || StrEqCi(q, "summary") || StrEqCi(q, "tldr") ||
        StrEqCi(q, "tl;dr") || ContainsCi(q, "what is this page") || ContainsCi(q, "what's on this page") ||
        ContainsCi(q, "about this page") || StrEqCi(q, "read page"))
    {
        FormatPageSummary(ctx, out, cap);
        return true;
    }

    if (StrEqCi(q, "links") || ContainsCi(q, "list links") || ContainsCi(q, "extract links") ||
        ContainsCi(q, "show links") || ContainsCi(q, "page links") || StrEqCi(q, "anchors"))
    {
        FormatPageLinks(ctx, out, cap);
        return true;
    }

    if (StrEqCi(q, "headings") || StrEqCi(q, "outline") || ContainsCi(q, "page headings") || ContainsCi(q, "sections"))
    {
        FormatPageHeadings(ctx, out, cap);
        return true;
    }

    if (StrEqCi(q, "status") || StrEqCi(q, "page status") || StrEqCi(q, "arm?") || StrEqCi(q, "diagnose") ||
        ContainsCi(q, "explain error") || ContainsCi(q, "why did") || ContainsCi(q, "cant reach") ||
        ContainsCi(q, "can't reach") || ContainsCi(q, "not loading") || ContainsCi(q, "certificate") ||
        ContainsCi(q, "tls status") || ContainsCi(q, "security status"))
    {
        FormatPageStatus(ctx, out, cap);
        return true;
    }

    // 5. Accurate DuetOS OS, Browser, Shortcut & Shell Command Reference.
    if (ContainsCi(q, "browser shortcut") || ContainsCi(q, "browser key") || ContainsCi(q, "tab shortcut"))
    {
        WriteReply(out, cap,
                   "Browser shortcuts:\n"
                   "- Ctrl+L / U / Tab: Focus URL bar (Enter fetch, Esc cancel)\n"
                   "- Ctrl+T / Ctrl+W: New tab / Close tab (Ctrl+Tab cycles)\n"
                   "- Alt+Left / Right (or B / F): Back / Forward; Ctrl+R / F5: Reload\n"
                   "- Ctrl+B / Ctrl+H / Ctrl+J: Library Bookmarks / History / Downloads\n"
                   "- M: Bookmark page; S: Save DLNNNN.HTM; n / N: Cycle page links\n"
                   "- Ctrl+Shift+Esc: Instant Privileged-Origin kill switch");
        return true;
    }

    if (IsTopicWordMatch(q, "shortcut") || IsTopicWordMatch(q, "hotkey") || IsTopicWordMatch(q, "keybind") ||
        StrEqCi(q, "keys") || ContainsCi(q, "tiling") || ContainsCi(q, "window key"))
    {
        WriteReply(out, cap,
                   "DuetOS global shortcuts:\n"
                   "- Alt+Space: Command Palette | Ctrl+Space: Quick Search | F1: Help\n"
                   "- Ctrl+Esc: Start Menu | Win+`: Quake Shell | Alt+Tab: Cycle window\n"
                   "- Alt+F4: Close window | Ctrl+Alt+Up/Down: Maximise / Minimise\n"
                   "- Ctrl+Alt+Left/Right: Snap half-screen | Win+T: Toggle BSP tiling\n"
                   "- Win+1..4: Workspaces | Ctrl+Alt+Y (or 1..9): Cycle / pick theme\n"
                   "- Ctrl+Alt+P: Screenshot BMP | Ctrl+Alt+K: Lock screen");
        return true;
    }

    if (ContainsCi(q, "network") || ContainsCi(q, "dns") || ContainsCi(q, "wifi") || ContainsCi(q, "firewall"))
    {
        WriteReply(out, cap,
                   "DuetOS network commands (run in Terminal or Win+` Quake Shell):\n"
                   "- `ifconfig` (`netinfo`) / `nic`: Link, MAC, IPv4, gateway, DNS\n"
                   "- `route -v` / `dhcp [renew]`: Gateway ARP & DHCP lease control\n"
                   "- `nslookup <host>` / `ping <ipv4>`: DNS A-record & ICMP test\n"
                   "- `http <ip> [port [path]]` / `wget <url>`: Raw HTTP fetch\n"
                   "- `firewall [list|stats|log]` / `wg status` / `wifi status`");
        return true;
    }

    if (ContainsCi(q, "theme") || ContainsCi(q, "aero") || ContainsCi(q, "dark mode") || ContainsCi(q, "light mode"))
    {
        WriteReply(out, cap,
                   "DuetOS themes & display:\n"
                   "- Hotkey: `Ctrl+Alt+Y` cycles themes; `Ctrl+Alt+1..9` picks directly\n"
                   "- Shell / Alt+Space (`>theme <name>`): `duet`, `duetlight`, `duetaero`, `duetaerolight`, "
                   "`duetblue`, `duetviolet`, `duetgreen`, `classic`, `highcontrast`\n"
                   "- Display resolution: Settings -> Display (or `mode` / `vbe` in shell)");
        return true;
    }

    if (IsTopicWordMatch(q, "command") || IsTopicWordMatch(q, "shell") || IsTopicWordMatch(q, "terminal") ||
        ContainsCi(q, "peexec") || ContainsCi(q, "linuxexec"))
    {
        WriteReply(out, cap,
                   "DuetOS shell commands (Terminal or Win+` Quake Shell):\n"
                   "- Help & Info: `help [GROUP|CMD|-k WORD]`, `man <cmd>`, `sysinfo`, `uname -a`\n"
                   "- Files & Disk: `ls`, `cat`, `grep`, `find`, `fatls`, `fatcat`, `df`, `mount`\n"
                   "- Tasks & RAM: `ps`, `top`, `resmon`, `mem`, `free`, `heap`, `svc`, `kill <tid>`\n"
                   "- Run binaries: `peexec <path>` (Win32 PE), `linuxexec <path>` (Linux ELF)");
        return true;
    }

    // 6. Honest local-mode catch-all: never hallucinate internet facts.
    u32 o = 0u;
    AppendLit(out, cap, &o,
              ctx.remoteConfigured ? "No on-device answer for that."
                                   : "On-device mode (no cloud LLM) - I won't guess unverified facts.");
    AppendLit(out, cap, &o, " Try `help`, or `search ");
    AppendSlice(out, cap, &o, q, 48u);
    AppendLit(out, cap, &o, "`.");
    return true;
}

bool AssistantIsDeterministicLocalIntent(const char* userMsg)
{
    using namespace heur;
    char q[kAssistantInputMax] = {};
    StripAskPrefix(userMsg, q);
    if (PageRequestQuestion(q) != nullptr)
    {
        return false;
    }
    if (q[0] == '\0' || StrEqCi(q, "help") || StrEq(q, "?") || StrEqCi(q, "clear") || StrEqCi(q, "/clear") ||
        StrEqCi(q, "status") || StrEqCi(q, "arm?"))
    {
        return true;
    }
    if (StartsWithCi(q, "open ") || StartsWithCi(q, "go to ") || StartsWithCi(q, "visit ") ||
        StartsWithCi(q, "navigate to ") || StartsWithCi(q, "search ") || StartsWithCi(q, "ddg ") ||
        IsStrictTypedDomainOrUrl(q))
    {
        return true;
    }
    if (IsLocalCommand(q) || ContainsCi(q, "shortcut") || ContainsCi(q, "hotkey") || ContainsCi(q, "keybind"))
    {
        return true;
    }
    char probe[128] = {};
    return TryFormatBaseConversion(q, probe, sizeof(probe)) || TryFormatUnitConversion(q, probe, sizeof(probe)) ||
           TryFormatMathExpression(q, probe, sizeof(probe));
}

void AssistantBuildRemotePromptWithContext(const char* userMsg, const AssistantPageContext& ctx, char* outPrompt,
                                           duetos::u32 cap)
{
    using namespace heur;
    if (outPrompt == nullptr || cap == 0u)
    {
        return;
    }
    outPrompt[0] = '\0';
    const char* msg = (userMsg != nullptr) ? userMsg : "";
    const char* pageQuestion = PageRequestQuestion(msg);
    u32 o = 0u;
    // The question goes first: a cut prompt loses page text, never the question.
    AppendLit(outPrompt, cap, &o, "User: ");
    AppendLit(outPrompt, cap, &o, (pageQuestion != nullptr) ? pageQuestion : msg);
    if (pageQuestion == nullptr || !CanSendPage(ctx))
    {
        return;
    }
    HtmlDigest d{};
    DigestHtml(ctx.html, ctx.htmlLen, ctx.url, &d);
    AppendLit(outPrompt, cap, &o, "\n[Active DuetOS Browser Page: ");
    if (d.title[0] != '\0')
    {
        AppendLit(outPrompt, cap, &o, d.title);
        AppendLit(outPrompt, cap, &o, " | ");
    }
    AppendPublicUrl(outPrompt, cap, &o, ctx.url);
    AppendLit(outPrompt, cap, &o, "]");
    if (d.excerptLen > 0u)
    {
        AppendLit(outPrompt, cap, &o, "\nExcerpt: ");
        AppendSlice(outPrompt, cap, &o, d.excerpt, 220u);
    }
}

bool OmniboxShouldRouteToAssistant(const char* typed)
{
    using namespace heur;
    if (typed == nullptr)
    {
        return false;
    }
    while (IsSpace(*typed))
    {
        ++typed;
    }
    // Longer than an assistant line: it would be cut, so it is not one.
    if (StrLen32(typed) >= kAssistantInputMax)
    {
        return false;
    }
    char q[kAssistantInputMax] = {};
    TrimCopy(typed, q, sizeof(q));
    if (q[0] == '\0' || OmniboxLooksLikeUrl(q))
    {
        return false;
    }
    if (q[0] == '?')
    {
        return q[1] != '\0';
    }
    if (PageRequestQuestion(q) != nullptr)
    {
        return true;
    }
    // "ask ..." is also English ("ask reddit"): it needs something we can answer.
    if (StartsWithCi(q, "ask ") || StartsWithCi(q, "@ask "))
    {
        char rest[kAssistantInputMax] = {};
        StripAskPrefix(q, rest);
        return IsLocalCommand(rest) || IsOmniboxCalculation(rest);
    }
    return IsOmniboxCalculation(q);
}

OmniboxIntentKind OmniboxClassifyInput(const char* typed)
{
    if (typed == nullptr)
    {
        return OmniboxIntentKind::Empty;
    }
    const char* p = typed;
    while (*p == ' ' || *p == '\t')
    {
        ++p;
    }
    if (*p == '\0')
    {
        return OmniboxIntentKind::Empty;
    }
    if (OmniboxLooksLikeUrl(p))
    {
        return OmniboxIntentKind::Url;
    }
    if (OmniboxShouldRouteToAssistant(p))
    {
        return OmniboxIntentKind::Assistant;
    }
    return OmniboxIntentKind::WebSearch;
}

const char* AssistantChipLabel(duetos::u32 chipIndex, const AssistantPageContext& ctx)
{
    switch (chipIndex)
    {
    case 0u:
        return "Summary";
    case 1u:
        return "Links";
    case 2u:
        if (ctx.lastFetchFailed)
        {
            return "Explain";
        }
        return ctx.onStartPage ? "Docs" : "Status";
    case 3u:
        return "Keys";
    default:
        return "";
    }
}

const char* AssistantChipQuery(duetos::u32 chipIndex, const AssistantPageContext& ctx)
{
    switch (chipIndex)
    {
    case 0u:
        return "summarize page";
    case 1u:
        return "list links";
    case 2u:
        if (ctx.lastFetchFailed)
        {
            return "explain error";
        }
        return ctx.onStartPage ? "open docs" : "page status";
    case 3u:
        return "duetos shortcuts";
    default:
        return "help";
    }
}

// ============================================================================
// AssistantSession Implementation
// ============================================================================

void AssistantSession::EnsureWelcome()
{
    if (messageCount == 0u)
    {
        AppendMessage(AssistantMsgRole::AssistantLocal, heur::kWelcomeBanner);
    }
}

void AssistantSession::ResetConversation()
{
    using namespace heur;
    for (u32 i = 0u; i < kAssistantMaxMessages; ++i)
    {
        messages[i] = AssistantMessage{};
    }
    messageCount = 0u;
    duetos::crypto::VolatileZero(remoteFallback, sizeof(remoteFallback));
    scrollLine = 0u;
    cachedTotalLines = 0u;
    cachedVisibleLines = 0u;
    autoScrollBottom = true;
    EnsureWelcome();
}

void AssistantSession::Scrub()
{
    duetos::crypto::VolatileZero(messages, sizeof(messages));
    messageCount = 0u;
    duetos::crypto::VolatileZero(input, sizeof(input));
    inputLen = 0u;
    caretPos = 0u;
    duetos::crypto::VolatileZero(history, sizeof(history));
    historyCount = 0u;
    historyCursor = 0u;
    duetos::crypto::VolatileZero(draft, sizeof(draft));
    duetos::crypto::VolatileZero(remoteFallback, sizeof(remoteFallback));
    scrollLine = 0u;
    cachedTotalLines = 0u;
    cachedVisibleLines = 0u;
    autoScrollBottom = true;
    inFlight = false;
}

void AssistantSession::SetInput(const char* s)
{
    using namespace heur;
    CopyZ(input, kAssistantInputMax, s);
    inputLen = StrLen32(input);
    caretPos = inputLen;
}

void AssistantSession::ClearInput()
{
    input[0] = '\0';
    inputLen = 0u;
    caretPos = 0u;
    draft[0] = '\0';
    historyCursor = historyCount;
}

bool AssistantSession::InsertChar(char c)
{
    using namespace heur;
    const u8 uc = static_cast<u8>(c);
    if (uc < 0x20u || uc > 0x7Eu || inputLen + 1u >= kAssistantInputMax)
    {
        return false;
    }
    if (caretPos > inputLen)
    {
        caretPos = inputLen;
    }
    for (u32 i = inputLen; i > caretPos; --i)
    {
        input[i] = input[i - 1u];
    }
    input[caretPos] = c;
    ++inputLen;
    ++caretPos;
    input[inputLen] = '\0';
    return true;
}

bool AssistantSession::Backspace()
{
    using namespace heur;
    if (caretPos == 0u || inputLen == 0u)
    {
        return false;
    }
    if (caretPos > inputLen)
    {
        caretPos = inputLen;
    }
    for (u32 i = caretPos - 1u; i < inputLen; ++i)
    {
        input[i] = input[i + 1u];
    }
    --inputLen;
    --caretPos;
    input[inputLen] = '\0';
    return true;
}

bool AssistantSession::DeleteForward()
{
    using namespace heur;
    if (caretPos >= inputLen || inputLen == 0u)
    {
        return false;
    }
    for (u32 i = caretPos; i < inputLen; ++i)
    {
        input[i] = input[i + 1u];
    }
    --inputLen;
    input[inputLen] = '\0';
    return true;
}

bool AssistantSession::FeedChar(char c)
{
    using namespace heur;
    const u8 uc = static_cast<u8>(c);
    if (uc == 0x08u)
    {
        (void)Backspace();
        return true;
    }
    if (uc == 0x7Fu)
    {
        (void)DeleteForward();
        return true;
    }
    if (uc >= 0x20u && uc <= 0x7Eu)
    {
        (void)InsertChar(c);
        return true;
    }
    return false;
}

bool AssistantSession::HistoryPrev()
{
    using namespace heur;
    if (historyCount == 0u)
    {
        return false;
    }
    if (historyCursor >= historyCount)
    {
        CopyZ(draft, kAssistantInputMax, input);
        historyCursor = historyCount - 1u;
    }
    else if (historyCursor > 0u)
    {
        --historyCursor;
    }
    else
    {
        return true;
    }
    SetInput(history[historyCursor]);
    return true;
}

bool AssistantSession::HistoryNext()
{
    if (historyCount == 0u || historyCursor >= historyCount)
    {
        return false;
    }
    ++historyCursor;
    if (historyCursor >= historyCount)
    {
        historyCursor = historyCount;
        SetInput(draft);
    }
    else
    {
        SetInput(history[historyCursor]);
    }
    return true;
}

bool AssistantSession::FeedKey(duetos::u16 keycode)
{
    using namespace heur;
    switch (keycode)
    {
    case kAssistKeyArrowUp:
        return HistoryPrev();
    case kAssistKeyArrowDown:
        return HistoryNext();
    case kAssistKeyArrowLeft:
        if (caretPos > 0u)
        {
            --caretPos;
        }
        return true;
    case kAssistKeyArrowRight:
        if (caretPos < inputLen)
        {
            ++caretPos;
        }
        return true;
    case kAssistKeyHome:
        caretPos = 0u;
        return true;
    case kAssistKeyEnd:
        caretPos = inputLen;
        return true;
    case kAssistKeyDelete:
        (void)DeleteForward();
        return true;
    case kAssistKeyPageUp:
    {
        const i32 step = (cachedVisibleLines > 2u) ? static_cast<i32>(cachedVisibleLines - 1u) : 4;
        ScrollByLines(-step);
        return true;
    }
    case kAssistKeyPageDown:
    {
        const i32 step = (cachedVisibleLines > 2u) ? static_cast<i32>(cachedVisibleLines - 1u) : 4;
        ScrollByLines(step);
        return true;
    }
    default:
        return false;
    }
}

void AssistantSession::AppendMessage(AssistantMsgRole role, const char* text)
{
    using namespace heur;
    if (text == nullptr)
    {
        return;
    }
    if (messageCount >= kAssistantMaxMessages)
    {
        for (u32 i = 1u; i < kAssistantMaxMessages; ++i)
        {
            messages[i - 1u] = messages[i];
        }
        messageCount = kAssistantMaxMessages - 1u;
    }
    AssistantMessage& dst = messages[messageCount++];
    dst = AssistantMessage{};
    dst.role = role;
    CopyZ(dst.text, kAssistantMsgTextCap, text);
    dst.len = StrLen32(dst.text);
    autoScrollBottom = true;
}

void AssistantSession::CommitRemoteReply(const char* replyText, bool fromRemote)
{
    using namespace heur;
    inFlight = false;
    const bool haveText = replyText != nullptr && replyText[0] != '\0';
    const AssistantMsgRole role = fromRemote ? AssistantMsgRole::AssistantRemote : AssistantMsgRole::AssistantLocal;

    AssistantMessage* pending = nullptr;
    u32 noteLen = 0u; // the "what was handed over" line before kThinking
    if (messageCount > 0u)
    {
        AssistantMessage& last = messages[messageCount - 1u];
        const u32 thinkingLen = StrLen32(kThinking);
        if (last.role == AssistantMsgRole::AssistantRemote && last.len >= thinkingLen &&
            StrEq(last.text + last.len - thinkingLen, kThinking))
        {
            pending = &last;
            noteLen = last.len - thinkingLen;
        }
    }

    char text[kAssistantMsgTextCap] = {};
    u32 o = 0u;
    if (fromRemote && haveText && pending != nullptr)
    {
        AppendSlice(text, sizeof(text), &o, pending->text, noteLen);
        AppendLit(text, sizeof(text), &o, replyText);
    }
    else if (haveText)
    {
        // An error from the caller: nothing was handed to the remote model.
        AppendLit(text, sizeof(text), &o, replyText);
    }
    else if (remoteFallback[0] != '\0' && pending != nullptr)
    {
        AppendSlice(text, sizeof(text), &o, pending->text, noteLen);
        AppendLit(text, sizeof(text), &o, "Remote model unavailable; answered on this device.\n");
        AppendLit(text, sizeof(text), &o, remoteFallback);
    }
    else
    {
        AppendLit(text, sizeof(text), &o, "No response received from assistant.");
    }
    duetos::crypto::VolatileZero(remoteFallback, sizeof(remoteFallback));

    if (pending == nullptr)
    {
        AppendMessage(role, text);
    }
    else
    {
        pending->role = role;
        CopyZ(pending->text, kAssistantMsgTextCap, text);
        pending->len = StrLen32(pending->text);
        autoScrollBottom = true;
    }
    duetos::crypto::VolatileZero(text, sizeof(text));
}

duetos::u32 AssistantSession::BuildVisualLines(duetos::u32 maxCols, AssistantVisualLine* outLines, duetos::u32 maxLines,
                                               duetos::u32 firstLine) const
{
    using namespace heur;
    if (maxCols < 4u || messageCount == 0u)
    {
        return 0u;
    }
    if (firstLine == kAssistantLinesTail)
    {
        firstLine = 0u;
        if (outLines != nullptr)
        {
            const u32 all = BuildVisualLines(maxCols, nullptr, 0u, 0u);
            firstLine = (all > maxLines) ? (all - maxLines) : 0u;
        }
    }
    u32 total = 0u;
    auto pushLine = [&](u8 msgIdx, AssistantMsgRole role, u8 isHeader, u16 startOff, u16 len)
    {
        if (outLines != nullptr && total >= firstLine && total - firstLine < maxLines)
        {
            AssistantVisualLine& vl = outLines[total - firstLine];
            vl.msgIndex = msgIdx;
            vl.role = role;
            vl.isHeader = isHeader;
            vl.isLastInBubble = 0u;
            vl.startOff = startOff;
            vl.len = len;
        }
        ++total;
    };

    for (u32 m = 0u; m < messageCount; ++m)
    {
        const AssistantMessage& msg = messages[m];
        const u8 msgIdx = static_cast<u8>(m);

        if (m > 0u)
        {
            pushLine(msgIdx, msg.role, 2u, 0u, 0u); // 1-row spacer between bubbles
        }

        // Role header row inside bubble ("You", "✦ On-Device", "✦ Remote LLM").
        pushLine(msgIdx, msg.role, 1u, 0u, 0u);

        const u32 bodyCols = (msg.role == AssistantMsgRole::User && maxCols > 6u) ? (maxCols - 2u) : maxCols;
        u32 pos = 0u;
        if (msg.len == 0u)
        {
            pushLine(msgIdx, msg.role, 0u, 0u, 0u);
        }
        while (pos < msg.len)
        {
            if (msg.text[pos] == '\n')
            {
                pushLine(msgIdx, msg.role, 0u, static_cast<u16>(pos), 0u);
                ++pos;
                continue;
            }

            // One cell per code point, as the 8x8 font draws it; never split one.
            u32 lineEnd = pos;
            u32 lastSpace = 0xFFFFFFFFu;
            for (u32 cells = 0u; lineEnd < msg.len && msg.text[lineEnd] != '\n' && cells < bodyCols; ++cells)
            {
                if (msg.text[lineEnd] == ' ')
                {
                    lastSpace = lineEnd;
                }
                u32 used = 1u;
                (void)duetos::util::Utf8DecodeNext(msg.text + lineEnd, msg.len - lineEnd, &used);
                lineEnd += used;
            }

            u32 takeLen = lineEnd - pos;
            if (lineEnd < msg.len && msg.text[lineEnd] != '\n' && msg.text[lineEnd] != ' ')
            {
                if (lastSpace != 0xFFFFFFFFu && lastSpace > pos)
                {
                    takeLen = lastSpace - pos;
                }
            }

            pushLine(msgIdx, msg.role, 0u, static_cast<u16>(pos), static_cast<u16>(takeLen));
            pos += takeLen;
            while (pos < msg.len && msg.text[pos] == ' ')
            {
                ++pos;
            }
            if (pos < msg.len && msg.text[pos] == '\n')
            {
                ++pos;
            }
        }

        if (outLines != nullptr && total > firstLine && total - 1u - firstLine < maxLines)
        {
            outLines[total - 1u - firstLine].isLastInBubble = 1u;
        }
    }
    return total;
}

duetos::u32 AssistantSession::ClampScroll(duetos::u32 totalLines, duetos::u32 visibleLines)
{
    using namespace heur;
    cachedTotalLines = totalLines;
    cachedVisibleLines = visibleLines;
    if (visibleLines == 0u || totalLines <= visibleLines)
    {
        scrollLine = 0u;
        return 0u;
    }
    const u32 maxScroll = totalLines - visibleLines;
    if (autoScrollBottom || scrollLine > maxScroll)
    {
        scrollLine = maxScroll;
    }
    return scrollLine;
}

void AssistantSession::ScrollByLines(duetos::i32 deltaLines)
{
    using namespace heur;
    if (deltaLines == 0 || cachedVisibleLines == 0u || cachedTotalLines <= cachedVisibleLines)
    {
        return;
    }
    const u32 maxScroll = cachedTotalLines - cachedVisibleLines;
    i64 target = static_cast<i64>(scrollLine) + static_cast<i64>(deltaLines);
    if (target <= 0)
    {
        scrollLine = 0u;
        autoScrollBottom = false;
    }
    else if (static_cast<u64>(target) >= static_cast<u64>(maxScroll))
    {
        scrollLine = maxScroll;
        autoScrollBottom = true;
    }
    else
    {
        scrollLine = static_cast<u32>(target);
        autoScrollBottom = false;
    }
}

AssistantSubmitKind AssistantSession::SubmitPrompt(const char* prompt, const AssistantPageContext& ctx, char* outNavUrl,
                                                   duetos::u32 navCap, char* outRemotePrompt, duetos::u32 remoteCap)
{
    using namespace heur;
    if (outNavUrl != nullptr && navCap > 0u)
    {
        outNavUrl[0] = '\0';
    }
    if (outRemotePrompt != nullptr && remoteCap > 0u)
    {
        outRemotePrompt[0] = '\0';
    }
    if (inFlight)
    {
        return AssistantSubmitKind::NoOp;
    }

    char trimmed[kAssistantInputMax] = {};
    TrimCopy(prompt, trimmed, sizeof(trimmed));
    if (trimmed[0] == '\0')
    {
        return AssistantSubmitKind::NoOp;
    }

    EnsureWelcome();

    // Push into prompt history (deduplicating consecutive identical entries).
    if (historyCount == 0u || !StrEq(history[historyCount - 1u], trimmed))
    {
        if (historyCount >= kAssistantHistoryCap)
        {
            for (u32 i = 1u; i < kAssistantHistoryCap; ++i)
            {
                CopyZ(history[i - 1u], kAssistantInputMax, history[i]);
            }
            historyCount = kAssistantHistoryCap - 1u;
        }
        CopyZ(history[historyCount++], kAssistantInputMax, trimmed);
    }
    historyCursor = historyCount;
    draft[0] = '\0';

    if (StrEqCi(trimmed, "clear") || StrEqCi(trimmed, "/clear"))
    {
        ResetConversation();
        return AssistantSubmitKind::HandledLocal;
    }

    AppendMessage(AssistantMsgRole::User, trimmed);

    char question[kAssistantInputMax] = {};
    StripAskPrefix(trimmed, question);
    const bool wantsPage = PageRequestQuestion(question) != nullptr;
    if (ctx.remoteConfigured && (wantsPage || !AssistantIsDeterministicLocalIntent(question)) &&
        outRemotePrompt != nullptr && remoteCap > 0u)
    {
        AssistantBuildRemotePromptWithContext(question, ctx, outRemotePrompt, remoteCap);
        // Answered now, while `ctx` still points at the page asked about; shown
        // only if the remote model fails.
        AssistantRespondWithContext(question, ctx, remoteFallback, sizeof(remoteFallback));
        if (StartsWith(remoteFallback, "navigate:"))
        {
            remoteFallback[0] = '\0';
        }
        char pending[128] = {};
        u32 o = 0u;
        AppendLit(pending, sizeof(pending), &o,
                  (wantsPage && CanSendPage(ctx)) ? "[Sending your question and this page's title, address, excerpt]\n"
                                                  : "[Sending your question only]\n");
        AppendLit(pending, sizeof(pending), &o, kThinking);
        AppendMessage(AssistantMsgRole::AssistantRemote, pending);
        inFlight = true;
        return AssistantSubmitKind::DispatchRemote;
    }

    char reply[kAssistantMsgTextCap] = {};
    AssistantRespondWithContext(trimmed, ctx, reply, sizeof(reply));
    if (StartsWith(reply, "navigate:"))
    {
        const char* rawTarget = reply + 9;
        char normalized[256] = {};
        bool okUrl = false;
        if (StrEqCi(rawTarget, "duet://welcome"))
        {
            CopyZ(normalized, sizeof(normalized), "duet://welcome");
            okUrl = true;
        }
        else
        {
            okUrl = OmniboxNormalizeUrl(rawTarget, normalized, static_cast<unsigned>(sizeof(normalized)));
        }

        if (!okUrl)
        {
            AppendMessage(AssistantMsgRole::AssistantLocal, "Navigation error: URL is invalid or too long.");
            return AssistantSubmitKind::HandledLocal;
        }

        if (outNavUrl != nullptr && navCap > 0u)
        {
            CopyZ(outNavUrl, navCap, normalized);
        }
        char confirm[300] = {};
        u32 o = 0u;
        AppendLit(confirm, sizeof(confirm), &o, "Opening ");
        AppendLit(confirm, sizeof(confirm), &o, normalized);
        AppendLit(confirm, sizeof(confirm), &o, " ...");
        AppendMessage(AssistantMsgRole::AssistantLocal, confirm);
        return AssistantSubmitKind::Navigate;
    }

    AppendMessage(AssistantMsgRole::AssistantLocal, reply);
    return AssistantSubmitKind::HandledLocal;
}

AssistantSubmitKind AssistantSession::SubmitCurrentInput(const AssistantPageContext& ctx, char* outNavUrl,
                                                         duetos::u32 navCap, char* outRemotePrompt,
                                                         duetos::u32 remoteCap)
{
    using namespace heur;
    char snapshot[kAssistantInputMax] = {};
    CopyZ(snapshot, sizeof(snapshot), input);
    if (snapshot[0] == '\0' || inFlight)
    {
        return AssistantSubmitKind::NoOp;
    }
    ClearInput();
    return SubmitPrompt(snapshot, ctx, outNavUrl, navCap, outRemotePrompt, remoteCap);
}

} // namespace duetos::apps::browser
