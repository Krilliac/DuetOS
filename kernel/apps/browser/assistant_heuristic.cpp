#include "apps/browser/assistant_backend.h"

#include "apps/browser/omnibox_classify.h"
#include "crypto/wipe.h"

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

constexpr const char kWelcomeBanner[] = "On-device mode (local heuristic - no cloud calls).\n"
                                        "Ask to summarize this page, list links, diagnose errors, "
                                        "evaluate 0xFF / 256 KiB / 12*34, or check DuetOS shortcuts & commands.";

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
    for (u32 i = 0u; i < len && s[i] != '\0' && *pos + 1u < cap; ++i)
    {
        out[(*pos)++] = s[i];
    }
    if (*pos < cap)
    {
        out[*pos] = '\0';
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

bool CheckedNegI64(i64 a, i64* out)
{
    if (a == kMinI64)
    {
        return false;
    }
    *out = -a;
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

bool ParseUnsignedLiteral(const char* s, u32* ioPos, u64* outVal, u32* outBase)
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
            return false; // u64 overflow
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

bool ParseScaledDecimal(const char* s, u32* ioPos, u64* outWhole, u64* outMilli, bool* outHasDot)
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
            return false;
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
    if (!ParseScaledDecimal(p, &pos, &whole, &milli, &hasDot))
    {
        return false;
    }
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
            const char tgt = LowerCh(p[pos]);
            if ((fromC && tgt == 'f') || (!fromC && tgt == 'c'))
            {
                const i64 mVal = (neg ? -1LL : 1LL) * (static_cast<i64>(whole) * 1000LL + static_cast<i64>(milli));
                const i64 resMilli = fromC ? ((mVal * 9LL) / 5LL + 32000LL) : (((mVal - 32000LL) * 5LL) / 9LL);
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
    if (!CheckedMulU64(whole, factor, &totalBytes))
    {
        return false;
    }
    if (hasDot && milli > 0ULL)
    {
        u64 fracPart = 0ULL;
        if (!CheckedMulU64(factor, milli, &fracPart))
        {
            return false;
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
    Syntax = 1,
    DivZero = 2,
    Overflow = 3,
};

struct ExprParser
{
    const char* src = nullptr;
    u32 pos = 0;
    u32 depth = 0;
    bool sawOperator = false;
    bool sawHexOrBin = false;
    bool topDivHasRem = false;
    i64 topDivNum = 0;
    i64 topDivDen = 1;
    ExprErr err = ExprErr::None;

    void SkipWs()
    {
        while (src[pos] == ' ' || src[pos] == '\t')
        {
            ++pos;
        }
    }

    i64 ParseBitOr()
    {
        i64 lhs = ParseBitXor();
        while (err == ExprErr::None)
        {
            SkipWs();
            if (src[pos] == '|' && src[pos + 1u] != '|')
            {
                ++pos;
                sawOperator = true;
                const i64 rhs = ParseBitXor();
                lhs = static_cast<i64>(static_cast<u64>(lhs) | static_cast<u64>(rhs));
            }
            else
            {
                break;
            }
        }
        return lhs;
    }

    i64 ParseBitXor()
    {
        i64 lhs = ParseBitAnd();
        while (err == ExprErr::None)
        {
            SkipWs();
            if (src[pos] == '^')
            {
                ++pos;
                sawOperator = true;
                const i64 rhs = ParseBitAnd();
                lhs = static_cast<i64>(static_cast<u64>(lhs) ^ static_cast<u64>(rhs));
            }
            else
            {
                break;
            }
        }
        return lhs;
    }

    i64 ParseBitAnd()
    {
        i64 lhs = ParseShift();
        while (err == ExprErr::None)
        {
            SkipWs();
            if (src[pos] == '&' && src[pos + 1u] != '&')
            {
                ++pos;
                sawOperator = true;
                const i64 rhs = ParseShift();
                lhs = static_cast<i64>(static_cast<u64>(lhs) & static_cast<u64>(rhs));
            }
            else
            {
                break;
            }
        }
        return lhs;
    }

    i64 ParseShift()
    {
        i64 lhs = ParseAddSub();
        while (err == ExprErr::None)
        {
            SkipWs();
            if (src[pos] == '<' && src[pos + 1u] == '<')
            {
                pos += 2u;
                sawOperator = true;
                const i64 rhs = ParseAddSub();
                if (err != ExprErr::None)
                {
                    return 0;
                }
                if (rhs < 0 || rhs >= 63)
                {
                    err = ExprErr::Overflow;
                    return 0;
                }
                lhs = static_cast<i64>(static_cast<u64>(lhs) << static_cast<u32>(rhs));
            }
            else if (src[pos] == '>' && src[pos + 1u] == '>')
            {
                pos += 2u;
                sawOperator = true;
                const i64 rhs = ParseAddSub();
                if (err != ExprErr::None)
                {
                    return 0;
                }
                if (rhs < 0 || rhs >= 63)
                {
                    err = ExprErr::Overflow;
                    return 0;
                }
                lhs = static_cast<i64>(static_cast<u64>(lhs) >> static_cast<u32>(rhs));
            }
            else
            {
                break;
            }
        }
        return lhs;
    }

    i64 ParseAddSub()
    {
        i64 lhs = ParseMulDiv();
        while (err == ExprErr::None)
        {
            SkipWs();
            const char op = src[pos];
            if (op == '+' || op == '-')
            {
                ++pos;
                sawOperator = true;
                topDivHasRem = false;
                const i64 rhs = ParseMulDiv();
                if (err != ExprErr::None)
                {
                    return 0;
                }
                i64 next = 0;
                const bool ok = (op == '+') ? CheckedAddI64(lhs, rhs, &next) : CheckedSubI64(lhs, rhs, &next);
                if (!ok)
                {
                    err = ExprErr::Overflow;
                    return 0;
                }
                lhs = next;
            }
            else
            {
                break;
            }
        }
        return lhs;
    }

    i64 ParseMulDiv()
    {
        i64 lhs = ParseUnary();
        while (err == ExprErr::None)
        {
            SkipWs();
            const char op = src[pos];
            if (op == '*' || op == '/' || op == '%')
            {
                ++pos;
                sawOperator = true;
                const i64 rhs = ParseUnary();
                if (err != ExprErr::None)
                {
                    return 0;
                }
                if (op == '*')
                {
                    topDivHasRem = false;
                    i64 next = 0;
                    if (!CheckedMulI64(lhs, rhs, &next))
                    {
                        err = ExprErr::Overflow;
                        return 0;
                    }
                    lhs = next;
                }
                else
                {
                    if (rhs == 0)
                    {
                        err = ExprErr::DivZero;
                        return 0;
                    }
                    if (lhs == kMinI64 && rhs == -1)
                    {
                        err = ExprErr::Overflow;
                        return 0;
                    }
                    if (op == '/' && (lhs % rhs) != 0 && depth == 0u)
                    {
                        topDivHasRem = true;
                        topDivNum = lhs;
                        topDivDen = rhs;
                    }
                    else
                    {
                        topDivHasRem = false;
                    }
                    lhs = (op == '/') ? (lhs / rhs) : (lhs % rhs);
                }
            }
            else
            {
                break;
            }
        }
        return lhs;
    }

    i64 ParseUnary()
    {
        if (err != ExprErr::None)
        {
            return 0;
        }
        if (depth >= 24u)
        {
            err = ExprErr::Syntax;
            return 0;
        }
        SkipWs();
        if (src[pos] == '+')
        {
            ++pos;
            ++depth;
            const i64 v = ParseUnary();
            --depth;
            return v;
        }
        if (src[pos] == '-')
        {
            ++pos;
            sawOperator = true;
            ++depth;
            const i64 v = ParseUnary();
            --depth;
            if (err != ExprErr::None)
            {
                return 0;
            }
            i64 neg = 0;
            if (!CheckedNegI64(v, &neg))
            {
                err = ExprErr::Overflow;
                return 0;
            }
            return neg;
        }
        if (src[pos] == '~')
        {
            ++pos;
            sawOperator = true;
            ++depth;
            const i64 v = ParseUnary();
            --depth;
            return static_cast<i64>(~static_cast<u64>(v));
        }
        return ParsePrimary();
    }

    i64 ParsePrimary()
    {
        SkipWs();
        if (src[pos] == '(')
        {
            ++pos;
            ++depth;
            const i64 v = ParseBitOr();
            --depth;
            SkipWs();
            if (src[pos] != ')')
            {
                err = ExprErr::Syntax;
                return 0;
            }
            ++pos;
            return v;
        }
        u64 raw = 0ULL;
        u32 base = 10u;
        if (!ParseUnsignedLiteral(src, &pos, &raw, &base))
        {
            err = ExprErr::Syntax;
            return 0;
        }
        if (base != 10u)
        {
            sawHexOrBin = true;
        }
        if (raw > static_cast<u64>(kMaxI64))
        {
            if (base != 10u)
            {
                return static_cast<i64>(raw);
            }
            err = ExprErr::Overflow;
            return 0;
        }
        return static_cast<i64>(raw);
    }
};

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
    if (*p == '\0')
    {
        return false;
    }

    // Strip optional trailing '?' for questions like "what is 12*34?".
    char cleaned[kAssistantInputMax] = {};
    CopyZ(cleaned, sizeof(cleaned), p);
    u32 clen = StrLen32(cleaned);
    while (clen > 0u && (cleaned[clen - 1u] == ' ' || cleaned[clen - 1u] == '?'))
    {
        cleaned[--clen] = '\0';
    }
    if (clen == 0u)
    {
        return false;
    }

    ExprParser parser{};
    parser.src = cleaned;
    const i64 val = parser.ParseBitOr();
    parser.SkipWs();
    if (parser.src[parser.pos] != '\0')
    {
        return false;
    }
    if (!hadExplicitPrefix && !parser.sawOperator)
    {
        return false;
    }

    if (parser.err == ExprErr::DivZero)
    {
        WriteReply(out, cap, "Math error: division by zero.");
        return true;
    }
    if (parser.err == ExprErr::Overflow)
    {
        WriteReply(out, cap, "Math error: 64-bit integer overflow.");
        return true;
    }
    if (parser.err != ExprErr::None)
    {
        return false;
    }

    u32 o = 0u;
    AppendLit(out, cap, &o, cleaned);
    AppendLit(out, cap, &o, " = ");
    if (parser.topDivHasRem && parser.topDivDen != 0)
    {
        const bool neg = (parser.topDivNum < 0) != (parser.topDivDen < 0);
        const u64 numAbs = AbsI64ToU64(parser.topDivNum);
        const u64 denAbs = AbsI64ToU64(parser.topDivDen);
        const u64 q = numAbs / denAbs;
        const u64 r = numAbs % denAbs;
        const u64 milli = (r * 1000ULL + denAbs / 2ULL) / denAbs;
        if (neg)
        {
            AppendChar(out, cap, &o, '-');
        }
        AppendU64Dec(out, cap, &o, q + (milli >= 1000ULL ? 1ULL : 0ULL));
        const u64 fm = milli % 1000ULL;
        if (fm > 0ULL)
        {
            AppendChar(out, cap, &o, '.');
            AppendChar(out, cap, &o, static_cast<char>('0' + static_cast<u32>((fm / 100ULL) % 10ULL)));
            if ((fm % 100ULL) != 0ULL)
            {
                AppendChar(out, cap, &o, static_cast<char>('0' + static_cast<u32>((fm / 10ULL) % 10ULL)));
                if ((fm % 10ULL) != 0ULL)
                {
                    AppendChar(out, cap, &o, static_cast<char>('0' + static_cast<u32>(fm % 10ULL)));
                }
            }
        }
        AppendLit(out, cap, &o, " (quot ");
        AppendI64Dec(out, cap, &o, val);
        AppendLit(out, cap, &o, ", rem ");
        AppendI64Dec(out, cap, &o, parser.topDivNum % parser.topDivDen);
        AppendChar(out, cap, &o, ')');
        return true;
    }

    if (val >= 0)
    {
        AppendU64Grouped(out, cap, &o, static_cast<u64>(val));
        if (val >= 10 || parser.sawHexOrBin)
        {
            AppendLit(out, cap, &o, " (");
            AppendU64Hex(out, cap, &o, static_cast<u64>(val));
            AppendChar(out, cap, &o, ')');
        }
    }
    else
    {
        AppendI64Dec(out, cap, &o, val);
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

char DecodeHtmlEntity(const char* html, u32 len, u32* ioIdx)
{
    const u32 start = *ioIdx; // points at '&'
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
    *ioIdx = end;

    if (TagMatchesBounded(html, bodyStart, end, "amp"))
    {
        return '&';
    }
    if (TagMatchesBounded(html, bodyStart, end, "lt"))
    {
        return '<';
    }
    if (TagMatchesBounded(html, bodyStart, end, "gt"))
    {
        return '>';
    }
    if (TagMatchesBounded(html, bodyStart, end, "quot"))
    {
        return '"';
    }
    if (TagMatchesBounded(html, bodyStart, end, "apos"))
    {
        return '\'';
    }
    if (TagMatchesBounded(html, bodyStart, end, "nbsp"))
    {
        return ' ';
    }
    if (TagMatchesBounded(html, bodyStart, end, "mdash") || TagMatchesBounded(html, bodyStart, end, "ndash"))
    {
        return '-';
    }
    if (TagMatchesBounded(html, bodyStart, end, "bull") || TagMatchesBounded(html, bodyStart, end, "middot"))
    {
        return '*';
    }
    if (TagMatchesBounded(html, bodyStart, end, "rarr"))
    {
        return '>';
    }
    if (bodyLen >= 2u && html[bodyStart] == '#')
    {
        u32 code = 0u;
        if (html[bodyStart + 1u] == 'x' || html[bodyStart + 1u] == 'X')
        {
            for (u32 k = bodyStart + 2u; k < end; ++k)
            {
                const char c = html[k];
                if (c >= '0' && c <= '9')
                {
                    code = (code << 4u) | static_cast<u32>(c - '0');
                }
                else if (c >= 'a' && c <= 'f')
                {
                    code = (code << 4u) | (10u + static_cast<u32>(c - 'a'));
                }
                else if (c >= 'A' && c <= 'F')
                {
                    code = (code << 4u) | (10u + static_cast<u32>(c - 'A'));
                }
            }
        }
        else
        {
            for (u32 k = bodyStart + 1u; k < end; ++k)
            {
                if (html[k] >= '0' && html[k] <= '9')
                {
                    code = code * 10u + static_cast<u32>(html[k] - '0');
                }
            }
        }
        if (code >= 0x20u && code <= 0x7Eu)
        {
            return static_cast<char>(code);
        }
        if (code == 8212u || code == 8211u)
        {
            return '-';
        }
        return ' ';
    }
    return ' ';
}

void AppendCollapsedChar(char* dst, u32 cap, u32* ioLen, char c)
{
    if (dst == nullptr || cap <= 1u)
    {
        return;
    }
    const u8 uc = static_cast<u8>(c);
    const char norm = (IsSpace(c) || uc < 0x20u || uc > 0x7Eu) ? ' ' : c;
    if (norm == ' ')
    {
        if (*ioLen == 0u || dst[*ioLen - 1u] == ' ')
        {
            return;
        }
    }
    if (*ioLen + 1u < cap)
    {
        dst[(*ioLen)++] = norm;
        dst[*ioLen] = '\0';
    }
}

void TrimTrailingSpace(char* s, u32* ioLen)
{
    while (*ioLen > 0u && s[*ioLen - 1u] == ' ')
    {
        s[--(*ioLen)] = '\0';
    }
}

void ExtractHrefAttr(const char* html, u32 attrStart, u32 tagEnd, char* outHref, u32 outCap)
{
    outHref[0] = '\0';
    u32 i = attrStart;
    while (i < tagEnd)
    {
        while (i < tagEnd && IsSpace(html[i]))
        {
            ++i;
        }
        const u32 nameStart = i;
        while (i < tagEnd && !IsSpace(html[i]) && html[i] != '=' && html[i] != '>')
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
        while (i < tagEnd)
        {
            if (quote != '\0')
            {
                if (html[i] == quote)
                {
                    break;
                }
            }
            else if (IsSpace(html[i]) || html[i] == '>')
            {
                break;
            }
            ++i;
        }
        const u32 valEnd = i;
        if (quote != '\0' && i < tagEnd && html[i] == quote)
        {
            ++i;
        }
        if (TagMatchesBounded(html, nameStart, nameEnd, "href") && valEnd > valStart)
        {
            u32 o = 0u;
            for (u32 k = valStart; k < valEnd && o + 1u < outCap; ++k)
            {
                const u8 uc = static_cast<u8>(html[k]);
                if (uc > 0x20u && uc < 0x7Fu)
                {
                    outHref[o++] = html[k];
                }
            }
            outHref[o] = '\0';
            if (StartsWithCi(outHref, "javascript:") || StartsWithCi(outHref, "data:") ||
                StartsWithCi(outHref, "vbscript:") || outHref[0] == '#')
            {
                outHref[0] = '\0';
            }
            return;
        }
    }
}

void ResolveHrefSimple(const char* baseUrl, const char* rawHref, char* out, u32 cap)
{
    if (out == nullptr || cap == 0u)
    {
        return;
    }
    out[0] = '\0';
    if (rawHref == nullptr || rawHref[0] == '\0')
    {
        return;
    }
    if (StartsWithCi(rawHref, "http://") || StartsWithCi(rawHref, "https://") || StartsWithCi(rawHref, "duet://"))
    {
        CopyZ(out, cap, rawHref);
        return;
    }
    if (baseUrl == nullptr || baseUrl[0] == '\0')
    {
        CopyZ(out, cap, rawHref);
        return;
    }
    // Extract scheme + authority ("https://host:port") from baseUrl.
    u32 schemeEnd = 0u;
    while (baseUrl[schemeEnd] != '\0' &&
           !(baseUrl[schemeEnd] == ':' && baseUrl[schemeEnd + 1u] == '/' && baseUrl[schemeEnd + 2u] == '/'))
    {
        ++schemeEnd;
    }
    if (baseUrl[schemeEnd] == '\0')
    {
        CopyZ(out, cap, rawHref);
        return;
    }
    if (rawHref[0] == '/' && rawHref[1] == '/')
    {
        u32 pos = 0u;
        AppendSlice(out, cap, &pos, baseUrl, schemeEnd + 1u); // "https:"
        AppendLit(out, cap, &pos, rawHref);
        return;
    }
    const u32 authStart = schemeEnd + 3u;
    u32 pathStart = authStart;
    while (baseUrl[pathStart] != '\0' && baseUrl[pathStart] != '/' && baseUrl[pathStart] != '?' &&
           baseUrl[pathStart] != '#')
    {
        ++pathStart;
    }
    if (rawHref[0] == '/')
    {
        u32 pos = 0u;
        AppendSlice(out, cap, &pos, baseUrl, pathStart);
        AppendLit(out, cap, &pos, rawHref);
        return;
    }
    // Relative to directory of baseUrl.
    u32 lastSlash = pathStart;
    for (u32 i = pathStart; baseUrl[i] != '\0' && baseUrl[i] != '?' && baseUrl[i] != '#'; ++i)
    {
        if (baseUrl[i] == '/')
        {
            lastSlash = i;
        }
    }
    u32 pos = 0u;
    if (baseUrl[pathStart] == '\0')
    {
        AppendSlice(out, cap, &pos, baseUrl, pathStart);
        AppendChar(out, cap, &pos, '/');
    }
    else
    {
        AppendSlice(out, cap, &pos, baseUrl, lastSlash + 1u);
    }
    AppendLit(out, cap, &pos, rawHref);
}

void DigestHtml(const char* html, u32 htmlLen, const char* pageUrl, HtmlDigest* out)
{
    *out = HtmlDigest{};
    if (html == nullptr || htmlLen == 0u)
    {
        return;
    }

    bool skipContent = false; // inside <script>/<style>/<noscript>/<template>/<svg>
    const char* skipCloseTag = nullptr;
    bool inTitle = false;
    u32 titleLen = 0u;
    bool inHeading = false;
    u32 headingLen = 0u;
    bool inAnchor = false;
    u32 anchorIdx = 0u;
    u32 anchorLabelLen = 0u;
    bool inWord = false;

    u32 i = 0u;
    while (i < htmlLen)
    {
        if (html[i] == '<')
        {
            inWord = false;
            // HTML comment <!-- ... -->
            if (i + 3u < htmlLen && html[i + 1u] == '!' && html[i + 2u] == '-' && html[i + 3u] == '-')
            {
                i += 4u;
                while (i + 2u < htmlLen && !(html[i] == '-' && html[i + 1u] == '-' && html[i + 2u] == '>'))
                {
                    ++i;
                }
                i = (i + 2u < htmlLen) ? (i + 3u) : htmlLen;
                continue;
            }
            u32 tagEnd = i + 1u;
            while (tagEnd < htmlLen && html[tagEnd] != '>')
            {
                ++tagEnd;
            }
            u32 p = i + 1u;
            while (p < tagEnd && IsSpace(html[p]))
            {
                ++p;
            }
            bool closing = false;
            if (p < tagEnd && html[p] == '/')
            {
                closing = true;
                ++p;
                while (p < tagEnd && IsSpace(html[p]))
                {
                    ++p;
                }
            }
            const u32 nameStart = p;
            while (p < tagEnd && !IsSpace(html[p]) && html[p] != '/' && html[p] != '>')
            {
                ++p;
            }
            const u32 nameEnd = p;

            if (skipContent)
            {
                if (closing && skipCloseTag != nullptr && TagMatchesBounded(html, nameStart, nameEnd, skipCloseTag))
                {
                    skipContent = false;
                    skipCloseTag = nullptr;
                }
                i = (tagEnd < htmlLen) ? (tagEnd + 1u) : htmlLen;
                continue;
            }

            if (!closing)
            {
                if (TagMatchesBounded(html, nameStart, nameEnd, "script"))
                {
                    skipContent = true;
                    skipCloseTag = "script";
                }
                else if (TagMatchesBounded(html, nameStart, nameEnd, "style"))
                {
                    skipContent = true;
                    skipCloseTag = "style";
                }
                else if (TagMatchesBounded(html, nameStart, nameEnd, "noscript"))
                {
                    skipContent = true;
                    skipCloseTag = "noscript";
                }
                else if (TagMatchesBounded(html, nameStart, nameEnd, "template"))
                {
                    skipContent = true;
                    skipCloseTag = "template";
                }
                else if (TagMatchesBounded(html, nameStart, nameEnd, "svg"))
                {
                    skipContent = true;
                    skipCloseTag = "svg";
                }
                else if (TagMatchesBounded(html, nameStart, nameEnd, "title"))
                {
                    inTitle = true;
                    titleLen = 0u;
                }
                else if (TagMatchesBounded(html, nameStart, nameEnd, "h1") ||
                         TagMatchesBounded(html, nameStart, nameEnd, "h2") ||
                         TagMatchesBounded(html, nameStart, nameEnd, "h3") ||
                         TagMatchesBounded(html, nameStart, nameEnd, "h4"))
                {
                    if (out->headingCount < 4u)
                    {
                        inHeading = true;
                        headingLen = 0u;
                    }
                    AppendCollapsedChar(out->excerpt, sizeof(out->excerpt), &out->excerptLen, ' ');
                }
                else if (TagMatchesBounded(html, nameStart, nameEnd, "a"))
                {
                    char rawHref[192] = {};
                    ExtractHrefAttr(html, nameEnd, tagEnd, rawHref, sizeof(rawHref));
                    if (rawHref[0] != '\0')
                    {
                        ++out->totalLinksFound;
                        if (out->linkExtracted < 8u)
                        {
                            inAnchor = true;
                            anchorIdx = out->linkExtracted++;
                            anchorLabelLen = 0u;
                            ResolveHrefSimple(pageUrl, rawHref, out->linkHrefs[anchorIdx],
                                              sizeof(out->linkHrefs[anchorIdx]));
                        }
                    }
                }
                else if (TagMatchesBounded(html, nameStart, nameEnd, "p") ||
                         TagMatchesBounded(html, nameStart, nameEnd, "br") ||
                         TagMatchesBounded(html, nameStart, nameEnd, "li") ||
                         TagMatchesBounded(html, nameStart, nameEnd, "div") ||
                         TagMatchesBounded(html, nameStart, nameEnd, "tr"))
                {
                    AppendCollapsedChar(out->excerpt, sizeof(out->excerpt), &out->excerptLen, ' ');
                }
            }
            else
            {
                if (TagMatchesBounded(html, nameStart, nameEnd, "title"))
                {
                    TrimTrailingSpace(out->title, &titleLen);
                    inTitle = false;
                }
                else if (inHeading && (TagMatchesBounded(html, nameStart, nameEnd, "h1") ||
                                       TagMatchesBounded(html, nameStart, nameEnd, "h2") ||
                                       TagMatchesBounded(html, nameStart, nameEnd, "h3") ||
                                       TagMatchesBounded(html, nameStart, nameEnd, "h4")))
                {
                    TrimTrailingSpace(out->headings[out->headingCount], &headingLen);
                    if (headingLen > 0u)
                    {
                        ++out->headingCount;
                    }
                    inHeading = false;
                    AppendCollapsedChar(out->excerpt, sizeof(out->excerpt), &out->excerptLen, ' ');
                }
                else if (inAnchor && TagMatchesBounded(html, nameStart, nameEnd, "a"))
                {
                    TrimTrailingSpace(out->linkLabels[anchorIdx], &anchorLabelLen);
                    inAnchor = false;
                }
                else if (TagMatchesBounded(html, nameStart, nameEnd, "p") ||
                         TagMatchesBounded(html, nameStart, nameEnd, "li") ||
                         TagMatchesBounded(html, nameStart, nameEnd, "div"))
                {
                    AppendCollapsedChar(out->excerpt, sizeof(out->excerpt), &out->excerptLen, ' ');
                }
            }

            i = (tagEnd < htmlLen) ? (tagEnd + 1u) : htmlLen;
            continue;
        }

        if (skipContent)
        {
            ++i;
            continue;
        }

        char ch = html[i];
        if (ch == '&')
        {
            ch = DecodeHtmlEntity(html, htmlLen, &i);
        }
        ++i;

        if (inTitle)
        {
            AppendCollapsedChar(out->title, sizeof(out->title), &titleLen, ch);
            continue;
        }

        const bool ws = IsSpace(ch) || static_cast<u8>(ch) < 0x20u || static_cast<u8>(ch) > 0x7Eu;
        if (!ws)
        {
            if (!inWord)
            {
                inWord = true;
                ++out->wordCount;
            }
        }
        else
        {
            inWord = false;
        }

        if (inHeading && out->headingCount < 4u)
        {
            AppendCollapsedChar(out->headings[out->headingCount], sizeof(out->headings[0]), &headingLen, ch);
        }
        if (inAnchor && anchorIdx < 8u)
        {
            AppendCollapsedChar(out->linkLabels[anchorIdx], sizeof(out->linkLabels[0]), &anchorLabelLen, ch);
        }
        AppendCollapsedChar(out->excerpt, sizeof(out->excerpt), &out->excerptLen, ch);
    }

    TrimTrailingSpace(out->excerpt, &out->excerptLen);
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

    if (ContainsCi(st, "DNS"))
    {
        AppendLit(out, cap, &o,
                  "\nCause: DNS name lookup returned no A record (NXDOMAIN or offline resolver).\n"
                  "Fix: Check domain spelling, or open Quake Shell (Win+`) and run `ifconfig`, `route`, or "
                  "`nslookup example.com`.");
    }
    else if (ContainsCi(st, "TLS") || ContainsCi(st, "certificate"))
    {
        AppendLit(out, cap, &o,
                  "\nCause: HTTPS TLS handshake or X.509 certificate chain/revocation check failed.\n"
                  "Note: DuetOS verifies real Mozilla NSS roots + OCSP/CRL and never downgrades HTTPS to HTTP.");
    }
    else if (ContainsCi(st, "TCP") || ContainsCi(st, "connect"))
    {
        AppendLit(out, cap, &o,
                  "\nCause: Remote host refused or timed out on the TCP handshake.\n"
                  "Fix: Verify host/port and check `firewall stats` or `nic` in Terminal.");
    }
    else if (ContainsCi(st, "bad URL"))
    {
        AppendLit(out, cap, &o, "\nCause: Malformed URL. Try `https://example.com` or `open welcome`.");
    }
    else if (ctx.statusCode >= 400u)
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
                   "Pins: Home (example.com), Docs (DuckDuckGo Lite), GitHub, Wiki.\n"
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
        AppendLit(out, cap, &o, " (64 KiB cap)");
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
        if (d.excerptLen + 2u >= sizeof(d.excerpt))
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
        WriteReply(out, cap,
                   "Start Page shortcuts:\n"
                   "1. [Home] https://example.com\n"
                   "2. [Docs] https://lite.duckduckgo.com/lite/\n"
                   "3. [GitHub] https://github.com/Krilliac/DuetOS\n"
                   "4. [Wiki] https://en.wikipedia.org/wiki/Main_Page\n"
                   "5. [Demo] duet://welcome (`open welcome`)");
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
    if (StrEqCi(target, "home") || StrEqCi(target, "example"))
    {
        mapped = "https://example.com";
    }
    else if (StrEqCi(target, "docs") || StrEqCi(target, "doc") || StrEqCi(target, "search"))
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
    TrimCopy(userMsg, q, sizeof(q));
    if (q[0] == '?' && q[1] != '\0')
    {
        char sub[kAssistantInputMax] = {};
        TrimCopy(q + 1, sub, sizeof(sub));
        CopyZ(q, sizeof(q), sub);
    }
    else if (StartsWithCi(q, "ask "))
    {
        char sub[kAssistantInputMax] = {};
        TrimCopy(q + 4, sub, sizeof(sub));
        CopyZ(q, sizeof(q), sub);
    }

    // 1. Help / capabilities summary.
    if (q[0] == '\0' || StrEqCi(q, "help") || StrEq(q, "?") || ContainsCi(q, "what can you do") ||
        StrEqCi(q, "capabilities"))
    {
        WriteReply(out, cap,
                   "Local on-device assistant capabilities:\n"
                   "- Page: `summarize`, `links`, `headings`, `status`, `diagnose`\n"
                   "- Math & data: `12*34`, `(16+8)*4`, `0xFF`, `0b1010`, `256 KiB`\n"
                   "- DuetOS help: `shortcuts`, `browser shortcuts`, `commands`, `themes`\n"
                   "- Navigate: `open <url|docs|wiki|welcome>`, `search <query>`\n"
                   "(open <url> & local mode - zero external data sent)");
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
    AppendLit(out, cap, &o, "On-device mode (no cloud LLM) - I won't guess unverified facts. Try `help`, or `search ");
    AppendSlice(out, cap, &o, q, 48u);
    AppendLit(out, cap, &o, "`.");
    return true;
}

bool AssistantIsDeterministicLocalIntent(const char* userMsg)
{
    using namespace heur;
    char q[kAssistantInputMax] = {};
    TrimCopy(userMsg, q, sizeof(q));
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
    char probe[128] = {};
    if (TryFormatBaseConversion(q, probe, sizeof(probe)) || TryFormatUnitConversion(q, probe, sizeof(probe)) ||
        TryFormatMathExpression(q, probe, sizeof(probe)))
    {
        return true;
    }
    return false;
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
    u32 o = 0u;
    if (!ctx.onStartPage && ctx.url != nullptr && ctx.url[0] != '\0')
    {
        HtmlDigest d{};
        DigestHtml(ctx.html, ctx.htmlLen, ctx.url, &d);
        AppendLit(outPrompt, cap, &o, "[Active DuetOS Browser Page: ");
        if (d.title[0] != '\0')
        {
            AppendLit(outPrompt, cap, &o, d.title);
            AppendLit(outPrompt, cap, &o, " | ");
        }
        AppendLit(outPrompt, cap, &o, ctx.url);
        AppendLit(outPrompt, cap, &o, "]\n");
        if (d.excerptLen > 0u)
        {
            AppendLit(outPrompt, cap, &o, "Excerpt: ");
            AppendSlice(outPrompt, cap, &o, d.excerpt, 220u);
            AppendChar(outPrompt, cap, &o, '\n');
        }
    }
    AppendLit(outPrompt, cap, &o, "User: ");
    AppendLit(outPrompt, cap, &o, (userMsg != nullptr) ? userMsg : "");
}

const char* AssistantChipLabel(duetos::u32 chipIndex, const AssistantPageContext& ctx)
{
    switch (chipIndex)
    {
    case 0u:
        return "Summarize";
    case 1u:
        return "Links";
    case 2u:
        if (ctx.lastFetchFailed)
        {
            return "Diagnose";
        }
        return ctx.onStartPage ? "Open Docs" : "Status";
    case 3u:
        return "Shortcuts";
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
    const char* safeText =
        (replyText != nullptr && replyText[0] != '\0') ? replyText : "No response received from assistant.";
    const AssistantMsgRole role = fromRemote ? AssistantMsgRole::AssistantRemote : AssistantMsgRole::AssistantLocal;
    if (messageCount > 0u && StrEq(messages[messageCount - 1u].text, "Thinking..."))
    {
        AssistantMessage& last = messages[messageCount - 1u];
        last.role = role;
        CopyZ(last.text, kAssistantMsgTextCap, safeText);
        last.len = StrLen32(last.text);
        autoScrollBottom = true;
        return;
    }
    AppendMessage(role, safeText);
}

duetos::u32 AssistantSession::BuildVisualLines(duetos::u32 maxCols, AssistantVisualLine* outLines,
                                               duetos::u32 maxLines) const
{
    using namespace heur;
    if (maxCols < 4u || messageCount == 0u)
    {
        return 0u;
    }
    u32 total = 0u;
    auto pushLine = [&](u8 msgIdx, AssistantMsgRole role, u8 isHeader, u16 startOff, u16 len)
    {
        if (outLines != nullptr && total < maxLines)
        {
            AssistantVisualLine& vl = outLines[total];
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

            u32 lineEnd = pos;
            u32 lastSpace = 0xFFFFFFFFu;
            while (lineEnd < msg.len && msg.text[lineEnd] != '\n' && (lineEnd - pos) < bodyCols)
            {
                if (msg.text[lineEnd] == ' ')
                {
                    lastSpace = lineEnd;
                }
                ++lineEnd;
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

        if (outLines != nullptr && total > 0u)
        {
            const u32 lastIdx = (total - 1u < maxLines) ? (total - 1u) : (maxLines - 1u);
            if (outLines[lastIdx].msgIndex == msgIdx && outLines[lastIdx].isHeader != 2u)
            {
                outLines[lastIdx].isLastInBubble = 1u;
            }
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

    if (ctx.remoteConfigured && !AssistantIsDeterministicLocalIntent(trimmed) && outRemotePrompt != nullptr &&
        remoteCap > 0u)
    {
        AssistantBuildRemotePromptWithContext(trimmed, ctx, outRemotePrompt, remoteCap);
        AppendMessage(AssistantMsgRole::AssistantRemote, "Thinking...");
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
