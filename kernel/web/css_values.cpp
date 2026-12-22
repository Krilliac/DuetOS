/*
 * DuetOS — CSS value parsing: colors and lengths. See css.h.
 *
 * Split out of the cascade engine so the color table + the numeric
 * scanners live in one coherent unit. Pure functions, no arena, no
 * allocation — they read a NUL-terminated (or length-bounded) token
 * and fill a small POD. Everything is freestanding; the only kernel
 * dependency is the string helpers.
 */

#include "web/css.h"
#include "web/css_internal.h"

#include "util/string.h"

namespace duetos::web
{

namespace
{

bool IsSpace(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f';
}

char Lower(char c)
{
    if (c >= 'A' && c <= 'Z')
    {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

bool IsDigit(char c)
{
    return c >= '0' && c <= '9';
}

// Parse one hex nibble; returns -1 on non-hex.
int HexNibble(char c)
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    char l = Lower(c);
    if (l >= 'a' && l <= 'f')
    {
        return l - 'a' + 10;
    }
    return -1;
}

// Case-insensitive compare of a token against a lowercase literal,
// where the token may be followed by trailing space/garbage we ignore
// only when `exact` is false. When `exact`, the token must end (NUL).
bool TokEq(const char* tok, const char* lit, bool exact)
{
    u32 i = 0;
    for (; lit[i] != '\0'; ++i)
    {
        if (Lower(tok[i]) != lit[i])
        {
            return false;
        }
    }
    if (exact && tok[i] != '\0')
    {
        return false;
    }
    return true;
}

// Named-color table covering the base HTML colors + common layout/UA colors.
struct NamedColor
{
    const char* name;
    u8 r, g, b;
};

constexpr NamedColor kNamedColors[] = {
    {"black", 0, 0, 0},           {"white", 255, 255, 255},     {"red", 255, 0, 0},
    {"green", 0, 128, 0},         {"lime", 0, 255, 0},          {"blue", 0, 0, 255},
    {"yellow", 255, 255, 0},      {"cyan", 0, 255, 255},        {"aqua", 0, 255, 255},
    {"magenta", 255, 0, 255},     {"fuchsia", 255, 0, 255},     {"gray", 128, 128, 128},
    {"grey", 128, 128, 128},      {"silver", 192, 192, 192},    {"maroon", 128, 0, 0},
    {"olive", 128, 128, 0},       {"navy", 0, 0, 128},          {"teal", 0, 128, 128},
    {"purple", 128, 0, 128},      {"orange", 255, 165, 0},      {"pink", 255, 192, 203},
    {"brown", 165, 42, 42},       {"gold", 255, 215, 0},        {"darkgray", 169, 169, 169},
    {"darkgrey", 169, 169, 169},  {"lightgray", 211, 211, 211}, {"lightgrey", 211, 211, 211},
    {"dodgerblue", 30, 144, 255}, {"steelblue", 70, 130, 180},  {"rebeccapurple", 102, 51, 153},
    {"indigo", 75, 0, 130},       {"violet", 238, 130, 238},    {"coral", 255, 127, 80},
    {"crimson", 220, 20, 60},     {"tomato", 255, 99, 71},
};

// Parse the unsigned integer at *p (advancing *p), clamped to 0..255
// is the caller's job; here we just read the value. Stops at first
// non-digit.
u32 ScanUint(const char*& p)
{
    u32 v = 0;
    while (IsDigit(*p))
    {
        v = v * 10 + static_cast<u32>(*p - '0');
        if (v > 1000000) // saturate; nothing legitimate is this big
        {
            v = 1000000;
        }
        ++p;
    }
    return v;
}

u8 Clamp255(u32 v)
{
    return static_cast<u8>(v > 255 ? 255 : v);
}

// Parse rgb(...) / rgba(...) starting at the '(' content. `hasAlpha`
// selects rgba. Returns true on success.
bool ParseRgbFunc(const char* p, bool hasAlpha, Color& out)
{
    auto skipSep = [&p]()
    {
        while (IsSpace(*p) || *p == ',')
        {
            ++p;
        }
    };

    skipSep();
    if (!IsDigit(*p))
    {
        return false;
    }
    u32 r = ScanUint(p);
    skipSep();
    if (!IsDigit(*p))
    {
        return false;
    }
    u32 g = ScanUint(p);
    skipSep();
    if (!IsDigit(*p))
    {
        return false;
    }
    u32 b = ScanUint(p);

    u8 a = 255;
    if (hasAlpha)
    {
        skipSep();
        // Alpha is 0..1 float. We scan integer part + up to 3 fractional
        // digits and map to 0..255. "1" -> 255, "0" -> 0, "0.5" -> 127.
        if (!IsDigit(*p) && *p != '.')
        {
            return false;
        }
        u32 whole = ScanUint(p);
        u32 milli = 0; // thousandths
        if (*p == '.')
        {
            ++p;
            u32 scale = 100;
            while (IsDigit(*p) && scale > 0)
            {
                milli += static_cast<u32>(*p - '0') * scale;
                scale /= 10;
                ++p;
            }
            while (IsDigit(*p)) // consume excess fractional digits
            {
                ++p;
            }
        }
        u32 alpha1000 = whole >= 1 ? 1000 : milli;
        a = static_cast<u8>((alpha1000 * 255 + 500) / 1000);
    }

    out = Color{Clamp255(r), Clamp255(g), Clamp255(b), a};
    return true;
}

} // namespace

bool ParseColor(const char* s, Color& out)
{
    if (s == nullptr)
    {
        return false;
    }
    // Trim leading space.
    while (IsSpace(*s))
    {
        ++s;
    }
    if (*s == '\0')
    {
        return false;
    }

    // #rgb / #rgba / #rrggbb / #rrggbbaa
    if (*s == '#')
    {
        const char* h = s + 1;
        u32 n = 0;
        while (HexNibble(h[n]) >= 0)
        {
            ++n;
        }
        if (n == 3)
        {
            int r = HexNibble(h[0]);
            int g = HexNibble(h[1]);
            int b = HexNibble(h[2]);
            out = Color{static_cast<u8>(r * 17), static_cast<u8>(g * 17), static_cast<u8>(b * 17), 255};
            return true;
        }
        if (n == 4)
        {
            int r = HexNibble(h[0]);
            int g = HexNibble(h[1]);
            int b = HexNibble(h[2]);
            int a = HexNibble(h[3]);
            out = Color{static_cast<u8>(r * 17), static_cast<u8>(g * 17), static_cast<u8>(b * 17),
                        static_cast<u8>(a * 17)};
            return true;
        }
        if (n == 6)
        {
            int r = HexNibble(h[0]) * 16 + HexNibble(h[1]);
            int g = HexNibble(h[2]) * 16 + HexNibble(h[3]);
            int b = HexNibble(h[4]) * 16 + HexNibble(h[5]);
            out = Color{static_cast<u8>(r), static_cast<u8>(g), static_cast<u8>(b), 255};
            return true;
        }
        if (n == 8)
        {
            int r = HexNibble(h[0]) * 16 + HexNibble(h[1]);
            int g = HexNibble(h[2]) * 16 + HexNibble(h[3]);
            int b = HexNibble(h[4]) * 16 + HexNibble(h[5]);
            int a = HexNibble(h[6]) * 16 + HexNibble(h[7]);
            out = Color{static_cast<u8>(r), static_cast<u8>(g), static_cast<u8>(b), static_cast<u8>(a)};
            return true;
        }
        return false;
    }

    // rgb(...) / rgba(...)
    if (TokEq(s, "rgba", false) && s[4] == '(')
    {
        return ParseRgbFunc(s + 5, true, out);
    }
    if (TokEq(s, "rgb", false) && s[3] == '(')
    {
        return ParseRgbFunc(s + 4, false, out);
    }

    // light-dark(<light>, <dark>): pages are painted on a light canvas (the
    // browser never asks for a dark scheme), so the first colour applies. Both
    // arguments must be colours or the declaration is invalid.
    if (TokEq(s, "light-dark", false) && s[10] == '(')
    {
        const char* args = s + 11;
        char part[2][48];
        u32 lens[2] = {0, 0};
        u32 which = 0;
        u32 depth = 0;
        bool closed = false;
        for (u32 i = 0; args[i] != '\0'; ++i)
        {
            const char ch = args[i];
            if (ch == ')' && depth == 0)
            {
                closed = true;
                break;
            }
            if (ch == ',' && depth == 0)
            {
                if (++which > 1)
                {
                    return false;
                }
                continue;
            }
            depth += (ch == '(') ? 1u : 0u;
            depth -= (ch == ')') ? 1u : 0u;
            if (lens[which] + 1 >= sizeof(part[which]))
            {
                return false;
            }
            part[which][lens[which]++] = ch;
        }
        if (!closed || which != 1)
        {
            return false;
        }
        Color picked[2];
        for (u32 k = 0; k < 2; ++k)
        {
            // Named colours compare to the end of the token: drop the spaces
            // around the comma.
            while (lens[k] > 0 && IsSpace(part[k][lens[k] - 1]))
            {
                --lens[k];
            }
            part[k][lens[k]] = '\0';
            if (!ParseColor(part[k], picked[k]))
            {
                return false;
            }
        }
        out = picked[0];
        return true;
    }

    // transparent keyword
    if (TokEq(s, "transparent", true))
    {
        out = Color{0, 0, 0, 0};
        return true;
    }

    // Named colors.
    for (const NamedColor& nc : kNamedColors)
    {
        if (TokEq(s, nc.name, true))
        {
            out = Color{nc.r, nc.g, nc.b, 255};
            return true;
        }
    }
    return false;
}

// Parse a length token: "12px", "50%", "auto", or a bare number (treated
// as px, matching the leniency layout wants). Returns true on success.
bool ParseLength(const char* s, Length& out)
{
    if (s == nullptr)
    {
        return false;
    }
    while (IsSpace(*s))
    {
        ++s;
    }
    if (TokEq(s, "auto", true))
    {
        out = Length::AutoVal();
        return true;
    }

    bool neg = false;
    if (*s == '-')
    {
        neg = true;
        ++s;
    }
    else if (*s == '+')
    {
        ++s;
    }
    if (!IsDigit(*s) && *s != '.')
    {
        return false;
    }

    const char* p = s;
    const bool hadIntDigit = IsDigit(*p);
    u32 whole = ScanUint(p);
    u32 milli = 0;
    bool hadFracDigit = false;
    if (*p == '.')
    {
        ++p;
        u32 scale = 100;
        while (IsDigit(*p))
        {
            hadFracDigit = true;
            if (scale > 0)
            {
                milli += static_cast<u32>(*p - '0') * scale;
                scale /= 10;
            }
            ++p;
        }
    }
    if (!hadIntDigit && !hadFracDigit)
    {
        return false;
    }

    while (IsSpace(*p))
    {
        ++p;
    }
    if (*p == '%')
    {
        i32 v = static_cast<i32>(whole);
        out = Length{LengthKind::Percent, neg ? -v : v};
        return true;
    }
    if (TokEq(p, "em", true) || TokEq(p, "rem", true))
    {
        u64 px = ((static_cast<u64>(whole) * 1000u + milli) * 16u + 500u) / 1000u;
        if (px > 1000000u)
        {
            px = 1000000u;
        }
        i32 v = static_cast<i32>(px);
        out = Length::Px(neg ? -v : v);
        return true;
    }
    // px or unitless (default to px).
    i32 v = static_cast<i32>(whole);
    out = Length::Px(neg ? -v : v);
    return true;
}

bool ParseFlexFactor(const char* s, u32& out)
{
    if (s == nullptr)
    {
        return false;
    }
    while (IsSpace(*s))
    {
        ++s;
    }
    if (*s == '-')
    {
        return false; // negative flex-grow / flex-shrink is invalid per CSS Flexbox
    }
    if (*s == '+')
    {
        ++s;
    }
    const char* p = s;
    const bool hadIntDigit = IsDigit(*p);
    const u32 whole = ScanUint(p);
    u32 milli = 0;
    bool hadFracDigit = false;
    bool hadNonZeroSubMilli = false;
    if (*p == '.')
    {
        ++p;
        u32 scale = 100;
        while (IsDigit(*p))
        {
            hadFracDigit = true;
            const u32 d = static_cast<u32>(*p - '0');
            if (scale > 0)
            {
                milli += d * scale;
                scale /= 10;
            }
            else if (d != 0)
            {
                hadNonZeroSubMilli = true;
            }
            ++p;
        }
    }
    if (!hadIntDigit && !hadFracDigit)
    {
        return false;
    }
    while (IsSpace(*p))
    {
        ++p;
    }
    if (*p != '\0')
    {
        return false; // trailing unit or garbage — not a bare <number>
    }
    u64 scaled = static_cast<u64>(whole) * static_cast<u64>(kFlexFactorScale) + static_cast<u64>(milli);
    if (scaled == 0 && hadNonZeroSubMilli)
    {
        scaled = 1; // preserve positive non-zero factor
    }
    if (scaled > kMaxFlexFactor)
    {
        scaled = kMaxFlexFactor;
    }
    out = static_cast<u32>(scaled);
    return true;
}

bool ParseStrictNonNegLength(const char* s, Length& out)
{
    if (s == nullptr)
    {
        return false;
    }
    while (IsSpace(*s))
    {
        ++s;
    }
    if (*s == '-')
    {
        return false;
    }
    if (*s == '+')
    {
        ++s;
    }
    const char* p = s;
    const bool hadIntDigit = IsDigit(*p);
    const u32 whole = ScanUint(p);
    u32 milli = 0;
    bool hadFracDigit = false;
    if (*p == '.')
    {
        ++p;
        u32 scale = 100;
        while (IsDigit(*p))
        {
            hadFracDigit = true;
            if (scale > 0)
            {
                milli += static_cast<u32>(*p - '0') * scale;
                scale /= 10;
            }
            ++p;
        }
    }
    if (!hadIntDigit && !hadFracDigit)
    {
        return false;
    }

    auto onlyTrailingSpace = [](const char* q) -> bool
    {
        while (IsSpace(*q))
        {
            ++q;
        }
        return *q == '\0';
    };

    if (*p == '%')
    {
        if (!onlyTrailingSpace(p + 1))
        {
            return false;
        }
        out = Length{LengthKind::Percent, static_cast<i32>(whole)};
        return true;
    }
    if (Lower(p[0]) == 'p' && Lower(p[1]) == 'x' && onlyTrailingSpace(p + 2))
    {
        out = Length::Px(static_cast<i32>(whole));
        return true;
    }
    if (Lower(p[0]) == 'e' && Lower(p[1]) == 'm' && onlyTrailingSpace(p + 2))
    {
        u64 px = ((static_cast<u64>(whole) * 1000u + milli) * 16u + 500u) / 1000u;
        if (px > 1000000u)
        {
            px = 1000000u;
        }
        out = Length::Px(static_cast<i32>(px));
        return true;
    }
    if (Lower(p[0]) == 'r' && Lower(p[1]) == 'e' && Lower(p[2]) == 'm' && onlyTrailingSpace(p + 3))
    {
        u64 px = ((static_cast<u64>(whole) * 1000u + milli) * 16u + 500u) / 1000u;
        if (px > 1000000u)
        {
            px = 1000000u;
        }
        out = Length::Px(static_cast<i32>(px));
        return true;
    }
    // Unitless zero is a valid CSS <length>; non-zero unitless tokens are rejected.
    if (onlyTrailingSpace(p) && whole == 0 && milli == 0)
    {
        out = Length::Px(0);
        return true;
    }
    return false;
}

bool ParseStrictInt(const char* s, i32& out)
{
    if (s == nullptr)
    {
        return false;
    }
    while (IsSpace(*s))
    {
        ++s;
    }
    bool neg = false;
    if (*s == '-')
    {
        neg = true;
        ++s;
    }
    else if (*s == '+')
    {
        ++s;
    }
    if (!IsDigit(*s))
    {
        return false;
    }
    const char* p = s;
    const u32 mag = ScanUint(p);
    while (IsSpace(*p))
    {
        ++p;
    }
    if (*p != '\0')
    {
        return false;
    }
    const i32 v = static_cast<i32>(mag);
    out = neg ? -v : v;
    return true;
}

namespace
{

bool ParseSingleGridTrack(const char* tok, GridTrack& out)
{
    if (tok == nullptr)
    {
        return false;
    }
    while (IsSpace(*tok))
    {
        ++tok;
    }
    if (*tok == '\0')
    {
        return false;
    }
    if (TokEq(tok, "auto", true))
    {
        out = GridTrack{GridTrackKind::Auto, 0};
        return true;
    }
    // Check `<non-neg-number>fr`.
    const char* p = tok;
    if (*p == '+')
    {
        ++p;
    }
    const bool hadInt = IsDigit(*p);
    const u32 whole = ScanUint(p);
    u32 milli = 0;
    bool hadFrac = false;
    bool hadSubMilli = false;
    if (*p == '.')
    {
        ++p;
        u32 scale = 100;
        while (IsDigit(*p))
        {
            hadFrac = true;
            const u32 d = static_cast<u32>(*p - '0');
            if (scale > 0)
            {
                milli += d * scale;
                scale /= 10;
            }
            else if (d != 0)
            {
                hadSubMilli = true;
            }
            ++p;
        }
    }
    if ((hadInt || hadFrac) && Lower(p[0]) == 'f' && Lower(p[1]) == 'r')
    {
        const char* q = p + 2;
        while (IsSpace(*q))
        {
            ++q;
        }
        if (*q == '\0')
        {
            u64 scaled = static_cast<u64>(whole) * static_cast<u64>(kFlexFactorScale) + static_cast<u64>(milli);
            if (scaled == 0 && hadSubMilli)
            {
                scaled = 1;
            }
            if (scaled > kMaxFlexFactor)
            {
                scaled = kMaxFlexFactor;
            }
            out = GridTrack{GridTrackKind::Fr, static_cast<i32>(scaled)};
            return true;
        }
    }
    // Otherwise strict non-negative length/percentage (`px`, `%`, `em`, `rem`, `0`).
    Length l{};
    if (ParseStrictNonNegLength(tok, l))
    {
        if (l.kind == LengthKind::Percent)
        {
            out = GridTrack{GridTrackKind::Percent, l.value};
            return true;
        }
        if (l.kind == LengthKind::Px)
        {
            out = GridTrack{GridTrackKind::Px, l.value};
            return true;
        }
    }
    return false;
}

} // namespace

bool ParseGridTrackList(const char* s, GridTrack* out, u32 cap, u32& countOut)
{
    countOut = 0;
    if (s == nullptr)
    {
        return false;
    }
    const char* p = s;
    while (IsSpace(*p))
    {
        ++p;
    }
    if (*p == '\0')
    {
        return false;
    }
    if (TokEq(p, "none", false))
    {
        const char* q = p + 4;
        while (IsSpace(*q))
        {
            ++q;
        }
        if (*q == '\0')
        {
            countOut = 0;
            return true;
        }
    }

    while (*p != '\0')
    {
        while (*p != '\0' && IsSpace(*p))
        {
            ++p;
        }
        if (*p == '\0')
        {
            break;
        }
        // Check `repeat(<count>, <track-list>)` (case-insensitive).
        if (TokEq(p, "repeat", false) && p[6] == '(')
        {
            p += 7;
            while (IsSpace(*p))
            {
                ++p;
            }
            if (!IsDigit(*p))
            {
                return false;
            }
            const u32 repCount = ScanUint(p);
            if (repCount == 0 || repCount > kMaxGridTracks)
            {
                return false;
            }
            while (IsSpace(*p))
            {
                ++p;
            }
            if (*p != ',')
            {
                return false;
            }
            ++p;
            const char* bodyStart = p;
            while (*p != '\0' && *p != ')')
            {
                if (*p == '(')
                {
                    return false; // nested repeat() not allowed per CSS Grid
                }
                ++p;
            }
            if (*p != ')')
            {
                return false;
            }
            const char* bodyEnd = p;
            ++p; // consume ')'

            // Parse inner track tokens inside repeat().
            GridTrack inner[16]{};
            u32 innerCount = 0;
            const char* q = bodyStart;
            while (q < bodyEnd)
            {
                while (q < bodyEnd && IsSpace(*q))
                {
                    ++q;
                }
                if (q >= bodyEnd)
                {
                    break;
                }
                const char* tb = q;
                while (q < bodyEnd && !IsSpace(*q))
                {
                    ++q;
                }
                const u32 tlen = static_cast<u32>(q - tb);
                if (tlen == 0 || tlen >= 64u || innerCount >= 16u)
                {
                    return false;
                }
                char tok[64];
                for (u32 k = 0; k < tlen; ++k)
                {
                    tok[k] = tb[k];
                }
                tok[tlen] = '\0';
                if (!ParseSingleGridTrack(tok, inner[innerCount]))
                {
                    return false;
                }
                ++innerCount;
            }
            if (innerCount == 0)
            {
                return false;
            }
            for (u32 r = 0; r < repCount; ++r)
            {
                for (u32 k = 0; k < innerCount; ++k)
                {
                    if (countOut < cap)
                    {
                        out[countOut] = inner[k];
                        ++countOut;
                    }
                    else
                    {
                        return true; // cap reached; truncate safely
                    }
                }
            }
            continue;
        }

        // Single track token.
        const char* tb = p;
        while (*p != '\0' && !IsSpace(*p))
        {
            ++p;
        }
        const u32 tlen = static_cast<u32>(p - tb);
        if (tlen == 0 || tlen >= 64u)
        {
            return false;
        }
        char tok[64];
        for (u32 k = 0; k < tlen; ++k)
        {
            tok[k] = tb[k];
        }
        tok[tlen] = '\0';
        GridTrack tr{};
        if (!ParseSingleGridTrack(tok, tr))
        {
            return false;
        }
        if (countOut < cap)
        {
            out[countOut] = tr;
            ++countOut;
        }
    }
    return countOut > 0;
}

bool ParseGridLine(const char* s, GridLine& out)
{
    if (s == nullptr)
    {
        return false;
    }
    while (IsSpace(*s))
    {
        ++s;
    }
    if (*s == '\0')
    {
        return false;
    }
    if (TokEq(s, "auto", false))
    {
        const char* q = s + 4;
        while (IsSpace(*q))
        {
            ++q;
        }
        if (*q == '\0')
        {
            out = GridLine::AutoVal();
            return true;
        }
        return false;
    }
    if (TokEq(s, "span", false) && (s[4] == '\0' || IsSpace(s[4])))
    {
        const char* q = s + 4;
        while (IsSpace(*q))
        {
            ++q;
        }
        if (*q == '\0')
        {
            out = GridLine{GridLineKind::Span, 1};
            return true;
        }
        i32 spanVal = 0;
        if (!ParseStrictInt(q, spanVal) || spanVal <= 0)
        {
            return false;
        }
        if (spanVal > static_cast<i32>(kMaxGridTracks))
        {
            spanVal = static_cast<i32>(kMaxGridTracks);
        }
        out = GridLine{GridLineKind::Span, spanVal};
        return true;
    }
    i32 lineVal = 0;
    if (!ParseStrictInt(s, lineVal) || lineVal == 0)
    {
        return false;
    }
    out = GridLine{GridLineKind::Line, lineVal};
    return true;
}

} // namespace duetos::web
