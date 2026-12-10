#include "web/js/lexer.h"

#include "web/js/arena.h"

/*
 * DuetOS — kernel/web/js: hand-written lexer.
 *
 * Two-pass-free: one forward scan emitting tokens into an arena-backed
 * vector. Numbers and strings are parsed/decoded as they're scanned so
 * the parser sees ready payloads. See lexer.h for the GAP list.
 */

namespace duetos::web::js
{

namespace
{

constexpr u32 kMaxTokens = 65536;
constexpr u32 kMaxTemplateNesting = 16;

struct Scanner
{
    const char* s;
    u32 n;
    u32 pos;
    u32 line;
    Arena& arena;

    bool sawNewline; // pending "a newline preceded the next token"

    // Template-literal interpolation tracking. Each open `${` pushes a
    // frame holding the running `{`/`}` balance of the interpolation
    // body, so a `}` that closes a nested object literal does not end
    // the interpolation prematurely. tmplDepth == 0 means "not inside an
    // interpolation": a `}` then is a plain RBrace.
    u32 tmplBrace[kMaxTemplateNesting];
    u32 tmplDepth;

    bool Eof() const { return pos >= n; }
    char Peek(u32 o = 0) const { return (pos + o < n) ? s[pos + o] : '\0'; }
    char Adv() { return s[pos++]; }
};

bool IsDigit(char c)
{
    return c >= '0' && c <= '9';
}
bool IsHex(char c)
{
    return IsDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
bool IsIdentStart(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
}
bool IsIdentPart(char c)
{
    return IsIdentStart(c) || IsDigit(c);
}

int HexVal(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return c - 'A' + 10;
}

// Decode one UTF-8 sequence at sc.pos+off (no validation beyond shape).
// Returns the byte length (0 if not a well-formed lead/continuation run).
u32 DecodeAt(const Scanner& sc, u32 off, u32& cp)
{
    const u8 b0 = static_cast<u8>(sc.Peek(off));
    if (b0 < 0x80u)
    {
        cp = b0;
        return b0 ? 1u : 0u;
    }
    u32 need = 0;
    if ((b0 & 0xE0u) == 0xC0u)
    {
        need = 1;
        cp = b0 & 0x1Fu;
    }
    else if ((b0 & 0xF0u) == 0xE0u)
    {
        need = 2;
        cp = b0 & 0x0Fu;
    }
    else if ((b0 & 0xF8u) == 0xF0u)
    {
        need = 3;
        cp = b0 & 0x07u;
    }
    else
        return 0;
    for (u32 i = 1; i <= need; ++i)
    {
        const u8 b = static_cast<u8>(sc.Peek(off + i));
        if ((b & 0xC0u) != 0x80u)
            return 0;
        cp = (cp << 6) | (b & 0x3Fu);
    }
    return need + 1;
}

// Unicode whitespace (Zs) plus BOM; the ASCII set is handled inline.
bool IsUnicodeSpace(u32 cp)
{
    return cp == 0xA0u || cp == 0x1680u || (cp >= 0x2000u && cp <= 0x200Au) || cp == 0x202Fu || cp == 0x205Fu ||
           cp == 0x3000u || cp == 0xFEFFu;
}

// Approximate ID_Start/ID_Continue for non-ASCII code points: everything
// except whitespace, line terminators and the punctuation / symbol blocks.
// ZWNJ/ZWJ (U+200C/D) are ID_Continue. See lexer.h.
bool IsUnicodeIdChar(u32 cp)
{
    if (cp < 0x80u || cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu))
        return false;
    if (IsUnicodeSpace(cp) || cp == 0x2028u || cp == 0x2029u)
        return false;
    if (cp == 0x200Cu || cp == 0x200Du)
        return true;
    if (cp >= 0xA1u && cp <= 0xBFu)
        return cp == 0xAAu || cp == 0xB5u || cp == 0xBAu;
    if (cp == 0xD7u || cp == 0xF7u)
        return false;
    struct Range
    {
        u32 lo, hi;
    };
    static const Range kNonId[] = {
        {0x2010u, 0x205Eu},   // general punctuation
        {0x20A0u, 0x20CFu},   // currency symbols
        {0x2100u, 0x214Fu},   // letterlike symbols (approximation: excluded)
        {0x2190u, 0x2BFFu},   // arrows, math operators, technical, box drawing, shapes, dingbats
        {0x2E00u, 0x2E7Fu},   // supplemental punctuation
        {0x3000u, 0x3004u},   // CJK symbols and punctuation (head)
        {0x3008u, 0x3020u},   // CJK brackets
        {0xFE10u, 0xFE1Fu},   // vertical forms
        {0xFE30u, 0xFE4Fu},   // CJK compatibility forms
        {0xFF01u, 0xFF0Fu},   // fullwidth ASCII punctuation
        {0xFFF0u, 0xFFFFu},   // specials
        {0x1F000u, 0x1FAFFu}, // mahjong, cards, emoji, pictographs
    };
    for (const Range& r : kNonId)
        if (cp >= r.lo && cp <= r.hi)
            return false;
    return true;
}

bool IsUtf8LineSep(const Scanner& sc)
{
    return static_cast<u8>(sc.Peek(0)) == 0xE2u && static_cast<u8>(sc.Peek(1)) == 0x80u &&
           (static_cast<u8>(sc.Peek(2)) == 0xA8u || static_cast<u8>(sc.Peek(2)) == 0xA9u);
}

// Skip whitespace + comments, tracking all ES2023 line terminators
// (\n, \r, \r\n, U+2028, U+2029) for ASI (including before postfix ++/--).
// Returns false only on an unterminated block comment.
bool SkipTrivia(Scanner& sc, const char*& err)
{
    for (;;)
    {
        char c = sc.Peek();
        if (c == ' ' || c == '\t' || c == '\v' || c == '\f')
        {
            sc.Adv();
        }
        else if (c == '\n')
        {
            sc.sawNewline = true;
            sc.line++;
            sc.Adv();
        }
        else if (c == '\r')
        {
            sc.sawNewline = true;
            sc.line++;
            sc.Adv();
            if (sc.Peek() == '\n')
                sc.Adv();
        }
        else if (IsUtf8LineSep(sc))
        {
            sc.sawNewline = true;
            sc.line++;
            sc.Adv();
            sc.Adv();
            sc.Adv();
        }
        else if (static_cast<u8>(c) >= 0x80u)
        {
            u32 cp = 0;
            const u32 step = DecodeAt(sc, 0, cp);
            if (step == 0 || !IsUnicodeSpace(cp))
                break;
            for (u32 i = 0; i < step; ++i)
                sc.Adv();
        }
        else if (c == '/' && sc.Peek(1) == '/')
        {
            while (!sc.Eof() && sc.Peek() != '\n' && sc.Peek() != '\r' && !IsUtf8LineSep(sc))
                sc.Adv();
        }
        else if (c == '/' && sc.Peek(1) == '*')
        {
            sc.Adv();
            sc.Adv();
            bool closed = false;
            while (!sc.Eof())
            {
                if (sc.Peek() == '*' && sc.Peek(1) == '/')
                {
                    sc.Adv();
                    sc.Adv();
                    closed = true;
                    break;
                }
                if (sc.Peek() == '\n')
                {
                    sc.sawNewline = true;
                    sc.line++;
                    sc.Adv();
                }
                else if (sc.Peek() == '\r')
                {
                    sc.sawNewline = true;
                    sc.line++;
                    sc.Adv();
                    if (sc.Peek() == '\n')
                        sc.Adv();
                }
                else if (IsUtf8LineSep(sc))
                {
                    sc.sawNewline = true;
                    sc.line++;
                    sc.Adv();
                    sc.Adv();
                    sc.Adv();
                }
                else
                {
                    sc.Adv();
                }
            }
            if (!closed)
            {
                err = "unterminated block comment";
                return false;
            }
        }
        else
        {
            break;
        }
    }
    return true;
}

Tok KeywordKind(const char* p, u32 len)
{
    struct KW
    {
        const char* w;
        u32 l;
        Tok t;
    };
    static const KW table[] = {
        {"var", 3, Tok::KwVar},
        {"let", 3, Tok::KwLet},
        {"const", 5, Tok::KwConst},
        {"function", 8, Tok::KwFunction},
        {"return", 6, Tok::KwReturn},
        {"if", 2, Tok::KwIf},
        {"else", 4, Tok::KwElse},
        {"while", 5, Tok::KwWhile},
        {"for", 3, Tok::KwFor},
        {"break", 5, Tok::KwBreak},
        {"continue", 8, Tok::KwContinue},
        {"true", 4, Tok::KwTrue},
        {"false", 5, Tok::KwFalse},
        {"null", 4, Tok::KwNull},
        {"undefined", 9, Tok::KwUndefined},
        {"typeof", 6, Tok::KwTypeof},
        {"in", 2, Tok::KwIn},
        {"new", 3, Tok::KwNew},
        {"try", 3, Tok::KwTry},
        {"catch", 5, Tok::KwCatch},
        {"finally", 7, Tok::KwFinally},
        {"throw", 5, Tok::KwThrow},
        {"do", 2, Tok::KwDo},
        {"switch", 6, Tok::KwSwitch},
        {"case", 4, Tok::KwCase},
        {"class", 5, Tok::KwClass},
        {"extends", 7, Tok::KwExtends},
        {"super", 5, Tok::KwSuper},
        {"instanceof", 10, Tok::KwInstanceof},
        {"void", 4, Tok::KwVoid},
        {"delete", 6, Tok::KwDelete},
        {"default", 7, Tok::KwDefault},
    };
    for (const KW& k : table)
    {
        if (k.l != len)
            continue;
        bool eq = true;
        for (u32 i = 0; i < len; ++i)
            if (k.w[i] != p[i])
            {
                eq = false;
                break;
            }
        if (eq)
            return k.t;
    }
    return Tok::Ident;
}

// Read a `\uXXXX` or `\u{X...}` escape starting at the backslash.
bool ScanUnicodeEscape(Scanner& sc, u32& cp)
{
    if (sc.Peek() != '\\' || sc.Peek(1) != 'u')
        return false;
    sc.Adv();
    sc.Adv();
    cp = 0;
    if (sc.Peek() == '{')
    {
        sc.Adv();
        u32 digits = 0;
        while (IsHex(sc.Peek()))
        {
            cp = (cp << 4) | static_cast<u32>(HexVal(sc.Adv()));
            if (++digits > 6 || cp > 0x10FFFFu)
                return false;
        }
        if (digits == 0 || sc.Peek() != '}')
            return false;
        sc.Adv();
        return true;
    }
    for (u32 i = 0; i < 4; ++i)
    {
        if (!IsHex(sc.Peek()))
            return false;
        cp = (cp << 4) | static_cast<u32>(HexVal(sc.Adv()));
    }
    return true;
}

u32 EncodeCp(u32 cp, char* out)
{
    if (cp < 0x80u)
    {
        out[0] = static_cast<char>(cp);
        return 1;
    }
    if (cp < 0x800u)
    {
        out[0] = static_cast<char>(0xC0u | (cp >> 6));
        out[1] = static_cast<char>(0x80u | (cp & 0x3Fu));
        return 2;
    }
    if (cp < 0x10000u)
    {
        out[0] = static_cast<char>(0xE0u | (cp >> 12));
        out[1] = static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu));
        out[2] = static_cast<char>(0x80u | (cp & 0x3Fu));
        return 3;
    }
    out[0] = static_cast<char>(0xF0u | (cp >> 18));
    out[1] = static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu));
    out[2] = static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu));
    out[3] = static_cast<char>(0x80u | (cp & 0x3Fu));
    return 4;
}

// Cook the body of a string/template `\u` escape (the backslash and `u`
// already consumed): `XXXX` or `{X...}`. A high surrogate followed by a
// `\uXXXX` low surrogate fuses into one astral code point (4-byte UTF-8);
// a lone half stays a 3-byte WTF-8 sequence (one UTF-16 code unit).
// Never writes more bytes than the escape's source length.
bool CookUnicodeEscape(Scanner& sc, char* buf, u32& out)
{
    u32 cp = 0;
    if (sc.Peek() == '{')
    {
        sc.Adv();
        u32 digits = 0;
        while (IsHex(sc.Peek()))
        {
            cp = (cp << 4) | static_cast<u32>(HexVal(sc.Adv()));
            if (++digits > 6 || cp > 0x10FFFFu)
                return false;
        }
        if (digits == 0 || sc.Peek() != '}')
            return false;
        sc.Adv();
    }
    else
    {
        for (u32 i = 0; i < 4; ++i)
        {
            if (!IsHex(sc.Peek()))
                return false;
            cp = (cp << 4) | static_cast<u32>(HexVal(sc.Adv()));
        }
    }
    if (cp >= 0xD800u && cp <= 0xDBFFu && sc.Peek() == '\\' && sc.Peek(1) == 'u' && IsHex(sc.Peek(2)) &&
        IsHex(sc.Peek(3)) && IsHex(sc.Peek(4)) && IsHex(sc.Peek(5)))
    {
        const u32 lo = (static_cast<u32>(HexVal(sc.Peek(2))) << 12) | (static_cast<u32>(HexVal(sc.Peek(3))) << 8) |
                       (static_cast<u32>(HexVal(sc.Peek(4))) << 4) | static_cast<u32>(HexVal(sc.Peek(5)));
        if (lo >= 0xDC00u && lo <= 0xDFFFu)
        {
            for (u32 i = 0; i < 6; ++i)
                sc.Adv();
            cp = 0x10000u + ((cp - 0xD800u) << 10) + (lo - 0xDC00u);
        }
    }
    out += EncodeCp(cp, buf + out);
    return true;
}

// Scan an IdentifierName at sc.pos: ASCII letters/digits/_/$, non-ASCII
// ID characters (IsUnicodeIdChar) and \u escapes. Without escapes the
// name is the source slice; with escapes it is decoded into the arena.
bool ScanIdentifier(Scanner& sc, const char*& name, u32& nameLen, bool& escaped, const char*& err)
{
    const u32 begin = sc.pos;
    escaped = false;
    bool first = true;
    for (;;)
    {
        const char c = sc.Peek();
        if (first ? IsIdentStart(c) : IsIdentPart(c))
        {
            sc.Adv();
        }
        else if (c == '\\')
        {
            u32 cp = 0;
            if (!ScanUnicodeEscape(sc, cp))
            {
                err = "invalid escape in identifier";
                return false;
            }
            const bool ok = cp < 0x80u
                                ? (first ? IsIdentStart(static_cast<char>(cp)) : IsIdentPart(static_cast<char>(cp)))
                                : IsUnicodeIdChar(cp);
            if (!ok)
            {
                err = "invalid identifier escape";
                return false;
            }
            escaped = true;
        }
        else if (static_cast<u8>(c) >= 0x80u)
        {
            u32 cp = 0;
            const u32 step = DecodeAt(sc, 0, cp);
            if (step == 0 || !IsUnicodeIdChar(cp))
                break;
            for (u32 i = 0; i < step; ++i)
                sc.Adv();
        }
        else
            break;
        first = false;
    }
    if (sc.pos == begin)
    {
        err = "unexpected character";
        return false;
    }
    if (!escaped)
    {
        name = sc.s + begin;
        nameLen = sc.pos - begin;
        return true;
    }
    // Re-walk the slice decoding escapes (decoded text is never longer).
    const u32 rawLen = sc.pos - begin;
    char* buf = static_cast<char*>(sc.arena.Alloc(rawLen + 1, 1));
    if (!buf)
    {
        err = "out of memory in identifier";
        return false;
    }
    Scanner sub{sc.s, sc.pos, begin, sc.line, sc.arena, false, {}, 0};
    u32 out = 0;
    while (!sub.Eof())
    {
        if (sub.Peek() == '\\')
        {
            u32 cp = 0;
            ScanUnicodeEscape(sub, cp);
            out += EncodeCp(cp, buf + out);
        }
        else
            buf[out++] = sub.Adv();
    }
    buf[out] = '\0';
    name = buf;
    nameLen = out;
    return true;
}

// Parse a number starting at sc.pos. Fills the token's numeric fields.
bool ScanNumber(Scanner& sc, Token& t, const char*& err)
{
    const u32 start = sc.pos;
    // hex
    if (sc.Peek() == '0' && (sc.Peek(1) == 'x' || sc.Peek(1) == 'X'))
    {
        sc.Adv();
        sc.Adv();
        if (!IsHex(sc.Peek()))
        {
            err = "invalid hex literal";
            return false;
        }
        static constexpr u64 kSafeMax = (u64(1) << 53);
        u64 v = 0;
        bool overflow = false;
        while (IsHex(sc.Peek()))
        {
            const u32 d = static_cast<u32>(HexVal(sc.Adv()));
            if (!overflow)
            {
                if (v > (kSafeMax - d) / 16u)
                    overflow = true;
                else
                    v = v * 16u + d;
            }
        }
        t.numIsInt = !overflow;
        t.numI = overflow ? 0 : static_cast<i64>(v);
        t.start = sc.s + start;
        t.len = sc.pos - start;
        return true;
    }

    bool isFloat = false;
    while (IsDigit(sc.Peek()))
        sc.Adv();
    if (sc.Peek() == '.' && IsDigit(sc.Peek(1)))
    {
        isFloat = true;
        sc.Adv();
        while (IsDigit(sc.Peek()))
            sc.Adv();
    }
    else if (sc.Peek() == '.' && start == sc.pos)
    {
        // leading-dot form ".5"
        isFloat = true;
        sc.Adv();
        while (IsDigit(sc.Peek()))
            sc.Adv();
    }
    if (sc.Peek() == 'e' || sc.Peek() == 'E')
    {
        isFloat = true;
        sc.Adv();
        if (sc.Peek() == '+' || sc.Peek() == '-')
            sc.Adv();
        if (!IsDigit(sc.Peek()))
        {
            err = "invalid exponent";
            return false;
        }
        while (IsDigit(sc.Peek()))
            sc.Adv();
    }

    t.start = sc.s + start;
    t.len = sc.pos - start;

    if (!isFloat)
    {
        // decimal integer (bounded to +/-2^53; larger integers route through ParseNumberText)
        static constexpr u64 kSafeMax = (u64(1) << 53);
        u64 v = 0;
        bool overflow = false;
        for (u32 i = 0; i < t.len; ++i)
        {
            const u32 d = static_cast<u32>(t.start[i] - '0');
            if (!overflow)
            {
                if (v > (kSafeMax - d) / 10u)
                    overflow = true;
                else
                    v = v * 10u + d;
            }
        }
        t.numIsInt = !overflow;
        t.numI = overflow ? 0 : static_cast<i64>(v);
    }
    else
    {
        t.numIsInt = false; // parser converts via ParseNumberText
    }
    return true;
}

// Scan a quoted string, decoding escapes into the arena.
bool ScanString(Scanner& sc, Token& t, const char*& err)
{
    const char quote = sc.Adv(); // consume opening quote
    // Decode into a temporary growable arena buffer. We over-allocate
    // to the remaining source length (decoded is never longer).
    const u32 maxLen = sc.n - sc.pos;
    char* buf = static_cast<char*>(sc.arena.Alloc(maxLen + 1, 1));
    if (!buf)
    {
        err = "out of memory in string literal";
        return false;
    }
    u32 out = 0;
    while (!sc.Eof())
    {
        char c = sc.Peek();
        if (c == quote)
        {
            sc.Adv();
            buf[out] = '\0';
            t.strData = buf;
            t.strLen = out;
            return true;
        }
        if (c == '\n')
        {
            err = "newline in string literal";
            return false;
        }
        if (c == '\\')
        {
            sc.Adv();
            if (sc.Eof())
            {
                err = "unterminated escape in string literal";
                return false;
            }
            char e = sc.Adv();
            switch (e)
            {
            case 'n':
                buf[out++] = '\n';
                break;
            case 't':
                buf[out++] = '\t';
                break;
            case 'r':
                buf[out++] = '\r';
                break;
            case 'v':
                buf[out++] = '\v';
                break;
            case 'f':
                buf[out++] = '\f';
                break;
            case '0':
                buf[out++] = '\0';
                break;
            case '\\':
                buf[out++] = '\\';
                break;
            case '\'':
                buf[out++] = '\'';
                break;
            case '"':
                buf[out++] = '"';
                break;
            case 'x':
            {
                if (!IsHex(sc.Peek()) || !IsHex(sc.Peek(1)))
                {
                    err = "invalid \\x escape";
                    return false;
                }
                int hi = HexVal(sc.Adv());
                int lo = HexVal(sc.Adv());
                buf[out++] = char((hi << 4) | lo);
                break;
            }
            case 'u':
            {
                if (!CookUnicodeEscape(sc, buf, out))
                {
                    err = "invalid \\u escape";
                    return false;
                }
                break;
            }
            default:
                buf[out++] = e; // unknown escape -> literal char
                break;
            }
        }
        else
        {
            buf[out++] = sc.Adv();
        }
    }
    err = "unterminated string literal";
    return false;
}

// How a template cooked-chunk scan terminated.
enum class TmplStop : u8
{
    Backtick, // reached the closing `  — template literal is complete
    Interp,   // reached ${       — an interpolation follows
    Error,
};

// Scan one cooked chunk of a template literal starting at sc.pos (which
// sits just past the opening ` or the closing } of a prior ${ … }).
// Decodes the same escapes as a single-/double-quoted string but allows
// raw newlines (templates are multi-line). On success fills t.strData /
// t.strLen with the cooked text and reports where it stopped.
TmplStop ScanTemplateChunk(Scanner& sc, Token& t, const char*& err)
{
    const u32 maxLen = sc.n - sc.pos;
    char* buf = static_cast<char*>(sc.arena.Alloc(maxLen + 1, 1));
    if (!buf)
    {
        err = "out of memory in template literal";
        return TmplStop::Error;
    }
    u32 out = 0;
    while (!sc.Eof())
    {
        char c = sc.Peek();
        if (c == '`')
        {
            sc.Adv();
            buf[out] = '\0';
            t.strData = buf;
            t.strLen = out;
            return TmplStop::Backtick;
        }
        if (c == '$' && sc.Peek(1) == '{')
        {
            sc.Adv();
            sc.Adv();
            buf[out] = '\0';
            t.strData = buf;
            t.strLen = out;
            return TmplStop::Interp;
        }
        if (c == '\n')
        {
            sc.sawNewline = true;
            sc.line++;
            buf[out++] = sc.Adv();
            continue;
        }
        if (c == '\\')
        {
            sc.Adv();
            if (sc.Eof())
            {
                err = "unterminated escape in template literal";
                return TmplStop::Error;
            }
            char e = sc.Adv();
            switch (e)
            {
            case 'n':
                buf[out++] = '\n';
                break;
            case 't':
                buf[out++] = '\t';
                break;
            case 'r':
                buf[out++] = '\r';
                break;
            case 'v':
                buf[out++] = '\v';
                break;
            case 'f':
                buf[out++] = '\f';
                break;
            case '0':
                buf[out++] = '\0';
                break;
            case '\\':
                buf[out++] = '\\';
                break;
            case '`':
                buf[out++] = '`';
                break;
            case '$':
                buf[out++] = '$';
                break;
            case '\'':
                buf[out++] = '\'';
                break;
            case '"':
                buf[out++] = '"';
                break;
            case 'x':
            {
                if (!IsHex(sc.Peek()) || !IsHex(sc.Peek(1)))
                {
                    err = "invalid \\x escape";
                    return TmplStop::Error;
                }
                int hi = HexVal(sc.Adv());
                int lo = HexVal(sc.Adv());
                buf[out++] = char((hi << 4) | lo);
                break;
            }
            case 'u':
            {
                if (!CookUnicodeEscape(sc, buf, out))
                {
                    err = "invalid \\u escape";
                    return TmplStop::Error;
                }
                break;
            }
            default:
                buf[out++] = e; // unknown escape -> literal char
                break;
            }
        }
        else
        {
            buf[out++] = sc.Adv();
        }
    }
    err = "unterminated template literal";
    return TmplStop::Error;
}

// A `/` begins a regex literal only where an expression is expected. The
// disambiguation is by the PREVIOUS significant token: after a value
// (identifier, number, string, `)`, `]`, template) a `/` is division;
// everywhere else (statement start, after an operator / `(` / `,` / `=`
// / `return` / etc.) it starts a regex. `Tok::Eof` as the prev (i.e.
// the very first token) also allows a regex.
bool RegexAllowedAfter(Tok prev)
{
    switch (prev)
    {
    // After a value-producing token, `/` is the division operator.
    case Tok::Number:
    case Tok::String:
    case Tok::Ident:
    case Tok::Regex:
    case Tok::TemplateStr:
    case Tok::RParen:
    case Tok::RBracket:
    case Tok::KwTrue:
    case Tok::KwFalse:
    case Tok::KwNull:
    case Tok::KwUndefined:
        return false;
    default:
        // Statement start / after operator / `(` `,` `=` `:` `[` `{` `;`
        // `return` `typeof` `in` `new` … — an expression is expected.
        return true;
    }
}

// Scan a regex literal starting at the opening `/` (already at sc.pos).
// Captures the raw pattern body (between the slashes; escapes left raw —
// the regex compiler decodes them) into the arena and the trailing flag
// run. Tracks character classes so a `/` inside `[...]` does not close the
// literal. Returns false on an unterminated literal / newline inside it.
bool ScanRegex(Scanner& sc, Token& t, const char*& err)
{
    sc.Adv(); // consume opening '/'
    const u32 maxLen = sc.n - sc.pos;
    char* buf = static_cast<char*>(sc.arena.Alloc(maxLen + 1, 1));
    if (!buf)
    {
        err = "out of memory in regex literal";
        return false;
    }
    u32 out = 0;
    bool inClass = false;
    while (!sc.Eof())
    {
        char c = sc.Peek();
        if (c == '\n')
        {
            err = "newline in regex literal";
            return false;
        }
        if (c == '\\')
        {
            // Keep the escape verbatim (two chars) for the regex compiler.
            buf[out++] = sc.Adv();
            if (sc.Eof() || sc.Peek() == '\n')
            {
                err = "unterminated regex escape";
                return false;
            }
            buf[out++] = sc.Adv();
            continue;
        }
        if (c == '[')
            inClass = true;
        else if (c == ']')
            inClass = false;
        else if (c == '/' && !inClass)
        {
            sc.Adv(); // closing '/'
            buf[out] = '\0';
            t.strData = buf;
            t.strLen = out;
            // Trailing flags: a run of identifier chars.
            const char* flagStart = sc.s + sc.pos;
            u32 flagLen = 0;
            while (IsIdentPart(sc.Peek()))
            {
                sc.Adv();
                ++flagLen;
            }
            t.reFlags = flagStart;
            t.reFlagsLen = flagLen;
            return true;
        }
        buf[out++] = sc.Adv();
    }
    err = "unterminated regex literal";
    return false;
}

// Emit one operator/punctuation token, advancing past it.
Tok ScanOperator(Scanner& sc)
{
    char c = sc.Adv();
    char d = sc.Peek();
    switch (c)
    {
    case '(':
        return Tok::LParen;
    case ')':
        return Tok::RParen;
    case '{':
        return Tok::LBrace;
    case '}':
        return Tok::RBrace;
    case '[':
        return Tok::LBracket;
    case ']':
        return Tok::RBracket;
    case ',':
        return Tok::Comma;
    case ';':
        return Tok::Semicolon;
    case ':':
        return Tok::Colon;
    case '.':
        if (d == '.' && sc.Peek(1) == '.')
        {
            sc.Adv();
            sc.Adv();
            return Tok::Ellipsis;
        }
        return Tok::Dot;
    case '?':
        return Tok::Question;
    case '+':
        if (d == '+')
        {
            sc.Adv();
            return Tok::PlusPlus;
        }
        if (d == '=')
        {
            sc.Adv();
            return Tok::PlusEq;
        }
        return Tok::Plus;
    case '-':
        if (d == '-')
        {
            sc.Adv();
            return Tok::MinusMinus;
        }
        if (d == '=')
        {
            sc.Adv();
            return Tok::MinusEq;
        }
        return Tok::Minus;
    case '*':
        if (d == '=')
        {
            sc.Adv();
            return Tok::StarEq;
        }
        return Tok::Star;
    case '/':
        if (d == '=')
        {
            sc.Adv();
            return Tok::SlashEq;
        }
        return Tok::Slash;
    case '%':
        if (d == '=')
        {
            sc.Adv();
            return Tok::PercentEq;
        }
        return Tok::Percent;
    case '=':
        if (d == '=')
        {
            sc.Adv();
            if (sc.Peek() == '=')
            {
                sc.Adv();
                return Tok::EqEqEq;
            }
            return Tok::EqEq;
        }
        if (d == '>')
        {
            sc.Adv();
            return Tok::Arrow;
        }
        return Tok::Assign;
    case '!':
        if (d == '=')
        {
            sc.Adv();
            if (sc.Peek() == '=')
            {
                sc.Adv();
                return Tok::NotEqEq;
            }
            return Tok::NotEq;
        }
        return Tok::Not;
    case '<':
        if (d == '=')
        {
            sc.Adv();
            return Tok::LtEq;
        }
        return Tok::Lt;
    case '>':
        if (d == '=')
        {
            sc.Adv();
            return Tok::GtEq;
        }
        return Tok::Gt;
    case '&':
        if (d == '&')
        {
            sc.Adv();
            return Tok::AndAnd;
        }
        return Tok::Error;
    case '|':
        if (d == '|')
        {
            sc.Adv();
            return Tok::OrOr;
        }
        return Tok::Error;
    default:
        return Tok::Error;
    }
}

} // namespace

TokenStream Lex(const char* src, u32 len, Arena& arena)
{
    TokenStream ts{};
    // Each token consumes at least one source byte; +2 covers the EOF
    // token and rounding. Sizing from `len` instead of kMaxTokens keeps
    // the token buffer proportional to the script (a fixed 65536-slot
    // buffer would be megabytes and exhaust the arena on tiny inputs).
    u64 slots64 = static_cast<u64>(len) + 2u;
    if (slots64 > kMaxTokens)
        slots64 = kMaxTokens;
    const u32 slots = static_cast<u32>(slots64);
    Token* toks = arena.NewArray<Token>(slots);
    if (!toks)
    {
        ts.ok = false;
        ts.errMsg = "out of memory allocating token buffer";
        return ts;
    }

    Scanner sc{src, len, 0, 1, arena, false, {}, 0};
    u32 count = 0;
    bool tokOverflow = false;

    // Scan one template literal beginning just past the opening `.
    // Emits TemplateStr chunks and TemplateExprStart markers; for each
    // ${ it pushes a brace frame so the main loop knows the matching }
    // ends the interpolation (handled below). Returns false on a lexical
    // error (caller has already set ts.* and returns).
    auto beginTemplate = [&](auto&& emitFn) -> bool
    {
        Token chunk{};
        const char* terr = nullptr;
        const u32 rawStart = sc.pos;
        TmplStop stop = ScanTemplateChunk(sc, chunk, terr);
        if (stop == TmplStop::Error)
        {
            ts.ok = false;
            ts.errMsg = terr;
            ts.errLine = sc.line;
            return false;
        }
        // start/len = the RAW source text of the chunk (for String.raw and
        // tagged templates); strData/strLen = the cooked text.
        const u32 rawEnd = sc.pos - (stop == TmplStop::Backtick ? 1u : 2u);
        Token* st = emitFn(Tok::TemplateStr, sc.s + rawStart, rawEnd - rawStart);
        if (st)
        {
            st->strData = chunk.strData;
            st->strLen = chunk.strLen;
        }
        if (stop == TmplStop::Interp)
        {
            emitFn(Tok::TemplateExprStart, sc.s + sc.pos, 0);
            if (sc.tmplDepth < kMaxTemplateNesting)
                sc.tmplBrace[sc.tmplDepth] = 0;
            sc.tmplDepth++;
        }
        return true;
    };

    auto emit = [&](Tok kind, const char* start, u32 tlen) -> Token*
    {
        if (count >= slots)
        {
            tokOverflow = true;
            return nullptr;
        }
        Token& t = toks[count++];
        t.kind = kind;
        t.start = start;
        t.len = tlen;
        t.line = sc.line;
        t.newlineBefore = sc.sawNewline;
        sc.sawNewline = false;
        return &t;
    };

    for (;;)
    {
        const char* err = nullptr;
        if (!SkipTrivia(sc, err))
        {
            ts.ok = false;
            ts.errMsg = err;
            ts.errLine = sc.line;
            return ts;
        }
        if (sc.Eof())
        {
            emit(Tok::Eof, sc.s + sc.pos, 0);
            break;
        }

        char c = sc.Peek();
        const u32 startPos = sc.pos;

        if (IsDigit(c) || (c == '.' && IsDigit(sc.Peek(1))))
        {
            Token tmp{};
            const char* nerr = nullptr;
            if (!ScanNumber(sc, tmp, nerr))
            {
                ts.ok = false;
                ts.errMsg = nerr;
                ts.errLine = sc.line;
                return ts;
            }
            Token* t = emit(Tok::Number, tmp.start, tmp.len);
            if (!t)
                break;
            t->numIsInt = tmp.numIsInt;
            t->numI = tmp.numI;
        }
        else if (c == '"' || c == '\'')
        {
            Token tmp{};
            const char* serr = nullptr;
            if (!ScanString(sc, tmp, serr))
            {
                ts.ok = false;
                ts.errMsg = serr;
                ts.errLine = sc.line;
                return ts;
            }
            Token* t = emit(Tok::String, sc.s + startPos, sc.pos - startPos);
            if (!t)
                break;
            t->strData = tmp.strData;
            t->strLen = tmp.strLen;
        }
        else if (c == '`')
        {
            sc.Adv(); // consume opening `
            if (sc.tmplDepth >= kMaxTemplateNesting)
            {
                ts.ok = false;
                ts.errMsg = "template literals nested too deeply";
                ts.errLine = sc.line;
                return ts;
            }
            if (!beginTemplate(emit))
                return ts;
        }
        else if (IsIdentStart(c) || (c == '\\' && sc.Peek(1) == 'u') || static_cast<u8>(c) >= 0x80u)
        {
            const char* ierr = nullptr;
            const char* name = nullptr;
            u32 nameLen = 0;
            bool escaped = false;
            if (!ScanIdentifier(sc, name, nameLen, escaped, ierr))
            {
                ts.ok = false;
                ts.errMsg = ierr;
                ts.errLine = sc.line;
                return ts;
            }
            // An escaped identifier is never a keyword (ES2023 sec. 12.7.2).
            emit(escaped ? Tok::Ident : KeywordKind(name, nameLen), name, nameLen);
        }
        else if (c == '/' && sc.Peek(1) != '=' && RegexAllowedAfter(count ? toks[count - 1].kind : Tok::Eof))
        {
            // A `/` where an expression is expected starts a regex literal.
            // (`/=` is excluded above so a divide-assign isn't misread.)
            Token tmp{};
            const char* rerr = nullptr;
            if (!ScanRegex(sc, tmp, rerr))
            {
                ts.ok = false;
                ts.errMsg = rerr;
                ts.errLine = sc.line;
                return ts;
            }
            Token* tk = emit(Tok::Regex, sc.s + startPos, sc.pos - startPos);
            if (!tk)
                break;
            tk->strData = tmp.strData;
            tk->strLen = tmp.strLen;
            tk->reFlags = tmp.reFlags;
            tk->reFlagsLen = tmp.reFlagsLen;
        }
        else
        {
            Tok op = ScanOperator(sc);
            if (op == Tok::Error)
            {
                ts.ok = false;
                ts.errMsg = "unexpected character";
                ts.errLine = sc.line;
                return ts;
            }
            // Inside a ${ … } interpolation, a `}` that balances the
            // interpolation body ends it: emit TemplateExprEnd and
            // resume scanning the following cooked chunk instead of a
            // plain RBrace. Braces from nested object literals balance
            // against tmplBrace[top] first.
            if (op == Tok::LBrace && sc.tmplDepth > 0)
            {
                sc.tmplBrace[sc.tmplDepth - 1]++;
                emit(op, sc.s + startPos, sc.pos - startPos);
            }
            else if (op == Tok::RBrace && sc.tmplDepth > 0 && sc.tmplBrace[sc.tmplDepth - 1] == 0)
            {
                emit(Tok::TemplateExprEnd, sc.s + startPos, sc.pos - startPos);
                sc.tmplDepth--;
                if (!beginTemplate(emit))
                    return ts;
            }
            else
            {
                if (op == Tok::RBrace && sc.tmplDepth > 0)
                    sc.tmplBrace[sc.tmplDepth - 1]--;
                emit(op, sc.s + startPos, sc.pos - startPos);
            }
        }
    }

    if (tokOverflow)
    {
        ts.ok = false;
        ts.errMsg = "script exceeds token limit";
        ts.errLine = sc.line;
        return ts;
    }

    ts.tokens = toks;
    ts.count = count;
    ts.ok = true;
    return ts;
}

} // namespace duetos::web::js
