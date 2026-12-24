#include "web/js/lexer.h"

#include "web/js/arena.h"

/*
 * DuetOS — kernel/web/js: hand-written lexer.
 *
 * Two passes of the same scan. The first only counts tokens and allocates
 * nothing; the second fills a token array of that exact size, taken from the
 * top end of the arena so that the parser's nodes can grow below it and
 * ParseScript can give it back. A page's scripts share one small arena, so
 * nothing here may be sized from the source length. Numbers and strings are
 * decoded as they're scanned so the parser sees ready payloads. See lexer.h
 * for the GAP list.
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
    bool counting; // first pass: decode nothing, allocate nothing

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

// Where decoded literal text goes. Without a buffer it only measures, so a
// literal is walked once for its length and once into an exact allocation.
struct TextSink
{
    char* buf;
    u32 len;

    void Put(char c)
    {
        if (buf)
            buf[len] = c;
        ++len;
    }
    void PutCp(u32 cp)
    {
        char enc[4];
        const u32 n = EncodeCp(cp, enc);
        for (u32 i = 0; i < n; ++i)
            Put(enc[i]);
    }
};

// Cook the body of a string/template `\u` escape (the backslash and `u`
// already consumed): `XXXX` or `{X...}`. A high surrogate followed by a
// `\uXXXX` low surrogate fuses into one astral code point (4-byte UTF-8);
// a lone half stays a 3-byte WTF-8 sequence (one UTF-16 code unit).
bool CookUnicodeEscape(Scanner& sc, TextSink& out)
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
    out.PutCp(cp);
    return true;
}

// Cook one escape of a string or template literal; the backslash is consumed.
bool CookEscape(Scanner& sc, TextSink& out, const char*& err)
{
    const char e = sc.Adv();
    switch (e)
    {
    case 'n':
        out.Put('\n');
        break;
    case 't':
        out.Put('\t');
        break;
    case 'r':
        out.Put('\r');
        break;
    case 'v':
        out.Put('\v');
        break;
    case 'f':
        out.Put('\f');
        break;
    case '0':
        out.Put('\0');
        break;
    case 'x':
    {
        if (!IsHex(sc.Peek()) || !IsHex(sc.Peek(1)))
        {
            err = "invalid \\x escape";
            return false;
        }
        const int hi = HexVal(sc.Adv());
        const int lo = HexVal(sc.Adv());
        out.PutCp(static_cast<u32>((hi << 4) | lo)); // a code unit, not a byte
        break;
    }
    case 'u':
        if (!CookUnicodeEscape(sc, out))
        {
            err = "invalid \\u escape";
            return false;
        }
        break;
    // A line continuation: backslash and line terminator add nothing.
    case '\r':
        if (sc.Peek() == '\n')
            sc.Adv();
        sc.line++;
        break;
    case '\n':
        sc.line++;
        break;
    default:
        if (static_cast<u8>(e) == 0xE2u && static_cast<u8>(sc.Peek()) == 0x80u &&
            (static_cast<u8>(sc.Peek(1)) == 0xA8u || static_cast<u8>(sc.Peek(1)) == 0xA9u)) // U+2028 / U+2029
        {
            sc.Adv();
            sc.Adv();
            sc.line++;
            break;
        }
        out.Put(e); // quotes, backslash, `$`, unknown escapes: the character itself
        break;
    }
    return true;
}

// Scan an IdentifierName at sc.pos: ASCII letters/digits/_/$, non-ASCII
// ID characters (IsUnicodeIdChar) and \u escapes. Without escapes the
// name is the source slice; with escapes it is decoded into the arena
// (not in the counting pass, where only the token matters).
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
    name = sc.s + begin;
    nameLen = sc.pos - begin;
    if (!escaped || sc.counting)
        return true;
    // Re-walk the slice decoding escapes: once to measure, once to write.
    char* buf = nullptr;
    u32 decoded = 0;
    for (u32 pass = 0; pass < 2; ++pass)
    {
        TextSink out{buf, 0};
        Scanner sub{sc.s, sc.pos, begin, sc.line, sc.arena, false, false, {}, 0};
        while (!sub.Eof())
        {
            u32 cp = 0;
            if (sub.Peek() != '\\')
                out.Put(sub.Adv());
            else if (ScanUnicodeEscape(sub, cp))
                out.PutCp(cp);
        }
        if (buf)
            break;
        decoded = out.len;
        buf = static_cast<char*>(sc.arena.Alloc(static_cast<u64>(decoded) + 1u, 1));
        if (!buf)
        {
            err = "out of memory in identifier";
            return false;
        }
    }
    name = buf;
    nameLen = decoded;
    return true;
}

// Consume a run of digits of `radix`, with single `_` separators between them.
bool ScanDigits(Scanner& sc, u32 radix, bool& separated, const char*& err)
{
    const auto isDigitAt = [&sc, radix](u32 off)
    { return IsHex(sc.Peek(off)) && static_cast<u32>(HexVal(sc.Peek(off))) < radix; };

    bool afterDigit = false;
    while (isDigitAt(0) || sc.Peek() == '_')
    {
        const bool separator = sc.Peek() == '_';
        if (separator && (!afterDigit || !isDigitAt(1)))
        {
            err = "a numeric separator must stand between two digits";
            return false;
        }
        separated = separated || separator;
        afterDigit = !separator;
        sc.Adv();
    }
    return true;
}

// Parse a number starting at sc.pos. Fills the token's numeric fields. An
// integer below 2^53 is converted here; for anything else the parser hands
// the token's text to ParseNumberText.
bool ScanNumber(Scanner& sc, Token& t, const char*& err)
{
    const u32 start = sc.pos;
    const char prefix = sc.Peek() == '0' ? sc.Peek(1) : '\0';
    u32 radix = 10;
    if (prefix == 'x' || prefix == 'X')
        radix = 16;
    else if (prefix == 'o' || prefix == 'O')
        radix = 8;
    else if (prefix == 'b' || prefix == 'B')
        radix = 2;

    bool separated = false;
    bool isFloat = false;
    if (radix != 10)
    {
        sc.Adv();
        sc.Adv();
        const u32 digits = sc.pos;
        if (!ScanDigits(sc, radix, separated, err))
            return false;
        if (sc.pos == digits)
        {
            err = "a numeric literal has no digits after its prefix";
            return false;
        }
    }
    else
    {
        if (!ScanDigits(sc, 10, separated, err))
            return false;
        // `1.` is a whole number, so `1..toFixed()` and `[1.,2]` read as such.
        if (sc.Peek() == '.')
        {
            isFloat = true;
            sc.Adv();
            if (!ScanDigits(sc, 10, separated, err))
                return false;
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
            if (!ScanDigits(sc, 10, separated, err))
                return false;
        }
    }
    // ECMA-262 12.9.3: `3in x` and `0b12` are errors, not two tokens.
    if (IsIdentStart(sc.Peek()) || IsDigit(sc.Peek()) || sc.Peek() == '\\')
    {
        err = "an identifier or digit directly after a number";
        return false;
    }

    t.start = sc.s + start;
    t.len = sc.pos - start;
    t.numIsInt = false;
    if (separated && !sc.counting)
    {
        char* text = static_cast<char*>(sc.arena.Alloc(t.len, 1));
        if (!text)
        {
            err = "out of memory in numeric literal";
            return false;
        }
        u32 len = 0;
        for (u32 i = 0; i < t.len; ++i)
            if (t.start[i] != '_')
                text[len++] = t.start[i];
        t.start = text;
        t.len = len;
    }
    if (isFloat)
        return true;

    static constexpr u64 kSafeMax = (u64(1) << 53);
    u64 v = 0;
    for (u32 i = radix == 10 ? 0u : 2u; i < t.len; ++i)
    {
        if (t.start[i] == '_') // only in the counting pass
            continue;
        const u32 d = static_cast<u32>(HexVal(t.start[i]));
        if (v > (kSafeMax - d) / radix)
            return true;
        v = v * radix + d;
    }
    t.numIsInt = true;
    t.numI = static_cast<i64>(v);
    return true;
}

// The text of a literal whose body is [body, bodyEnd) in the source and
// `decoded` bytes long once cooked. Every escape is longer than what it stands
// for, so equal lengths mean there is none and the source itself is the text.
// Otherwise returns an exact arena buffer to cook into (nullptr: no memory).
char* LiteralBuffer(Scanner& sc, Token& t, u32 body, u32 bodyEnd, u32 decoded)
{
    t.strLen = decoded;
    if (sc.counting || decoded == bodyEnd - body)
    {
        t.strData = sc.s + body;
        return nullptr;
    }
    char* buf = static_cast<char*>(sc.arena.Alloc(static_cast<u64>(decoded) + 1u, 1));
    t.strData = buf;
    return buf;
}

// Walk a quoted string from sc.pos past its closing quote.
bool ScanStringBody(Scanner& sc, char quote, TextSink& out, const char*& err)
{
    while (!sc.Eof())
    {
        const char c = sc.Adv();
        if (c == quote)
            return true;
        if (c == '\n')
        {
            err = "newline in string literal";
            return false;
        }
        if (c != '\\')
        {
            out.Put(c);
            continue;
        }
        if (sc.Eof())
        {
            err = "unterminated escape in string literal";
            return false;
        }
        if (!CookEscape(sc, out, err))
            return false;
    }
    err = "unterminated string literal";
    return false;
}

// Scan a quoted string; strData/strLen receive its decoded text.
bool ScanString(Scanner& sc, Token& t, const char*& err)
{
    const char quote = sc.Adv(); // consume opening quote
    const u32 body = sc.pos;
    const u32 line = sc.line;
    TextSink measure{nullptr, 0};
    if (!ScanStringBody(sc, quote, measure, err))
        return false;
    char* buf = LiteralBuffer(sc, t, body, sc.pos - 1u, measure.len);
    if (!t.strData)
    {
        err = "out of memory in string literal";
        return false;
    }
    if (!buf)
        return true;
    sc.pos = body;
    sc.line = line;
    TextSink out{buf, 0};
    return ScanStringBody(sc, quote, out, err);
}

// How a template cooked-chunk scan terminated.
enum class TmplStop : u8
{
    Backtick, // reached the closing `  — template literal is complete
    Interp,   // reached ${       — an interpolation follows
    Error,
};

// Walk one chunk of a template literal from sc.pos past its terminator. The
// escapes are those of a quoted string, but raw newlines are allowed
// (templates are multi-line).
TmplStop ScanTemplateBody(Scanner& sc, TextSink& out, const char*& err)
{
    while (!sc.Eof())
    {
        const char c = sc.Adv();
        if (c == '`')
            return TmplStop::Backtick;
        if (c == '$' && sc.Peek() == '{')
        {
            sc.Adv();
            return TmplStop::Interp;
        }
        if (c == '\n')
        {
            sc.sawNewline = true;
            sc.line++;
        }
        if (c != '\\')
        {
            out.Put(c);
            continue;
        }
        if (sc.Eof())
        {
            err = "unterminated escape in template literal";
            return TmplStop::Error;
        }
        if (!CookEscape(sc, out, err))
            return TmplStop::Error;
    }
    err = "unterminated template literal";
    return TmplStop::Error;
}

// Scan one cooked chunk of a template literal starting at sc.pos (which
// sits just past the opening ` or the closing } of a prior ${ … }). On
// success fills t.strData / t.strLen with the cooked text and reports where
// it stopped.
TmplStop ScanTemplateChunk(Scanner& sc, Token& t, const char*& err)
{
    const u32 body = sc.pos;
    const u32 line = sc.line;
    TextSink measure{nullptr, 0};
    const TmplStop stop = ScanTemplateBody(sc, measure, err);
    if (stop == TmplStop::Error)
        return stop;
    const u32 bodyEnd = sc.pos - (stop == TmplStop::Backtick ? 1u : 2u);
    char* buf = LiteralBuffer(sc, t, body, bodyEnd, measure.len);
    if (!t.strData)
    {
        err = "out of memory in template literal";
        return TmplStop::Error;
    }
    if (!buf)
        return stop;
    sc.pos = body;
    sc.line = line;
    TextSink out{buf, 0};
    return ScanTemplateBody(sc, out, err);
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
// The pattern body stays a raw source slice (the regex compiler decodes its
// escapes); the flag run follows the closing `/`. Tracks character classes so
// a `/` inside `[...]` does not close the literal. Returns false on an
// unterminated literal / newline inside it.
bool ScanRegex(Scanner& sc, Token& t, const char*& err)
{
    sc.Adv(); // consume opening '/'
    const u32 body = sc.pos;
    bool inClass = false;
    while (!sc.Eof())
    {
        const char c = sc.Adv();
        if (c == '\n')
        {
            err = "newline in regex literal";
            return false;
        }
        if (c == '\\')
        {
            if (sc.Eof() || sc.Peek() == '\n')
            {
                err = "unterminated regex escape";
                return false;
            }
            sc.Adv();
        }
        else if (c == '[')
            inClass = true;
        else if (c == ']')
            inClass = false;
        else if (c == '/' && !inClass)
        {
            t.strData = sc.s + body;
            t.strLen = sc.pos - 1u - body;
            while (IsIdentPart(sc.Peek()))
                sc.Adv();
            return true;
        }
    }
    err = "unterminated regex literal";
    return false;
}

// Emit one operator/punctuation token, advancing past it.
Tok ScanOperator(Scanner& sc)
{
    char c = sc.Adv();
    char d = sc.Peek();
    // Consumes `next` when it follows.
    const auto eat = [&sc](char next)
    {
        if (sc.Peek() != next)
            return false;
        sc.Adv();
        return true;
    };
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
        if (eat('?'))
            return eat('=') ? Tok::NullishEq : Tok::Nullish;
        if (d == '.' && !(sc.Peek(1) >= '0' && sc.Peek(1) <= '9')) // `c?.5:1` is a conditional
        {
            sc.Adv();
            return Tok::QuestionDot;
        }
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
        if (eat('*'))
            return eat('=') ? Tok::StarStarEq : Tok::StarStar;
        return eat('=') ? Tok::StarEq : Tok::Star;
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
        if (eat('<'))
            return eat('=') ? Tok::ShlEq : Tok::Shl;
        return eat('=') ? Tok::LtEq : Tok::Lt;
    case '>':
        if (eat('>'))
        {
            if (eat('>'))
                return eat('=') ? Tok::UShrEq : Tok::UShr;
            return eat('=') ? Tok::ShrEq : Tok::Shr;
        }
        return eat('=') ? Tok::GtEq : Tok::Gt;
    case '&':
        if (eat('&'))
            return eat('=') ? Tok::AndAndEq : Tok::AndAnd;
        return eat('=') ? Tok::AmpEq : Tok::Amp;
    case '|':
        if (eat('|'))
            return eat('=') ? Tok::OrOrEq : Tok::OrOr;
        return eat('=') ? Tok::PipeEq : Tok::Pipe;
    case '^':
        return eat('=') ? Tok::CaretEq : Tok::Caret;
    case '~':
        return Tok::Tilde;
    default:
        return Tok::Error;
    }
}

// One scan over the source. With `toks` null this is the counting pass:
// ts.count is the only result. Otherwise fills toks[0..slots).
TokenStream ScanTokens(const char* src, u32 len, Arena& arena, Token* toks, u32 slots)
{
    TokenStream ts{};
    Scanner sc{src, len, 0, 1, arena, toks == nullptr, false, {}, 0};
    u32 count = 0;
    bool tokOverflow = false;
    Token discarded{};
    Tok prevKind = Tok::Eof; // decides whether a `/` starts a regex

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
        Token& t = toks ? toks[count] : discarded;
        ++count;
        t = Token{};
        t.kind = kind;
        prevKind = kind;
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
        else if (c == '/' && sc.Peek(1) != '=' && RegexAllowedAfter(prevKind))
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

} // namespace

TokenStream Lex(const char* src, u32 len, Arena& arena)
{
    TokenStream ts = ScanTokens(src, len, arena, nullptr, kMaxTokens);
    if (!ts.ok)
        return ts;
    Token* toks = static_cast<Token*>(arena.AllocTop(sizeof(Token) * ts.count));
    if (!toks)
    {
        ts.ok = false;
        ts.errMsg = "out of memory allocating token buffer";
        return ts;
    }
    return ScanTokens(src, len, arena, toks, ts.count);
}

} // namespace duetos::web::js
