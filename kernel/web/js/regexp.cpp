#include "web/js/regexp.h"

#include "web/js/engine.h"
#include "web/stack_guard.h"

/*
 * DuetOS — kernel/web/js: bounded regex COMPILER (the matcher VM is in
 * regexp_exec.cpp).
 *
 * Compiler: a recursive-descent parse of the SUBSET grammar (see
 * regexp.h) that builds the program as relocatable FRAGMENTS. A fragment
 * is a contiguous run of ReInst whose internal Jmp/Split targets are
 * stored as OFFSETS relative to the fragment's first instruction, so a
 * fragment can be copied to a new base and rebased trivially (add the new
 * base to every internal target). Quantifiers and alternation wrap an
 * atom fragment in fresh scaffolding without any in-place rewriting —
 * the source of the earlier bug-class. The parse recurses once per group,
 * on the caller's kernel stack: bounded by kReMaxParseDepth and by the stack
 * that is left (kJsStackGuardMargin).
 *
 * Matcher (ReExec): a flat loop over the bytecode with an EXPLICIT
 * arena-allocated backtracking stack and a step budget — never C++
 * recursion, so the kernel stack cannot be smashed by a hostile pattern.
 *
 *   alt    := concat ('|' concat)*
 *   concat := (atom quantifier?)*
 *   atom   := '(' ['?:'] alt ')' | '[' class ']' | '.' | '^' | '$'
 *           | '\' escape | literal
 */

namespace duetos::web::js
{

using namespace duetos::core;

namespace
{

bool IsDigit(char c)
{
    return c >= '0' && c <= '9';
}

bool IsHexDigit(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

u32 HexDigitVal(char c)
{
    if (c >= '0' && c <= '9')
        return static_cast<u32>(c - '0');
    if (c >= 'a' && c <= 'f')
        return static_cast<u32>(c - 'a' + 10);
    return static_cast<u32>(c - 'A' + 10);
}

bool IsAsciiAlpha(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool IsSyntaxChar(char c)
{
    switch (c)
    {
    case '^':
    case '$':
    case '\\':
    case '.':
    case '*':
    case '+':
    case '?':
    case '(':
    case ')':
    case '[':
    case ']':
    case '{':
    case '}':
    case '|':
    case '/':
        return true;
    default:
        return false;
    }
}

bool IsWordChar(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

bool IsSpaceChar(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

char Lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? char(c + 32) : c;
}

// A relocatable instruction fragment. `code`/`len` are an arena buffer
// whose internal Jmp/Split targets are OFFSETS from index 0 of the
// fragment. AssembleInto() copies it to an absolute base and rebases.
struct Frag
{
    ReInst* code;
    u32 len;
};

// Group-name characters: ASCII identifier chars or any non-ASCII byte
// (a UTF-8 identifier is accepted without ID_Start validation).
static bool ReNameChar(char ch, bool first)
{
    const u8 b = static_cast<u8>(ch);
    if (b >= 0x80u)
        return true;
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_' || ch == '$')
        return true;
    return !first && ch >= '0' && ch <= '9';
}

// Length of a valid group name starting at p[i] and terminated by '>',
// or 0 when malformed.
static u32 ReScanName(const char* p, u32 n, u32 i)
{
    u32 k = i;
    while (k < n && p[k] != '>')
    {
        if (!ReNameChar(p[k], k == i))
            return 0;
        ++k;
    }
    if (k >= n || k == i)
        return 0;
    return k - i;
}

// Pre-scan for `(?<name>` groups, recording each name by capture index.
// Returns false on a malformed or duplicate name.
static bool RePrescanNames(const char* p, u32 n, const char** names, u32* lens, bool& any)
{
    any = false;
    u32 g = 1;
    bool inClass = false;
    for (u32 i = 0; i < n; ++i)
    {
        const char ch = p[i];
        if (ch == '\\')
        {
            ++i;
            continue;
        }
        if (inClass)
        {
            if (ch == ']')
                inClass = false;
            continue;
        }
        if (ch == '[')
        {
            inClass = true;
            continue;
        }
        if (ch != '(')
            continue;
        if (i + 1 < n && p[i + 1] == '?')
        {
            if (i + 3 < n && p[i + 2] == '<' && p[i + 3] != '=' && p[i + 3] != '!')
            {
                const u32 len = ReScanName(p, n, i + 3);
                if (len == 0)
                    return false;
                if (g < kReMaxGroups)
                {
                    for (u32 k = 1; k < g; ++k)
                    {
                        if (lens[k] != len)
                            continue;
                        bool eq = true;
                        for (u32 j = 0; j < len && eq; ++j)
                            eq = names[k][j] == p[i + 3 + j];
                        if (eq)
                            return false; // duplicate group name
                    }
                    names[g] = p + i + 3;
                    lens[g] = len;
                }
                any = true;
                ++g;
            }
            continue;
        }
        ++g;
    }
    return true;
}

// Capture index of the named group `name`, or 0 when unknown.
static u32 ReLookupName(const char* const* names, const u32* lens, const char* name, u32 len)
{
    if (!names)
        return 0;
    for (u32 g = 1; g < kReMaxGroups; ++g)
    {
        if (lens[g] != len)
            continue;
        bool eq = true;
        for (u32 j = 0; j < len && eq; ++j)
            eq = names[g][j] == name[j];
        if (eq)
            return g;
    }
    return 0;
}

// The compiler state. Builds fragments in the arena; `ok`/`err` latch the
// first failure so a malformed pattern stops emitting.
struct ReCompiler
{
    Arena& arena;
    const char* p;
    u32 n;
    u32 pos;

    ReClass* classes;
    u32 classCap;
    u32 classCount;

    ReUnicodeRange* uniRanges;
    u32 uniRangeCap;
    u32 uniRangeCount;

    u32 nextGroup; // next capturing-group index (group 0 is the whole match)
    bool ignoreCase;
    bool unicode;
    bool reverse;       // true while compiling a lookbehind body (?<= / ?<!)
    bool hasAssertions; // set when any AssertStart is emitted

    u32 instBudget; // remaining instruction allowance (bounds total program)
    u32 depth;      // nested group recursion depth (capped at kReMaxParseDepth)

    bool ok;
    ErrorCode err;

    // Named groups, pre-scanned before compilation so `\k<name>` may
    // refer forward. Null when the pattern has no `(?<name>`.
    const char** groupNames;
    u32* groupNameLens;

    char Peek(u32 o = 0) const { return (o < n && pos < n - o) ? p[pos + o] : '\0'; }
    bool Eof() const { return pos >= n; }
    char Adv() { return p[pos++]; }

    void Fail(ErrorCode e)
    {
        if (ok)
        {
            ok = false;
            err = e;
        }
    }

    // Charge `count` instructions against the program budget. Latches
    // Overflow when a pattern would exceed kReMaxProgram. Centralising the
    // budget here means every fragment-building helper is bounded.
    bool Charge(u32 count)
    {
        if (count > instBudget)
        {
            Fail(ErrorCode::Overflow);
            return false;
        }
        instBudget -= count;
        return true;
    }

    // Allocate a fragment buffer of `cap` instructions (zero-filled).
    ReInst* NewCode(u32 cap)
    {
        if (cap == 0)
            cap = 1;
        ReInst* c = arena.NewArray<ReInst>(cap);
        if (!c)
            Fail(ErrorCode::OutOfMemory);
        return c;
    }

    u32 NewClass(ReClass*& out)
    {
        if (classCount >= classCap)
        {
            Fail(ErrorCode::Overflow);
            out = nullptr;
            return 0;
        }
        out = &classes[classCount];
        return classCount++;
    }
};

void ClassAddByte(ReClass* c, u8 b)
{
    c->bits[b >> 3] |= u8(1u << (b & 7));
}

void ClassAddRange(ReClass* c, u8 lo, u8 hi)
{
    for (u32 b = lo; b <= hi; ++b)
        ClassAddByte(c, u8(b));
}

void ClassAddCodePointRange(ReCompiler& c, ReClass* cls, u32 lo, u32 hi)
{
    if (lo > hi)
    {
        c.Fail(ErrorCode::InvalidArgument);
        return;
    }
    if (lo < 0x80u)
    {
        const u32 asciiHi = (hi < 0x7Fu) ? hi : 0x7Fu;
        ClassAddRange(cls, static_cast<u8>(lo), static_cast<u8>(asciiHi));
    }
    if (hi >= 0x80u)
    {
        const u32 uniLo = (lo < 0x80u) ? 0x80u : lo;
        if (!c.uniRanges || c.uniRangeCount >= c.uniRangeCap)
        {
            c.Fail(ErrorCode::Overflow);
            return;
        }
        c.uniRanges[c.uniRangeCount++] = ReUnicodeRange{uniLo, hi};
        cls->uniRangeCount = static_cast<u16>(cls->uniRangeCount + 1);
    }
}

// Fold an ASCII-case-insensitive class: if a letter bit is set, set its
// opposite-case partner too. Applied once after a class is built when the
// `i` flag is active.
void ClassFoldCase(ReClass* c)
{
    for (u8 ch = 'a'; ch <= 'z'; ++ch)
    {
        bool lo = (c->bits[ch >> 3] >> (ch & 7)) & 1;
        u8 up = u8(ch - 32);
        bool hi = (c->bits[up >> 3] >> (up & 7)) & 1;
        if (lo || hi)
        {
            ClassAddByte(c, ch);
            ClassAddByte(c, up);
        }
    }
}

// Add an escape's character set to a class. Returns false if `e` is not a
// class-shorthand escape (the caller then treats it as a literal/escape).
bool ClassAddEscape(ReClass* c, char e, bool unicode)
{
    const u32 limit = unicode ? 128u : 256u;
    switch (e)
    {
    case 'd':
        ClassAddRange(c, '0', '9');
        return true;
    case 'D':
        for (u32 b = 0; b < limit; ++b)
            if (!IsDigit(char(b)))
                ClassAddByte(c, u8(b));
        if (unicode)
            c->matchNonAscii = true;
        return true;
    case 'w':
        for (u32 b = 0; b < limit; ++b)
            if (IsWordChar(char(b)))
                ClassAddByte(c, u8(b));
        return true;
    case 'W':
        for (u32 b = 0; b < limit; ++b)
            if (!IsWordChar(char(b)))
                ClassAddByte(c, u8(b));
        if (unicode)
            c->matchNonAscii = true;
        return true;
    case 's':
        for (u32 b = 0; b < limit; ++b)
            if (IsSpaceChar(char(b)))
                ClassAddByte(c, u8(b));
        return true;
    case 'S':
        for (u32 b = 0; b < limit; ++b)
            if (!IsSpaceChar(char(b)))
                ClassAddByte(c, u8(b));
        if (unicode)
            c->matchNonAscii = true;
        return true;
    default:
        return false;
    }
}

// Parse a `\uHHHH` or (in 'u' mode) `\u{H...}` escape after `\u` was
// consumed. Rejects invalid syntax or out-of-range (> 0x10FFFF) in 'u'
// mode with InvalidArgument.
bool ParseUnicodeEscape(ReCompiler& c, u32& outCp)
{
    if (c.unicode && c.Peek() == '{')
    {
        c.Adv(); // '{'
        u32 val = 0;
        u32 digits = 0;
        while (!c.Eof() && IsHexDigit(c.Peek()))
        {
            const u32 d = HexDigitVal(c.Adv());
            ++digits;
            if (digits > 6)
            {
                c.Fail(ErrorCode::InvalidArgument);
                return false;
            }
            val = (val << 4) | d;
        }
        if (digits == 0 || c.Peek() != '}' || val > 0x10FFFFu)
        {
            c.Fail(ErrorCode::InvalidArgument);
            return false;
        }
        c.Adv(); // '}'
        outCp = val;
        return true;
    }

    if (IsHexDigit(c.Peek(0)) && IsHexDigit(c.Peek(1)) && IsHexDigit(c.Peek(2)) && IsHexDigit(c.Peek(3)))
    {
        u32 val = (HexDigitVal(c.Adv()) << 12);
        val |= (HexDigitVal(c.Adv()) << 8);
        val |= (HexDigitVal(c.Adv()) << 4);
        val |= HexDigitVal(c.Adv());
        // In 'u' mode, combine a surrogate pair `\uD800..\uDBFF\uDC00..\uDFFF`.
        if (c.unicode && val >= 0xD800u && val <= 0xDBFFu && c.Peek(0) == '\\' && c.Peek(1) == 'u' &&
            IsHexDigit(c.Peek(2)) && IsHexDigit(c.Peek(3)) && IsHexDigit(c.Peek(4)) && IsHexDigit(c.Peek(5)))
        {
            const u32 lo = (HexDigitVal(c.Peek(2)) << 12) | (HexDigitVal(c.Peek(3)) << 8) |
                           (HexDigitVal(c.Peek(4)) << 4) | HexDigitVal(c.Peek(5));
            if (lo >= 0xDC00u && lo <= 0xDFFFu)
            {
                c.pos += 6;
                val = 0x10000u + ((val - 0xD800u) << 10) + (lo - 0xDC00u);
            }
        }
        outCp = val;
        return true;
    }

    if (c.unicode)
    {
        c.Fail(ErrorCode::InvalidArgument);
        return false;
    }
    outCp = static_cast<u32>('u');
    return true;
}

// Parse a non-shorthand escape after `\` and `e` have been consumed.
// In 'u' mode, enforces strict ES identity-escape rules (rejects `\a`,
// `\q`, invalid `\x`/`\u`/`\c`, `\0` followed by digit, etc.).
bool ParseEscapeCp(ReCompiler& c, char e, bool inClass, u32& outCp)
{
    switch (e)
    {
    case 'n':
        outCp = static_cast<u32>('\n');
        return true;
    case 't':
        outCp = static_cast<u32>('\t');
        return true;
    case 'r':
        outCp = static_cast<u32>('\r');
        return true;
    case 'f':
        outCp = static_cast<u32>('\f');
        return true;
    case 'v':
        outCp = static_cast<u32>('\v');
        return true;
    case 'b':
        if (inClass)
        {
            outCp = static_cast<u32>('\b');
            return true;
        }
        break;
    case '0':
        if (c.unicode && IsDigit(c.Peek()))
        {
            c.Fail(ErrorCode::InvalidArgument);
            return false;
        }
        outCp = 0;
        return true;
    case 'c':
        if (IsAsciiAlpha(c.Peek()))
        {
            outCp = static_cast<u32>(c.Adv()) & 0x1Fu;
            return true;
        }
        if (c.unicode)
        {
            c.Fail(ErrorCode::InvalidArgument);
            return false;
        }
        outCp = static_cast<u32>('c');
        return true;
    case 'x':
        if (IsHexDigit(c.Peek(0)) && IsHexDigit(c.Peek(1)))
        {
            const u32 hi = HexDigitVal(c.Adv());
            const u32 lo = HexDigitVal(c.Adv());
            outCp = (hi << 4) | lo;
            return true;
        }
        if (c.unicode)
        {
            c.Fail(ErrorCode::InvalidArgument);
            return false;
        }
        outCp = static_cast<u32>('x');
        return true;
    case 'u':
        return ParseUnicodeEscape(c, outCp);
    default:
        break;
    }

    if (c.unicode)
    {
        if (IsSyntaxChar(e) || (inClass && e == '-'))
        {
            outCp = static_cast<u32>(static_cast<u8>(e));
            return true;
        }
        c.Fail(ErrorCode::InvalidArgument);
        return false;
    }

    outCp = static_cast<u32>(static_cast<u8>(e));
    return true;
}

// Rebase any fragment-relative instruction target(s) by `delta`.
void RebaseInst(ReInst& s, u32 delta)
{
    if (s.op == ReOp::Jmp)
        s.x += delta;
    else if (s.op == ReOp::Split)
    {
        s.x += delta;
        s.y += delta;
    }
    else if (s.op == ReOp::AssertStart)
    {
        s.x += delta;
    }
}

bool PropNameEq(const char* a, u32 len, const char* lit)
{
    u32 n = 0;
    while (lit[n] != '\0')
        ++n;
    if (len != n)
        return false;
    for (u32 i = 0; i < n; ++i)
        if (a[i] != lit[i])
            return false;
    return true;
}

// Parse `{PropertyName}` after `\p` or `\P` was consumed (in 'u' mode).
// Supports General_Category/gc prefix and canonical names/aliases.
bool ParseUnicodeProperty(ReCompiler& c, u16& outBit)
{
    outBit = kPropNone;
    if (c.Peek() != '{')
    {
        c.Fail(ErrorCode::InvalidArgument);
        return false;
    }
    c.Adv(); // '{'
    const u32 start = c.pos;
    while (!c.Eof() && c.Peek() != '}')
        c.Adv();
    if (c.Eof() || c.Peek() != '}')
    {
        c.Fail(ErrorCode::InvalidArgument);
        return false;
    }
    const char* name = c.p + start;
    u32 nameLen = c.pos - start;
    c.Adv(); // '}'

    if (nameLen == 0)
    {
        c.Fail(ErrorCode::InvalidArgument);
        return false;
    }

    // Optional General_Category= or gc= prefix.
    if (nameLen > 3 && name[0] == 'g' && name[1] == 'c' && name[2] == '=')
    {
        name += 3;
        nameLen -= 3;
    }
    else if (nameLen > 17 && PropNameEq(name, 17, "General_Category="))
    {
        name += 17;
        nameLen -= 17;
    }

    if (PropNameEq(name, nameLen, "L") || PropNameEq(name, nameLen, "Letter"))
        outBit = kPropLetter;
    else if (PropNameEq(name, nameLen, "Lu") || PropNameEq(name, nameLen, "Uppercase_Letter"))
        outBit = kPropUpper;
    else if (PropNameEq(name, nameLen, "Ll") || PropNameEq(name, nameLen, "Lowercase_Letter"))
        outBit = kPropLower;
    else if (PropNameEq(name, nameLen, "N") || PropNameEq(name, nameLen, "Number"))
        outBit = kPropNumber;
    else if (PropNameEq(name, nameLen, "Nd") || PropNameEq(name, nameLen, "Decimal_Number"))
        outBit = kPropDecimal;
    else if (PropNameEq(name, nameLen, "ASCII"))
        outBit = kPropAscii;
    else if (PropNameEq(name, nameLen, "ASCII_Hex_Digit") || PropNameEq(name, nameLen, "AHex"))
        outBit = kPropAsciiHex;
    else if (PropNameEq(name, nameLen, "White_Space") || PropNameEq(name, nameLen, "space"))
        outBit = kPropWhiteSpace;
    else if (PropNameEq(name, nameLen, "P") || PropNameEq(name, nameLen, "Punctuation"))
        outBit = kPropPunct;
    else if (PropNameEq(name, nameLen, "S") || PropNameEq(name, nameLen, "Symbol"))
        outBit = kPropSymbol;
    else
    {
        c.Fail(ErrorCode::InvalidArgument);
        return false;
    }
    return true;
}

// ---- fragment helpers ----

// A 1-instruction fragment carrying `inst` (no internal targets).
Frag FragSingle(ReCompiler& c, const ReInst& inst)
{
    Frag f{nullptr, 0};
    if (!c.Charge(1))
        return f;
    ReInst* code = c.NewCode(1);
    if (!code)
        return f;
    code[0] = inst;
    f.code = code;
    f.len = 1;
    return f;
}

// Concatenate two fragments: copy `a` then `b`, rebasing `b`'s internal
// targets by a.len. Internal targets that point at-or-past the fragment
// length (the "fall through to next instruction" target == len) are kept
// relative so the concatenation chains correctly.
Frag FragConcat(ReCompiler& c, const Frag& a, const Frag& b)
{
    if (!c.ok)
        return Frag{nullptr, 0};
    u32 total = a.len + b.len;
    if (!c.Charge(0)) // budget already charged when each frag was built
        return Frag{nullptr, 0};
    ReInst* code = c.NewCode(total ? total : 1);
    if (!code)
        return Frag{nullptr, 0};
    for (u32 i = 0; i < a.len; ++i)
        code[i] = a.code[i];
    for (u32 i = 0; i < b.len; ++i)
    {
        ReInst s = b.code[i];
        RebaseInst(s, a.len);
        code[a.len + i] = s;
    }
    Frag f{code, total};
    return f;
}

// ---- class / atom builders (each returns a fragment) ----

// Parse one class atom inside `[...]` in 'u' mode. Sets `isShort = true`
// if a shorthand class (\d \D \w \W \s \S) was added directly to `cls`;
// otherwise sets `outCp` to the decoded Unicode code point.
bool ParseUnicodeClassAtom(ReCompiler& c, ReClass* cls, bool& isShort, u32& outCp)
{
    isShort = false;
    outCp = 0;
    const char ch = c.Peek();
    if (ch == '\\')
    {
        c.Adv();
        if (c.Eof())
        {
            c.Fail(ErrorCode::InvalidArgument);
            return false;
        }
        const char e = c.Adv();
        if (e == 'p' || e == 'P')
        {
            u16 bit = kPropNone;
            if (!ParseUnicodeProperty(c, bit))
                return false;
            if (e == 'p')
                cls->posProps |= bit;
            else
                cls->negProps |= bit;
            isShort = true;
            return true;
        }
        if (ClassAddEscape(cls, e, /*unicode=*/true))
        {
            isShort = true;
            return true;
        }
        return ParseEscapeCp(c, e, /*inClass=*/true, outCp);
    }
    if (static_cast<u8>(ch) >= 0x80u)
    {
        u32 step = 0;
        if (!DecodeUtf8At(c.p, c.n, c.pos, outCp, step))
        {
            c.Fail(ErrorCode::InvalidArgument);
            return false;
        }
        c.pos += step;
        return true;
    }
    c.Adv();
    outCp = static_cast<u32>(static_cast<u8>(ch));
    return true;
}

// Parse a `[...]` body (leading '[' consumed) into a Class fragment.
Frag BuildCharClass(ReCompiler& c)
{
    ReClass* cls = nullptr;
    u32 idx = c.NewClass(cls);
    if (!c.ok)
        return Frag{nullptr, 0};

    cls->uniRangeStart = c.uniRangeCount;
    cls->uniRangeCount = 0;
    cls->posProps = kPropNone;
    cls->negProps = kPropNone;
    cls->negated = false;
    cls->matchNonAscii = false;

    bool negated = false;
    if (c.Peek() == '^')
    {
        negated = true;
        c.Adv();
    }

    if (c.unicode)
    {
        while (c.ok && !c.Eof() && c.Peek() != ']')
        {
            bool loShort = false;
            u32 loCp = 0;
            if (!ParseUnicodeClassAtom(c, cls, loShort, loCp))
                return Frag{nullptr, 0};

            if (c.Peek() == '-' && c.Peek(1) != ']' && (c.pos + 1) < c.n)
            {
                if (loShort)
                {
                    c.Fail(ErrorCode::InvalidArgument);
                    return Frag{nullptr, 0};
                }
                c.Adv(); // '-'
                bool hiShort = false;
                u32 hiCp = 0;
                if (!ParseUnicodeClassAtom(c, cls, hiShort, hiCp))
                    return Frag{nullptr, 0};
                if (hiShort)
                {
                    c.Fail(ErrorCode::InvalidArgument);
                    return Frag{nullptr, 0};
                }
                ClassAddCodePointRange(c, cls, loCp, hiCp);
            }
            else if (!loShort)
            {
                ClassAddCodePointRange(c, cls, loCp, loCp);
            }
        }
        if (!c.ok)
            return Frag{nullptr, 0};
        if (c.Eof())
        {
            c.Fail(ErrorCode::InvalidArgument); // missing ']'
            return Frag{nullptr, 0};
        }
        c.Adv(); // ']'

        if (c.ignoreCase)
            ClassFoldCase(cls);
        cls->negated = negated;

        ReInst inst{};
        inst.op = ReOp::Class;
        inst.n = idx;
        return FragSingle(c, inst);
    }

    bool first = true;
    while (c.ok && !c.Eof() && (c.Peek() != ']' || first))
    {
        first = false;
        char ch = c.Adv();
        u32 loVal = static_cast<u8>(ch);
        if (ch == '\\')
        {
            if (c.Eof())
            {
                c.Fail(ErrorCode::InvalidArgument);
                return Frag{nullptr, 0};
            }
            char e = c.Adv();
            if (ClassAddEscape(cls, e, /*unicode=*/false))
                continue; // a shorthand class can't be a range endpoint
            if (!ParseEscapeCp(c, e, /*inClass=*/true, loVal))
                return Frag{nullptr, 0};
        }
        if (c.Peek() == '-' && c.Peek(1) != ']' && (c.pos + 1) < c.n)
        {
            c.Adv(); // '-'
            char hi = c.Adv();
            u32 hiVal = static_cast<u8>(hi);
            if (hi == '\\')
            {
                if (c.Eof())
                {
                    c.Fail(ErrorCode::InvalidArgument);
                    return Frag{nullptr, 0};
                }
                if (!ParseEscapeCp(c, c.Adv(), /*inClass=*/true, hiVal))
                    return Frag{nullptr, 0};
            }
            u8 a = static_cast<u8>(loVal & 0xFFu);
            u8 b = static_cast<u8>(hiVal & 0xFFu);
            if (a > b)
            {
                c.Fail(ErrorCode::InvalidArgument);
                return Frag{nullptr, 0};
            }
            ClassAddRange(cls, a, b);
        }
        else
        {
            ClassAddByte(cls, static_cast<u8>(loVal & 0xFFu));
        }
    }
    if (!c.ok)
        return Frag{nullptr, 0};
    if (c.Eof())
    {
        c.Fail(ErrorCode::InvalidArgument); // missing ']'
        return Frag{nullptr, 0};
    }
    c.Adv(); // ']'

    if (c.ignoreCase)
        ClassFoldCase(cls);
    if (negated)
        for (u32 i = 0; i < 32; ++i)
            cls->bits[i] = u8(~cls->bits[i]);

    ReInst inst{};
    inst.op = ReOp::Class;
    inst.n = idx;
    return FragSingle(c, inst);
}

// Build a Class fragment from a shorthand escape (\d \w \s …); returns
// {nullptr,0} with `isShort=false` if `e` is not a shorthand.
Frag BuildShorthand(ReCompiler& c, char e, bool& isShort)
{
    ReClass* cls = nullptr;
    u32 idx = c.NewClass(cls);
    if (!c.ok)
    {
        isShort = true;
        return Frag{nullptr, 0};
    }
    cls->uniRangeStart = c.uniRangeCount;
    cls->uniRangeCount = 0;
    cls->posProps = kPropNone;
    cls->negProps = kPropNone;
    cls->negated = false;
    cls->matchNonAscii = false;
    if (!ClassAddEscape(cls, e, c.unicode))
    {
        c.classCount--; // roll back the unused slot
        isShort = false;
        return Frag{nullptr, 0};
    }
    isShort = true;
    ReInst inst{};
    inst.op = ReOp::Class;
    inst.n = idx;
    return FragSingle(c, inst);
}

// Build a literal-char fragment. Under `i`, a letter becomes a 2-element
// Class so the VM matches either case with no per-step folding.
Frag BuildLiteral(ReCompiler& c, char ch)
{
    if (c.ignoreCase && ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')))
    {
        ReClass* cls = nullptr;
        u32 idx = c.NewClass(cls);
        if (!c.ok)
            return Frag{nullptr, 0};
        cls->uniRangeStart = c.uniRangeCount;
        cls->uniRangeCount = 0;
        cls->negated = false;
        cls->matchNonAscii = false;
        ClassAddByte(cls, u8(Lower(ch)));
        ClassAddByte(cls, u8(Lower(ch) - 32));
        ReInst inst{};
        inst.op = ReOp::Class;
        inst.n = idx;
        return FragSingle(c, inst);
    }
    ReInst inst{};
    inst.op = ReOp::Char;
    inst.ch = ch;
    return FragSingle(c, inst);
}

// Build a single-code-point literal fragment. ASCII values (< 0x80) reuse
// BuildLiteral (preserving ASCII 'i' case-folding); non-ASCII values emit
// a single atomic ReOp::CodePoint so quantifiers apply to the full code
// point rather than a trailing UTF-8 byte.
Frag BuildCodePoint(ReCompiler& c, u32 cp)
{
    if (cp < 0x80u)
        return BuildLiteral(c, static_cast<char>(cp));
    ReInst inst{};
    inst.op = ReOp::CodePoint;
    inst.n = cp;
    return FragSingle(c, inst);
}

// Build a lookaround assertion fragment:
//   [0] AssertStart(x = 1 + inner.len + 1, y = flags)
//   [1..inner.len] rebased inner
//   [1+inner.len] AssertEnd
Frag BuildAssertion(ReCompiler& c, const Frag& inner, bool positive, bool backward)
{
    if (!c.ok || !c.Charge(2))
        return Frag{nullptr, 0};
    const u32 total = 1u + inner.len + 1u;
    ReInst* code = c.NewCode(total);
    if (!code)
        return Frag{nullptr, 0};
    code[0].op = ReOp::AssertStart;
    code[0].x = total;
    code[0].y = (positive ? kReAssertPositive : 0u) | (backward ? kReAssertBackward : 0u);
    for (u32 i = 0; i < inner.len; ++i)
    {
        ReInst s = inner.code[i];
        RebaseInst(s, 1u);
        code[1u + i] = s;
    }
    code[1u + inner.len].op = ReOp::AssertEnd;
    c.hasAssertions = true;
    return Frag{code, total};
}

// ---- forward decls ----
Frag BuildAlt(ReCompiler& c);

// atom := group | lookaround | class | '.' | '^' | '$' | escape | literal.
// Sets `isAssertion` / `isLookbehind` so BuildConcat can enforce quantifier rules.
Frag BuildAtom(ReCompiler& c, bool& isAssertion, bool& isLookbehind)
{
    isAssertion = false;
    isLookbehind = false;
    char ch = c.Peek();
    switch (ch)
    {
    case '(':
    {
        // A callback may compile a pattern with little stack left, and 64
        // levels need more than the margin the caller checked for.
        if (c.depth >= kReMaxParseDepth || duetos::web::WebStackExhausted(kJsStackGuardMargin))
        {
            c.Fail(ErrorCode::Overflow);
            return Frag{nullptr, 0};
        }
        c.Adv();
        bool capturing = true;
        bool lookaround = false;
        bool lookPositive = false;
        bool lookBackward = false;
        if (c.Peek() == '?' && c.Peek(1) == ':')
        {
            capturing = false;
            c.Adv();
            c.Adv();
        }
        else if (c.Peek() == '?' && (c.Peek(1) == '=' || c.Peek(1) == '!'))
        {
            capturing = false;
            lookaround = true;
            lookPositive = (c.Peek(1) == '=');
            lookBackward = false;
            c.Adv();
            c.Adv();
        }
        else if (c.Peek() == '?' && c.Peek(1) == '<' && (c.Peek(2) == '=' || c.Peek(2) == '!'))
        {
            capturing = false;
            lookaround = true;
            lookPositive = (c.Peek(2) == '=');
            lookBackward = true;
            c.Adv();
            c.Adv();
            c.Adv();
        }
        else if (c.Peek() == '?' && c.Peek(1) == '<')
        {
            // Named capturing group (?<name>...): the name was validated
            // and recorded by RePrescanNames; skip over it here.
            const u32 len = ReScanName(c.p, c.n, c.pos + 2);
            if (len == 0)
            {
                c.Fail(ErrorCode::InvalidArgument);
                return Frag{nullptr, 0};
            }
            for (u32 k = 0; k < len + 3; ++k) // '?' '<' name '>'
                c.Adv();
        }
        else if (c.Peek() == '?')
        {
            // Unsupported group extension.
            c.Fail(ErrorCode::InvalidArgument);
            return Frag{nullptr, 0};
        }
        u32 groupNo = 0;
        if (capturing)
        {
            if (c.nextGroup >= kReMaxGroups)
            {
                c.Fail(ErrorCode::Overflow);
                return Frag{nullptr, 0};
            }
            groupNo = c.nextGroup++;
        }
        const bool savedRev = c.reverse;
        if (lookaround)
            c.reverse = lookBackward;
        ++c.depth;
        Frag inner = BuildAlt(c);
        --c.depth;
        c.reverse = savedRev;
        if (!c.ok)
            return Frag{nullptr, 0};
        if (c.Peek() != ')')
        {
            c.Fail(ErrorCode::InvalidArgument);
            return Frag{nullptr, 0};
        }
        c.Adv(); // ')'
        if (lookaround)
        {
            isAssertion = true;
            isLookbehind = lookBackward;
            return BuildAssertion(c, inner, lookPositive, lookBackward);
        }
        if (!capturing)
            return inner;
        // Wrap: Save(2g) ; inner ; Save(2g+1) (reversed inside lookbehind).
        ReInst s0{};
        s0.op = ReOp::Save;
        s0.n = c.reverse ? (2 * groupNo + 1) : (2 * groupNo);
        ReInst s1{};
        s1.op = ReOp::Save;
        s1.n = c.reverse ? (2 * groupNo) : (2 * groupNo + 1);
        Frag pre = FragSingle(c, s0);
        Frag post = FragSingle(c, s1);
        Frag body = FragConcat(c, pre, inner);
        return FragConcat(c, body, post);
    }
    case '[':
        c.Adv();
        return BuildCharClass(c);
    case '.':
    {
        c.Adv();
        ReInst inst{};
        inst.op = ReOp::Any;
        return FragSingle(c, inst);
    }
    case '^':
    {
        c.Adv();
        isAssertion = true;
        ReInst inst{};
        inst.op = ReOp::AssertBol;
        return FragSingle(c, inst);
    }
    case '$':
    {
        c.Adv();
        isAssertion = true;
        ReInst inst{};
        inst.op = ReOp::AssertEol;
        return FragSingle(c, inst);
    }
    case '\\':
    {
        c.Adv();
        if (c.Eof())
        {
            c.Fail(ErrorCode::InvalidArgument);
            return Frag{nullptr, 0};
        }
        char e = c.Adv();
        if (e == 'b' || e == 'B')
        {
            isAssertion = true;
            ReInst inst{};
            inst.op = (e == 'b') ? ReOp::AssertWordB : ReOp::AssertNotWordB;
            return FragSingle(c, inst);
        }
        // Unicode property escapes: \p{...} / \P{...} (valid in 'u' mode).
        if (c.unicode && (e == 'p' || e == 'P'))
        {
            u16 bit = kPropNone;
            if (!ParseUnicodeProperty(c, bit))
                return Frag{nullptr, 0};
            ReClass* cls = nullptr;
            u32 idx = c.NewClass(cls);
            if (!c.ok)
                return Frag{nullptr, 0};
            cls->uniRangeStart = c.uniRangeCount;
            cls->uniRangeCount = 0;
            cls->posProps = (e == 'p') ? bit : static_cast<u16>(kPropNone);
            cls->negProps = (e == 'P') ? bit : static_cast<u16>(kPropNone);
            cls->negated = false;
            cls->matchNonAscii = false;
            ReInst inst{};
            inst.op = ReOp::Class;
            inst.n = idx;
            return FragSingle(c, inst);
        }
        // Named backreference \k<name> (only when the pattern has named
        // groups; otherwise `\k` stays an identity escape, Annex B).
        if (e == 'k' && c.groupNames)
        {
            const u32 len = (c.Peek() == '<') ? ReScanName(c.p, c.n, c.pos + 1) : 0;
            const u32 g = len ? ReLookupName(c.groupNames, c.groupNameLens, c.p + c.pos + 1, len) : 0;
            if (g == 0)
            {
                c.Fail(ErrorCode::InvalidArgument);
                return Frag{nullptr, 0};
            }
            for (u32 k = 0; k < len + 2; ++k) // '<' name '>'
                c.Adv();
            ReInst inst{};
            inst.op = ReOp::Backref;
            inst.n = g;
            return FragSingle(c, inst);
        }
        // Numeric backreferences: \1..\9 (and multi-digit \10..\15).
        if (e >= '1' && e <= '9')
        {
            u32 refNum = static_cast<u32>(e - '0');
            if (c.unicode)
            {
                while (!c.Eof() && IsDigit(c.Peek()))
                {
                    if (refNum < 1000u)
                        refNum = refNum * 10u + static_cast<u32>(c.Adv() - '0');
                    else
                        c.Adv();
                }
            }
            else if (!c.Eof() && IsDigit(c.Peek()))
            {
                const u32 two = refNum * 10u + static_cast<u32>(c.Peek() - '0');
                if (two < kReMaxGroups)
                {
                    c.Adv();
                    refNum = two;
                }
            }
            ReInst inst{};
            inst.op = ReOp::Backref;
            inst.n = refNum;
            return FragSingle(c, inst);
        }
        bool isShort = false;
        Frag sf = BuildShorthand(c, e, isShort);
        if (isShort)
            return sf;
        u32 cp = 0;
        if (!ParseEscapeCp(c, e, /*inClass=*/false, cp))
            return Frag{nullptr, 0};
        // \xHH and \uXXXX name a character in either mode. Any other escaped byte
        // above 0x7F is the start of a UTF-8 sequence in the pattern itself.
        // GAP: a class without `u` still matches single bytes, so `[\xE9]` and
        // `[\u4e00-\u9fa5]` do not match those characters -- needs a code-point
        // class for non-`u` patterns.
        // GAP: surrogate escapes do not match without `u`, neither one half nor
        // a pair such as `\ud83d\ude00` (with `u` a pair does, a lone half does
        // not) -- needs matching by UTF-16 code unit.
        const bool namesChar = (e == 'x' || e == 'u') && cp >= 0x80u;
        if (c.unicode || namesChar)
            return BuildCodePoint(c, cp);
        return BuildLiteral(c, static_cast<char>(cp & 0xFFu));
    }
    default:
        if (c.unicode && static_cast<u8>(ch) >= 0x80u)
        {
            u32 cp = 0;
            u32 step = 0;
            if (!DecodeUtf8At(c.p, c.n, c.pos, cp, step))
            {
                c.Fail(ErrorCode::InvalidArgument);
                return Frag{nullptr, 0};
            }
            c.pos += step;
            return BuildCodePoint(c, cp);
        }
        c.Adv();
        return BuildLiteral(c, ch);
    }
}

// Parse a `{n}` / `{n,}` / `{n,m}` count at the '{'. Returns false
// (consuming nothing) when it is not a valid brace-quantifier so the '{'
// is treated as a literal. hi == kReNoCap means "unbounded".
bool ParseBraceCount(ReCompiler& c, u32& lo, u32& hi)
{
    u32 save = c.pos;
    if (c.Peek() != '{')
        return false;
    c.Adv();
    if (!IsDigit(c.Peek()))
    {
        c.pos = save;
        return false;
    }
    u32 a = 0;
    while (IsDigit(c.Peek()))
    {
        const u32 d = static_cast<u32>(c.Adv() - '0');
        if (a <= kReMaxInput)
            a = a * 10u + d;
    }
    u32 b = a;
    bool hasHi = true;
    if (c.Peek() == ',')
    {
        c.Adv();
        if (c.Peek() == '}')
        {
            hasHi = false;
        }
        else
        {
            if (!IsDigit(c.Peek()))
            {
                c.pos = save;
                return false;
            }
            b = 0;
            while (IsDigit(c.Peek()))
            {
                const u32 d = static_cast<u32>(c.Adv() - '0');
                if (b <= kReMaxInput)
                    b = b * 10u + d;
            }
        }
    }
    if (c.Peek() != '}')
    {
        c.pos = save;
        return false;
    }
    c.Adv();
    lo = a;
    hi = hasHi ? b : kReNoCap;
    return true;
}

// Re-emit a fresh copy of `atom` as a new fragment (so a quantifier can
// repeat it). The copy is independent (its own arena buffer).
Frag CopyFrag(ReCompiler& c, const Frag& atom)
{
    if (!c.ok)
        return Frag{nullptr, 0};
    if (!c.Charge(atom.len))
        return Frag{nullptr, 0};
    ReInst* code = c.NewCode(atom.len ? atom.len : 1);
    if (!code)
        return Frag{nullptr, 0};
    for (u32 i = 0; i < atom.len; ++i)
        code[i] = atom.code[i];
    return Frag{code, atom.len};
}

// Single-instruction consuming atoms (Char/CodePoint/Any/Class) always advance
// at least one byte and contain no captures, so they never need zero-width loop
// guards or capture-reset instructions.
bool IsTrivialNonEmptyAtom(const Frag& atom)
{
    if (atom.len != 1 || !atom.code)
        return false;
    const ReOp op = atom.code[0].op;
    return op == ReOp::Char || op == ReOp::CodePoint || op == ReOp::Any || op == ReOp::Class;
}

// `atom` repeated lo..hi times as one instruction pair, Repeat ; atom. The VM
// scans it in a loop and keeps a single backtrack frame for it, so the number
// of rounds is not limited by the backtrack stack.
// PRECONDITION: IsTrivialNonEmptyAtom(atom).
Frag QuantRepeat(ReCompiler& c, const Frag& atom, u32 lo, u32 hi, bool lazy)
{
    if (!c.ok || !c.Charge(1))
        return Frag{nullptr, 0};
    ReInst* code = c.NewCode(2);
    if (!code)
        return Frag{nullptr, 0};
    code[0].op = ReOp::Repeat;
    code[0].x = lo;
    code[0].y = hi;
    code[0].n = lazy ? 1u : 0u;
    code[1] = atom.code[0];
    return Frag{code, 2};
}

// Compute the lowest loop-guard slot strictly above any loop slot already used
// inside `atom` (bottom-up allocation for nested quantifiers).
u32 NextFreeLoopSlot(const Frag& atom)
{
    u32 nextSlot = 0;
    for (u32 i = 0; i < atom.len; ++i)
    {
        const ReOp op = atom.code[i].op;
        if (op == ReOp::LoopMark || op == ReOp::LoopCheck || op == ReOp::LoopClear || op == ReOp::LoopStep)
        {
            if (atom.code[i].n + 1u > nextSlot)
                nextSlot = atom.code[i].n + 1u;
        }
    }
    return nextSlot;
}

// Find the contiguous capture-slot range [firstSlot, endSlot) written by any
// ReOp::Save instructions inside `atom`. Returns true if any capture exists.
bool FindFragCaptureRange(const Frag& atom, u32& firstSlot, u32& endSlot)
{
    u32 lo = 0xFFFFFFFFu;
    u32 hi = 0;
    for (u32 i = 0; i < atom.len; ++i)
    {
        if (atom.code[i].op == ReOp::Save)
        {
            const u32 slot = atom.code[i].n;
            if (slot < lo)
                lo = slot;
            if (slot + 1u > hi)
                hi = slot + 1u;
        }
    }
    if (lo == 0xFFFFFFFFu)
    {
        firstSlot = 0;
        endSlot = 0;
        return false;
    }
    firstSlot = lo;
    endSlot = hi;
    return true;
}

// Does every match of `atom` take at least one character? Only the plain case
// is recognised, a fragment that begins with a character: false means unknown.
bool StartsWithCharacter(const Frag& atom)
{
    for (u32 i = 0; i < atom.len; ++i)
    {
        const ReInst& s = atom.code[i];
        if (s.op == ReOp::Save)
            continue;
        return s.op == ReOp::Char || s.op == ReOp::CodePoint || s.op == ReOp::Any || s.op == ReOp::Class ||
               (s.op == ReOp::Repeat && s.x > 0);
    }
    return false;
}

// Wrap `atom` in `?` semantics:
//   Split(body, end) ; body.
//   If the body may match nothing: Split(body, end) ; LoopMark ; body ; LoopCheck.
// An optional round that takes no character does not count (ECMA-262
// RepeatMatcher step 2.b); LoopMark also clears the captures inside.
Frag QuantOptional(ReCompiler& c, const Frag& atom, bool lazy)
{
    const u32 loopSlot = NextFreeLoopSlot(atom);
    u32 firstCap = 0;
    u32 endCap = 0;
    const bool hasCaps = FindFragCaptureRange(atom, firstCap, endCap);
    const bool useGuard = loopSlot < kReMaxLoopSlots && (hasCaps || !StartsWithCharacter(atom));
    const u32 bodyOff = useGuard ? 2u : 1u;
    const u32 total = bodyOff + atom.len + (useGuard ? 1u : 0u);
    if (!c.ok || !c.Charge(total - atom.len))
        return Frag{nullptr, 0};
    ReInst* code = c.NewCode(total);
    if (!code)
        return Frag{nullptr, 0};
    code[0].op = ReOp::Split;
    code[0].x = lazy ? total : 1u;
    code[0].y = lazy ? 1u : total;
    for (u32 i = 0; i < atom.len; ++i)
    {
        ReInst s = atom.code[i];
        RebaseInst(s, bodyOff);
        code[bodyOff + i] = s;
    }
    if (useGuard)
    {
        code[1].op = ReOp::LoopMark;
        code[1].n = loopSlot;
        code[1].x = firstCap;
        code[1].y = endCap;
        code[total - 1u].op = ReOp::LoopCheck;
        code[total - 1u].n = loopSlot;
    }
    return Frag{code, total};
}

// Wrap `atom` in `*` semantics (a single-character atom is a QuantRepeat):
//   L0: Split(body, end) ; LoopMark ; body ; LoopCheck ; Jmp L0.
//   Out of guard slots:  L0: Split(body, end) ; body ; Jmp L0.
Frag QuantStar(ReCompiler& c, const Frag& atom, bool lazy)
{
    const u32 loopSlot = NextFreeLoopSlot(atom);
    const bool useGuard = loopSlot < kReMaxLoopSlots;
    if (!useGuard)
    {
        if (!c.ok || !c.Charge(2))
            return Frag{nullptr, 0};
        u32 total = 1 + atom.len + 1; // Split + body + Jmp
        ReInst* code = c.NewCode(total);
        if (!code)
            return Frag{nullptr, 0};
        u32 end = total;
        code[0].op = ReOp::Split;
        code[0].x = lazy ? end : 1;
        code[0].y = lazy ? 1 : end;
        for (u32 i = 0; i < atom.len; ++i)
        {
            ReInst s = atom.code[i];
            RebaseInst(s, 1u);
            code[1 + i] = s;
        }
        code[1 + atom.len].op = ReOp::Jmp;
        code[1 + atom.len].x = 0; // loop back to the Split
        return Frag{code, total};
    }

    if (!c.ok || !c.Charge(4))
        return Frag{nullptr, 0};
    u32 firstCap = 0;
    u32 endCap = 0;
    FindFragCaptureRange(atom, firstCap, endCap);

    const u32 total = 4u + atom.len; // Split + LoopMark + body + LoopCheck + Jmp
    ReInst* code = c.NewCode(total);
    if (!code)
        return Frag{nullptr, 0};
    code[0].op = ReOp::Split;
    code[0].x = lazy ? total : 1u;
    code[0].y = lazy ? 1u : total;
    code[1].op = ReOp::LoopMark;
    code[1].n = loopSlot;
    code[1].x = firstCap;
    code[1].y = endCap;
    for (u32 i = 0; i < atom.len; ++i)
    {
        ReInst s = atom.code[i];
        RebaseInst(s, 2u);
        code[2u + i] = s;
    }
    code[2u + atom.len].op = ReOp::LoopCheck;
    code[2u + atom.len].n = loopSlot;
    code[3u + atom.len].op = ReOp::Jmp;
    code[3u + atom.len].x = 0;
    return Frag{code, total};
}

// Wrap `atom` in `+` semantics (a single-character atom is a QuantRepeat):
//   LoopClear ; [ClearCaps] ; body ; LoopStep ; Split(1, end).
//   Out of guard slots:  body ; Split(body, end).
Frag QuantPlus(ReCompiler& c, const Frag& atom, bool lazy)
{
    const u32 loopSlot = NextFreeLoopSlot(atom);
    const bool useGuard = loopSlot < kReMaxLoopSlots;
    if (!useGuard)
    {
        if (!c.ok || !c.Charge(1))
            return Frag{nullptr, 0};
        u32 total = atom.len + 1;
        ReInst* code = c.NewCode(total);
        if (!code)
            return Frag{nullptr, 0};
        for (u32 i = 0; i < atom.len; ++i)
            code[i] = atom.code[i]; // internal targets unchanged (base 0)
        u32 split = atom.len;
        code[split].op = ReOp::Split;
        code[split].x = lazy ? total : 0; // back to body start (index 0)
        code[split].y = lazy ? 0 : total;
        return Frag{code, total};
    }

    u32 firstCap = 0;
    u32 endCap = 0;
    const bool hasCaps = FindFragCaptureRange(atom, firstCap, endCap);
    const u32 bodyOff = hasCaps ? 2u : 1u;
    const u32 extra = bodyOff + 2u; // LoopClear + [ClearCaps] + LoopStep + Split
    if (!c.ok || !c.Charge(extra))
        return Frag{nullptr, 0};
    const u32 total = extra + atom.len;
    ReInst* code = c.NewCode(total);
    if (!code)
        return Frag{nullptr, 0};
    code[0].op = ReOp::LoopClear;
    code[0].n = loopSlot;
    if (hasCaps)
    {
        code[1].op = ReOp::ClearCaps;
        code[1].x = firstCap;
        code[1].y = endCap;
    }
    for (u32 i = 0; i < atom.len; ++i)
    {
        ReInst s = atom.code[i];
        RebaseInst(s, bodyOff);
        code[bodyOff + i] = s;
    }
    code[bodyOff + atom.len].op = ReOp::LoopStep;
    code[bodyOff + atom.len].n = loopSlot;
    const u32 split = bodyOff + atom.len + 1u;
    code[split].op = ReOp::Split;
    code[split].x = lazy ? total : 1u; // loop head (ClearCaps if present, else body)
    code[split].y = lazy ? 1u : total;
    return Frag{code, total};
}

// Apply a quantifier to `atom`, returning the wrapped fragment. General
// {n,m} is realised by concatenating mandatory copies and Split-guarded
// optional copies — all at COMPILE time, bounded by the instruction
// budget, so a huge `{0,1000000}` fails to compile rather than exploding.
// A single-character atom needs no copies: it is one QuantRepeat.
Frag ApplyQuantifier(ReCompiler& c, const Frag& atom, u32 lo, u32 hi, bool lazy)
{
    if (IsTrivialNonEmptyAtom(atom) && hi != 0)
    {
        // No text has more than kReMaxInput characters, where ParseBraceCount
        // stops counting: a larger maximum is none, a larger minimum never met.
        return QuantRepeat(c, atom, lo, hi > kReMaxInput ? kReNoCap : hi, lazy);
    }
    if (lo == 0 && hi == 1)
        return QuantOptional(c, atom, lazy);
    if (lo == 0 && hi == kReNoCap)
        return QuantStar(c, atom, lazy);
    if (lo == 1 && hi == kReNoCap)
        return QuantPlus(c, atom, lazy);

    // Upfront instruction-budget check before unrolling {lo,hi}, so a huge
    // quantifier like `a{999999}` fails immediately with Overflow instead of
    // burning quadratic arena space during FragConcat.
    const u64 extraMandatory = (lo > 1) ? static_cast<u64>(lo - 1) * static_cast<u64>(atom.len) : 0;
    const u64 extraTail = (hi == kReNoCap) ? (4ULL + ((lo > 0) ? static_cast<u64>(atom.len) : 0ULL))
                                           : static_cast<u64>(hi - lo) * (1ULL + static_cast<u64>(atom.len));
    if (lo > kReMaxProgram || (hi != kReNoCap && (hi - lo) > kReMaxProgram) ||
        extraMandatory + extraTail > static_cast<u64>(c.instBudget))
    {
        c.Fail(ErrorCode::Overflow);
        return Frag{nullptr, 0};
    }

    // The mandatory rounds in one row; each after the first starts with fresh
    // captures. (Joining them one by one would take memory quadratic in lo.)
    Frag acc{nullptr, 0};
    bool haveAcc = false;
    if (lo > 0)
    {
        u32 firstCap = 0;
        u32 endCap = 0;
        const u32 clears = FindFragCaptureRange(atom, firstCap, endCap) ? 1u : 0u;
        const u32 stride = atom.len + clears;
        if (!c.Charge((lo - 1u) * stride))
            return Frag{nullptr, 0};
        const u32 rowLen = atom.len + (lo - 1u) * stride;
        ReInst* row = c.NewCode(rowLen);
        if (!row)
            return Frag{nullptr, 0};
        u32 at = 0;
        for (u32 k = 0; k < lo; ++k)
        {
            if (k > 0 && clears != 0)
            {
                row[at].op = ReOp::ClearCaps;
                row[at].x = firstCap;
                row[at].y = endCap;
                ++at;
            }
            for (u32 i = 0; i < atom.len; ++i)
            {
                row[at + i] = atom.code[i];
                RebaseInst(row[at + i], at);
            }
            at += atom.len;
        }
        acc = Frag{row, rowLen};
        haveAcc = true;
    }

    if (hi == kReNoCap)
    {
        // {n,} == n mandatory + one `*` of the atom.
        Frag star = QuantStar(c, (lo == 0) ? atom : CopyFrag(c, atom), lazy);
        if (!c.ok)
            return Frag{nullptr, 0};
        if (!haveAcc)
            return star;
        return FragConcat(c, acc, star);
    }

    // {n,m}: append (hi - lo) optional copies in one row. Leaving at any of
    // them leaves the whole row, as in x(?:x(?:x)?)?: a copy that could still
    // run after a skipped one would give a lazy repeat its rounds in the wrong
    // order and let a failing greedy one try each split many times over.
    const u32 optional = hi - lo;
    if (optional > 0)
    {
        const Frag one = QuantOptional(c, atom, lazy);
        if (!c.ok || !c.Charge((optional - 1u) * one.len + (lo > 0 ? atom.len : 0u)))
            return Frag{nullptr, 0};
        const u32 rowLen = optional * one.len;
        ReInst* row = c.NewCode(rowLen);
        if (!row)
            return Frag{nullptr, 0};
        for (u32 k = 0; k < optional; ++k)
        {
            const u32 base = k * one.len;
            for (u32 i = 0; i < one.len; ++i)
            {
                row[base + i] = one.code[i];
                RebaseInst(row[base + i], base);
            }
            // The first instruction is the Split between a round and the end.
            (lazy ? row[base].x : row[base].y) = rowLen;
        }
        const Frag tail{row, rowLen};
        acc = haveAcc ? FragConcat(c, acc, tail) : tail;
        haveAcc = true;
        if (!c.ok)
            return Frag{nullptr, 0};
    }
    if (!haveAcc)
        return Frag{nullptr, 0}; // {0,0}: matches empty (empty fragment)
    return acc;
}

// concat := (atom quantifier?)*
// Inside a lookbehind (`c.reverse == true`), items are concatenated in reverse
// order so the VM can scan backwards from the assertion position in O(n) time.
Frag BuildConcat(ReCompiler& c)
{
    Frag acc{nullptr, 0};
    bool haveAcc = false;

    Frag* revItems = nullptr;
    u32 revCount = 0;
    u32 revCap = 0;

    while (c.ok && !c.Eof())
    {
        char ch = c.Peek();
        if (ch == '|' || ch == ')')
            break;

        bool isAssertion = false;
        bool isLookbehind = false;
        Frag atom = BuildAtom(c, isAssertion, isLookbehind);
        if (!c.ok)
            return Frag{nullptr, 0};

        char q = c.Peek();
        u32 lo = 0, hi = 0;
        bool haveQuant = false;
        if (q == '*')
        {
            c.Adv();
            lo = 0;
            hi = kReNoCap;
            haveQuant = true;
        }
        else if (q == '+')
        {
            c.Adv();
            lo = 1;
            hi = kReNoCap;
            haveQuant = true;
        }
        else if (q == '?')
        {
            c.Adv();
            lo = 0;
            hi = 1;
            haveQuant = true;
        }
        else if (q == '{')
        {
            if (ParseBraceCount(c, lo, hi))
                haveQuant = true;
        }

        if (haveQuant)
        {
            if (isLookbehind || (c.unicode && isAssertion))
            {
                c.Fail(ErrorCode::InvalidArgument);
                return Frag{nullptr, 0};
            }
            bool lazy = false;
            if (c.Peek() == '?')
            {
                lazy = true;
                c.Adv();
            }
            if (hi != kReNoCap && hi < lo)
            {
                c.Fail(ErrorCode::InvalidArgument);
                return Frag{nullptr, 0};
            }
            atom = ApplyQuantifier(c, atom, lo, hi, lazy);
            if (!c.ok)
                return Frag{nullptr, 0};
        }

        if (c.reverse)
        {
            if (revCount >= revCap)
            {
                u32 newCap = revCap ? revCap * 2u : 8u;
                if (newCap > kReMaxProgram)
                    newCap = kReMaxProgram;
                if (revCount >= newCap)
                {
                    c.Fail(ErrorCode::Overflow);
                    return Frag{nullptr, 0};
                }
                Frag* nb = c.arena.NewArray<Frag>(newCap);
                if (!nb)
                {
                    c.Fail(ErrorCode::OutOfMemory);
                    return Frag{nullptr, 0};
                }
                for (u32 i = 0; i < revCount; ++i)
                    nb[i] = revItems[i];
                revItems = nb;
                revCap = newCap;
            }
            revItems[revCount++] = atom;
        }
        else
        {
            if (!haveAcc)
            {
                acc = atom;
                haveAcc = true;
            }
            else
                acc = FragConcat(c, acc, atom);
        }
    }

    if (c.reverse)
    {
        if (revCount == 0)
            return Frag{nullptr, 0};
        acc = revItems[revCount - 1u];
        for (u32 i = revCount - 1u; i > 0; --i)
        {
            acc = FragConcat(c, acc, revItems[i - 1u]);
            if (!c.ok)
                return Frag{nullptr, 0};
        }
        return acc;
    }

    if (!haveAcc)
    {
        // empty concatenation matches the empty string: a zero-length
        // fragment. Represent it as an empty Frag (len 0).
        return Frag{nullptr, 0};
    }
    return acc;
}

// alt := concat ('|' concat)* — iterative (O(1) C++ stack depth), wiring
// alternatives as a right-leaning chain in a single flat buffer:
//   Split(L0, L1) ; L0: alt0 ; Jmp END ; L1: Split(L2, L3) ; ... ; altK ; END
Frag BuildAlt(ReCompiler& c)
{
    Frag first = BuildConcat(c);
    if (!c.ok || c.Peek() != '|')
        return first;

    u32 cap = 8;
    Frag* branches = c.arena.NewArray<Frag>(cap);
    if (!branches)
    {
        c.Fail(ErrorCode::OutOfMemory);
        return Frag{nullptr, 0};
    }
    u32 count = 0;
    branches[count++] = first;
    u32 bodyTotal = first.len;

    while (c.ok && c.Peek() == '|')
    {
        c.Adv();          // consume '|'
        if (!c.Charge(2)) // Split + Jmp for this alternation edge
            return Frag{nullptr, 0};
        Frag next = BuildConcat(c);
        if (!c.ok)
            return Frag{nullptr, 0};
        if (count >= cap)
        {
            u32 newCap = cap * 2u;
            const u32 maxCap = (kReMaxProgram / 2u) + 2u;
            if (newCap > maxCap)
                newCap = maxCap;
            if (count >= newCap)
            {
                c.Fail(ErrorCode::Overflow);
                return Frag{nullptr, 0};
            }
            Frag* nb = c.arena.NewArray<Frag>(newCap);
            if (!nb)
            {
                c.Fail(ErrorCode::OutOfMemory);
                return Frag{nullptr, 0};
            }
            for (u32 i = 0; i < count; ++i)
                nb[i] = branches[i];
            branches = nb;
            cap = newCap;
        }
        branches[count++] = next;
        bodyTotal += next.len;
    }

    const u32 total = bodyTotal + 2u * (count - 1u);
    ReInst* code = c.NewCode(total);
    if (!code)
        return Frag{nullptr, 0};

    u32 out = 0;
    for (u32 b = 0; b + 1u < count; ++b)
    {
        const Frag& br = branches[b];
        const u32 lBody = out + 1u;
        const u32 jmp = lBody + br.len;
        const u32 lNext = jmp + 1u;
        code[out].op = ReOp::Split;
        code[out].x = lBody;
        code[out].y = lNext;
        for (u32 i = 0; i < br.len; ++i)
        {
            ReInst s = br.code[i];
            RebaseInst(s, lBody);
            code[lBody + i] = s;
        }
        code[jmp].op = ReOp::Jmp;
        code[jmp].x = total;
        out = lNext;
    }

    const Frag& last = branches[count - 1u];
    for (u32 i = 0; i < last.len; ++i)
    {
        ReInst s = last.code[i];
        RebaseInst(s, out);
        code[out + i] = s;
    }
    return Frag{code, total};
}

} // namespace

Result<ReProgram*> ReCompile(Arena& arena, const char* pattern, u32 patLen, const char* flags, u32 flagLen)
{
    ReProgram* prog = arena.New<ReProgram>();
    if (!prog)
        return Err{ErrorCode::OutOfMemory};

    bool g = false, ic = false, ml = false, dotAll = false, unicode = false, sticky = false;
    for (u32 i = 0; i < flagLen; ++i)
    {
        switch (flags[i])
        {
        case 'g':
            if (g)
                return Err{ErrorCode::InvalidArgument};
            g = true;
            break;
        case 'i':
            if (ic)
                return Err{ErrorCode::InvalidArgument};
            ic = true;
            break;
        case 'm':
            if (ml)
                return Err{ErrorCode::InvalidArgument};
            ml = true;
            break;
        case 's':
            if (dotAll)
                return Err{ErrorCode::InvalidArgument};
            dotAll = true;
            break;
        case 'u':
            if (unicode)
                return Err{ErrorCode::InvalidArgument};
            unicode = true;
            break;
        case 'y':
            if (sticky)
                return Err{ErrorCode::InvalidArgument};
            sticky = true;
            break;
        default:
            return Err{ErrorCode::InvalidArgument};
        }
    }

    ReClass* classes = arena.NewArray<ReClass>(kReMaxClasses);
    if (!classes)
        return Err{ErrorCode::OutOfMemory};

    ReUnicodeRange* uniRanges = nullptr;
    u32 uniRangeCap = 0;
    if (unicode)
    {
        uniRanges = arena.NewArray<ReUnicodeRange>(kReMaxUnicodeRanges);
        if (!uniRanges)
            return Err{ErrorCode::OutOfMemory};
        uniRangeCap = kReMaxUnicodeRanges;
    }

    // Named groups (pre-scanned so \k<name> can refer forward).
    const char** groupNames = nullptr;
    u32* groupNameLens = nullptr;
    for (u32 i = 0; i + 2 < patLen; ++i)
    {
        if (pattern[i] == '(' && pattern[i + 1] == '?' && pattern[i + 2] == '<')
        {
            groupNames = arena.NewArray<const char*>(kReMaxGroups);
            groupNameLens = arena.NewArray<u32>(kReMaxGroups);
            if (!groupNames || !groupNameLens)
                return Err{ErrorCode::OutOfMemory};
            bool anyNamed = false;
            if (!RePrescanNames(pattern, patLen, groupNames, groupNameLens, anyNamed))
                return Err{ErrorCode::InvalidArgument};
            if (!anyNamed)
            {
                groupNames = nullptr;
                groupNameLens = nullptr;
                break;
            }
            // Own the names: `pattern` need not outlive the program.
            for (u32 gi = 1; gi < kReMaxGroups; ++gi)
            {
                if (!groupNames[gi])
                    continue;
                char* copy = static_cast<char*>(arena.Alloc(groupNameLens[gi] + 1u, 1));
                if (!copy)
                    return Err{ErrorCode::OutOfMemory};
                for (u32 j = 0; j < groupNameLens[gi]; ++j)
                    copy[j] = groupNames[gi][j];
                groupNames[gi] = copy;
            }
            break;
        }
    }

    ReCompiler c{arena,
                 pattern,
                 patLen,
                 0,
                 classes,
                 kReMaxClasses,
                 0,
                 uniRanges,
                 uniRangeCap,
                 0,
                 1,
                 ic,
                 unicode,
                 false,
                 false,
                 kReMaxProgram,
                 0,
                 true,
                 ErrorCode::Ok,
                 groupNames,
                 groupNameLens};

    Frag body = BuildAlt(c);
    if (c.ok && !c.Eof())
        c.Fail(ErrorCode::InvalidArgument); // stray ')' / trailing input
    if (!c.ok)
        return Err{c.err};

    // Validate numeric backreferences against total capturing group count.
    for (u32 i = 0; i < body.len; ++i)
    {
        if (body.code[i].op == ReOp::Backref)
        {
            prog->hasBackrefs = true;
            if (body.code[i].n == 0 || body.code[i].n >= c.nextGroup)
            {
                if (unicode)
                    return Err{ErrorCode::InvalidArgument};
            }
        }
    }

    // Final program: body ; Match. (Group 0 is recorded by ReExec's outer
    // Save pair, not an in-pattern Save.)
    if (!c.Charge(1))
        return Err{c.err};
    u32 total = body.len + 1;
    ReInst* code = arena.NewArray<ReInst>(total ? total : 1);
    if (!code)
        return Err{ErrorCode::OutOfMemory};
    for (u32 i = 0; i < body.len; ++i)
        code[i] = body.code[i];
    code[body.len].op = ReOp::Match;

    prog->code = code;
    prog->codeLen = total;
    prog->classes = classes;
    prog->classCount = c.classCount;
    prog->uniRanges = uniRanges;
    prog->uniRangeCount = c.uniRangeCount;
    prog->groupCount = c.nextGroup; // includes group 0
    prog->hasAssertions = c.hasAssertions;
    prog->loopSlots = NextFreeLoopSlot(body);
    prog->global = g;
    prog->ignoreCase = ic;
    prog->multiline = ml;
    prog->dotAll = dotAll;
    prog->unicode = unicode;
    prog->sticky = sticky;
    prog->groupNames = groupNames;
    prog->groupNameLens = groupNameLens;
    return prog;
}

} // namespace duetos::web::js
