#include "web/js/regexp.h"
#include "web/js/utf16.h"

/*
 * DuetOS — kernel/web/js: the bounded regex matcher VM.
 *
 * Split out of regexp.cpp (which holds the compiler) so each translation
 * unit is one coherent job. This is the SECURITY-CRITICAL half: it runs
 * attacker-controlled patterns against attacker-controlled input on the
 * kernel's 64 KiB stack, so it MUST be hard-bounded.
 *
 * Design (all three bounds are load-bearing):
 *   1. NON-RECURSIVE. Both backtracking forks (Split) AND lookaround
 *      assertions ((?=...), (?!...), (?<=...), (?<!...)) execute in a
 *      single flat VM loop using explicit arena-allocated stacks
 *      (kReMaxBacktrack + kReMaxAssertDepth) — never C++ recursion.
 *      Stack overflow is impossible by construction.
 *   2. STEP-BOUNDED. Every VM step (and every fast-skip / backreference
 *      chunk) decrements `steps`. Catastrophic backtracking exhausts it
 *      and the match degrades to no-match — never a hang.
 *   3. SPACE-BOUNDED. Input is scanned in place with O(1) arena memory
 *      (~70 KiB fixed regardless of input length), so >1 MiB inputs up
 *      to kReMaxInput (16 MiB) scan safely without truncation or OOM.
 */

namespace duetos::web::js
{

namespace
{

bool VmWordChar(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

char VmLower(char c)
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

bool IsUnicodeUpperCore(u32 cp)
{
    if (cp >= 'A' && cp <= 'Z')
        return true;
    if ((cp >= 0x00C0u && cp <= 0x00D6u) || (cp >= 0x00D8u && cp <= 0x00DEu))
        return true;
    if (cp >= 0x0100u && cp <= 0x0136u && (cp & 1u) == 0u)
        return true;
    if (cp >= 0x0139u && cp <= 0x0147u && (cp & 1u) == 1u)
        return true;
    if (cp >= 0x014Au && cp <= 0x0176u && (cp & 1u) == 0u)
        return true;
    if (cp == 0x0178u || (cp >= 0x0179u && cp <= 0x017Du && (cp & 1u) == 1u))
        return true;
    if ((cp >= 0x0391u && cp <= 0x03A1u) || (cp >= 0x03A3u && cp <= 0x03ABu))
        return true;
    if (cp >= 0x0400u && cp <= 0x042Fu)
        return true;
    if (cp >= 0xFF21u && cp <= 0xFF3Au)
        return true;
    return false;
}

bool IsUnicodeLowerCore(u32 cp)
{
    if (cp >= 'a' && cp <= 'z')
        return true;
    if ((cp >= 0x00DFu && cp <= 0x00F6u) || (cp >= 0x00F8u && cp <= 0x00FFu))
        return true;
    if (cp >= 0x0101u && cp <= 0x0137u && (cp & 1u) == 1u)
        return true;
    if (cp >= 0x013Au && cp <= 0x0148u && (cp & 1u) == 0u)
        return true;
    if (cp >= 0x014Bu && cp <= 0x0177u && (cp & 1u) == 1u)
        return true;
    if (cp >= 0x017Au && cp <= 0x017Eu && (cp & 1u) == 0u)
        return true;
    if (cp >= 0x03B1u && cp <= 0x03C9u)
        return true;
    if (cp >= 0x0430u && cp <= 0x045Fu)
        return true;
    if (cp >= 0xFF41u && cp <= 0xFF5Au)
        return true;
    return false;
}

bool IsUnicodeLetter(u32 cp)
{
    if ((cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z'))
        return true;
    if (cp < 0x80u)
        return false;
    if (cp == 0x00AAu || cp == 0x00B5u || cp == 0x00BAu)
        return true;
    if ((cp >= 0x00C0u && cp <= 0x00D6u) || (cp >= 0x00D8u && cp <= 0x00F6u) || (cp >= 0x00F8u && cp <= 0x02C1u))
        return true;
    if ((cp >= 0x02C6u && cp <= 0x02D1u) || (cp >= 0x02E0u && cp <= 0x02E4u))
        return true;
    if ((cp >= 0x0370u && cp <= 0x0374u) || cp == 0x0376u || cp == 0x0377u || (cp >= 0x037Au && cp <= 0x037Du) ||
        cp == 0x037Fu || cp == 0x0386u || (cp >= 0x0388u && cp <= 0x038Au) || cp == 0x038Cu ||
        (cp >= 0x038Eu && cp <= 0x03A1u) || (cp >= 0x03A3u && cp <= 0x03F5u) || (cp >= 0x03F7u && cp <= 0x0481u) ||
        (cp >= 0x048Au && cp <= 0x052Fu))
        return true;
    if ((cp >= 0x0531u && cp <= 0x0556u) || (cp >= 0x0560u && cp <= 0x0588u))
        return true;
    if ((cp >= 0x05D0u && cp <= 0x05EAu) || (cp >= 0x05EFu && cp <= 0x05F2u))
        return true;
    if ((cp >= 0x0620u && cp <= 0x064Au) || cp == 0x066Eu || cp == 0x066Fu || (cp >= 0x0671u && cp <= 0x06D3u) ||
        cp == 0x06D5u || cp == 0x06E5u || cp == 0x06E6u || cp == 0x06EEu || cp == 0x06EFu ||
        (cp >= 0x06FAu && cp <= 0x06FCu) || cp == 0x06FFu)
        return true;
    if ((cp >= 0x0904u && cp <= 0x0939u) || cp == 0x093Du || cp == 0x0950u || (cp >= 0x0958u && cp <= 0x0961u) ||
        (cp >= 0x0971u && cp <= 0x0980u))
        return true;
    if ((cp >= 0x1E00u && cp <= 0x1EFFu) || (cp >= 0x1F00u && cp <= 0x1FFFu))
        return true;
    if ((cp >= 0x3041u && cp <= 0x3096u) || (cp >= 0x309Du && cp <= 0x309Fu) || (cp >= 0x30A1u && cp <= 0x30FAu) ||
        (cp >= 0x30FCu && cp <= 0x30FFu))
        return true;
    if ((cp >= 0x3400u && cp <= 0x4DBFu) || (cp >= 0x4E00u && cp <= 0x9FFFu) || (cp >= 0xAC00u && cp <= 0xD7A3u))
        return true;
    if ((cp >= 0xFF21u && cp <= 0xFF3Au) || (cp >= 0xFF41u && cp <= 0xFF5Au) || (cp >= 0xFF66u && cp <= 0xFFBEu))
        return true;
    return false;
}

bool IsUnicodeDecimal(u32 cp)
{
    return (cp >= '0' && cp <= '9') || (cp >= 0x0660u && cp <= 0x0669u) || (cp >= 0x06F0u && cp <= 0x06F9u) ||
           (cp >= 0x0966u && cp <= 0x096Fu) || (cp >= 0xFF10u && cp <= 0xFF19u);
}

bool IsUnicodeNumber(u32 cp)
{
    if (IsUnicodeDecimal(cp))
        return true;
    return cp == 0x00B2u || cp == 0x00B3u || cp == 0x00B9u || (cp >= 0x00BCu && cp <= 0x00BEu) ||
           (cp >= 0x2150u && cp <= 0x2182u) || (cp >= 0x2460u && cp <= 0x249Bu);
}

bool IsUnicodeWhiteSpace(u32 cp)
{
    if ((cp >= 0x0009u && cp <= 0x000Du) || cp == 0x0020u)
        return true;
    return cp == 0x0085u || cp == 0x00A0u || cp == 0x1680u || (cp >= 0x2000u && cp <= 0x200Au) || cp == 0x2028u ||
           cp == 0x2029u || cp == 0x202Fu || cp == 0x205Fu || cp == 0x3000u;
}

bool IsUnicodePunct(u32 cp)
{
    if (cp < 0x80u)
    {
        switch (static_cast<char>(cp))
        {
        case '!':
        case '"':
        case '#':
        case '%':
        case '&':
        case '\'':
        case '(':
        case ')':
        case '*':
        case ',':
        case '-':
        case '.':
        case '/':
        case ':':
        case ';':
        case '?':
        case '@':
        case '[':
        case '\\':
        case ']':
        case '_':
        case '{':
        case '}':
            return true;
        default:
            return false;
        }
    }
    return cp == 0x00A1u || cp == 0x00A7u || cp == 0x00ABu || cp == 0x00B6u || cp == 0x00B7u || cp == 0x00BBu ||
           cp == 0x00BFu || (cp >= 0x2010u && cp <= 0x2027u) || (cp >= 0x2030u && cp <= 0x205Eu) ||
           (cp >= 0x3001u && cp <= 0x3003u) || (cp >= 0x3008u && cp <= 0x3011u) || (cp >= 0x3014u && cp <= 0x301Fu) ||
           cp == 0x3030u;
}

bool IsUnicodeSymbol(u32 cp)
{
    if (cp < 0x80u)
        return cp == '$' || cp == '+' || cp == '<' || cp == '=' || cp == '>' || cp == '^' || cp == '`' || cp == '|' ||
               cp == '~';
    return (cp >= 0x00A2u && cp <= 0x00A6u) || cp == 0x00A8u || cp == 0x00A9u || cp == 0x00ACu ||
           (cp >= 0x00AEu && cp <= 0x00B1u) || cp == 0x00B4u || cp == 0x00B8u || cp == 0x00D7u || cp == 0x00F7u ||
           (cp >= 0x20A0u && cp <= 0x20CFu) || (cp >= 0x2190u && cp <= 0x21FFu) || (cp >= 0x2200u && cp <= 0x22FFu) ||
           (cp >= 0x2600u && cp <= 0x27BFu) || (cp >= 0x1F300u && cp <= 0x1FAFFu);
}

bool MatchUnicodeProp(u16 propBit, u32 cp, bool ignoreCase)
{
    switch (propBit)
    {
    case kPropLetter:
        return IsUnicodeLetter(cp);
    case kPropUpper:
        return IsUnicodeUpperCore(cp) || (ignoreCase && IsUnicodeLowerCore(cp));
    case kPropLower:
        return IsUnicodeLowerCore(cp) || (ignoreCase && IsUnicodeUpperCore(cp));
    case kPropNumber:
        return IsUnicodeNumber(cp);
    case kPropDecimal:
        return IsUnicodeDecimal(cp);
    case kPropAscii:
        return cp <= 0x7Fu;
    case kPropAsciiHex:
        return (cp >= '0' && cp <= '9') || (cp >= 'A' && cp <= 'F') || (cp >= 'a' && cp <= 'f');
    case kPropWhiteSpace:
        return IsUnicodeWhiteSpace(cp);
    case kPropPunct:
        return IsUnicodePunct(cp);
    case kPropSymbol:
        return IsUnicodeSymbol(cp);
    default:
        return false;
    }
}

bool ClassMatch(const ReClass* cls, u8 b)
{
    return (cls->bits[b >> 3] >> (b & 7)) & 1;
}

bool ClassMatchUnicode(const ReProgram* prog, const ReClass* cls, u32 cp)
{
    bool inSet = false;
    if (cp < 0x80u)
    {
        inSet = ((cls->bits[cp >> 3] >> (cp & 7)) & 1u) != 0;
    }
    else if (cp != 0xFFFFFFFFu)
    {
        inSet = cls->matchNonAscii;
        if (!inSet && prog->uniRanges && cls->uniRangeCount > 0)
        {
            const u32 start = cls->uniRangeStart;
            const u32 end = start + static_cast<u32>(cls->uniRangeCount);
            if (end <= prog->uniRangeCount)
            {
                for (u32 i = start; i < end; ++i)
                {
                    if (cp >= prog->uniRanges[i].lo && cp <= prog->uniRanges[i].hi)
                    {
                        inSet = true;
                        break;
                    }
                }
            }
        }
    }
    if (!inSet && cls->posProps != 0 && cp != 0xFFFFFFFFu)
    {
        for (u16 bit = 1u; bit != 0 && bit <= kPropSymbol; bit = static_cast<u16>(bit << 1))
        {
            if ((cls->posProps & bit) != 0 && MatchUnicodeProp(bit, cp, prog->ignoreCase))
            {
                inSet = true;
                break;
            }
        }
    }
    if (!inSet && cls->negProps != 0)
    {
        for (u16 bit = 1u; bit != 0 && bit <= kPropSymbol; bit = static_cast<u16>(bit << 1))
        {
            if ((cls->negProps & bit) != 0 && (cp == 0xFFFFFFFFu || !MatchUnicodeProp(bit, cp, prog->ignoreCase)))
            {
                inSet = true;
                break;
            }
        }
    }
    return cls->negated ? !inSet : inSet;
}

bool IsLineTerminatorCp(u32 cp)
{
    return cp == static_cast<u32>('\n') || cp == static_cast<u32>('\r') || cp == 0x2028u || cp == 0x2029u;
}

constexpr u32 kNoCp = 0xFFFFFFFFu; // the input is ill-formed here

// Is the byte at `pos` part of a longer character? Without the `u` flag a
// search also tries the offsets inside one.
bool IsInsideCharacter(const char* in, u32 len, u32 pos)
{
    for (u32 back = 0; back < 4u && back <= pos; ++back)
    {
        const u32 n = Wtf8SeqLen(in, len, pos - back);
        if (n > 1u && n > back)
            return true;
    }
    return false;
}

// Does a CodePoint instruction match? `cp` is the decoded character and `pos`
// the byte next to the cursor. Strings keep ill-formed bytes (a page in the
// wrong encoding), and each counts as one character of its own value; `u`
// patterns do not match those.
bool IsCodePoint(const ReProgram* prog, u32 want, u32 cp, const char* in, u32 len, u32 pos)
{
    if (cp != kNoCp)
        return cp == want;
    return !prog->unicode && static_cast<u8>(in[pos]) == want && !IsInsideCharacter(in, len, pos);
}

bool IsPrevLineTerminator(const char* in, u32 pos, bool unicode)
{
    if (pos == 0)
        return false;
    if (!unicode)
        return in[pos - 1] == '\n';
    if (in[pos - 1] == '\n' || in[pos - 1] == '\r')
        return true;
    // UTF-8 encoding of U+2028 (E2 80 A8) and U+2029 (E2 80 A9).
    if (pos >= 3 && static_cast<u8>(in[pos - 3]) == 0xE2u && static_cast<u8>(in[pos - 2]) == 0x80u &&
        (static_cast<u8>(in[pos - 1]) == 0xA8u || static_cast<u8>(in[pos - 1]) == 0xA9u))
    {
        return true;
    }
    return false;
}

bool IsCurLineTerminator(const char* in, u32 len, u32 pos, bool unicode)
{
    if (pos >= len)
        return false;
    if (!unicode)
        return in[pos] == '\n';
    u32 cp = 0;
    u32 step = 0;
    return DecodeUtf8At(in, len, pos, cp, step) && IsLineTerminatorCp(cp);
}

bool WordCharAt(const char* in, u32 len, u32 pos)
{
    if (pos >= len)
        return false;
    return VmWordChar(in[pos]);
}

// A saved backtrack frame: where to resume (pc/sp) plus the capture state
// at the fork. Captures are copied by value so a failed branch can't leak
// its partial captures into the alternative.
} // namespace

struct ReThread
{
    u32 pc;
    u32 sp;
    u32 caps[2 * kReMaxGroups];
    u32 loopSp[kReMaxLoopSlots];
};

// An active lookaround assertion frame on the VM's explicit assertion stack.
struct ReAssertFrame
{
    u32 resumePc;
    u32 savedSp;
    u32 savedStackTop;
    bool positive;
    bool prevBackward;
    u32 savedCaps[2 * kReMaxGroups];
    u32 savedLoopSp[kReMaxLoopSlots];
};

ReMatch ReExecBudgeted(Arena& arena, ReScratch* scratch, const ReProgram* prog, const char* input, u32 len, u32 startAt,
                       u64& stepBudget, bool& timedOut)
{
    ReMatch result{};
    result.matched = false;
    timedOut = false;

    if (!prog || !prog->code || prog->codeLen == 0)
        return result;

    if (len > kReMaxInput)
        len = kReMaxInput;

    if (startAt > len)
        return result;

    const u32 ncap = 2 * (prog->groupCount ? prog->groupCount : 1);

    // Non-multiline leading `^` can only match at offset 0.
    const bool onlyAtZero = (!prog->multiline && prog->code[0].op == ReOp::AssertBol);
    if (onlyAtZero && startAt > 0)
        return result;

    // Explicit backtracking + assertion stacks: reuse cached scratch when provided,
    // invalidating automatically if the arena was rewound or switched.
    ReThread* stack = nullptr;
    ReAssertFrame* assertStack = nullptr;
    if (scratch)
    {
        if (scratch->arenaBase != arena.Base() || arena.Used() < scratch->arenaStamp)
        {
            scratch->threads = nullptr;
            scratch->asserts = nullptr;
            scratch->arenaBase = arena.Base();
            scratch->arenaStamp = 0;
        }
        if (!scratch->threads)
        {
            scratch->threads = arena.NewArray<ReThread>(kReMaxBacktrack);
            if (!scratch->threads)
                return result;
            scratch->arenaBase = arena.Base();
            scratch->arenaStamp = arena.Used();
            arena.Pin(); // DP-13: cached scratch outlives every call scope
        }
        stack = scratch->threads;
        if (prog->hasAssertions)
        {
            if (!scratch->asserts)
            {
                scratch->asserts = arena.NewArray<ReAssertFrame>(kReMaxAssertDepth);
                if (!scratch->asserts)
                    return result;
                scratch->arenaBase = arena.Base();
                scratch->arenaStamp = arena.Used();
                arena.Pin(); // DP-13: cached scratch outlives every call scope
            }
            assertStack = scratch->asserts;
        }
    }
    else
    {
        stack = arena.NewArray<ReThread>(kReMaxBacktrack);
        if (!stack)
            return result; // OOM -> no match (safe degrade)
        if (prog->hasAssertions)
        {
            assertStack = arena.NewArray<ReAssertFrame>(kReMaxAssertDepth);
            if (!assertStack)
                return result;
        }
    }

    u64 steps = stepBudget;
    const bool fastFirstChar = (!prog->sticky && !prog->unicode && prog->code[0].op == ReOp::Char);
    const char firstCh = fastFirstChar ? prog->code[0].ch : '\0';

    // Try each start position startAt..len (leftmost match). When
    // `prog->sticky` is true, ONLY `anchor == startAt` is attempted —
    // never slide forward. In 'u' mode, non-sticky scanning advances by
    // full UTF-8 code points so an anchor never lands mid-character.
    for (u32 anchor = startAt; anchor <= len;)
    {
        if (fastFirstChar)
        {
            u32 skipped = 0;
            while (anchor < len && input[anchor] != firstCh)
            {
                ++anchor;
                if ((++skipped & 15u) == 0u)
                {
                    if (steps == 0)
                    {
                        stepBudget = 0;
                        timedOut = true;
                        result.budgetExhausted = true;
                        return result;
                    }
                    --steps;
                }
            }
            if (anchor >= len)
                break;
        }

        u32 stackTop = 0;
        u32 assertTop = 0;
        bool backward = false;

        ReThread cur{};
        cur.pc = 0;
        cur.sp = anchor;
        for (u32 i = 0; i < ncap; ++i)
            cur.caps[i] = kReNoCap;
        for (u32 i = 0; i < kReMaxLoopSlots; ++i)
            cur.loopSp[i] = kReNoCap;
        cur.caps[0] = anchor; // group-0 start

        bool advanceAnchor = false;
        for (;;)
        {
            if (steps == 0)
            {
                // Budget exhausted: give up entirely (no-match). This is the
                // catastrophic-backtracking safety valve.
                stepBudget = 0;
                timedOut = true;
                result.budgetExhausted = true;
                return result;
            }
            --steps;

            const ReInst& in = prog->code[cur.pc];
            bool fail = false;

            switch (in.op)
            {
            case ReOp::Char:
                if (!backward)
                {
                    if (cur.sp < len && input[cur.sp] == in.ch)
                    {
                        cur.sp++;
                        cur.pc++;
                    }
                    else
                        fail = true;
                }
                else
                {
                    if (cur.sp > 0 && input[cur.sp - 1] == in.ch)
                    {
                        cur.sp--;
                        cur.pc++;
                    }
                    else
                        fail = true;
                }
                break;

            case ReOp::CodePoint:
                if (!backward)
                {
                    if (cur.sp < len)
                    {
                        u32 cp = 0;
                        u32 step = 0;
                        const bool valid = DecodeUtf8At(input, len, cur.sp, cp, step);
                        if (IsCodePoint(prog, in.n, valid ? cp : kNoCp, input, len, cur.sp))
                        {
                            cur.sp += step;
                            cur.pc++;
                        }
                        else
                            fail = true;
                    }
                    else
                        fail = true;
                }
                else
                {
                    if (cur.sp > 0)
                    {
                        u32 cp = 0;
                        u32 step = 0;
                        const bool valid = DecodeUtf8Before(input, cur.sp, cp, step);
                        if (IsCodePoint(prog, in.n, valid ? cp : kNoCp, input, len, cur.sp - 1))
                        {
                            cur.sp -= step;
                            cur.pc++;
                        }
                        else
                            fail = true;
                    }
                    else
                        fail = true;
                }
                break;

            case ReOp::Any:
                if (prog->unicode)
                {
                    if (!backward)
                    {
                        if (cur.sp < len)
                        {
                            u32 cp = 0;
                            u32 step = 0;
                            const bool valid = DecodeUtf8At(input, len, cur.sp, cp, step);
                            if (prog->dotAll || !valid || !IsLineTerminatorCp(cp))
                            {
                                cur.sp += step;
                                cur.pc++;
                            }
                            else
                                fail = true;
                        }
                        else
                            fail = true;
                    }
                    else
                    {
                        if (cur.sp > 0)
                        {
                            u32 cp = 0;
                            u32 step = 0;
                            const bool valid = DecodeUtf8Before(input, cur.sp, cp, step);
                            if (prog->dotAll || !valid || !IsLineTerminatorCp(cp))
                            {
                                cur.sp -= step;
                                cur.pc++;
                            }
                            else
                                fail = true;
                        }
                        else
                            fail = true;
                    }
                }
                else
                {
                    if (!backward)
                    {
                        if (cur.sp < len && (prog->dotAll || input[cur.sp] != '\n'))
                        {
                            cur.sp++;
                            cur.pc++;
                        }
                        else
                            fail = true;
                    }
                    else
                    {
                        if (cur.sp > 0 && (prog->dotAll || input[cur.sp - 1] != '\n'))
                        {
                            cur.sp--;
                            cur.pc++;
                        }
                        else
                            fail = true;
                    }
                }
                break;

            case ReOp::Class:
                if (!backward)
                {
                    if (cur.sp < len)
                    {
                        if (prog->unicode)
                        {
                            u32 cp = 0;
                            u32 step = 0;
                            DecodeUtf8At(input, len, cur.sp, cp, step);
                            if (ClassMatchUnicode(prog, &prog->classes[in.n], cp))
                            {
                                cur.sp += step;
                                cur.pc++;
                            }
                            else
                                fail = true;
                        }
                        else if (ClassMatch(&prog->classes[in.n], static_cast<u8>(input[cur.sp])))
                        {
                            cur.sp++;
                            cur.pc++;
                        }
                        else
                            fail = true;
                    }
                    else
                        fail = true;
                }
                else
                {
                    if (cur.sp > 0)
                    {
                        if (prog->unicode)
                        {
                            u32 cp = 0;
                            u32 step = 0;
                            DecodeUtf8Before(input, cur.sp, cp, step);
                            if (ClassMatchUnicode(prog, &prog->classes[in.n], cp))
                            {
                                cur.sp -= step;
                                cur.pc++;
                            }
                            else
                                fail = true;
                        }
                        else if (ClassMatch(&prog->classes[in.n], static_cast<u8>(input[cur.sp - 1])))
                        {
                            cur.sp--;
                            cur.pc++;
                        }
                        else
                            fail = true;
                    }
                    else
                        fail = true;
                }
                break;

            case ReOp::Backref:
            {
                if (in.n == 0 || in.n >= prog->groupCount)
                {
                    fail = true;
                    break;
                }
                const u32 cs = cur.caps[2u * in.n];
                const u32 ce = cur.caps[2u * in.n + 1u];
                if (cs == kReNoCap || ce == kReNoCap || ce < cs || ce > len)
                {
                    // Per ES2023 §22.2.2.9, an unmatched capture backreference
                    // matches the empty string.
                    cur.pc++;
                    break;
                }
                const u32 capLen = ce - cs;
                const u64 cost = static_cast<u64>(capLen >> 4);
                if (cost >= steps)
                {
                    stepBudget = 0;
                    timedOut = true;
                    result.budgetExhausted = true;
                    return result;
                }
                steps -= cost;

                if (!backward)
                {
                    if (capLen > len - cur.sp)
                    {
                        fail = true;
                        break;
                    }
                    bool eq = true;
                    for (u32 i = 0; i < capLen; ++i)
                    {
                        char a = input[cs + i];
                        char b = input[cur.sp + i];
                        if (prog->ignoreCase)
                        {
                            a = VmLower(a);
                            b = VmLower(b);
                        }
                        if (a != b)
                        {
                            eq = false;
                            break;
                        }
                    }
                    if (eq)
                    {
                        cur.sp += capLen;
                        cur.pc++;
                    }
                    else
                        fail = true;
                }
                else
                {
                    if (capLen > cur.sp)
                    {
                        fail = true;
                        break;
                    }
                    const u32 startPos = cur.sp - capLen;
                    bool eq = true;
                    for (u32 i = 0; i < capLen; ++i)
                    {
                        char a = input[cs + i];
                        char b = input[startPos + i];
                        if (prog->ignoreCase)
                        {
                            a = VmLower(a);
                            b = VmLower(b);
                        }
                        if (a != b)
                        {
                            eq = false;
                            break;
                        }
                    }
                    if (eq)
                    {
                        cur.sp = startPos;
                        cur.pc++;
                    }
                    else
                        fail = true;
                }
                break;
            }

            case ReOp::Save:
                if (in.n < ncap)
                    cur.caps[in.n] = cur.sp;
                cur.pc++;
                break;

            case ReOp::Jmp:
                cur.pc = in.x;
                break;

            case ReOp::Split:
                // Follow x; push y to try on backtrack. The pushed thread
                // copies the current caps and loop positions so the alternative
                // is isolated.
                if (stackTop >= kReMaxBacktrack)
                {
                    // Backtrack stack full: bail this anchor safely.
                    fail = true;
                    advanceAnchor = true;
                    result.budgetExhausted = true;
                    break;
                }
                {
                    ReThread& t = stack[stackTop++];
                    t.pc = in.y;
                    t.sp = cur.sp;
                    for (u32 i = 0; i < ncap; ++i)
                        t.caps[i] = cur.caps[i];
                    for (u32 i = 0; i < kReMaxLoopSlots; ++i)
                        t.loopSp[i] = cur.loopSp[i];
                }
                cur.pc = in.x;
                break;

            case ReOp::AssertBol:
                if (cur.sp == 0 || (prog->multiline && IsPrevLineTerminator(input, cur.sp, prog->unicode)))
                    cur.pc++;
                else
                    fail = true;
                break;

            case ReOp::AssertEol:
                if (cur.sp == len || (prog->multiline && IsCurLineTerminator(input, len, cur.sp, prog->unicode)))
                    cur.pc++;
                else
                    fail = true;
                break;

            case ReOp::AssertWordB:
            {
                bool before = (cur.sp > 0) && WordCharAt(input, len, cur.sp - 1);
                bool after = WordCharAt(input, len, cur.sp);
                if (before != after)
                    cur.pc++;
                else
                    fail = true;
                break;
            }

            case ReOp::AssertNotWordB:
            {
                bool before = (cur.sp > 0) && WordCharAt(input, len, cur.sp - 1);
                bool after = WordCharAt(input, len, cur.sp);
                if (before == after)
                    cur.pc++;
                else
                    fail = true;
                break;
            }

            case ReOp::AssertStart:
                if (!assertStack || assertTop >= kReMaxAssertDepth)
                {
                    fail = true;
                    break;
                }
                {
                    ReAssertFrame& af = assertStack[assertTop++];
                    af.resumePc = in.x;
                    af.savedSp = cur.sp;
                    af.savedStackTop = stackTop;
                    af.positive = (in.y & kReAssertPositive) != 0;
                    af.prevBackward = backward;
                    for (u32 i = 0; i < ncap; ++i)
                        af.savedCaps[i] = cur.caps[i];
                    for (u32 i = 0; i < kReMaxLoopSlots; ++i)
                        af.savedLoopSp[i] = cur.loopSp[i];
                }
                backward = (in.y & kReAssertBackward) != 0;
                cur.pc++;
                break;

            case ReOp::AssertEnd:
                if (assertTop == 0)
                {
                    fail = true;
                    break;
                }
                {
                    ReAssertFrame& af = assertStack[--assertTop];
                    // Lookarounds are atomic once matched: discard inner forks.
                    stackTop = af.savedStackTop;
                    backward = af.prevBackward;
                    cur.sp = af.savedSp;
                    for (u32 i = 0; i < kReMaxLoopSlots; ++i)
                        cur.loopSp[i] = af.savedLoopSp[i];
                    if (af.positive)
                    {
                        // Positive lookaround succeeded: keep inner captures.
                        cur.pc = af.resumePc;
                    }
                    else
                    {
                        // Negative lookaround's inner pattern matched -> assertion FAILS.
                        for (u32 i = 0; i < ncap; ++i)
                            cur.caps[i] = af.savedCaps[i];
                        fail = true;
                    }
                }
                break;

            case ReOp::LoopMark:
                if (in.n < kReMaxLoopSlots)
                    cur.loopSp[in.n] = cur.sp;
                for (u32 s = in.x; s < in.y && s < ncap; ++s)
                    cur.caps[s] = kReNoCap;
                cur.pc++;
                break;

            case ReOp::LoopCheck:
                if (in.n < kReMaxLoopSlots && cur.loopSp[in.n] == cur.sp)
                    fail = true;
                else
                    cur.pc++;
                break;

            case ReOp::LoopClear:
                if (in.n < kReMaxLoopSlots)
                    cur.loopSp[in.n] = kReNoCap;
                cur.pc++;
                break;

            case ReOp::LoopStep:
                if (in.n < kReMaxLoopSlots)
                {
                    if (cur.loopSp[in.n] == cur.sp)
                    {
                        fail = true;
                    }
                    else
                    {
                        cur.loopSp[in.n] = cur.sp;
                        cur.pc++;
                    }
                }
                else
                {
                    cur.pc++;
                }
                break;

            case ReOp::ClearCaps:
                for (u32 s = in.x; s < in.y && s < ncap; ++s)
                    cur.caps[s] = kReNoCap;
                cur.pc++;
                break;

            case ReOp::Match:
                result.matched = true;
                result.budgetExhausted = false;
                result.start = cur.caps[0];
                result.end = cur.sp;
                cur.caps[1] = cur.sp; // group-0 end
                for (u32 i = 0; i < ncap; ++i)
                    result.caps[i] = cur.caps[i];
                stepBudget = steps;
                return result;
            }

            if (fail)
            {
                bool breakAnchor = false;
                while (fail)
                {
                    if (advanceAnchor)
                    {
                        breakAnchor = true;
                        break;
                    }
                    if (assertTop > 0 && stackTop == assertStack[assertTop - 1].savedStackTop)
                    {
                        // Active lookaround exhausted all inner branches -> inner FAILED.
                        ReAssertFrame& af = assertStack[--assertTop];
                        backward = af.prevBackward;
                        cur.sp = af.savedSp;
                        for (u32 i = 0; i < ncap; ++i)
                            cur.caps[i] = af.savedCaps[i];
                        for (u32 i = 0; i < kReMaxLoopSlots; ++i)
                            cur.loopSp[i] = af.savedLoopSp[i];
                        if (!af.positive)
                        {
                            // Negative lookaround succeeded!
                            cur.pc = af.resumePc;
                            fail = false;
                        }
                        // Else positive lookaround failed: remain `fail = true` and keep unwinding.
                    }
                    else if (stackTop > 0)
                    {
                        ReThread& t = stack[--stackTop];
                        cur.pc = t.pc;
                        cur.sp = t.sp;
                        for (u32 i = 0; i < ncap; ++i)
                            cur.caps[i] = t.caps[i];
                        for (u32 i = 0; i < kReMaxLoopSlots; ++i)
                            cur.loopSp[i] = t.loopSp[i];
                        fail = false;
                    }
                    else
                    {
                        breakAnchor = true;
                        break;
                    }
                }
                if (breakAnchor)
                    break;
            }
        }

        if (prog->sticky || onlyAtZero)
            break;
        if (anchor == len)
            break;
        if (prog->unicode)
        {
            u32 cp = 0;
            u32 step = 1;
            DecodeUtf8At(input, len, anchor, cp, step);
            anchor += step ? step : 1u;
        }
        else
        {
            ++anchor;
        }
    }

    stepBudget = steps;
    return result;
}

ReMatch ReExec(Arena& arena, const ReProgram* prog, const char* input, u32 len, u32 startAt, u64 stepBudget)
{
    u64 budget = stepBudget;
    bool timedOut = false;
    return ReExecBudgeted(arena, nullptr, prog, input, len, startAt, budget, timedOut);
}

} // namespace duetos::web::js
