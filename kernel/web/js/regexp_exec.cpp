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
 *      (kReStackWords + kReMaxAssertDepth) — never C++ recursion.
 *      Stack overflow is impossible by construction.
 *   2. STEP-BOUNDED. Every VM step (and every fast-skip / backreference
 *      chunk) decrements `steps`. Catastrophic backtracking exhausts it
 *      and the search ends without an answer (ReMatch::budgetExhausted)
 *      — never a hang.
 *   3. SPACE-BOUNDED. Input is scanned in place with O(1) arena memory
 *      (~80 KiB fixed regardless of input length), so >1 MiB inputs up
 *      to kReMaxInput (16 MiB) scan safely without truncation or OOM.
 *      A search that needs more frames than there are ends without an
 *      answer (ReMatch::stackFull), never as a miss or a later match.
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

// Match the single-character instruction `in` (Char, CodePoint, Any, Class) at
// `sp`: the bytes it takes, 0 when it does not match. Backward (lookbehind) it
// looks at the character that ends at `sp`.
u32 MatchOne(const ReProgram* prog, const ReInst& in, const char* input, u32 len, u32 sp, bool backward)
{
    if (backward ? sp == 0 : sp >= len)
        return 0;
    const u32 at = backward ? sp - 1u : sp; // the byte next to the cursor
    if (in.op == ReOp::Char)
        return input[at] == in.ch ? 1u : 0u;
    if (!prog->unicode && in.op == ReOp::Class)
        return ClassMatch(&prog->classes[in.n], static_cast<u8>(input[at])) ? 1u : 0u;
    if (!prog->unicode && in.op == ReOp::Any)
        return (prog->dotAll || input[at] != '\n') ? 1u : 0u;

    u32 cp = 0;
    u32 step = 0;
    const bool valid =
        backward ? DecodeUtf8Before(input, sp, cp, step) : DecodeUtf8At(input, len, sp, cp, step); // step >= 1
    bool ok = false;
    if (in.op == ReOp::CodePoint)
        ok = IsCodePoint(prog, in.n, valid ? cp : kNoCp, input, len, at);
    else if (in.op == ReOp::Any)
        ok = prog->dotAll || !valid || !IsLineTerminatorCp(cp);
    else if (in.op == ReOp::Class)
        ok = ClassMatchUnicode(prog, &prog->classes[in.n], cp);
    return ok ? step : 0u;
}

// Can one instruction take a different number of bytes from one character to
// the next?
bool IsVariableWidth(const ReProgram* prog, const ReInst& in)
{
    return in.op == ReOp::CodePoint || (prog->unicode && in.op != ReOp::Char);
}

// The cursor after a greedy repeat gives back its last character. `limit` is
// where the minimum was reached, a character boundary on the way to `sp`
// (sp != limit). Nothing before it is looked at, so this undoes MatchOne
// exactly, on ill-formed text too: a valid sequence starts with a lead byte,
// and those occur nowhere inside another one.
u32 GiveBackOne(const ReProgram* prog, const ReInst& in, const char* input, u32 sp, u32 limit, bool backward)
{
    u32 cp = 0;
    u32 step = 1;
    if (IsVariableWidth(prog, in))
    {
        if (backward)
            DecodeUtf8At(input, limit, sp, cp, step);
        else
            DecodeUtf8Before(input + limit, sp - limit, cp, step);
    }
    return backward ? sp + step : sp - step;
}

// kFramePc of the frame of a Repeat instruction: its index with this bit
// set. (A program has at most kReMaxProgram instructions.)
constexpr u32 kRepeatFrame = 0x80000000u;

// The state of the running attempt.
struct ReThread
{
    u32 pc;
    u32 sp;
    u32 caps[2 * kReMaxGroups];
    u32 loopSp[kReMaxLoopSlots];
};

// A saved backtrack frame is a run of words: where to resume, then the capture
// slots and loop positions that the program uses, so a pattern without groups
// gets several times the frames of one with fifteen. They are copied by value
// so a failed branch can't leak its partial captures into the alternative. The
// frame of a Repeat stays on the stack while it has another count to offer.
constexpr u32 kFramePc = 0;
constexpr u32 kFrameSp = 1;
constexpr u32 kFrameRep = 2; // Repeat: greedy = position of the minimum, lazy = rounds left (kReNoCap = no maximum)
constexpr u32 kFrameState = 3;
static_assert(kReStackWords / (kFrameState + 2u * kReMaxGroups + kReMaxLoopSlots) >= 256u);

// What a branch does if it were taken at `sp`, as far as its first instructions
// that take no character tell.
enum class ReBranch : u8
{
    Dead,    // it fails at once
    Unknown, // it has to be tried
    Matches, // it ends the match
};

ReBranch LookAhead(const ReProgram* prog, u32 pc, const char* input, u32 len, u32 sp, bool backward)
{
    for (u32 hops = 0; hops < 8; ++hops)
    {
        const ReInst& in = prog->code[pc];
        switch (in.op)
        {
        case ReOp::Char:
        case ReOp::CodePoint:
        case ReOp::Any:
        case ReOp::Class:
            return MatchOne(prog, in, input, len, sp, backward) == 0 ? ReBranch::Dead : ReBranch::Unknown;
        case ReOp::Repeat:
            return in.x > 0 && MatchOne(prog, prog->code[pc + 1u], input, len, sp, backward) == 0 ? ReBranch::Dead
                                                                                                  : ReBranch::Unknown;
        case ReOp::AssertEol:
            if (prog->multiline)
                return ReBranch::Unknown;
            if (sp != len)
                return ReBranch::Dead;
            ++pc;
            break;
        case ReOp::Save:
        case ReOp::LoopMark:
        case ReOp::LoopClear:
        case ReOp::ClearCaps:
            ++pc;
            break;
        case ReOp::Jmp:
            pc = in.x;
            break;
        case ReOp::Match:
            return ReBranch::Matches;
        default:
            return ReBranch::Unknown;
        }
    }
    return ReBranch::Unknown;
}

} // namespace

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
    const u32 nloop = prog->loopSlots;
    const u32 frameWords = kFrameState + ncap + nloop;
    const u32 maxFrames = kReStackWords / frameWords;

    // Non-multiline leading `^` can only match at offset 0.
    const bool onlyAtZero = (!prog->multiline && prog->code[0].op == ReOp::AssertBol);
    if (onlyAtZero && startAt > 0)
        return result;

    // Explicit backtracking + assertion stacks: reuse cached scratch when provided,
    // invalidating automatically if the arena was rewound or switched.
    u32* stack = nullptr;
    ReAssertFrame* assertStack = nullptr;
    if (scratch)
    {
        if (scratch->arenaBase != arena.Base() || arena.Used() < scratch->arenaStamp)
        {
            scratch->frames = nullptr;
            scratch->asserts = nullptr;
            scratch->arenaBase = arena.Base();
            scratch->arenaStamp = 0;
        }
        if (!scratch->frames)
        {
            scratch->frames = arena.NewArray<u32>(kReStackWords);
            if (!scratch->frames)
            {
                result.noMemory = true;
                return result;
            }
            scratch->arenaBase = arena.Base();
            scratch->arenaStamp = arena.Used();
            arena.Pin(); // DP-13: cached scratch outlives every call scope
        }
        stack = scratch->frames;
        if (prog->hasAssertions)
        {
            if (!scratch->asserts)
            {
                scratch->asserts = arena.NewArray<ReAssertFrame>(kReMaxAssertDepth);
                if (!scratch->asserts)
                {
                    result.noMemory = true;
                    return result;
                }
                scratch->arenaBase = arena.Base();
                scratch->arenaStamp = arena.Used();
                arena.Pin(); // DP-13: cached scratch outlives every call scope
            }
            assertStack = scratch->asserts;
        }
    }
    else
    {
        stack = arena.NewArray<u32>(kReStackWords);
        if (prog->hasAssertions)
            assertStack = arena.NewArray<ReAssertFrame>(kReMaxAssertDepth);
        if (!stack || (prog->hasAssertions && !assertStack))
        {
            result.noMemory = true;
            return result;
        }
    }

    u64 steps = stepBudget;
    // The character every match starts with, if the program begins with one.
    const ReInst& firstInst = prog->code[0].op == ReOp::Repeat && prog->code[0].x > 0 ? prog->code[1] : prog->code[0];
    const bool fastFirstChar = (!prog->sticky && !prog->unicode && firstInst.op == ReOp::Char);
    const char firstCh = fastFirstChar ? firstInst.ch : '\0';

    // A pattern that begins with a greedy run of one character and failed at the
    // run's first character fails at the rest of the run too: from there the
    // same ends are left or fewer. (Not so if a backreference reads the run.)
    // Without this `/\\s+$/` takes time quadratic in the longest run.
    u32 lead = 0;
    while (prog->code[lead].op == ReOp::Save)
        ++lead;
    const bool leadsWithRun = !prog->hasBackrefs && prog->code[lead].op == ReOp::Repeat && prog->code[lead].n == 0;

    // Save the state of `cur` in a new frame. False: the stack is full.
    u32 stackTop = 0;
    const auto pushFrame = [&](const ReThread& from, u32 pc, u32 rep) -> bool
    {
        if (stackTop >= maxFrames)
            return false;
        u32* t = stack + static_cast<u64>(stackTop++) * frameWords;
        t[kFramePc] = pc;
        t[kFrameSp] = from.sp;
        t[kFrameRep] = rep;
        for (u32 i = 0; i < ncap; ++i)
            t[kFrameState + i] = from.caps[i];
        for (u32 i = 0; i < nloop; ++i)
            t[kFrameState + ncap + i] = from.loopSp[i];
        return true;
    };
    // No answer: an earlier start could still match, so a later one is not it.
    const auto stackIsFull = [&]() -> ReMatch
    {
        stepBudget = steps;
        result.budgetExhausted = true;
        result.stackFull = true;
        return result;
    };
    const auto outOfSteps = [&]() -> ReMatch
    {
        stepBudget = 0;
        timedOut = true;
        result.budgetExhausted = true;
        return result;
    };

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
                        return outOfSteps();
                    --steps;
                }
            }
            if (anchor >= len)
                break;
        }

        stackTop = 0;
        u32 assertTop = 0;
        bool backward = false;
        u32 runEnd = kReNoCap;

        ReThread cur{};
        cur.pc = 0;
        cur.sp = anchor;
        for (u32 i = 0; i < ncap; ++i)
            cur.caps[i] = kReNoCap;
        for (u32 i = 0; i < nloop; ++i)
            cur.loopSp[i] = kReNoCap;
        cur.caps[0] = anchor; // group-0 start

        for (;;)
        {
            if (steps == 0)
                return outOfSteps();
            --steps;

            const ReInst& in = prog->code[cur.pc];
            bool fail = false;

            switch (in.op)
            {
            case ReOp::Char:
            case ReOp::CodePoint:
            case ReOp::Any:
            case ReOp::Class:
            {
                const u32 step = MatchOne(prog, in, input, len, cur.sp, backward);
                if (step == 0)
                {
                    fail = true;
                    break;
                }
                cur.sp = backward ? cur.sp - step : cur.sp + step;
                cur.pc++;
                break;
            }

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
                    return outOfSteps();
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
            {
                // Follow x; push y to try on backtrack, with a copy of the
                // captures and loop positions so the alternative is isolated.
                // A branch that would fail on its first character needs no
                // frame, and below one that would end the match no other frame
                // is ever reached: most loops over a group then keep none.
                const ReBranch other = LookAhead(prog, in.y, input, len, cur.sp, backward);
                if (other == ReBranch::Matches && assertTop == 0)
                    stackTop = 0;
                if (other != ReBranch::Dead && !pushFrame(cur, in.y, 0))
                    return stackIsFull();
                cur.pc = in.x;
                break;
            }

            case ReOp::Repeat:
            {
                const ReInst& atom = prog->code[cur.pc + 1u];
                const bool lazy = in.n != 0;
                const u32 want = lazy ? in.x : in.y; // lazy takes the minimum first
                // Characters scanned per step: the narrow forms are one compare.
                const u32 perStep = IsVariableWidth(prog, atom) ? 1u : 16u;
                u32 count = 0;
                u32 minSp = cur.sp;
                while (count < want)
                {
                    const u32 step = MatchOne(prog, atom, input, len, cur.sp, backward);
                    if (step == 0)
                        break;
                    cur.sp = backward ? cur.sp - step : cur.sp + step;
                    ++count;
                    if (count == in.x)
                        minSp = cur.sp;
                    if (count % perStep == 0)
                    {
                        if (steps == 0)
                            return outOfSteps();
                        --steps;
                    }
                }
                if (leadsWithRun && cur.pc == lead && runEnd == kReNoCap && count < want)
                    runEnd = cur.sp; // ended by the text, not by the maximum
                if (count < in.x)
                {
                    fail = true;
                    break;
                }
                const bool more = lazy ? in.y > in.x : cur.sp != minSp;
                const u32 rep = !lazy ? minSp : (in.y == kReNoCap ? kReNoCap : in.y - in.x);
                if (more && !pushFrame(cur, cur.pc | kRepeatFrame, rep))
                    return stackIsFull();
                cur.pc += 2u;
                break;
            }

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
                    return stackIsFull();
                {
                    ReAssertFrame& af = assertStack[assertTop++];
                    af.resumePc = in.x;
                    af.savedSp = cur.sp;
                    af.savedStackTop = stackTop;
                    af.positive = (in.y & kReAssertPositive) != 0;
                    af.prevBackward = backward;
                    for (u32 i = 0; i < ncap; ++i)
                        af.savedCaps[i] = cur.caps[i];
                    for (u32 i = 0; i < nloop; ++i)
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
                    for (u32 i = 0; i < nloop; ++i)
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
                    if (assertTop > 0 && stackTop == assertStack[assertTop - 1].savedStackTop)
                    {
                        // Active lookaround exhausted all inner branches -> inner FAILED.
                        ReAssertFrame& af = assertStack[--assertTop];
                        backward = af.prevBackward;
                        cur.sp = af.savedSp;
                        for (u32 i = 0; i < ncap; ++i)
                            cur.caps[i] = af.savedCaps[i];
                        for (u32 i = 0; i < nloop; ++i)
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
                        u32* t = stack + static_cast<u64>(stackTop - 1u) * frameWords;
                        if ((t[kFramePc] & kRepeatFrame) != 0)
                        {
                            // The next count: one character less, or one more if lazy.
                            const u32 at = t[kFramePc] & ~kRepeatFrame;
                            const ReInst& atom = prog->code[at + 1u];
                            bool last = false;
                            if (prog->code[at].n == 0)
                            {
                                t[kFrameSp] = GiveBackOne(prog, atom, input, t[kFrameSp], t[kFrameRep], backward);
                                last = t[kFrameSp] == t[kFrameRep];
                            }
                            else
                            {
                                const u32 step = MatchOne(prog, atom, input, len, t[kFrameSp], backward);
                                if (step == 0)
                                {
                                    --stackTop;
                                    continue;
                                }
                                t[kFrameSp] = backward ? t[kFrameSp] - step : t[kFrameSp] + step;
                                if (t[kFrameRep] != kReNoCap)
                                    last = --t[kFrameRep] == 0;
                            }
                            if (last)
                                --stackTop; // `t` stays readable until the next push
                            cur.pc = at + 2u;
                        }
                        else
                        {
                            --stackTop;
                            cur.pc = t[kFramePc];
                        }
                        cur.sp = t[kFrameSp];
                        for (u32 i = 0; i < ncap; ++i)
                            cur.caps[i] = t[kFrameState + i];
                        for (u32 i = 0; i < nloop; ++i)
                            cur.loopSp[i] = t[kFrameState + ncap + i];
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
        if (runEnd != kReNoCap)
            anchor = runEnd; // it fails there as well, see `leadsWithRun`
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
