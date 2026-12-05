#include "web/js/regexp.h"

/*
 * DuetOS — kernel/web/js: the bounded regex matcher VM.
 *
 * Split out of regexp.cpp (which holds the compiler) so each translation
 * unit is one coherent job. This is the SECURITY-CRITICAL half: it runs
 * attacker-controlled patterns against attacker-controlled input on the
 * kernel's 64 KiB stack, so it MUST be hard-bounded.
 *
 * Design (all three bounds are load-bearing):
 *   1. NON-RECURSIVE. A backtracking matcher is classically written with
 *      C++ recursion; that would let `(a+)+$` smash the kernel stack. Here
 *      the matcher is a single flat loop. On a Split it pushes the
 *      secondary branch (with a capture snapshot) onto an EXPLICIT
 *      arena-allocated stack and follows the primary; a dead end pops and
 *      resumes. No matcher frame nests a call; stack overflow is
 *      impossible by construction.
 *   2. STEP-BOUNDED. Every VM step decrements `steps` (seeded from the
 *      interpreter's remaining budget by the caller). Catastrophic
 *      backtracking exhausts it and the match returns no-match — never a
 *      hang.
 *   3. SPACE-BOUNDED. The backtrack stack is hard-capped at
 *      kReMaxBacktrack; on overflow the current anchor is abandoned
 *      (degrades to a possible missed match, marked GAP) rather than
 *      growing memory.
 */

namespace duetos::web::js
{

namespace
{

bool VmWordChar(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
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
    else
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
    return cls->negated ? !inSet : inSet;
}

bool IsLineTerminatorCp(u32 cp)
{
    return cp == static_cast<u32>('\n') || cp == static_cast<u32>('\r') || cp == 0x2028u || cp == 0x2029u;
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
struct ReThread
{
    u32 pc;
    u32 sp;
    u32 caps[2 * kReMaxGroups];
};

} // namespace

ReMatch ReExec(Arena& arena, const ReProgram* prog, const char* input, u32 len, u32 startAt, u64 stepBudget)
{
    ReMatch result{};
    result.matched = false;

    if (!prog || !prog->code || prog->codeLen == 0)
        return result;

    if (len > kReMaxInput)
        len = kReMaxInput; // GAP: input past 1 MiB is truncated for scanning.

    if (startAt > len)
        return result;

    const u32 ncap = 2 * (prog->groupCount ? prog->groupCount : 1);

    // Explicit backtracking stack (arena-allocated, hard-capped).
    ReThread* stack = arena.NewArray<ReThread>(kReMaxBacktrack);
    if (!stack)
        return result; // OOM -> no match (safe degrade)

    u64 steps = stepBudget;

    // Try each start position startAt..len (leftmost match). When
    // `prog->sticky` is true, ONLY `anchor == startAt` is attempted —
    // never slide forward. In 'u' mode, non-sticky scanning advances by
    // full UTF-8 code points so an anchor never lands mid-character.
    // The whole search shares one step budget so a pathological pattern
    // across many start positions still terminates.
    for (u32 anchor = startAt; anchor <= len;)
    {
        u32 stackTop = 0;
        ReThread cur{};
        cur.pc = 0;
        cur.sp = anchor;
        for (u32 i = 0; i < ncap; ++i)
            cur.caps[i] = kReNoCap;
        cur.caps[0] = anchor; // group-0 start

        bool advanceAnchor = false;
        for (;;)
        {
            if (steps == 0)
            {
                // Budget exhausted: give up entirely (no-match). This is the
                // catastrophic-backtracking safety valve.
                return result;
            }
            --steps;

            const ReInst& in = prog->code[cur.pc];
            bool fail = false;

            switch (in.op)
            {
            case ReOp::Char:
                if (cur.sp < len && input[cur.sp] == in.ch)
                {
                    cur.sp++;
                    cur.pc++;
                }
                else
                    fail = true;
                break;
            case ReOp::CodePoint:
                if (cur.sp < len)
                {
                    u32 cp = 0;
                    u32 step = 0;
                    if (DecodeUtf8At(input, len, cur.sp, cp, step) && cp == in.n)
                    {
                        cur.sp += step;
                        cur.pc++;
                    }
                    else
                        fail = true;
                }
                else
                    fail = true;
                break;
            case ReOp::Any:
                if (prog->unicode)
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
                    // Without dotAll, `.` matches any byte except '\n' (current
                    // behavior preserved). With the `s` flag, `.` matches line
                    // terminators too.
                    if (cur.sp < len && (prog->dotAll || input[cur.sp] != '\n'))
                    {
                        cur.sp++;
                        cur.pc++;
                    }
                    else
                        fail = true;
                }
                break;
            case ReOp::Class:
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
                    else if (ClassMatch(&prog->classes[in.n], u8(input[cur.sp])))
                    {
                        cur.sp++;
                        cur.pc++;
                    }
                    else
                        fail = true;
                }
                else
                    fail = true;
                break;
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
                // copies the current caps so the alternative is isolated.
                if (stackTop >= kReMaxBacktrack)
                {
                    // Backtrack stack full: bail this anchor (no-match here).
                    // GAP: a pattern needing > kReMaxBacktrack live forks at
                    // one position may miss a match it would otherwise find.
                    fail = true;
                    advanceAnchor = true;
                    break;
                }
                {
                    ReThread& t = stack[stackTop++];
                    t.pc = in.y;
                    t.sp = cur.sp;
                    for (u32 i = 0; i < ncap; ++i)
                        t.caps[i] = cur.caps[i];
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
            case ReOp::Match:
                result.matched = true;
                result.start = cur.caps[0];
                result.end = cur.sp;
                cur.caps[1] = cur.sp; // group-0 end
                for (u32 i = 0; i < ncap; ++i)
                    result.caps[i] = cur.caps[i];
                return result;
            }

            if (fail)
            {
                if (advanceAnchor || stackTop == 0)
                    break; // no live alternative: try the next anchor
                // Pop the most recent fork and resume.
                ReThread& t = stack[--stackTop];
                cur.pc = t.pc;
                cur.sp = t.sp;
                for (u32 i = 0; i < ncap; ++i)
                    cur.caps[i] = t.caps[i];
            }
        }

        if (prog->sticky)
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

    return result;
}

} // namespace duetos::web::js
