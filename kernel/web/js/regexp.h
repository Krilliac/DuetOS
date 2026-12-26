#pragma once

#include "util/result.h"
#include "util/types.h"
#include "web/js/arena.h"

/*
 * DuetOS — kernel/web/js: a bounded, SAFE regular-expression engine.
 *
 * Real-page scripts use regexes constantly, but a naive recursive
 * backtracking matcher is a kernel-security hazard: the interpreter runs
 * on the kernel's 64 KiB stack and a hostile page could craft a pattern
 * (e.g. `(a+)+$`) that drives unbounded C++ recursion and smashes the
 * guard page. So this engine is bounded BY CONSTRUCTION:
 *
 *   1. The pattern is COMPILED to a flat bytecode program (no AST, no
 *      tree-walk at match time). Compilation is bounded: the program-
 *      instruction count is capped (kMaxProgram) and a pattern that
 *      would exceed it fails to compile.
 *   2. Matching runs a bytecode VM with an EXPLICIT, arena-allocated
 *      backtracking stack (kReStackWords) — NOT C++ recursion.
 *      The VM is a single non-recursive loop; no matcher frame nests a
 *      native call. Stack overflow is therefore impossible.
 *   3. Every VM step decrements a step budget (seeded from the
 *      interpreter's remaining budget). Catastrophic backtracking
 *      exhausts the budget and the search ends without an answer
 *      (ReMatch::budgetExhausted) instead of hanging the boot.
 *   4. The scanned input length is capped (kMaxInput).
 *
 * SUBSET implemented (deliberately NOT full ES regex):
 *   literals; char classes `[...]` / negated `[^...]`; `.`; quantifiers
 *   `*` `+` `?` `{n}` `{n,}` `{n,m}` (greedy and lazy `?`-suffixed);
 *   anchors `^` `$`; word-boundary `\b` / `\B`; escapes `\d \D \w \W
 *   \s \S`, literal/control/hex/Unicode escapes (`\.` `\/` `\n` `\t`
 *   `\xHH` `\uHHHH` `\u{H...}` `\cX`), Unicode property escapes
 *   (`\p{L}`, `\p{Lu}`, `\p{Ll}`, `\p{N}`, `\p{Nd}`, `\p{ASCII}`,
 *   `\p{ASCII_Hex_Digit}`, `\p{White_Space}`, `\p{P}`, `\p{S}` and
 *   negated `\P{...}` in `'u'` mode, case-aware under `'i'`); numeric
 *   backreferences (`\1`..`\15`); alternation `|`; capturing groups
 *   `(...)`, non-capturing `(?:...)`, positive/negative lookahead
 *   `(?=...)` / `(?!...)`, and positive/negative lookbehind `(?<=...)` /
 *   `(?<!...)`, named capture groups `(?<name>...)` with `\k<name>`
 *   backreferences (exposed as `match.groups` / `$<name>`). Flags: `g` (global), `i` (case-insensitive), `m`
 *   (multiline `^`/`$`), `s` (dotAll), `u` (unicode — bounded UTF-8
 *   code-point matching, `\u{...}` & `\p{...}` escapes, non-ASCII
 *   char-class ranges, strict identity-escape validation), `y` (sticky).
 *
 * GAP: full UCD case-folding tables outside Latin/Greek/Cyrillic, and
 *      `{` as a literal when not a valid quantifier are unsupported.
 *      Non-`u` mode remains byte-oriented: capture offsets are WTF-8 byte
 *      offsets, converted to UTF-16 indices for `index` by builtins.cpp
 *      (`lastIndex` still counts bytes for non-ASCII subjects).
 *
 * Context: kernel, single-threaded per eval. All allocation is arena.
 */

namespace duetos::web::js
{

using duetos::core::ErrorCode;
using duetos::core::Result;

// ---- bounds (all enforced; a pattern/input past a bound is rejected) ----
//
// The backtrack stack (kReStackWords, 78 KiB) is allocated from the eval arena
// per page (or per match without a ReScratch), so it is sized to stay well
// within a tab's script memory. A frame holds only the capture and loop slots
// that the program has: about 3,900 frames for a pattern without groups, about
// 390 at the limits below. A repeated single character, `.` or class needs one
// frame however often it repeats (ReOp::Repeat); a repeated group needs one or
// more for each round that has another way to go on. A pattern that needs more
// live frames gives no answer (ReMatch::stackFull), which the script sees as a
// RangeError.
inline constexpr u32 kReMaxProgram = 2048;      // compiled instruction cap
inline constexpr u32 kReMaxClasses = 256;       // distinct char-class tables
inline constexpr u32 kReMaxUnicodeRanges = 256; // non-ASCII class ranges per program
inline constexpr u32 kReMaxParseDepth = 64;     // max nested group depth during compile
inline constexpr u32 kReStackWords = 512 * 39;  // explicit backtrack stack, in u32 words
inline constexpr u32 kReMaxAssertDepth = 32;    // explicit lookaround assertion stack depth
inline constexpr u32 kReMaxGroups = 16;         // capturing groups (incl. group 0)
inline constexpr u32 kReMaxLoopSlots = 16;      // nested zero-width quantifier guard slots
// ReExec scans caller-owned input in place with O(1) arena memory (~80 KiB
// regardless of input length) and bounds work via stepBudget, so inputs well
// above 1 MiB (up to 16 MiB) are scanned safely without truncation or OOM.
inline constexpr u32 kReMaxInput = 16u << 20;     // 16 MiB scanned-input safety bound
inline constexpr u64 kReDefaultSteps = 4'000'000; // VM step budget per match

// Decode one UTF-8 code point starting at input[pos] (pos < len).
// Returns true for a valid canonical UTF-8 scalar value (0..0x10FFFF,
// excluding UTF-16 surrogates 0xD800..0xDFFF and overlong encodings),
// setting `cp` to the code point and `step` to 1..4 bytes.
// On ill-formed or truncated UTF-8 bytes, returns false with
// `cp = 0xFFFFFFFFu` and `step = 1` (never reads past `len`). If
// `pos >= len`, returns false with `cp = 0xFFFFFFFFu` and `step = 0`.
inline bool DecodeUtf8At(const char* input, u32 len, u32 pos, u32& cp, u32& step)
{
    if (!input || pos >= len)
    {
        cp = 0xFFFFFFFFu;
        step = 0;
        return false;
    }
    const u32 rem = len - pos;
    const u8 b0 = static_cast<u8>(input[pos]);
    if (b0 < 0x80u)
    {
        cp = b0;
        step = 1;
        return true;
    }
    if (b0 >= 0xC2u && b0 <= 0xDFu)
    {
        if (rem >= 2)
        {
            const u8 b1 = static_cast<u8>(input[pos + 1]);
            if ((b1 & 0xC0u) == 0x80u)
            {
                cp = (static_cast<u32>(b0 & 0x1Fu) << 6) | static_cast<u32>(b1 & 0x3Fu);
                step = 2;
                return true;
            }
        }
    }
    else if (b0 >= 0xE0u && b0 <= 0xEFu)
    {
        if (rem >= 3)
        {
            const u8 b1 = static_cast<u8>(input[pos + 1]);
            const u8 b2 = static_cast<u8>(input[pos + 2]);
            if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u)
            {
                const u32 v = (static_cast<u32>(b0 & 0x0Fu) << 12) | (static_cast<u32>(b1 & 0x3Fu) << 6) |
                              static_cast<u32>(b2 & 0x3Fu);
                if (v >= 0x800u && (v < 0xD800u || v > 0xDFFFu))
                {
                    cp = v;
                    step = 3;
                    return true;
                }
            }
        }
    }
    else if (b0 >= 0xF0u && b0 <= 0xF4u)
    {
        if (rem >= 4)
        {
            const u8 b1 = static_cast<u8>(input[pos + 1]);
            const u8 b2 = static_cast<u8>(input[pos + 2]);
            const u8 b3 = static_cast<u8>(input[pos + 3]);
            if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u && (b3 & 0xC0u) == 0x80u)
            {
                const u32 v = (static_cast<u32>(b0 & 0x07u) << 18) | (static_cast<u32>(b1 & 0x3Fu) << 12) |
                              (static_cast<u32>(b2 & 0x3Fu) << 6) | static_cast<u32>(b3 & 0x3Fu);
                if (v >= 0x10000u && v <= 0x10FFFFu)
                {
                    cp = v;
                    step = 4;
                    return true;
                }
            }
        }
    }
    cp = 0xFFFFFFFFu;
    step = 1;
    return false;
}

// Decode one UTF-8 code point ending immediately before `sp` (`sp > 0`,
// reading only within `input[0..sp)`). Reuses DecodeUtf8At so canonicality,
// overlong/surrogate rejection, and bounds safety match forward decoding.
inline bool DecodeUtf8Before(const char* input, u32 sp, u32& cp, u32& step)
{
    if (!input || sp == 0)
    {
        cp = 0xFFFFFFFFu;
        step = 0;
        return false;
    }
    const u8 last = static_cast<u8>(input[sp - 1]);
    if (last < 0x80u)
    {
        cp = last;
        step = 1;
        return true;
    }
    const u32 maxBack = sp < 4u ? sp : 4u;
    for (u32 k = 2; k <= maxBack; ++k)
    {
        u32 decCp = 0;
        u32 decStep = 0;
        if (DecodeUtf8At(input, sp, sp - k, decCp, decStep) && decStep == k)
        {
            cp = decCp;
            step = k;
            return true;
        }
    }
    cp = 0xFFFFFFFFu;
    step = 1;
    return false;
}

// Bitmask tags for compiled Unicode property escapes (\p{...} / \P{...}).
enum ReUniPropBit : u16
{
    kPropNone = 0,
    kPropLetter = 1u << 0,     // L / Lette
    kPropUpper = 1u << 1,      // Lu / Uppercase_Lette
    kPropLower = 1u << 2,      // Ll / Lowercase_Lette
    kPropNumber = 1u << 3,     // N / Numbe
    kPropDecimal = 1u << 4,    // Nd / Decimal_Numbe
    kPropAscii = 1u << 5,      // ASCII
    kPropAsciiHex = 1u << 6,   // ASCII_Hex_Digit / AHex
    kPropWhiteSpace = 1u << 7, // White_Space / space
    kPropPunct = 1u << 8,      // P / Punctuation
    kPropSymbol = 1u << 9,     // S / Symbol
};

// Lookaround assertion flag bits carried in ReInst::y for ReOp::AssertStart.
inline constexpr u32 kReAssertPositive = 1u << 0; // 1 = (?=)/(?<=), 0 = (?!)/(?<!)
inline constexpr u32 kReAssertBackward = 1u << 1; // 1 = (?<=)/(?<!), 0 = (?=)/(?!)

// Bytecode opcodes for the matcher VM. The program is a flat array of
// ReInst; control flow is by absolute instruction index.
enum class ReOp : u8
{
    Char,           // match one specific byte (arg.ch), advance 1 byte
    CodePoint,      // match one decoded Unicode code point (arg.n), advance 1..4 bytes
    Any,            // match any byte (or full UTF-8 code point in 'u' mode) except line terminators unless dotAll
    Class,          // match a byte (or full UTF-8 code point in 'u' mode) against class table [arg.n]
    Backref,        // match previously captured group arg.n (1..kReMaxGroups-1)
    Match,          // accept: whole pattern matched
    Jmp,            // unconditional jump to arg.x
    Split,          // try arg.x first; on backtrack try arg.y (the "fork")
    Repeat,         // match the next instruction (Char/CodePoint/Any/Class) arg.x to arg.y times, arg.n = lazy
    Save,           // record current input pos into capture slot arg.n
    AssertBol,      // assert beginning-of-line (^)
    AssertEol,      // assert end-of-line ($)
    AssertWordB,    // assert \b
    AssertNotWordB, // assert \B
    AssertStart,    // begin lookaround: x = resumePc after AssertEnd, y = kReAssert* flags
    AssertEnd,      // sub-pattern inside lookaround matched
    LoopMark,       // save cur.sp into loopSp[arg.n] and reset capture slots [arg.x, arg.y)
    LoopCheck,      // fail if cur.sp == loopSp[arg.n] (zero-width * guard)
    LoopClear,      // reset loopSp[arg.n] = kReNoCap before + loop
    LoopStep,       // fail if cur.sp == loopSp[arg.n], else store cur.sp (+ iteration 2+ guard)
    ClearCaps,      // reset capture slots [arg.x, arg.y) to kReNoCap
};

// One compiled instruction. A small tagged record; trivially copyable
// (arena-friendly, zero-fill-valid).
struct ReInst
{
    ReOp op;
    char ch; // Char: the literal byte
    u32 x;   // Jmp/Split: primary target
    u32 y;   // Split: secondary target
    u32 n;   // Save: capture slot index; Class: class-table index; CodePoint: Unicode code point
};

// Inclusive range of non-ASCII Unicode code points (> 0x7F, <= 0x10FFFF)
// belonging to a compiled character class in 'u' mode.
struct ReUnicodeRange
{
    u32 lo;
    u32 hi;
};

// A character-class membership test, compiled from `[...]`. In byte
// (non-'u') mode, `bits` is a 256-bit byte bitmap with `negated` folded
// in at compile time. In 'u' (unicode) mode, `bits` covers ASCII 0..0x7F,
// `uniRangeStart`/`uniRangeCount` slice ReProgram::uniRanges for code
// points > 0x7F, `matchNonAscii` handles negated shorthands (\D/\W/\S),
// and `negated` inverts full code-point membership at match time.
struct ReClass
{
    u8 bits[32];        // 256 bits (full byte set in byte mode; ASCII 0..0x7F in 'u' mode)
    u32 uniRangeStart;  // offset into ReProgram::uniRanges ('u' mode)
    u16 uniRangeCount;  // number of non-ASCII code-point ranges ('u' mode)
    u16 posProps;       // ReUniPropBit mask of positive \p{...} properties ('u' mode)
    u16 negProps;       // ReUniPropBit mask of negated \P{...} properties ('u' mode)
    bool negated;       // invert membership in 'u' mode
    bool matchNonAscii; // matches all code points > 0x7F ('u' mode \D/\W/\S)
};

// A fully compiled regex program: instructions + class tables + the
// capture count + flag bits.
struct ReProgram
{
    ReInst* code;
    u32 codeLen;
    ReClass* classes;
    u32 classCount;
    ReUnicodeRange* uniRanges;
    u32 uniRangeCount;
    u32 groupCount;     // number of capturing groups, including group 0
    u32 loopSlots;      // zero-width guard slots in use (ReInst::n of the Loop* ops)
    bool hasBackrefs;   // true if program contains any Backref
    bool hasAssertions; // true if program contains any AssertStart lookaround
    bool global;        // 'g'
    bool ignoreCase;    // 'i'
    bool multiline;     // 'm'
    bool dotAll;        // 's'
    bool unicode;       // 'u'
    bool sticky;        // 'y'
    // Named groups: groupNames[g] / groupNameLens[g] name capturing group
    // g (null / 0 when unnamed). Both arrays are null when the pattern
    // has no named group. Arena-owned; names point into the arena copy
    // of the pattern source.
    const char** groupNames;
    u32* groupNameLens;
};

// Compile `pattern` (length `patLen`) with `flags` (length `flagLen`)
// into an arena-allocated ReProgram. Returns InvalidArgument on a
// malformed/unsupported pattern or flag, OutOfMemory on arena
// exhaustion, Overflow if the program would exceed kReMaxProgram.
Result<ReProgram*> ReCompile(Arena& arena, const char* pattern, u32 patLen, const char* flags, u32 flagLen);

// The outcome of a single match attempt. `matched` false means no match
// or no answer at all when `budgetExhausted` (steps or stack) or `noMemory` is
// set: a caller must report those as an error,
// because a page's own sanitizer would let through what it "did not find".
// On a match, `caps` holds
// 2*groupCount slots: caps[2k] = start, caps[2k+1] = end of group k, or
// kReNoCap for an unmatched group.
inline constexpr u32 kReNoCap = 0xFFFFFFFFu;

struct ReMatch
{
    bool matched;
    bool budgetExhausted;       // true when step/backtrack safety budget terminated search
    bool stackFull;             // unmatched because the backtrack stack or kReMaxAssertDepth was reached
    bool noMemory;              // unmatched because the matcher's stacks could not be allocated
    u32 start;                  // overall match start (group 0)
    u32 end;                    // overall match end (group 0)
    u32 caps[2 * kReMaxGroups]; // capture starts/ends
};

// A RegExp instance's runtime payload, hung off JsObject::regexp. Carries
// the compiled program plus the original source/flags text (for `.source`
// / `.flags` / toString) and the stateful `lastIndex` used by `g`/`y`.
struct JsRegExp
{
    ReProgram* prog;
    const char* source; // arena-owned, NUL-terminated original pattern
    u32 sourceLen;
    const char* flags; // arena-owned, NUL-terminated canonical flag string ("gimsuy")
    u32 flagsLen;
    u32 lastIndex; // mutable; advanced/reset by g/y-flag exec/test
};

// Run `prog` against `input[startAt..len)`, finding the leftmost match
// at or after `startAt` (or strictly anchored at `startAt` when
// `prog->sticky` is true). `stepBudget` bounds total VM steps; when it
// hits zero the search ends with `budgetExhausted`. The arena is used for the
// explicit backtracking stack. Never recurses; never overflows the
// kernel stack.
ReMatch ReExec(Arena& arena, const ReProgram* prog, const char* input, u32 len, u32 startAt, u64 stepBudget);

// Reusable per-interpreter scratch buffers for ReExecBudgeted so repeated
// regex matches inside one eval do not re-allocate ~80 KiB from the bump
// arena on every call. Invalidated automatically on arena rewind/reset.
struct ReAssertFrame;
struct ReScratch
{
    u32* frames = nullptr;
    ReAssertFrame* asserts = nullptr;
    const u8* arenaBase = nullptr;
    u64 arenaStamp = 0;
};

// Budget-accounting variant used by the JS runtime: reuses `scratch` (if
// non-null), deducts actual VM steps from `stepBudget`, and sets `timedOut`
// if `stepBudget` reaches zero.
ReMatch ReExecBudgeted(Arena& arena, ReScratch* scratch, const ReProgram* prog, const char* input, u32 len, u32 startAt,
                       u64& stepBudget, bool& timedOut);

} // namespace duetos::web::js
