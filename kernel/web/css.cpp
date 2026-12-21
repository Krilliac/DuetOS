/*
 * DuetOS — CSS cascade engine. See css.h.
 *
 * Given a parsed StyleSheet (css_parse.cpp) and a DOM (dom.h/html.h),
 * this computes one ComputedStyle per element:
 *   1. start from the parent's inherited values (or the root initials);
 *   2. apply every matching rule in cascade order (UA < author, then
 *      specificity, then source order);
 *   3. fold in the element's inline `style="..."` (highest priority);
 *   4. recurse into children with this element's style as their parent.
 *
 * No layout, no paint — the StyleMap this returns is what the next
 * swarm's layout consumes. The per-property `value -> ComputedStyle`
 * application lives in css_apply.cpp; this file owns selector matching,
 * inheritance, the cascade priority sort, and the tree walk.
 *
 * Matching honors type, .class (including multi-class compounds), #id,
 * universal, the descendant (space), child (>), adjacent-sibling (+) and
 * general-sibling (~) combinators, the structural pseudo-classes
 * :first-child / :last-child / :only-child / :empty, the same -of-type family
 * (:first-of-type / :last-of-type / :only-of-type), :nth-child /
 * :nth-last-child / :nth-of-type / :nth-last-of-type (each taking
 * N|even|odd|an+b), :not(...) and :has(...) with simple/compound/complex
 * arguments, and attribute selectors ([attr], [attr="v"], [attr~=], [attr^=],
 * [attr$=], [attr*=]).
 */

#include "web/css.h"

#include "util/string.h"
#include "web/css_arena.h"
#include "web/css_internal.h"
#include "web/stack_guard.h"

namespace duetos::web
{

using duetos::u64;

namespace
{

bool StrEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    return duetos::core::StrEqual(a, b);
}

bool IsSpace(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f';
}

// Does the element's space-separated `class` attribute contain `cls`?
bool HasClass(const Node* el, const char* cls)
{
    if (cls == nullptr)
    {
        return false;
    }
    const char* classes = el->GetAttr("class");
    if (classes == nullptr)
    {
        return false;
    }
    u32 clen = static_cast<u32>(duetos::core::StrLen(cls));
    const char* p = classes;
    while (*p != '\0')
    {
        while (*p != '\0' && IsSpace(*p))
        {
            ++p;
        }
        const char* tokB = p;
        while (*p != '\0' && !IsSpace(*p))
        {
            ++p;
        }
        u32 tlen = static_cast<u32>(p - tokB);
        if (tlen == clen)
        {
            bool eq = true;
            for (u32 i = 0; i < tlen; ++i)
            {
                // class names are case-sensitive in HTML; cls is already
                // lowercased by the selector parser, attribute is raw.
                char ac = tokB[i];
                if (ac >= 'A' && ac <= 'Z')
                {
                    ac = static_cast<char>(ac - 'A' + 'a');
                }
                if (ac != cls[i])
                {
                    eq = false;
                    break;
                }
            }
            if (eq)
            {
                return true;
            }
        }
    }
    return false;
}

// Do two tag names denote the same element type? Tag names are stored
// lowercased on both the DOM node and (when parsed) the selector, so a
// plain byte compare suffices — but we go through StrEqual for safety and
// to mirror the comparison used in MatchesCompound.
bool TagEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
    {
        return a == b;
    }
    return duetos::core::StrEqual(a, b);
}

// Per-selector / page-wide step budget shared across combinator backtracking,
// `:is()`/`:where()`/`:has()` evaluation, structural pseudo-class scans, and
// sibling/anchor walks. Both the selector text and DOM shape are page-supplied,
// so unbudgeted matching lets a page peg the browser worker.
struct MatchBudget
{
    u32 steps;
    bool exhausted = false; // a step was wanted with none left: the result is unreliable
};

inline bool ConsumeMatchStep(MatchBudget& b)
{
    if (b.steps == 0)
    {
        b.exhausted = true;
        return false;
    }
    --b.steps;
    return true;
}

// 1-based index of `el` among its parent's element children, plus the
// total count over that same set. When `ofType` is set the set is
// restricted to siblings sharing `el`'s tag name; otherwise it is all
// element siblings. When `fromEnd` is set the returned position is counted
// from the last sibling (so the last element is position 1). For a root
// element (no parent) the element is an only child at position 1.
// Metered against `b` (returns false on budget exhaustion).
bool SiblingPosition(const Node* el, bool ofType, bool fromEnd, u32& posOut, u32& totalOut, MatchBudget& b)
{
    posOut = 0;
    totalOut = 0;
    const Node* parent = el->parent;
    if (parent == nullptr)
    {
        if (!ConsumeMatchStep(b))
        {
            return false;
        }
        posOut = 1;
        totalOut = 1;
        return true;
    }
    u32 idx = 0;
    u32 forwardPos = 0;
    for (const Node* c = parent->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (!ConsumeMatchStep(b))
        {
            return false;
        }
        if (c->kind != NodeKind::Element)
        {
            continue;
        }
        if (ofType && !TagEq(c->tag, el->tag))
        {
            continue;
        }
        ++idx;
        if (c == el)
        {
            forwardPos = idx;
        }
    }
    if (idx == 0 && !ConsumeMatchStep(b))
    {
        return false;
    }
    totalOut = idx;
    // From-end position: the last sibling in the set is position 1.
    posOut = fromEnd ? (totalOut - forwardPos + 1) : forwardPos;
    return true;
}

// Does the An+B formula (a, b) select 1-based position `pos`? Matches iff
// there is an integer k >= 0 with pos == a*k + b. Shared by every nth-*
// variant (child / of-type / last-child / last-of-type).
bool NthMatches(i32 a, i32 b, u32 pos)
{
    const i32 p = static_cast<i32>(pos);
    if (a == 0)
    {
        return p == b; // "0n+b" == ":nth-*(b)"
    }
    // p = a*k + b  =>  (p - b) must be a multiple of a with k >= 0.
    const i32 diff = p - b;
    if (a > 0)
    {
        return diff >= 0 && (diff % a) == 0;
    }
    // a < 0: k = diff/a must still be >= 0, i.e. diff and a share sign
    // (diff <= 0) and a divides diff evenly.
    return diff <= 0 && (diff % a) == 0;
}

// Evaluate the structural pseudo-class (if any) on `el`. The `ofType` and
// `fromEnd` flags on `sel` select which sibling set the position is
// computed over and from which end (see StructuralPseudo in css.h).
// Metered against `b` whenever `sel->pseudo != None`.
bool MatchesPseudo(const SimpleSelector* sel, const Node* el, MatchBudget& b)
{
    if (sel->pseudo == StructuralPseudo::None)
    {
        return true;
    }
    if (sel->pseudo == StructuralPseudo::Empty)
    {
        if (!ConsumeMatchStep(b))
        {
            return false;
        }
        for (const Node* c = el->firstChild; c != nullptr; c = c->nextSibling)
        {
            if (!ConsumeMatchStep(b))
            {
                return false;
            }
            if (c->kind == NodeKind::Element)
            {
                return false;
            }
            if (c->kind == NodeKind::Text && c->text != nullptr && c->text[0] != '\0')
            {
                return false;
            }
        }
        return true;
    }
    u32 pos = 0, total = 0;
    if (!SiblingPosition(el, sel->ofType, sel->fromEnd, pos, total, b))
    {
        return false;
    }
    switch (sel->pseudo)
    {
    case StructuralPseudo::FirstChild:
        // :first-child / :first-of-type. With fromEnd this is :last-* (the
        // parser uses LastChild for those, but honour the flag regardless).
        return pos == 1;
    case StructuralPseudo::LastChild:
        // :last-child / :last-of-type. `pos` already accounts for fromEnd;
        // the last element of the set is whichever has pos == total.
        return pos == total;
    case StructuralPseudo::OnlyChild:
        // :only-child / :only-of-type — sole member of its sibling set.
        return total == 1;
    case StructuralPseudo::NthChildLit:
        return sel->nthChild > 0 && pos == static_cast<u32>(sel->nthChild);
    case StructuralPseudo::NthChildEven:
        return (pos % 2) == 0;
    case StructuralPseudo::NthChildOdd:
        return (pos % 2) == 1;
    case StructuralPseudo::NthChildFormula:
        return NthMatches(sel->nthA, sel->nthB, pos);
    default:
        return true;
    }
}

// Is `c` a separator inside a whitespace-list attribute value?
bool IsWsSep(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f';
}

// [attr~="v"]: does the space-separated attribute value contain the
// exact word `needle`? An empty needle never matches (per spec).
bool AttrHasWord(const char* haystack, const char* needle)
{
    if (haystack == nullptr || needle == nullptr || needle[0] == '\0')
    {
        return false;
    }
    u32 nlen = static_cast<u32>(duetos::core::StrLen(needle));
    const char* p = haystack;
    while (*p != '\0')
    {
        while (*p != '\0' && IsWsSep(*p))
        {
            ++p;
        }
        const char* tokB = p;
        while (*p != '\0' && !IsWsSep(*p))
        {
            ++p;
        }
        u32 tlen = static_cast<u32>(p - tokB);
        if (tlen == nlen)
        {
            bool eq = true;
            for (u32 i = 0; i < tlen; ++i)
            {
                if (tokB[i] != needle[i])
                {
                    eq = false;
                    break;
                }
            }
            if (eq)
            {
                return true;
            }
        }
    }
    return false;
}

// Prefix / suffix / substring tests (case-sensitive, matching the
// authored value verbatim). Empty value never matches for ^=/$=/*=.
bool StrHasPrefix(const char* s, const char* pre)
{
    if (pre[0] == '\0')
    {
        return false;
    }
    for (u32 i = 0; pre[i] != '\0'; ++i)
    {
        if (s[i] != pre[i])
        {
            return false;
        }
    }
    return true;
}

bool StrHasSuffix(const char* s, const char* suf)
{
    u32 slen = static_cast<u32>(duetos::core::StrLen(s));
    u32 flen = static_cast<u32>(duetos::core::StrLen(suf));
    if (flen == 0 || flen > slen)
    {
        return false;
    }
    const char* start = s + (slen - flen);
    for (u32 i = 0; i < flen; ++i)
    {
        if (start[i] != suf[i])
        {
            return false;
        }
    }
    return true;
}

bool StrHasSubstr(const char* s, const char* sub)
{
    if (sub[0] == '\0')
    {
        return false;
    }
    for (const char* p = s; *p != '\0'; ++p)
    {
        u32 i = 0;
        for (; sub[i] != '\0'; ++i)
        {
            if (p[i] != sub[i])
            {
                break;
            }
        }
        if (sub[i] == '\0')
        {
            return true;
        }
    }
    return false;
}

// Evaluate all attribute-selector clauses on `el`.
bool MatchesAttrs(const SimpleSelector* sel, const Node* el)
{
    for (const AttrSelector* a = sel->attrs; a != nullptr; a = a->next)
    {
        const char* v = el->GetAttr(a->name);
        if (v == nullptr)
        {
            return false; // attribute absent — every op requires presence
        }
        switch (a->op)
        {
        case AttrOp::Exists:
            break; // presence already satisfied
        case AttrOp::Exact:
            if (!StrEq(v, a->value))
            {
                return false;
            }
            break;
        case AttrOp::Whitespace:
            if (!AttrHasWord(v, a->value))
            {
                return false;
            }
            break;
        case AttrOp::Prefix:
            if (!StrHasPrefix(v, a->value))
            {
                return false;
            }
            break;
        case AttrOp::Suffix:
            if (!StrHasSuffix(v, a->value))
            {
                return false;
            }
            break;
        case AttrOp::Substring:
            if (!StrHasSubstr(v, a->value))
            {
                return false;
            }
            break;
        }
    }
    return true;
}

// Per-selector step cap for one Matches() / MatchesPaged() call.
inline constexpr u32 kMaxMatchSteps = 20000;

// Page-wide selector-matching step budget shared by every Matches() call of
// one ComputeStyles pass. The per-call cap alone bounds a single selector,
// but the page chooses both the rule count and the element count, so
// rules x elements x kMaxMatchSteps is still hours of work. Each author
// selector draws from this pool; once it is empty, a rule that needs a step
// (combinator hop, :is()/:where()/:has(), structural pseudo-class, or anchor
// scan) fails as a whole (an exhausted MatchBudget makes the rule
// non-matching, including under :not(), so nothing fails open) while purely
// local compound rules (tag/#id/.class/[attr] needing zero steps) keep
// matching, so the page degrades to its simple rules plus the UA sheet
// instead of stalling.
// GAP: running out of budget is silent (no log, no per-page flag) - add a
// once-per-pass diagnostic when the browser has a style-diagnostics channel.
// User-agent rules are trusted, small and simple: they never draw from it.
inline constexpr u32 kMaxPageMatchSteps = 1u << 24;

// Advance `cur` to the next node in a pre-order walk of `root`'s strict
// descendants. Pass `cur = root` to get the first descendant. Returns
// nullptr once every descendant of `root` has been visited. The parent climb
// on exit visits each already-entered descendant at most once (amortized O(1)
// against the caller's per-node match step).
const Node* NextInSubtree(const Node* root, const Node* cur)
{
    if (cur == nullptr)
    {
        return nullptr;
    }
    if (cur->firstChild != nullptr)
    {
        return cur->firstChild;
    }
    while (cur != nullptr && cur != root)
    {
        if (cur->nextSibling != nullptr)
        {
            return cur->nextSibling;
        }
        cur = cur->parent;
    }
    return nullptr;
}

// The immediately-preceding *element* sibling of `el`, or nullptr. The
// DOM has only firstChild/nextSibling, so we walk the parent's child list
// and remember the last element seen before reaching `el`. Metered against
// `b` so wide sibling lists cannot bypass the match budget.
const Node* PreviousElementSibling(const Node* el, MatchBudget& b)
{
    const Node* parent = el->parent;
    if (parent == nullptr)
    {
        return nullptr;
    }
    const Node* prevEl = nullptr;
    for (const Node* c = parent->firstChild; c != nullptr; c = c->nextSibling)
    {
        if (!ConsumeMatchStep(b))
        {
            return nullptr;
        }
        if (c == el)
        {
            return prevEl;
        }
        if (c->kind == NodeKind::Element)
        {
            prevEl = c;
        }
    }
    return nullptr; // el not found under its parent (shouldn't happen)
}

const Node* NextElementSibling(const Node* el, MatchBudget& b)
{
    if (el == nullptr)
    {
        return nullptr;
    }
    for (const Node* c = el->nextSibling; c != nullptr; c = c->nextSibling)
    {
        if (!ConsumeMatchStep(b))
        {
            return nullptr;
        }
        if (c->kind == NodeKind::Element)
        {
            return c;
        }
    }
    return nullptr;
}

// The direct parent element of `el`, or nullptr if its parent is not an
// element (e.g. the Document root).
const Node* ParentElement(const Node* el)
{
    const Node* p = el->parent;
    if (p != nullptr && p->kind == NodeKind::Element)
    {
        return p;
    }
    return nullptr;
}

bool MatchFrom(const SimpleSelector* right, const Node* cur, const Node* anchor, Combinator anchorCombo, MatchBudget& b,
               u32 depth);

// Does one compound selector match this element (ignoring leftward ancestry,
// except for compound/complex :not() and :has() clauses attached to `sel`)?
bool MatchesCompound(const SimpleSelector* sel, const Node* el, MatchBudget& b, u32 depth)
{
    if (depth >= kWebMaxWalkDepth || WebStackExhausted())
    {
        b.exhausted = true;
        return false;
    }
    if (sel->tag != nullptr && !StrEq(sel->tag, el->tag))
    {
        return false;
    }
    if (sel->id != nullptr)
    {
        const char* elId = el->GetAttr("id");
        // ids are case-sensitive; sel->id was lowercased — compare ci.
        if (elId == nullptr)
        {
            return false;
        }
        u32 i = 0;
        for (; sel->id[i] != '\0' && elId[i] != '\0'; ++i)
        {
            char a = elId[i];
            if (a >= 'A' && a <= 'Z')
            {
                a = static_cast<char>(a - 'A' + 'a');
            }
            if (a != sel->id[i])
            {
                return false;
            }
        }
        if (sel->id[i] != '\0' || elId[i] != '\0')
        {
            return false;
        }
    }
    if (sel->className != nullptr && !HasClass(el, sel->className))
    {
        return false;
    }
    for (const ClassSelector* ec = sel->extraClasses; ec != nullptr; ec = ec->next)
    {
        if (ec->name != nullptr && !HasClass(el, ec->name))
        {
            return false;
        }
    }
    if (sel->attrs != nullptr && !MatchesAttrs(sel, el))
    {
        return false;
    }
    if (!MatchesPseudo(sel, el, b))
    {
        return false;
    }
    // :is()/:where() — every holder needs at least one matching argument.
    for (const SimpleSelector* grp = sel->isGroups; grp != nullptr; grp = grp->notNext)
    {
        bool anyMatched = false;
        for (const SimpleSelector* alt = grp->anyOf; alt != nullptr; alt = alt->notNext)
        {
            if (b.steps == 0)
            {
                b.exhausted = true;
                return false;
            }
            --b.steps;
            if (MatchesCompound(alt, el, b, depth + 1) &&
                MatchFrom(alt, el, nullptr, Combinator::Descendant, b, depth + 1))
            {
                anyMatched = true;
                break;
            }
            if (b.exhausted)
            {
                return false;
            }
        }
        if (!anyMatched)
        {
            return false;
        }
    }
    // :not(selector-list) — the element must NOT match any negated complex
    // selector in the list.
    for (const SimpleSelector* neg = sel->negations; neg != nullptr; neg = neg->notNext)
    {
        if (MatchesCompound(neg, el, b, depth + 1) && MatchFrom(neg, el, nullptr, Combinator::Descendant, b, depth + 1))
        {
            return false;
        }
        if (b.exhausted)
        {
            return false;
        }
    }
    // :has(relative-selector-list) — at least one relative selector in the
    // list must match a target element anchored at `el`.
    if (sel->hasSelectors != nullptr)
    {
        bool anyHasMatched = false;
        for (const SimpleSelector* hs = sel->hasSelectors; hs != nullptr && !anyHasMatched; hs = hs->notNext)
        {
            // Charge one step up front per relative selector so `:not(:has(...))`
            // fails closed at 0 budget even when `el` has no matching children.
            if (!ConsumeMatchStep(b))
            {
                return false;
            }
            const SimpleSelector* leftmost = hs;
            while (leftmost->ancestor != nullptr)
            {
                leftmost = leftmost->ancestor;
            }
            const Combinator lead =
                leftmost->hasLeadingCombinator ? leftmost->leadingCombinator : Combinator::Descendant;

            if (lead == Combinator::Child && hs->ancestor == nullptr)
            {
                for (const Node* c = el->firstChild; c != nullptr; c = c->nextSibling)
                {
                    if (!ConsumeMatchStep(b))
                    {
                        return false;
                    }
                    if (c->kind != NodeKind::Element)
                    {
                        continue;
                    }
                    if (MatchesCompound(hs, c, b, depth + 1))
                    {
                        anyHasMatched = true;
                        break;
                    }
                    if (b.exhausted)
                    {
                        return false;
                    }
                }
            }
            else if (lead == Combinator::Descendant || lead == Combinator::Child)
            {
                u32 guard = 0;
                for (const Node* c = NextInSubtree(el, el); c != nullptr && guard < Arena::kMaxNodes;
                     c = NextInSubtree(el, c), ++guard)
                {
                    if (!ConsumeMatchStep(b))
                    {
                        return false;
                    }
                    if (c->kind != NodeKind::Element)
                    {
                        continue;
                    }
                    if (MatchesCompound(hs, c, b, depth + 1) && MatchFrom(hs, c, el, lead, b, depth + 1))
                    {
                        anyHasMatched = true;
                        break;
                    }
                    if (b.exhausted)
                    {
                        return false;
                    }
                }
            }
            else if (lead == Combinator::Adjacent && hs->ancestor == nullptr)
            {
                const Node* nxt = NextElementSibling(el, b);
                if (b.exhausted)
                {
                    return false;
                }
                if (nxt != nullptr && MatchesCompound(hs, nxt, b, depth + 1))
                {
                    anyHasMatched = true;
                }
                if (b.exhausted)
                {
                    return false;
                }
            }
            else
            {
                for (const Node* sib = NextElementSibling(el, b); sib != nullptr && !anyHasMatched;
                     sib = NextElementSibling(sib, b))
                {
                    if (MatchesCompound(hs, sib, b, depth + 1) && MatchFrom(hs, sib, el, lead, b, depth + 1))
                    {
                        anyHasMatched = true;
                        break;
                    }
                    if (b.exhausted)
                    {
                        return false;
                    }
                    if (hs->ancestor != nullptr)
                    {
                        u32 guard = 0;
                        for (const Node* c = NextInSubtree(sib, sib); c != nullptr && guard < Arena::kMaxNodes;
                             c = NextInSubtree(sib, c), ++guard)
                        {
                            if (!ConsumeMatchStep(b))
                            {
                                return false;
                            }
                            if (c->kind != NodeKind::Element)
                            {
                                continue;
                            }
                            if (MatchesCompound(hs, c, b, depth + 1) && MatchFrom(hs, c, el, lead, b, depth + 1))
                            {
                                anyHasMatched = true;
                                break;
                            }
                            if (b.exhausted)
                            {
                                return false;
                            }
                        }
                    }
                    if (anyHasMatched)
                    {
                        break;
                    }
                }
                if (b.exhausted)
                {
                    return false;
                }
            }
        }
        if (!anyHasMatched)
        {
            return false;
        }
    }
    return true;
}

bool SatisfiesAnchor(const Node* cur, const Node* anchor, Combinator anchorCombo, MatchBudget& b)
{
    if (anchor == nullptr)
    {
        return true;
    }
    switch (anchorCombo)
    {
    case Combinator::Child:
        if (!ConsumeMatchStep(b))
        {
            return false;
        }
        return ParentElement(cur) == anchor;
    case Combinator::Adjacent:
        return PreviousElementSibling(cur, b) == anchor;
    case Combinator::General:
        for (const Node* p = PreviousElementSibling(cur, b); p != nullptr; p = PreviousElementSibling(p, b))
        {
            if (p == anchor)
            {
                return true;
            }
        }
        return false;
    case Combinator::Descendant:
    default:
        for (const Node* p = ParentElement(cur); p != nullptr; p = ParentElement(p))
        {
            if (!ConsumeMatchStep(b))
            {
                return false;
            }
            if (p == anchor)
            {
                return true;
            }
        }
        return false;
    }
}

// Recursively satisfy the combinator chain to the LEFT of `right`, given
// that `right` has already matched `cur`. Returns true when the whole chain
// from `right->ancestor` leftward can be satisfied starting from `cur`.
// When `anchor != nullptr` (inside `:has(...)`), the leftmost compound must
// also satisfy `anchorCombo` relative to `anchor`.
bool MatchFrom(const SimpleSelector* right, const Node* cur, const Node* anchor, Combinator anchorCombo, MatchBudget& b,
               u32 depth)
{
    const SimpleSelector* left = right->ancestor;
    if (left == nullptr)
    {
        return SatisfiesAnchor(cur, anchor, anchorCombo, b);
    }
    if (depth >= kWebMaxWalkDepth || WebStackExhausted())
    {
        b.exhausted = true;
        return false;
    }
    switch (right->combinator)
    {
    case Combinator::Child:
    {
        const Node* parent = ParentElement(cur);
        if (b.steps == 0)
        {
            b.exhausted = true;
            return false;
        }
        --b.steps;
        return parent != nullptr && MatchesCompound(left, parent, b, depth + 1) &&
               MatchFrom(left, parent, anchor, anchorCombo, b, depth + 1);
    }
    case Combinator::Adjacent:
    {
        const Node* prev = PreviousElementSibling(cur, b);
        if (b.exhausted || !ConsumeMatchStep(b))
        {
            return false;
        }
        return prev != nullptr && MatchesCompound(left, prev, b, depth + 1) &&
               MatchFrom(left, prev, anchor, anchorCombo, b, depth + 1);
    }
    case Combinator::General:
    {
        for (const Node* prev = PreviousElementSibling(cur, b); prev != nullptr; prev = PreviousElementSibling(prev, b))
        {
            if (!ConsumeMatchStep(b))
            {
                return false;
            }
            if (MatchesCompound(left, prev, b, depth + 1) && MatchFrom(left, prev, anchor, anchorCombo, b, depth + 1))
            {
                return true;
            }
        }
        return false;
    }
    case Combinator::Descendant:
    default:
    {
        for (const Node* anc = ParentElement(cur); anc != nullptr; anc = ParentElement(anc))
        {
            if (b.steps == 0)
            {
                b.exhausted = true;
                return false;
            }
            --b.steps;
            if (MatchesCompound(left, anc, b, depth + 1) && MatchFrom(left, anc, anchor, anchorCombo, b, depth + 1))
            {
                return true;
            }
        }
        return false;
    }
    }
}

// Full selector match across the combinator chain: the rightmost compound
// (`sel`) must match `el`, and each compound to its left must match the
// node reachable from the current node via that left compound's
// combinator.
bool Matches(const SimpleSelector* sel, const Node* el)
{
    MatchBudget budget{kMaxMatchSteps};
    bool matched = MatchesCompound(sel, el, budget, 0);
    if (matched)
    {
        matched = MatchFrom(sel, el, nullptr, Combinator::Descendant, budget, 0);
    }
    // An exhausted budget makes the answer unreliable (a negation such as
    // :not(a b) would otherwise turn "gave up" into "matched"): fail closed.
    return matched && !budget.exhausted;
}

// Matches() drawing its step allowance from the page-wide pool `pageSteps`
// (never more than kMaxMatchSteps per call) and charging back what it spent.
bool MatchesPaged(const SimpleSelector* sel, const Node* el, u32& pageSteps)
{
    const u32 allow = pageSteps < kMaxMatchSteps ? pageSteps : kMaxMatchSteps;
    MatchBudget budget{allow};
    bool matched = MatchesCompound(sel, el, budget, 0);
    if (matched)
    {
        matched = MatchFrom(sel, el, nullptr, Combinator::Descendant, budget, 0);
    }
    pageSteps -= allow - budget.steps;
    return matched && !budget.exhausted;
}

// Seed a child's style from its parent's: copy ONLY the inherited
// properties; reset everything else to initial values.
ComputedStyle InheritFrom(const ComputedStyle& parent)
{
    ComputedStyle cs{}; // initial values (struct defaults)
    cs.color = parent.color;
    cs.fontSize = parent.fontSize;
    cs.fontWeight = parent.fontWeight;
    cs.fontStyle = parent.fontStyle;
    cs.textAlign = parent.textAlign;
    cs.lineHeight = parent.lineHeight;
    cs.whiteSpace = parent.whiteSpace;
    cs.listStyleNone = parent.listStyleNone;
    return cs;
}

// --- cascade: pick + apply all matching rules in priority order -----
// For each matching rule we compute a 64-bit sort key and apply rules in
// ascending key order so the later (higher-priority) one wins. Key layout:
//   bit 56     origin (0 = UA, 1 = author)
//   bits 32-55 packed specificity (a<<16 | b<<8 | c, 24 bits)
//   bits 0-31  source order (Rule::order, the full u32)
// Every field has its own bit range, so a sheet with more than 65535 rules
// can never let source order bleed into specificity.
struct MatchEntry
{
    const Rule* rule;
    u64 key;
};

// Restore the max-heap property for the subtree rooted at `root` within
// scratch[0, n). Keys are unique (source order is unique per rule), so the
// unstable heap sort below still yields one deterministic order.
void SiftDownByKey(MatchEntry* scratch, u32 root, u32 n)
{
    for (;;)
    {
        const u32 left = root * 2u + 1u;
        if (left >= n)
        {
            return;
        }
        u32 largest = left;
        const u32 right = left + 1u;
        if (right < n && scratch[right].key > scratch[left].key)
        {
            largest = right;
        }
        if (scratch[largest].key <= scratch[root].key)
        {
            return;
        }
        const MatchEntry tmp = scratch[root];
        scratch[root] = scratch[largest];
        scratch[largest] = tmp;
        root = largest;
    }
}

// In-place heap sort, ascending by key. O(n log n) with no extra memory: the
// matched set is bounded only by the sheet's rule count, so a quadratic sort
// would let a hostile sheet of thousands of `* {}` rules cost n^2 per element.
void SortMatchesByKey(MatchEntry* scratch, u32 n)
{
    if (n < 2u)
    {
        return;
    }
    for (u32 i = n / 2u; i > 0; --i)
    {
        SiftDownByKey(scratch, i - 1u, n);
    }
    for (u32 end = n - 1u; end > 0; --end)
    {
        const MatchEntry tmp = scratch[0];
        scratch[0] = scratch[end];
        scratch[end] = tmp;
        SiftDownByKey(scratch, 0, end);
    }
}

void CascadeInto(ComputedStyle& cs, const ComputedStyle& parent, const StyleSheet& sheet, const Node* el,
                 const Declaration* inlineDecls, MatchEntry* scratch, u32 scratchCap, u32& pageSteps)
{
    u32 nMatched = 0;
    for (const Rule* r = sheet.rules; r != nullptr; r = r->next)
    {
        if (!(r->userAgent ? Matches(r->selector, el) : MatchesPaged(r->selector, el, pageSteps)))
        {
            continue;
        }
        // scratchCap is the sheet's rule count (ComputeStyles sizes it so),
        // so every matching rule fits; the bound only guards a caller that
        // passes a smaller buffer from writing past it.
        if (nMatched >= scratchCap)
        {
            break;
        }
        const u64 origin = r->userAgent ? 0u : 1u; // author beats UA
        const u64 key = (origin << 56) | (static_cast<u64>(r->specificity & 0xFFFFFFu) << 32) | r->order;
        scratch[nMatched].rule = r;
        scratch[nMatched].key = key;
        ++nMatched;
    }

    // Ascending key order: low priority first, high priority last.
    SortMatchesByKey(scratch, nMatched);

    // Pass 1: normal declarations (UA -> Author -> Inline).
    for (u32 i = 0; i < nMatched; ++i)
    {
        ApplyDeclListFiltered(cs, scratch[i].rule->decls, /*importantPass=*/false, &parent);
    }
    if (inlineDecls != nullptr)
    {
        ApplyDeclListFiltered(cs, inlineDecls, /*importantPass=*/false, &parent);
    }

    // Pass 2: !important declarations. CSS Cascade 4 section 6.1 reverses the
    // origin order for important declarations: author !important (sheet rules
    // by specificity/order, then inline) is overridden by UA !important.
    // `scratch` is sorted ascending with every UA rule before every author rule.
    u32 firstAuthor = 0;
    while (firstAuthor < nMatched && scratch[firstAuthor].rule->userAgent)
    {
        ++firstAuthor;
    }
    for (u32 i = firstAuthor; i < nMatched; ++i)
    {
        ApplyDeclListFiltered(cs, scratch[i].rule->decls, /*importantPass=*/true, &parent);
    }
    if (inlineDecls != nullptr)
    {
        ApplyDeclListFiltered(cs, inlineDecls, /*importantPass=*/true, &parent);
    }
    for (u32 i = 0; i < firstAuthor; ++i)
    {
        ApplyDeclListFiltered(cs, scratch[i].rule->decls, /*importantPass=*/true, &parent);
    }
}

// Iterative pre-order walk over `root`'s descendants using the DOM's
// intrusive parent / firstChild / nextSibling links. Because every parent
// element is visited before its children, its computed style is already
// stored in `map` when its children are visited — zero native stack frames
// per tree level, so even a 4096-deep JS-constructed DOM chain is styled
// completely without recursion.
void StyleSubtree(const Node* root, const ComputedStyle& rootInitial, const StyleSheet& sheet, StyleMap& map,
                  Arena& arena, MatchEntry* scratch, u32 scratchCap, u32& pageSteps)
{
    u32 guard = 0;
    for (const Node* child = NextInSubtree(root, root); child != nullptr && guard < Arena::kMaxNodes;
         child = NextInSubtree(root, child), ++guard)
    {
        if (child->kind != NodeKind::Element)
        {
            continue;
        }
        if (map.count >= map.cap)
        {
            return; // map full — stop styling (graceful)
        }

        const ComputedStyle* parentStyle = &rootInitial;
        const Node* p = child->parent;
        if (p != nullptr && p->kind == NodeKind::Element)
        {
            // In pre-order traversal, the parent is usually the most recent
            // ancestor in `map`; scan backwards from map.count - 1.
            for (u32 i = map.count; i > 0; --i)
            {
                if (map.keys[i - 1] == p)
                {
                    parentStyle = &map.styles[i - 1];
                    break;
                }
            }
        }

        ComputedStyle cs = InheritFrom(*parentStyle);
        Declaration* inl = nullptr;
        const char* inlineStyle = child->GetAttr("style");
        if (inlineStyle != nullptr)
        {
            inl = ParseInlineStyle(inlineStyle, static_cast<u32>(duetos::core::StrLen(inlineStyle)), arena);
        }
        CascadeInto(cs, *parentStyle, sheet, child, inl, scratch, scratchCap, pageSteps);

        u32 slot = map.count;
        map.keys[slot] = child;
        map.styles[slot] = cs;
        ++map.count;
    }
}

// Count elements in the subtree iteratively so we can size the StyleMap
// arrays without recursing on deep DOM chains.
u32 CountElements(const Node* root)
{
    u32 n = 0;
    u32 guard = 0;
    for (const Node* c = NextInSubtree(root, root); c != nullptr && guard < Arena::kMaxNodes;
         c = NextInSubtree(root, c), ++guard)
    {
        if (c->kind == NodeKind::Element)
        {
            ++n;
        }
    }
    return n;
}

} // namespace

bool MatchesSelector(const SimpleSelector* sel, const Node* el)
{
    if (sel == nullptr || el == nullptr || el->kind != NodeKind::Element)
    {
        return false;
    }
    for (const SimpleSelector* s = sel; s != nullptr; s = s->notNext)
    {
        if (Matches(s, el))
        {
            return true;
        }
    }
    return false;
}

bool MatchesSelectorBudgeted(const SimpleSelector* sel, const Node* el, u32& steps)
{
    if (sel == nullptr || el == nullptr || el->kind != NodeKind::Element)
    {
        return false;
    }
    for (const SimpleSelector* s = sel; s != nullptr; s = s->notNext)
    {
        if (MatchesPaged(s, el, steps))
        {
            return true;
        }
    }
    return false;
}

bool MatchesSelectorList(const char* selList, u32 len, const Node* el, Arena& arena)
{
    if (selList == nullptr || len == 0 || el == nullptr || el->kind != NodeKind::Element)
    {
        return false;
    }
    const u32 mark = arena.BytesUsed();
    SimpleSelector* sel = ParseSelector(selList, len, arena);
    const bool matched = MatchesSelector(sel, el);
    arena.Rewind(mark);
    return matched;
}

const ComputedStyle* StyleMap::Get(const Node* n) const
{
    for (u32 i = 0; i < count; ++i)
    {
        if (keys[i] == n)
        {
            return &styles[i];
        }
    }
    return nullptr;
}

StyleMap ComputeStyles(const Node* doc, const StyleSheet& sheet, Arena& arena)
{
    return ComputeStylesBudgeted(doc, sheet, arena, kMaxPageMatchSteps, nullptr);
}

StyleMap ComputeStylesBudgeted(const Node* doc, const StyleSheet& sheet, Arena& arena, u32 pageSteps, u32* outStepsUsed)
{
    const u32 stepsAtStart = pageSteps;
    if (outStepsUsed != nullptr)
    {
        *outStepsUsed = 0;
    }
    StyleMap map{};
    if (doc == nullptr)
    {
        return map;
    }

    u32 nEls = CountElements(doc);
    if (nEls == 0)
    {
        return map;
    }
    map.keys = ArenaArray<const Node*>(arena, nEls);
    map.styles = ArenaArray<ComputedStyle>(arena, nEls);
    if (map.keys == nullptr || map.styles == nullptr)
    {
        map.keys = nullptr;
        map.styles = nullptr;
        return map; // arena exhausted
    }
    map.cap = nEls;
    map.count = 0;

    // Per-element matched-rule scratch, sized to the sheet's rule count so
    // an element can match every rule without the cascade dropping the
    // later, higher-priority ones. 16 bytes per rule, small next to the
    // arena space the parsed rules themselves occupy.
    const u32 scratchCap = (sheet.ruleCount > 0u) ? sheet.ruleCount : 1u;
    MatchEntry* scratch = ArenaArray<MatchEntry>(arena, scratchCap);
    if (scratch == nullptr)
    {
        map.cap = 0;
        return map;
    }

    // The document root's "parent style" is the initial-value style. The
    // html/body UA rules will set the real document defaults as they
    // match.
    ComputedStyle rootInitial{};
    StyleSubtree(doc, rootInitial, sheet, map, arena, scratch, scratchCap, pageSteps);
    if (outStepsUsed != nullptr)
    {
        *outStepsUsed = stepsAtStart - pageSteps;
    }
    return map;
}

} // namespace duetos::web
