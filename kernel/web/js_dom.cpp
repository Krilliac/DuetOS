#include "web/js_dom.h"
#include "web/js_dom_internal.h"

#include "util/compiler.h"
#include "util/string.h"
#include "web/css.h"
#include "web/display_list.h"
#include "web/html.h"
#include "web/js/ast.h"
#include "web/js/builtins.h"
#include "web/js/engine.h"
#include "web/js/interp.h"
#include "web/js/object.h"
#include "web/js/promise.h"
#include "web/priv_binding.h"
#include "web/stack_guard.h"

/*
 * DuetOS — kernel/web: JavaScript ⇄ DOM bindings (see js_dom.h).
 *
 * Each DOM Node that a script touches is wrapped in a JS host object
 * whose `hostData` points at a NodeBind { Node*, DomCtx* }. Property
 * reads/writes route through HostGet/HostSet; methods are host-callback
 * JsFunctions (nativeId == kNativeCallback) whose nativeCtx carries the
 * DomCtx so they can allocate fresh DOM nodes out of the DOM arena.
 *
 * Every host object is tagged with its js::JsHostKind (DomNode, DomClassList,
 * DomEvent). Page JS can hand any object to any method as `this` or as an
 * argument (.call / .apply / bind), so a method reads a payload only through
 * the checked accessors (NodeOf / ClassListOf / EventOf / DocCtxOf), which
 * also require the object to belong to the method's own DomCtx, and throws
 * a TypeError on a mismatch.
 *
 * One wrapper is cached per Node (DomCtx::wrapSlots, an uncapped hash map)
 * so identity holds: `document.body === document.body`, and a node walked
 * twice yields the same JS object.
 */

namespace duetos::web
{

using namespace duetos::core;
using duetos::web::js::Interp;
using duetos::web::js::JsObject;
using duetos::web::js::JsString;
using duetos::web::js::JsType;
using duetos::web::js::JsValue;

using namespace js_dom_detail;

namespace js_dom_detail
{

// Pull the DomCtx out of a host method's nativeCtx.
DomCtx* CtxOf(void* nativeCtx)
{
    return static_cast<DomCtx*>(nativeCtx);
}

// ---------------------------------------------------------------------------
// Checked host-object accessors (D-S1).
//
// A DOM native gets its `this` and its arguments from page JS, which can pass
// any object through .call / .apply / bind / Reflect.apply. Each accessor
// returns the payload only when the value is a host object of the expected
// JsHostKind AND belongs to the DomCtx the native was created for (its
// nativeCtx), else nullptr; the native then throws a TypeError. Never cast
// `hostData` of a caller-supplied value directly.
// ---------------------------------------------------------------------------

// The NodeBind of an element / text / document wrapper of context `nctx`.
NodeBind* NodeOf(const JsValue& v, const void* nctx)
{
    auto* nb = static_cast<NodeBind*>(js::JsValueHostData(v, js::JsHostKind::DomNode));
    return (nb && nb->ctx == nctx) ? nb : nullptr;
}

// The owner element's NodeBind behind a classList facade of context `nctx`.
NodeBind* ClassListOf(const JsValue& v, const void* nctx)
{
    auto* nb = static_cast<NodeBind*>(js::JsValueHostData(v, js::JsHostKind::DomClassList));
    return (nb && nb->ctx == nctx) ? nb : nullptr;
}

// The owner element's NodeBind behind an element.style / element.dataset facade.
NodeBind* StyleOf(const JsValue& v, const void* nctx)
{
    auto* nb = static_cast<NodeBind*>(js::JsValueHostData(v, js::JsHostKind::DomStyle));
    return (nb && nb->ctx == nctx) ? nb : nullptr;
}

// Wrong-object errors, as a browser reports them.
Result<JsValue> IllegalInvocation(Interp& I)
{
    return js::ThrowTypeError(I, "Illegal invocation");
}

Result<JsValue> NotANode(Interp& I)
{
    return js::ThrowTypeError(I, "parameter is not of type 'Node'");
}

// ---------------------------------------------------------------------------
// Small string helpers.
// ---------------------------------------------------------------------------

u32 Slen(const char* s)
{
    return s ? static_cast<u32>(duetos::core::StrLen(s)) : 0;
}

// Compare a (ptr,len) key to a C-string literal.
bool KeyIs(const char* key, u32 keyLen, const char* lit)
{
    u32 ln = Slen(lit);
    if (keyLen != ln)
        return false;
    for (u32 i = 0; i < keyLen; ++i)
        if (key[i] != lit[i])
            return false;
    return true;
}

// Copy `n` bytes of `s` into the JS scratch arena as a NUL-terminated
// string and return the arena-owned pointer (or nullptr on exhaustion).
// The JS arena has no raw CopyString; MakeString gives us the arena-owned
// NUL-terminated buffer we want (we keep only its char* payload).
const char* JsCopyStr(js::Arena& a, const char* s, u32 n)
{
    js::JsString* js = js::MakeString(a, s, n);
    return js ? js->data : nullptr;
}

// A scratch char buffer of `need` bytes: the caller's stack buffer when it
// fits, else a JS-arena block (left behind in the bump arena, so only an
// oversized input costs arena space). nullptr on JS-arena exhaustion.
char* ScratchChars(DomCtx& ctx, char* stackBuf, u32 stackCap, u32 need)
{
    if (need <= stackCap)
        return stackBuf;
    return static_cast<char*>(ctx.js->Alloc(need, 1));
}

} // namespace js_dom_detail

namespace
{

// ASCII case-folded copy of `s[0..n)`, NUL-terminated, in `stackBuf` when it
// fits else in the JS arena (so a long tag name is folded at full length).
// nullptr on JS-arena exhaustion.
const char* CaseFoldCopy(DomCtx& ctx, char* stackBuf, u32 stackCap, const char* s, u32 n, bool upper)
{
    char* out = ScratchChars(ctx, stackBuf, stackCap, n + 1);
    if (!out)
        return nullptr;
    for (u32 i = 0; i < n; ++i)
    {
        char ch = s[i];
        if (upper && ch >= 'a' && ch <= 'z')
            ch = char(ch - 32);
        else if (!upper && ch >= 'A' && ch <= 'Z')
            ch = char(ch + 32);
        out[i] = ch;
    }
    out[n] = '\0';
    return out;
}

// ---------------------------------------------------------------------------
// DOM tree manipulation (allocates out of the DOM arena).
// ---------------------------------------------------------------------------

// Advance `cur` to the next node in a pre-order walk of `root`'s strict
// descendants. Pass `cur = root` to get the first descendant. Returns
// nullptr once every descendant of `root` has been visited.
Node* NextInSubtree(Node* root, Node* cur)
{
    if (!cur)
        return nullptr;
    if (cur->firstChild)
        return cur->firstChild;
    while (cur && cur != root)
    {
        if (cur->nextSibling)
            return cur->nextSibling;
        cur = cur->parent;
    }
    return nullptr;
}

// Iterative depth-first id search using intrusive firstChild/nextSibling/parent
// links, bounded by Arena::kMaxNodes so deep JS-constructed trees never
// consume native C++ stack frames per level. `visited` counts the nodes
// looked at; the caller charges them to the script (ChargeQueryBudget).
Node* FindById(Node* root, const char* id, u32& visited)
{
    visited = 0;
    if (!root || !id)
        return nullptr;
    u32& guard = visited;
    for (Node* c = NextInSubtree(root, root); c && guard < Arena::kMaxNodes; c = NextInSubtree(root, c), ++guard)
    {
        if (c->kind == NodeKind::Element)
        {
            const char* cid = c->GetAttr("id");
            if (cid && duetos::core::StrEqual(cid, id))
                return c;
        }
    }
    return nullptr;
}

// Iterative tag walk: calls `visit(node)` for every descendant element of
// `root` named `tag` ("*" = all), in document order, until `visit` returns
// false. No result cap (D-S20): the caller decides where hits go. Returns the
// number of nodes looked at, for ChargeQueryBudget.
template <typename Visit> u32 ForEachByTag(Node* root, const char* tag, Visit&& visit)
{
    if (!root || !tag)
        return 0;
    const bool all = (tag[0] == '*' && tag[1] == '\0');
    u32 guard = 0;
    for (Node* c = NextInSubtree(root, root); c && guard < Arena::kMaxNodes; c = NextInSubtree(root, c), ++guard)
    {
        if (c->kind == NodeKind::Element && (all || (c->tag && duetos::core::StrEqual(c->tag, tag))))
        {
            if (!visit(c))
                return guard + 1;
        }
    }
    return guard;
}

// True if the whitespace-delimited token list `list` (e.g. a `class`
// attribute value) contains `tok` (length `tokLen`) as a whole token.
bool TokenListHas(const char* list, const char* tok, u32 tokLen)
{
    if (!list || tokLen == 0)
        return false;
    u32 total = Slen(list);
    u32 i = 0;
    while (i < total)
    {
        while (i < total && (list[i] == ' ' || list[i] == '\t' || list[i] == '\n'))
            ++i;
        u32 s = i;
        while (i < total && list[i] != ' ' && list[i] != '\t' && list[i] != '\n')
            ++i;
        if (i - s == tokLen)
        {
            bool eq = true;
            for (u32 k = 0; k < tokLen; ++k)
                if (list[s + k] != tok[k])
                {
                    eq = false;
                    break;
                }
            if (eq)
                return true;
        }
    }
    return false;
}

// Iterative class walk: calls `visit(node)` for every descendant element of
// `root` whose class list holds `cls`, in document order, until `visit`
// returns false. Returns the work done for ChargeQueryBudget: nodes looked at
// plus one per 1 KiB of class text scanned.
template <typename Visit> u32 ForEachByClass(Node* root, const char* cls, Visit&& visit)
{
    if (!root || !cls)
        return 0;
    u32 ln = Slen(cls);
    u32 guard = 0;
    u64 text = 0;
    for (Node* c = NextInSubtree(root, root); c && guard < Arena::kMaxNodes; c = NextInSubtree(root, c), ++guard)
    {
        if (c->kind != NodeKind::Element)
            continue;
        const char* list = c->GetAttr("class");
        text += Slen(list);
        if (TokenListHas(list, cls, ln) && !visit(c))
            break;
    }
    return guard + 1u + static_cast<u32>(text / 1024u);
}

// ---------------------------------------------------------------------------
// querySelector / querySelectorAll / matches / closest selector matching,
// backed by the full CSS selector engine in kernel/web/css.{h,cpp}
// (ParseSelector + MatchesSelector).
// ---------------------------------------------------------------------------

// Cap a JS query call's CSS step pool by both kMaxQueryMatchSteps and the
// interpreter's remaining stepBudget so a JS query loop cannot multiply CSS
// work beyond the eval budget (S12).
u32 QueryPoolStart(const Interp& I)
{
    const u64 cap = I.stepBudget < kMaxQueryMatchSteps ? I.stepBudget : kMaxQueryMatchSteps;
    return static_cast<u32>(cap);
}

// Charge spent CSS selector steps plus visited DOM nodes against I.stepBudget
// (mirroring RunRe in js/builtins.cpp). Reaching 0 raises an uncatchable Timeout.
Result<void> ChargeQueryBudget(Interp& I, u32 poolStart, u32 poolRemaining, u32 visitedNodes)
{
    const u64 cssSpent = static_cast<u64>(poolStart - poolRemaining);
    const u64 total = cssSpent + static_cast<u64>(visitedNodes);
    const u64 charge = total > 0 ? total : 1u;
    I.stepBudget = (I.stepBudget > charge) ? (I.stepBudget - charge) : 0;
    if (I.stepBudget == 0)
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Timeout};
    }
    return {};
}

// First descendant of `root` matching CSS selector list `sel` (document order), or null.
Result<Node*> QueryFindFirst(Interp& I, Node* root, const char* sel, u32 selLen)
{
    if (I.stepBudget == 0)
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Timeout};
    }
    if (!root || !sel || selLen == 0)
    {
        JS_TRY(ChargeQueryBudget(I, 0, 0, 1));
        return static_cast<Node*>(nullptr);
    }
    u8 selBuf[2048];
    Arena selArena(selBuf, sizeof(selBuf));
    SimpleSelector* parsed = ParseSelector(sel, selLen, selArena);
    if (!parsed)
    {
        JS_TRY(ChargeQueryBudget(I, 0, 0, 1));
        return static_cast<Node*>(nullptr);
    }
    const u32 poolStart = QueryPoolStart(I);
    u32 pool = poolStart;
    u32 visited = 0;
    for (Node* c = NextInSubtree(root, root); c && visited < Arena::kMaxNodes; c = NextInSubtree(root, c))
    {
        ++visited;
        const u64 spent = static_cast<u64>(poolStart - pool) + static_cast<u64>(visited);
        if (spent >= I.stepBudget)
            break;
        if (c->kind == NodeKind::Element)
        {
            const u64 rem = I.stepBudget - spent;
            const u32 allow = rem < pool ? static_cast<u32>(rem) : pool;
            u32 candPool = allow;
            const bool hit = MatchesSelectorBudgeted(parsed, c, candPool);
            pool -= (allow - candPool);
            if (hit)
            {
                JS_TRY(ChargeQueryBudget(I, poolStart, pool, visited));
                return c;
            }
        }
        if (static_cast<u64>(poolStart - pool) + visited >= I.stepBudget)
            break;
    }
    JS_TRY(ChargeQueryBudget(I, poolStart, pool, visited));
    return static_cast<Node*>(nullptr);
}

// Calls `visit(node)` for every descendant of `root` matching CSS selector
// list `sel`, in document order, until `visit` returns false.
template <typename Visit>
Result<void> ForEachQueryMatch(Interp& I, Node* root, const char* sel, u32 selLen, Visit&& visit)
{
    if (I.stepBudget == 0)
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Timeout};
    }
    if (!root || !sel || selLen == 0)
        return ChargeQueryBudget(I, 0, 0, 1);
    u8 selBuf[2048];
    Arena selArena(selBuf, sizeof(selBuf));
    SimpleSelector* parsed = ParseSelector(sel, selLen, selArena);
    if (!parsed)
        return ChargeQueryBudget(I, 0, 0, 1);
    const u32 poolStart = QueryPoolStart(I);
    u32 pool = poolStart;
    u32 visited = 0;
    for (Node* c = NextInSubtree(root, root); c && visited < Arena::kMaxNodes; c = NextInSubtree(root, c))
    {
        ++visited;
        const u64 spent = static_cast<u64>(poolStart - pool) + static_cast<u64>(visited);
        if (spent >= I.stepBudget)
            break;
        if (c->kind == NodeKind::Element)
        {
            const u64 rem = I.stepBudget - spent;
            const u32 allow = rem < pool ? static_cast<u32>(rem) : pool;
            u32 candPool = allow;
            const bool hit = MatchesSelectorBudgeted(parsed, c, candPool);
            pool -= (allow - candPool);
            if (hit && !visit(c))
                break;
        }
        if (static_cast<u64>(poolStart - pool) + visited >= I.stepBudget)
            break;
    }
    return ChargeQueryBudget(I, poolStart, pool, visited);
}

} // namespace

namespace js_dom_detail
{

const char* ReadAttr(Interp& I, const Node* el, const char* name)
{
    u32 passed = 0;
    const char* value = nullptr;
    for (const Attr* a = el->attrs; a; a = a->next)
    {
        ++passed;
        if (a->name && duetos::core::StrEqual(a->name, name))
        {
            value = a->value;
            break;
        }
    }
    I.ChargeBulk(passed + Slen(value) / js::kBulkBytesPerItem);
    return value;
}

// Set or replace an attribute on an element (DOM-arena strings). Reuses
// the existing Attr node and overwrites `a->value` in place when the new
// value fits within the existing allocation, avoiding arena growth across
// repeated click/event updates.
bool SetAttribute(Interp& I, DomCtx& ctx, Node* el, const char* name, u32 nameLen, const char* val, u32 valLen)
{
    I.ChargeBulk(valLen / js::kBulkBytesPerItem);
    for (Attr* a = el->attrs; a; a = a->next)
    {
        I.ChargeBulk(1);
        if (a->name && Slen(a->name) == nameLen && KeyIs(a->name, nameLen, name))
        {
            const u32 oldLen = Slen(a->value);
            I.ChargeBulk(oldLen / js::kBulkBytesPerItem);
            if (a->value && valLen <= oldLen && (oldLen > 0 || valLen == 0))
            {
                char* dst = const_cast<char*>(a->value);
                for (u32 i = 0; i < valLen; ++i)
                    dst[i] = val[i];
                if (oldLen > 0)
                    dst[valLen] = '\0';
                ctx.domMutated = true;
                return true;
            }
            const char* valZ = ctx.dom->CopyString(val, valLen);
            if (!valZ)
                return false;
            a->value = valZ;
            ctx.domMutated = true;
            return true;
        }
    }
    const char* nameZ = ctx.dom->CopyString(name, nameLen);
    const char* valZ = ctx.dom->CopyString(val, valLen);
    if (!nameZ || !valZ)
        return false;
    Attr* a = ctx.dom->AllocAttr();
    if (!a)
        return false;
    a->name = nameZ;
    a->value = valZ;
    a->next = nullptr;
    if (el->attrsTail)
        el->attrsTail->next = a;
    else
        el->attrs = a;
    el->attrsTail = a;
    ctx.domMutated = true;
    return true;
}

} // namespace js_dom_detail

namespace
{


// Remove an attribute by name. Returns whether there was one.
bool RemoveAttribute(Interp& I, Node* el, const char* name)
{
    Attr* prev = nullptr;
    for (Attr* a = el->attrs; a; prev = a, a = a->next)
    {
        I.ChargeBulk(1);
        if (a->name && duetos::core::StrEqual(a->name, name))
        {
            if (prev)
                prev->next = a->next;
            else
                el->attrs = a->next;
            if (el->attrsTail == a)
                el->attrsTail = prev;
            return true;
        }
    }
    return false;
}

} // namespace

namespace js_dom_detail
{

void RemoveAttributeOf(Interp& I, DomCtx& ctx, Node* el, const char* name)
{
    if (!RemoveAttribute(I, el, name))
        return;
    ctx.domMutated = true; // style, class, hidden ... can all change the picture
    HandlerAttrChanged(ctx, el, name);
}

} // namespace js_dom_detail

namespace
{

// Step up to the parent, or (at a <template>'s inert content fragment root)
// to its owning <template> host (DOM host-including inclusive ancestor).
Node* HostIncludingParent(const Node* n)
{
    if (!n)
        return nullptr;
    return n->parent ? n->parent : n->templateHost;
}

// True iff `candidate` is a host-including inclusive ancestor of `node`
// (failing closed as true if the walk exceeds Arena::kMaxNodes).
bool IsHostIncludingInclusiveAncestor(Interp& I, const Node* candidate, const Node* node)
{
    if (!candidate || !node)
        return false;
    u32 hops = 0;
    for (const Node* cur = node; cur != nullptr; cur = HostIncludingParent(cur))
    {
        I.ChargeBulk(1);
        if (cur == candidate)
            return true;
        if (++hops > Arena::kMaxNodes)
            return true;
    }
    return false;
}

bool CanParentHaveChildren(const Node* parent)
{
    return parent != nullptr && (parent->kind == NodeKind::Document || parent->kind == NodeKind::Element ||
                                 parent->kind == NodeKind::DocumentFragment);
}

enum class PreInsertStatus : u8
{
    Ok,
    HierarchyRequest,
    NotFound,
};

// DOM "ensure pre-insertion validity" for inserting `node` (which may be a
// DocumentFragment) into `parent` before `ref` (append when `ref` is null).
// When called for replaceChild, `replacedChild` is the child about to be
// removed so Document's single-element rule ignores it. Validates every
// fragment child BEFORE any mutation occurs so rejection leaves both trees
// completely unchanged.
PreInsertStatus EnsurePreInsertionValidity(Interp& I, Node* parent, Node* node, Node* ref,
                                           Node* replacedChild = nullptr)
{
    if (!CanParentHaveChildren(parent) || node == nullptr)
        return PreInsertStatus::HierarchyRequest;
    if (IsHostIncludingInclusiveAncestor(I, node, parent))
        return PreInsertStatus::HierarchyRequest;
    if (ref != nullptr && ref->parent != parent)
        return PreInsertStatus::NotFound;
    if (node->kind == NodeKind::Document)
        return PreInsertStatus::HierarchyRequest;
    if (parent->kind == NodeKind::Document)
    {
        if (node->kind == NodeKind::Text)
            return PreInsertStatus::HierarchyRequest;
        u32 existingElems = 0;
        u32 pGuard = 0;
        for (Node* c = parent->firstChild; c != nullptr; c = c->nextSibling)
        {
            if (++pGuard > Arena::kMaxNodes)
                return PreInsertStatus::HierarchyRequest;
            if (c->kind == NodeKind::Element && c != replacedChild)
                ++existingElems;
        }
        if (node->kind == NodeKind::Element)
            return existingElems == 0 ? PreInsertStatus::Ok : PreInsertStatus::HierarchyRequest;
        if (node->kind == NodeKind::DocumentFragment)
        {
            u32 fragElems = 0;
            u32 fGuard = 0;
            for (Node* c = node->firstChild; c != nullptr; c = c->nextSibling)
            {
                if (++fGuard > Arena::kMaxNodes)
                    return PreInsertStatus::HierarchyRequest;
                if (c->kind == NodeKind::Document || c->kind == NodeKind::DocumentFragment || c->kind == NodeKind::Text)
                    return PreInsertStatus::HierarchyRequest;
                if (IsHostIncludingInclusiveAncestor(I, c, parent))
                    return PreInsertStatus::HierarchyRequest;
                if (c->kind == NodeKind::Element)
                {
                    ++fragElems;
                    if (existingElems + fragElems > 1)
                        return PreInsertStatus::HierarchyRequest;
                }
            }
        }
        return PreInsertStatus::Ok;
    }
    if (node->kind == NodeKind::DocumentFragment)
    {
        u32 fGuard = 0;
        for (Node* c = node->firstChild; c != nullptr; c = c->nextSibling)
        {
            if (++fGuard > Arena::kMaxNodes)
                return PreInsertStatus::HierarchyRequest;
            if (c->kind == NodeKind::Document || c->kind == NodeKind::DocumentFragment)
                return PreInsertStatus::HierarchyRequest;
            if (IsHostIncludingInclusiveAncestor(I, c, parent))
                return PreInsertStatus::HierarchyRequest;
        }
    }
    return PreInsertStatus::Ok;
}

Result<JsValue> ThrowPreInsertError(Interp& I, PreInsertStatus st)
{
    if (st == PreInsertStatus::NotFound)
        return js::ThrowError(I, "NotFoundError", "Reference node is not a child of this parent", ErrorCode::NotFound);
    return js::ThrowError(I, "HierarchyRequestError", "Node cannot be inserted at this point in the hierarchy",
                          ErrorCode::BadState);
}

bool RemoveChild(Node* parent, Node* child, u32* walked = nullptr);

// Unlink `child` from any current parent and link it under `parent` before
// `ref` (or at the end when `ref` is null). Caller MUST have already verified
// EnsurePreInsertionValidity (and `child->kind != DocumentFragment`).
// `walked` (optional) accumulates the siblings stepped over.
void InsertSingleUnchecked(Node* parent, Node* child, Node* ref, u32* walked = nullptr)
{
    if (child == ref)
        return;
    if (child->parent)
        RemoveChild(child->parent, child, walked);
    child->parent = parent;
    if (!ref)
    {
        child->nextSibling = nullptr;
        if (parent->lastChild)
            parent->lastChild->nextSibling = child;
        else
            parent->firstChild = child;
        parent->lastChild = child;
        return;
    }
    Node* prev = nullptr;
    for (Node* c = parent->firstChild; c; prev = c, c = c->nextSibling)
    {
        if (walked)
            ++*walked;
        if (c == ref)
        {
            child->nextSibling = ref;
            if (prev)
                prev->nextSibling = child;
            else
                parent->firstChild = child;
            return;
        }
    }
}

// Append `child` to `parent`, unlinking it from any current parent.
// Returns false (the DOM's HierarchyRequestError) when the append violates
// pre-insertion validity (including host-including template cycles).
bool AppendChild(Interp& I, Node* parent, Node* child)
{
    if (child == nullptr || child->kind == NodeKind::DocumentFragment)
        return false;
    if (EnsurePreInsertionValidity(I, parent, child, nullptr) != PreInsertStatus::Ok)
        return false;
    InsertSingleUnchecked(parent, child, nullptr);
    return true;
}

// Remove `child` from `parent`. Returns true if it was a child. `walked`
// (optional) accumulates the siblings stepped over.
bool RemoveChild(Node* parent, Node* child, u32* walked)
{
    Node* prev = nullptr;
    for (Node* c = parent->firstChild; c; prev = c, c = c->nextSibling)
    {
        if (walked)
            ++*walked;
        if (c == child)
        {
            if (prev)
                prev->nextSibling = c->nextSibling;
            else
                parent->firstChild = c->nextSibling;
            if (parent->lastChild == c)
                parent->lastChild = prev;
            child->parent = nullptr;
            child->nextSibling = nullptr;
            return true;
        }
    }
    return false;
}

// Create a fresh Text node carrying `text` (DOM-arena copy).
Node* MakeTextNode(DomCtx& ctx, const char* text, u32 len)
{
    Node* n = ctx.dom->AllocNode();
    if (!n)
        return nullptr;
    n->kind = NodeKind::Text;
    n->text = ctx.dom->CopyString(text, len);
    return n->text ? n : nullptr;
}

// Create a fresh Element with the given (lowercased copy of) tag.
Node* MakeElement(DomCtx& ctx, const char* tag, u32 len)
{
    Node* n = ctx.dom->AllocNode();
    if (!n)
        return nullptr;
    n->kind = NodeKind::Element;
    // Lower-cased at full length (D-S20: no 64-byte cut of a long tag).
    char lowBuf[64];
    const char* low = CaseFoldCopy(ctx, lowBuf, sizeof(lowBuf), tag, len, false);
    if (!low)
        return nullptr;
    n->tag = ctx.dom->CopyString(low, len);
    if (!n->tag)
        return nullptr;
    if (core::StrEqual(n->tag, "template"))
    {
        // Inert content holder, like the parser gives a <template> (US11).
        Node* frag = ctx.dom->AllocNode();
        if (!frag)
            return nullptr;
        frag->kind = NodeKind::DocumentFragment;
        frag->templateHost = n;
        n->templateContent = frag;
    }
    return n;
}

// The node whose children are the "inner" content of `el`: a <template>'s
// inert content fragment, otherwise `el` itself (US11).
Node* ContentRoot(Node* el)
{
    return (el->kind == NodeKind::Element && el->templateContent != nullptr) ? el->templateContent : el;
}

// Detach every child of `el`, leaving it empty. Children keep their own
// subtrees intact (they are arena-owned and may be re-appended); we only
// sever the parent/sibling links so a later parse can repopulate `el`.
void ClearChildren(Node* el)
{
    for (Node* c = el->firstChild; c;)
    {
        Node* next = c->nextSibling;
        c->parent = nullptr;
        c->nextSibling = nullptr;
        c = next;
    }
    el->firstChild = nullptr;
    el->lastChild = nullptr;
}

// Replace all children of `el` with a single Text node carrying `text`
// (textContent setter). If `el` already has a single Text child, reuses
// that node (and overwrites `t->text` in place when `len <= Slen(t->text)`).
bool SetTextContent(Interp& I, DomCtx& ctx, Node* el, const char* text, u32 len)
{
    if (!el)
        return false;
    if (el->firstChild && el->firstChild == el->lastChild && el->firstChild->kind == NodeKind::Text)
    {
        Node* t = el->firstChild;
        const u32 oldLen = Slen(t->text);
        if (t->text && len <= oldLen && (oldLen > 0 || len == 0))
        {
            char* dst = const_cast<char*>(t->text);
            for (u32 i = 0; i < len; ++i)
                dst[i] = text[i];
            if (oldLen > 0)
                dst[len] = '\0';
            ctx.domMutated = true;
            return true;
        }
        const char* textZ = ctx.dom->CopyString(text, len);
        if (!textZ)
            return false;
        t->text = textZ;
        ctx.domMutated = true;
        return true;
    }
    Node* t = MakeTextNode(ctx, text, len);
    if (!t)
        return false;
    ClearChildren(el);
    if (!AppendChild(I, el, t))
        return false; // t is freshly made, so only a null `el` gets here
    ctx.domMutated = true;
    return true;
}

// Parse `html` as a fragment and replace all children of `el` with the
// parsed nodes (innerHTML setter). Fragment nodes are carved from the
// same DOM arena that owns `el`, so they persist with the document.
// Returns false only on a hard arena exhaustion (no container node);
// a partially-parsed fragment still installs what it built, mirroring
// the parser's own arena-exhaustion recovery.
bool SetInnerHtml(Interp& I, DomCtx& ctx, Node* el, const char* html, u32 len)
{
    // Parse in the target element's own fragment context (its lowercased
    // tag), so table-related contexts (tr/tbody/table/...) accept their
    // natural children instead of mis-parsing in a generic context.
    Node* frag = ParseHtmlFragment(html, len, *ctx.dom, el->tag);
    if (!frag)
        return false;
    Node* const host = el;
    el = ContentRoot(host); // a <template> takes its markup into .content
    ClearChildren(el);
    // Move each top-level fragment child under `el`. AppendChild unlinks
    // each from the scratch container first, so iterate by re-reading
    // `frag->firstChild` rather than caching nextSibling. A refused append
    // would NOT unlink, so the loop must break on it or spin forever;
    // fragment children are freshly parsed nodes and cannot be ancestors of
    // `el`, so this is a can't-happen guard, not an expected path.
    while (Node* child = frag->firstChild)
    {
        if (!AppendChild(I, el, child))
            break;
    }
    ctx.domMutated = true;
    return true;
}

// ---------------------------------------------------------------------------
// HTML serialization for innerHTML (get), per the HTML "serializing HTML
// fragments" algorithm's escaping rules: text escapes & < > and U+00A0,
// attribute values escape & " and U+00A0, and the text of the parser's
// raw-text elements (script/style/title/textarea -- html.cpp captures
// their content verbatim) is emitted verbatim. So what a script reads
// back re-parses to the same tree.
//
// The writers COUNT past `cap` instead of stopping: `o` always ends at
// the full serialized length, so a caller can measure with cap == 0 and
// then serialize into an exactly-sized buffer (see SerializeInnerHtml).
// ---------------------------------------------------------------------------

void SerOut(char* out, u32 cap, u32& o, const char* s, u32 n)
{
    for (u32 i = 0; i < n; ++i)
    {
        if (o < cap)
            out[o] = s[i];
        if (o != 0xFFFFFFFFu) // saturate: a wrapped length would under-allocate
            ++o;
    }
}

// Escaped write of text (`inAttr` false) or an attribute value (true).
void SerOutEscaped(char* out, u32 cap, u32& o, const char* s, u32 n, bool inAttr)
{
    for (u32 i = 0; i < n; ++i)
    {
        const char c = s[i];
        if (c == '&')
            SerOut(out, cap, o, "&amp;", 5);
        else if (inAttr && c == '"')
            SerOut(out, cap, o, "&quot;", 6);
        else if (!inAttr && c == '<')
            SerOut(out, cap, o, "&lt;", 4);
        else if (!inAttr && c == '>')
            SerOut(out, cap, o, "&gt;", 4);
        else if (static_cast<unsigned char>(c) == 0xC2 && i + 1 < n && static_cast<unsigned char>(s[i + 1]) == 0xA0)
        {
            SerOut(out, cap, o, "&nbsp;", 6); // U+00A0 (UTF-8 C2 A0)
            ++i;
        }
        else
            SerOut(out, cap, o, &c, 1);
    }
}

// True when `el`'s text children were captured verbatim by the parser
// (html.cpp IsRawTextElement) and so must be serialized verbatim.
bool SerIsRawTextParent(const Node* el)
{
    if (!el || el->kind != NodeKind::Element || !el->tag)
        return false;
    return core::StrEqual(el->tag, "script") || core::StrEqual(el->tag, "style") || core::StrEqual(el->tag, "title") ||
           core::StrEqual(el->tag, "textarea");
}

// Iterative HTML serializer over `root`'s descendants using intrusive
// firstChild / nextSibling / parent / templateHost links. Consumes O(1)
// native stack regardless of tree or nested-<template> depth.
void SerializeChildren(const Node* root, char* out, u32 cap, u32& o)
{
    if (!root || !root->firstChild)
        return;
    const Node* cur = root->firstChild;
    u32 guard = 0;
    while (cur && cur != root && guard < Arena::kMaxNodes * 4)
    {
        ++guard;
        if (cur->kind == NodeKind::Text)
        {
            if (SerIsRawTextParent(cur->parent))
                SerOut(out, cap, o, cur->text ? cur->text : "", Slen(cur->text));
            else
                SerOutEscaped(out, cap, o, cur->text ? cur->text : "", Slen(cur->text), false);
        }
        else if (cur->kind == NodeKind::Comment)
        {
            SerOut(out, cap, o, "<!--", 4);
            SerOut(out, cap, o, cur->text ? cur->text : "", Slen(cur->text));
            SerOut(out, cap, o, "-->", 3);
        }
        else if (cur->kind == NodeKind::Element)
        {
            SerOut(out, cap, o, "<", 1);
            SerOut(out, cap, o, cur->tag, Slen(cur->tag));
            for (const Attr* a = cur->attrs; a; a = a->next)
            {
                SerOut(out, cap, o, " ", 1);
                SerOut(out, cap, o, a->name, Slen(a->name));
                SerOut(out, cap, o, "=\"", 2);
                SerOutEscaped(out, cap, o, a->value ? a->value : "", Slen(a->value), true);
                SerOut(out, cap, o, "\"", 1);
            }
            SerOut(out, cap, o, ">", 1);
            // HTML fragment serialization substitutes a <template>'s inert
            // content fragment for its ordinary children (never emitting both).
            const Node* childContainer = cur->templateContent ? cur->templateContent : cur;
            if (childContainer->firstChild)
            {
                cur = childContainer->firstChild;
                continue;
            }
            SerOut(out, cap, o, "</", 2);
            SerOut(out, cap, o, cur->tag, Slen(cur->tag));
            SerOut(out, cap, o, ">", 1);
        }
        while (cur && cur != root)
        {
            if (cur->nextSibling)
            {
                cur = cur->nextSibling;
                break;
            }
            cur = cur->parent;
            if (cur && cur != root && cur->kind == NodeKind::DocumentFragment && cur->templateHost != nullptr)
                cur = cur->templateHost;
            if (cur && cur != root && cur->kind == NodeKind::Element)
            {
                SerOut(out, cap, o, "</", 2);
                SerOut(out, cap, o, cur->tag, Slen(cur->tag));
                SerOut(out, cap, o, ">", 1);
            }
        }
    }
}

// innerHTML getter body: measure, then serialize into an exactly-sized
// buffer in the JS arena -- no fixed cap, so long markup is never
// truncated. OutOfMemory when the JS arena cannot hold the result.
Result<JsValue> SerializeInnerHtml(Interp& I, const Node* node)
{
    u32 need = 0;
    SerializeChildren(node, nullptr, 0, need);
    I.ChargeBulk(need); // walked twice, character by character
    if (need == 0xFFFFFFFFu)
        return Err{ErrorCode::OutOfMemory};
    char* buf = static_cast<char*>(I.arena.Alloc(static_cast<u64>(need) + 1, 1));
    js::JsString* str = I.arena.New<js::JsString>();
    if (!buf || !str)
        return Err{ErrorCode::OutOfMemory};
    u32 o = 0;
    SerializeChildren(node, buf, need, o);
    buf[o < need ? o : need] = '\0';
    str->data = buf;
    str->len = o < need ? o : need;
    return JsValue::Str(str);
}

// ---------------------------------------------------------------------------
// Node ⇄ JS wrapper plumbing.
// ---------------------------------------------------------------------------

// Forward decls of the host hooks (defined after the methods).
Result<JsValue> ElemHostGet(Interp& I, JsObject* self, const char* key, u32 keyLen);
Result<bool> ElemHostSet(Interp& I, JsObject* self, const char* key, u32 keyLen, const JsValue& v);

// ---- wrapper identity map (DomCtx::wrapSlots) ----

// Node pointer -> slot index. A 64-bit finalizer mix, because arena nodes
// share their low (alignment) bits and their high bits.
DUETOS_NO_SANITIZE_WRAP u32 WrapHash(const Node* node, u32 mask)
{
    u64 x = static_cast<u64>(reinterpret_cast<uptr>(node));
    x ^= x >> 33;
    x *= 0xFF51AFD7ED558CCDull;
    x ^= x >> 33;
    return static_cast<u32>(x) & mask;
}

// Key of an occupied slot. Every slot holds a wrapper WrapNode built, so it
// is always a DomNode host object.
const Node* WrapKey(const JsObject* o)
{
    return static_cast<const NodeBind*>(o->hostData)->node;
}

JsObject* WrapCacheFind(const DomCtx& ctx, const Node* node)
{
    if (ctx.wrapCap == 0)
        return nullptr;
    const u32 mask = ctx.wrapCap - 1;
    u32 i = WrapHash(node, mask);
    for (u32 probes = 0; probes < ctx.wrapCap; ++probes, i = (i + 1) & mask)
    {
        JsObject* o = ctx.wrapSlots[i];
        if (!o)
            return nullptr;
        if (WrapKey(o) == node)
            return o;
    }
    return nullptr;
}

// Place `o` in the first free slot of its probe run. The caller guarantees
// at least one empty slot (the table never fills past half, or past
// cap - 1 when growth failed).
void WrapSlotPlace(JsObject** slots, u32 cap, JsObject* o)
{
    const u32 mask = cap - 1;
    u32 i = WrapHash(WrapKey(o), mask);
    while (slots[i])
        i = (i + 1) & mask;
    slots[i] = o;
}

// Record `o` (not already present). Doubles the table at half load. If the
// JS arena cannot hold a bigger table the old one keeps filling until one
// empty slot is left; past that the wrapper is simply not cached, so
// identity is lost only once the arena is already exhausted.
void WrapCacheInsert(DomCtx& ctx, JsObject* o)
{
    constexpr u32 kInitialCap = 64;
    constexpr u32 kMaxCap = 1u << 30;
    if (u64(ctx.wrapCount + 1) * 2 > ctx.wrapCap && ctx.wrapCap < kMaxCap)
    {
        const u32 newCap = ctx.wrapCap ? ctx.wrapCap * 2 : kInitialCap;
        JsObject** fresh = ctx.js->NewArray<JsObject*>(newCap);
        if (fresh)
        {
            for (u32 i = 0; i < ctx.wrapCap; ++i)
                if (ctx.wrapSlots[i])
                    WrapSlotPlace(fresh, newCap, ctx.wrapSlots[i]);
            ctx.wrapSlots = fresh;
            ctx.wrapCap = newCap;
        }
    }
    if (ctx.wrapCount + 1 >= ctx.wrapCap)
        return; // no table, or only the probe-terminating empty slot left
    // DP-13: the map keeps `o`, and its own new table.
    ctx.js->Poison();
    WrapSlotPlace(ctx.wrapSlots, ctx.wrapCap, o);
    ++ctx.wrapCount;
}

// Make (or fetch the cached) JS host object wrapping `node`. Identity is
// preserved for the context's lifetime so `document.body === document.body`
// and a node walked twice yields the same JS object.
JsValue WrapNode(DomCtx& ctx, Node* node)
{
    if (!node)
        return JsValue::Null();
    if (JsObject* cached = WrapCacheFind(ctx, node))
        return JsValue::Obj(cached);

    JsObject* o = js::ObjNew(*ctx.js, false);
    if (!o)
        return JsValue::Undefined();
    NodeBind* nb = ctx.js->New<NodeBind>();
    if (!nb)
        return JsValue::Undefined();
    nb->node = node;
    nb->ctx = &ctx;
    js::ObjSetHost(o, js::JsHostKind::DomNode, nb, ElemHostGet, ElemHostSet);
    WrapCacheInsert(ctx, o);
    return JsValue::Obj(o);
}

} // namespace

namespace js_dom_detail
{

// Build a bound host-callback method value (nativeId == kNativeCallback).
// PRECONDITION: `cb` tells the arena itself when it keeps a JsValue outside the
// arena (WrapCacheInsert, ReserveListenerSlot and AddTimer do): after any other
// return the memory of the calling scope may be reused.
JsValue Method(DomCtx& ctx, js::JsNativeCall cb, const char* name)
{
    js::JsFunction* fn = ctx.js->New<js::JsFunction>();
    if (!fn)
        return JsValue::Undefined();
    fn->nativeId = js::kNativeCallback;
    fn->name = name;
    fn->nativeCall = cb;
    fn->nativeCtx = &ctx;
    fn->hostNotes = true;
    return JsValue::Fn(fn);
}

} // namespace js_dom_detail

namespace
{


// Snapshot node list (D-S20): wraps each node straight into a JS array as a
// walk finds it, so a result is never capped by a fixed stack buffer. On
// JS-arena exhaustion `ok` drops and Finish() fails the call with
// OutOfMemory instead of returning a silently short list. Lives on the
// caller's stack for one native call; the array it builds is JS-arena owned.
struct NodeListBuilder
{
    DomCtx& ctx;
    JsObject* arr;
    bool ok;

    explicit NodeListBuilder(DomCtx& c) : ctx(c), arr(js::ObjNew(*c.js, true)), ok(arr != nullptr) {}

    // Append one node; returns false (stop walking) once the arena is full.
    bool Add(Node* n)
    {
        if (!ok)
            return false;
        JsValue w = WrapNode(ctx, n);
        if (w.type != JsType::Object || !js::ArrPush(arr, *ctx.js, w))
            ok = false;
        return ok;
    }

    Result<JsValue> Finish() const
    {
        if (!ok)
            return Err{ErrorCode::OutOfMemory};
        return JsValue::Obj(arr);
    }
};

} // namespace

namespace js_dom_detail
{

// Convenience: arg or undefined.
JsValue ArgOr(const JsValue* a, u32 c, u32 i)
{
    return i < c ? a[i] : JsValue::Undefined();
}

// A DOMString argument at full length (D-S20): JS ToString of args[i]
// (undefined when absent), arena-owned and NUL-terminated. Every selector,
// attribute name, id, tag, class name, classList token and event type comes
// through here; none is cut to a stack buffer, since a cut selector or id
// matches a different set and a cut attribute name, token or event type
// aliases a different one.
Result<js::JsString*> ArgStr(Interp& I, const JsValue* args, u32 argc, u32 i)
{
    return js::ToJsStringResult(I, ArgOr(args, argc, i));
}

} // namespace js_dom_detail

namespace
{


// ---------------------------------------------------------------------------
// Element methods (recv = the element host object).
// ---------------------------------------------------------------------------

Result<JsValue> MGetAttribute(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(js::JsString * name, ArgStr(I, args, argc, 0));
    const char* v = ReadAttr(I, nb->node, name->data);
    if (!v)
        return JsValue::Null();
    return js::MakeStrVal(I.arena, v, Slen(v));
}

Result<JsValue> MSetAttribute(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    if (nb->node->kind != NodeKind::Element)
        return JsValue::Undefined();
    // Name and value are taken at full length (no fixed buffer, D-S20).
    JS_TRY_ASSIGN(js::JsString * name, ArgStr(I, args, argc, 0));
    JS_TRY_ASSIGN(js::JsString * val, ArgStr(I, args, argc, 1));
    if (!val || !SetAttribute(I, *nb->ctx, nb->node, name->data, name->len, val->data, val->len))
        return Err{ErrorCode::OutOfMemory};
    HandlerAttrChanged(*nb->ctx, nb->node, name->data);
    return JsValue::Undefined();
}

Result<JsValue> MHasAttribute(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(js::JsString * name, ArgStr(I, args, argc, 0));
    return JsValue::Bool(ReadAttr(I, nb->node, name->data) != nullptr);
}

Result<JsValue> MRemoveAttribute(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(js::JsString * name, ArgStr(I, args, argc, 0));
    RemoveAttributeOf(I, *nb->ctx, nb->node, name->data);
    return JsValue::Undefined();
}

PreInsertStatus InsertNodeOrFragment(Interp& I, Node* parent, Node* child, Node* ref, Node* replacedChild = nullptr);

Result<JsValue> MAppendChild(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* parent = NodeOf(recv, nctx);
    if (!parent)
        return IllegalInvocation(I);
    NodeBind* child = NodeOf(ArgOr(args, argc, 0), nctx);
    if (!child)
        return NotANode(I);
    // A refused append is the DOM's HierarchyRequestError — surface it as a
    // catchable JS error (and ErrorCode::BadState if uncaught), matching DOM.
    const PreInsertStatus st = InsertNodeOrFragment(I, parent->node, child->node, nullptr);
    if (st != PreInsertStatus::Ok)
        return ThrowPreInsertError(I, st);
    parent->ctx->domMutated = true;
    return args[0]; // DOM appendChild returns the appended node
}

Result<JsValue> MRemoveChild(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* parent = NodeOf(recv, nctx);
    if (!parent)
        return IllegalInvocation(I);
    NodeBind* child = NodeOf(ArgOr(args, argc, 0), nctx);
    if (!child)
        return NotANode(I);
    u32 walked = 0;
    const bool removed = RemoveChild(parent->node, child->node, &walked);
    I.ChargeBulk(walked);
    if (!removed)
        return js::ThrowError(I, "NotFoundError", "Node to remove is not a child of this parent", ErrorCode::NotFound);
    parent->ctx->domMutated = true;
    return args[0];
}

// Atomically validate and insert `child` under `parent` before `ref` (append
// when `ref` is null). A DocumentFragment is never linked itself: every child
// is validated up front (so rejection leaves both trees untouched), then all
// children move in order and the fragment is left empty (US11).
// The ancestor and sibling walks are charged to the script.
PreInsertStatus InsertNodeOrFragment(Interp& I, Node* parent, Node* child, Node* ref, Node* replacedChild)
{
    const PreInsertStatus st = EnsurePreInsertionValidity(I, parent, child, ref, replacedChild);
    if (st != PreInsertStatus::Ok)
        return st;
    if (child == ref)
        return PreInsertStatus::Ok;
    u32 walked = 0;
    if (child->kind != NodeKind::DocumentFragment)
    {
        InsertSingleUnchecked(parent, child, ref, &walked);
        I.ChargeBulk(walked);
        return PreInsertStatus::Ok;
    }
    while (Node* c = child->firstChild)
        InsertSingleUnchecked(parent, c, ref, &walked);
    I.ChargeBulk(walked);
    return PreInsertStatus::Ok;
}

} // namespace

namespace js_dom_detail
{

JsValue WrapDomNode(DomCtx& ctx, Node* node)
{
    return WrapNode(ctx, node);
}

Node* NewTextNode(DomCtx& ctx, const char* text, u32 len)
{
    return MakeTextNode(ctx, text, len);
}

Node* NewFragment(DomCtx& ctx)
{
    Node* n = ctx.dom->AllocNode();
    if (n)
        n->kind = NodeKind::DocumentFragment;
    return n;
}

Result<void> InsertChecked(Interp& I, DomCtx& ctx, Node* parent, Node* child, Node* ref)
{
    const PreInsertStatus st = InsertNodeOrFragment(I, parent, child, ref);
    if (st != PreInsertStatus::Ok)
        return Err{ThrowPreInsertError(I, st).error()};
    ctx.domMutated = true;
    return {};
}

void DetachNode(Interp& I, DomCtx& ctx, Node* child)
{
    u32 walked = 0;
    if (child->parent && RemoveChild(child->parent, child, &walked))
        ctx.domMutated = true;
    I.ChargeBulk(walked);
}

} // namespace js_dom_detail

namespace
{

Result<JsValue> MInsertBefore(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* parent = NodeOf(recv, nctx);
    if (!parent)
        return IllegalInvocation(I);
    NodeBind* child = NodeOf(ArgOr(args, argc, 0), nctx);
    if (!child)
        return NotANode(I);
    JsValue refVal = ArgOr(args, argc, 1);
    Node* refNode = nullptr;
    if (refVal.type != JsType::Null && refVal.type != JsType::Undefined)
    {
        NodeBind* rb = NodeOf(refVal, nctx);
        if (!rb)
            return NotANode(I);
        refNode = rb->node;
    }
    const PreInsertStatus st = InsertNodeOrFragment(I, parent->node, child->node, refNode);
    if (st != PreInsertStatus::Ok)
        return ThrowPreInsertError(I, st);
    parent->ctx->domMutated = true;
    return args[0];
}

Result<JsValue> MReplaceChild(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* parent = NodeOf(recv, nctx);
    if (!parent)
        return IllegalInvocation(I);
    NodeBind* newChild = NodeOf(ArgOr(args, argc, 0), nctx);
    NodeBind* oldChild = NodeOf(ArgOr(args, argc, 1), nctx);
    if (!newChild || !oldChild)
        return NotANode(I);
    if (newChild->node == oldChild->node)
    {
        const PreInsertStatus pre =
            EnsurePreInsertionValidity(I, parent->node, newChild->node, oldChild->node, oldChild->node);
        if (pre != PreInsertStatus::Ok)
            return ThrowPreInsertError(I, pre);
        return args[1];
    }
    const PreInsertStatus ins = InsertNodeOrFragment(I, parent->node, newChild->node, oldChild->node, oldChild->node);
    if (ins != PreInsertStatus::Ok)
        return ThrowPreInsertError(I, ins);
    u32 walked = 0;
    RemoveChild(parent->node, oldChild->node, &walked);
    I.ChargeBulk(walked);
    parent->ctx->domMutated = true;
    return args[1];
}

Result<JsValue> MRemove(Interp& I, const JsValue& recv, const JsValue*, u32, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    if (!nb->node->parent)
        return JsValue::Undefined();
    u32 walked = 0;
    if (RemoveChild(nb->node->parent, nb->node, &walked))
        nb->ctx->domMutated = true;
    I.ChargeBulk(walked);
    return JsValue::Undefined();
}

Node* CloneSingleNode(Interp& I, DomCtx& ctx, const Node* src)
{
    if (!src)
        return nullptr;
    if (src->kind == NodeKind::Text)
        return MakeTextNode(ctx, src->text ? src->text : "", Slen(src->text));
    if (src->kind == NodeKind::Comment)
    {
        Node* n = ctx.dom->AllocNode();
        if (!n)
            return nullptr;
        n->kind = NodeKind::Comment;
        n->text = ctx.dom->CopyString(src->text ? src->text : "", Slen(src->text));
        return n->text ? n : nullptr;
    }
    if (src->kind == NodeKind::DocumentFragment)
    {
        // A cloned fragment is standalone (templateHost stays nullptr, US11).
        Node* n = ctx.dom->AllocNode();
        if (!n)
            return nullptr;
        n->kind = NodeKind::DocumentFragment;
        return n;
    }
    if (src->kind != NodeKind::Element)
        return nullptr;
    Node* el = MakeElement(ctx, src->tag ? src->tag : "", Slen(src->tag));
    if (!el)
        return nullptr;
    for (const Attr* a = src->attrs; a; a = a->next)
    {
        if (a->name && !SetAttribute(I, ctx, el, a->name, Slen(a->name), a->value ? a->value : "", Slen(a->value)))
            return nullptr;
    }
    return el;
}

// Iteratively deep-copy descendants (including nested <template> content)
// from `srcRoot` into `dstRoot`. Uses an explicit worklist (O(1) native stack
// at any nesting depth) and propagates OOM / hierarchy failures instead of
// silently returning a truncated clone.
Result<void> CloneDescendantsInto(Interp& I, DomCtx& ctx, const Node* srcRoot, Node* dstRoot)
{
    struct ClonePair
    {
        const Node* src;
        Node* dst;
    };
    ClonePair inlineBuf[32];
    ClonePair* stack = inlineBuf;
    u32 cap = 32;
    u32 top = 0;
    auto push = [&](const Node* s, Node* d) -> bool
    {
        if (top == cap)
        {
            if (cap >= Arena::kMaxNodes * 2)
                return false;
            u32 newCap = cap * 2;
            if (newCap > Arena::kMaxNodes * 2)
                newCap = Arena::kMaxNodes * 2;
            ClonePair* grown = ctx.js->NewArray<ClonePair>(newCap);
            if (!grown)
                return false;
            for (u32 i = 0; i < top; ++i)
                grown[i] = stack[i];
            stack = grown;
            cap = newCap;
        }
        stack[top++] = ClonePair{s, d};
        return true;
    };

    if (srcRoot->templateContent && dstRoot->templateContent && srcRoot->templateContent->firstChild)
    {
        if (!push(srcRoot->templateContent, dstRoot->templateContent))
            return Err{ErrorCode::OutOfMemory};
    }
    if (srcRoot->firstChild)
    {
        if (!push(srcRoot, dstRoot))
            return Err{ErrorCode::OutOfMemory};
    }

    u32 clonedNodes = 0;
    while (top > 0)
    {
        const ClonePair p = stack[--top];
        u32 childGuard = 0;
        for (const Node* sc = p.src->firstChild; sc != nullptr; sc = sc->nextSibling)
        {
            if (++childGuard > Arena::kMaxNodes || ++clonedNodes > Arena::kMaxNodes)
                return Err{ErrorCode::OutOfMemory};
            Node* dc = CloneSingleNode(I, ctx, sc);
            if (!dc)
                return Err{ErrorCode::OutOfMemory};
            if (!AppendChild(I, p.dst, dc))
                return Err{ErrorCode::BadState};
            if (sc->templateContent && dc->templateContent && sc->templateContent->firstChild)
            {
                if (!push(sc->templateContent, dc->templateContent))
                    return Err{ErrorCode::OutOfMemory};
            }
            if (sc->firstChild)
            {
                if (!push(sc, dc))
                    return Err{ErrorCode::OutOfMemory};
            }
        }
    }
    return {};
}

Result<JsValue> MCloneNode(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    const bool deep = js::ToBoolean(ArgOr(args, argc, 0));
    if (nb->node->kind == NodeKind::Document)
        return js::ThrowTypeError(I, "Document cloning is not supported");
    struct DirtyRestore
    {
        bool& dirty;
        bool prev;
        ~DirtyRestore() { dirty = prev; }
    } restoreDirty{nb->ctx->domMutated, nb->ctx->domMutated};
    Node* rootClone = CloneSingleNode(I, *nb->ctx, nb->node);
    if (!rootClone)
        return Err{ErrorCode::OutOfMemory};
    if (deep)
        JS_TRY(CloneDescendantsInto(I, *nb->ctx, nb->node, rootClone));
    JsValue wrapped = WrapNode(*nb->ctx, rootClone);
    if (wrapped.type == JsType::Undefined)
        return Err{ErrorCode::OutOfMemory};
    return wrapped;
}

Result<JsValue> MContains(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    JsValue otherVal = ArgOr(args, argc, 0);
    if (otherVal.type == JsType::Null || otherVal.type == JsType::Undefined)
        return JsValue::Bool(false);
    NodeBind* ob = NodeOf(otherVal, nctx);
    if (!ob)
        return NotANode(I);
    u32 hops = 0;
    bool found = false;
    for (Node* cur = ob->node; cur && !found && hops <= Arena::kMaxNodes; cur = cur->parent, ++hops)
        found = cur == nb->node;
    I.ChargeBulk(hops);
    return JsValue::Bool(found);
}

// ---- element-scoped query methods (subtree rooted at the receiver) ----

Result<JsValue> MQuerySelector(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(js::JsString * selStr, ArgStr(I, args, argc, 0));
    const char* sel = selStr->data;
    const u32 sl = selStr->len;
    JS_TRY_ASSIGN(Node * hit, QueryFindFirst(I, nb->node, sel, sl));
    return WrapNode(*nb->ctx, hit);
}

Result<JsValue> MQuerySelectorAll(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(js::JsString * selStr, ArgStr(I, args, argc, 0));
    const char* sel = selStr->data;
    const u32 sl = selStr->len;
    NodeListBuilder list(*nb->ctx);
    JS_TRY(ForEachQueryMatch(I, nb->node, sel, sl, [&](Node* n) { return list.Add(n); }));
    return list.Finish();
}

Result<JsValue> MMatches(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    if (I.stepBudget == 0)
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Timeout};
    }
    if (nb->node->kind != NodeKind::Element)
    {
        JS_TRY(ChargeQueryBudget(I, 0, 0, 1));
        return JsValue::Bool(false);
    }
    JS_TRY_ASSIGN(js::JsString * selStr, ArgStr(I, args, argc, 0));
    const char* sel = selStr->data;
    const u32 sl = selStr->len;
    if (sl == 0)
    {
        JS_TRY(ChargeQueryBudget(I, 0, 0, 1));
        return JsValue::Bool(false);
    }
    u8 selBuf[2048];
    Arena selArena(selBuf, sizeof(selBuf));
    SimpleSelector* parsed = ParseSelector(sel, sl, selArena);
    const u32 poolStart = QueryPoolStart(I);
    const u64 rem = I.stepBudget > 1 ? (I.stepBudget - 1) : 0;
    const u32 allow = rem < poolStart ? static_cast<u32>(rem) : poolStart;
    u32 candPool = allow;
    const bool matched = parsed != nullptr && MatchesSelectorBudgeted(parsed, nb->node, candPool);
    const u32 poolAfter = poolStart - (allow - candPool);
    JS_TRY(ChargeQueryBudget(I, poolStart, poolAfter, 1));
    return JsValue::Bool(matched);
}

Result<JsValue> MClosest(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    if (I.stepBudget == 0)
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Timeout};
    }
    if (nb->node->kind != NodeKind::Element)
    {
        JS_TRY(ChargeQueryBudget(I, 0, 0, 1));
        return JsValue::Null();
    }
    JS_TRY_ASSIGN(js::JsString * selStr, ArgStr(I, args, argc, 0));
    const char* sel = selStr->data;
    const u32 sl = selStr->len;
    if (sl == 0)
    {
        JS_TRY(ChargeQueryBudget(I, 0, 0, 1));
        return JsValue::Null();
    }
    u8 selBuf[2048];
    Arena selArena(selBuf, sizeof(selBuf));
    SimpleSelector* parsed = ParseSelector(sel, sl, selArena);
    if (!parsed)
    {
        JS_TRY(ChargeQueryBudget(I, 0, 0, 1));
        return JsValue::Null();
    }
    u32 visited = 0;
    const u32 poolStart = QueryPoolStart(I);
    u32 pool = poolStart;
    for (Node* cur = nb->node; cur && cur->kind == NodeKind::Element && visited <= Arena::kMaxNodes; cur = cur->parent)
    {
        ++visited;
        const u64 spent = static_cast<u64>(poolStart - pool) + static_cast<u64>(visited);
        if (spent >= I.stepBudget)
            break;
        const u64 rem = I.stepBudget - spent;
        const u32 allow = rem < pool ? static_cast<u32>(rem) : pool;
        u32 candPool = allow;
        const bool hit = MatchesSelectorBudgeted(parsed, cur, candPool);
        pool -= (allow - candPool);
        if (hit)
        {
            JS_TRY(ChargeQueryBudget(I, poolStart, pool, visited));
            return WrapNode(*nb->ctx, cur);
        }
        if (static_cast<u64>(poolStart - pool) + visited >= I.stepBudget)
            break;
    }
    JS_TRY(ChargeQueryBudget(I, poolStart, pool, visited));
    return JsValue::Null();
}

Result<JsValue> MGetElementsByTagName(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(js::JsString * tagStr, ArgStr(I, args, argc, 0));
    char tagBuf[64];
    const char* tag = CaseFoldCopy(*nb->ctx, tagBuf, sizeof(tagBuf), tagStr->data, tagStr->len, false);
    if (!tag)
        return Err{ErrorCode::OutOfMemory};
    NodeListBuilder list(*nb->ctx);
    const u32 visited = ForEachByTag(nb->node, tag, [&](Node* n) { return list.Add(n); });
    JS_TRY(ChargeQueryBudget(I, 0, 0, visited));
    return list.Finish();
}

Result<JsValue> MGetElementsByClassName(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(js::JsString * cls, ArgStr(I, args, argc, 0));
    NodeListBuilder list(*nb->ctx);
    const u32 visited = ForEachByClass(nb->node, cls->data, [&](Node* n) { return list.Add(n); });
    JS_TRY(ChargeQueryBudget(I, 0, 0, visited));
    return list.Finish();
}

// ---------------------------------------------------------------------------
// element.classList — live token-list facade over the `class` attribute.
// Supports add / remove / contains / toggle / replace / item(i) / length.
// ---------------------------------------------------------------------------

// Rebuild a `class` attribute from the element's current tokens, with one
// token added or removed. `add` true => ensure `tok` present; false =>
// ensure absent. Writes the result back via SetAttribute. Returns false
// only on arena exhaustion (the caller reports OutOfMemory).
bool ClassListWrite(Interp& I, DomCtx& ctx, Node* el, const char* tok, u32 tokLen, bool add)
{
    const char* cur = ReadAttr(I, el, "class");
    u32 total = Slen(cur);
    // Output is at most the old list plus a separator and the token (D-S20:
    // no fixed 1 KiB cap; a long list spills from the stack to the JS arena).
    char stackBuf[1024];
    const u32 cap = total + tokLen + 1;
    char* buf = ScratchChars(ctx, stackBuf, sizeof(stackBuf), cap);
    if (!buf)
        return false;
    u32 o = 0;
    u32 i = 0;
    bool present = false;
    while (i < total)
    {
        while (i < total && (cur[i] == ' ' || cur[i] == '\t' || cur[i] == '\n'))
            ++i;
        u32 s = i;
        while (i < total && cur[i] != ' ' && cur[i] != '\t' && cur[i] != '\n')
            ++i;
        u32 wl = i - s;
        if (wl == 0)
            continue;
        bool same = (wl == tokLen);
        for (u32 k = 0; same && k < tokLen; ++k)
            if (cur[s + k] != tok[k])
                same = false;
        if (same)
        {
            present = true;
            if (!add)
                continue; // drop this token
        }
        // Keep this token.
        if (o > 0 && o < cap)
            buf[o++] = ' ';
        for (u32 k = 0; k < wl && o < cap; ++k)
            buf[o++] = cur[s + k];
    }
    if (add && !present)
    {
        if (o > 0 && o < cap)
            buf[o++] = ' ';
        for (u32 k = 0; k < tokLen && o < cap; ++k)
            buf[o++] = tok[k];
    }
    if (!SetAttribute(I, ctx, el, "class", 5, buf, o))
        return false;
    return true;
}

Result<JsValue> MClassListAdd(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = ClassListOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    if (nb->node->kind != NodeKind::Element)
        return JsValue::Undefined();
    JS_TRY_ASSIGN(js::JsString * tokStr, ArgStr(I, args, argc, 0));
    const char* tok = tokStr->data;
    const u32 tl = tokStr->len;
    if (tl > 0 && !ClassListWrite(I, *nb->ctx, nb->node, tok, tl, true))
        return Err{ErrorCode::OutOfMemory};
    return JsValue::Undefined();
}

Result<JsValue> MClassListRemove(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = ClassListOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    if (nb->node->kind != NodeKind::Element)
        return JsValue::Undefined();
    JS_TRY_ASSIGN(js::JsString * tokStr, ArgStr(I, args, argc, 0));
    const char* tok = tokStr->data;
    const u32 tl = tokStr->len;
    if (tl > 0 && !ClassListWrite(I, *nb->ctx, nb->node, tok, tl, false))
        return Err{ErrorCode::OutOfMemory};
    return JsValue::Undefined();
}

Result<JsValue> MClassListContains(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = ClassListOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(js::JsString * tokStr, ArgStr(I, args, argc, 0));
    const char* tok = tokStr->data;
    const u32 tl = tokStr->len;
    return JsValue::Bool(TokenListHas(ReadAttr(I, nb->node, "class"), tok, tl));
}

// toggle(tok[, force]): if force given, behaves like add/remove; else
// flips membership. Returns the present-after-state as a JS bool.
Result<JsValue> MClassListToggle(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = ClassListOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    if (nb->node->kind != NodeKind::Element)
        return JsValue::Bool(false);
    JS_TRY_ASSIGN(js::JsString * tokStr, ArgStr(I, args, argc, 0));
    const char* tok = tokStr->data;
    const u32 tl = tokStr->len;
    if (tl == 0)
        return JsValue::Bool(false);
    bool has = TokenListHas(ReadAttr(I, nb->node, "class"), tok, tl);
    bool add = (argc >= 2) ? js::ToBoolean(args[1]) : !has;
    if (!ClassListWrite(I, *nb->ctx, nb->node, tok, tl, add))
        return Err{ErrorCode::OutOfMemory};
    return JsValue::Bool(add);
}

Result<JsValue> MClassListReplace(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = ClassListOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    if (nb->node->kind != NodeKind::Element)
        return JsValue::Bool(false);
    JS_TRY_ASSIGN(js::JsString * oldStr, ArgStr(I, args, argc, 0));
    JS_TRY_ASSIGN(js::JsString * newStr, ArgStr(I, args, argc, 1));
    const char* oldTok = oldStr->data;
    const char* newTok = newStr->data;
    const u32 oldLen = oldStr->len;
    const u32 newLen = newStr->len;
    if (oldLen == 0 || newLen == 0)
        return JsValue::Bool(false);

    const char* cur = ReadAttr(I, nb->node, "class");
    if (!TokenListHas(cur, oldTok, oldLen))
        return JsValue::Bool(false);

    // Output is at most the old list plus one copy of the new token (every
    // old/new occurrence collapses into a single new token). D-S20: no fixed
    // 1 KiB cap; a long list spills from the stack to the JS arena.
    u32 total = Slen(cur);
    char stackBuf[1024];
    const u32 cap = total + newLen + 1;
    char* buf = ScratchChars(*nb->ctx, stackBuf, sizeof(stackBuf), cap);
    if (!buf)
        return Err{ErrorCode::OutOfMemory};
    u32 o = 0;
    u32 i = 0;
    bool emittedNew = false;
    while (i < total)
    {
        while (i < total && (cur[i] == ' ' || cur[i] == '\t' || cur[i] == '\n'))
            ++i;
        u32 s = i;
        while (i < total && cur[i] != ' ' && cur[i] != '\t' && cur[i] != '\n')
            ++i;
        u32 wl = i - s;
        if (wl == 0)
            continue;
        bool isOld = (wl == oldLen);
        for (u32 k = 0; isOld && k < oldLen; ++k)
            if (cur[s + k] != oldTok[k])
                isOld = false;
        bool isNew = (wl == newLen);
        for (u32 k = 0; isNew && k < newLen; ++k)
            if (cur[s + k] != newTok[k])
                isNew = false;

        if (isOld || isNew)
        {
            if (emittedNew)
                continue;
            emittedNew = true;
            if (o > 0 && o < cap)
                buf[o++] = ' ';
            for (u32 k = 0; k < newLen && o < cap; ++k)
                buf[o++] = newTok[k];
        }
        else
        {
            if (o > 0 && o < cap)
                buf[o++] = ' ';
            for (u32 k = 0; k < wl && o < cap; ++k)
                buf[o++] = cur[s + k];
        }
    }
    if (!SetAttribute(I, *nb->ctx, nb->node, "class", 5, buf, o))
        return Err{ErrorCode::OutOfMemory};
    return JsValue::Bool(true);
}

Result<JsValue> MClassListItem(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = ClassListOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    const JsValue idxArg = ArgOr(args, argc, 0);
    if (!idxArg.IsNumber() || !idxArg.as.num.isInt || idxArg.as.num.ival < 0)
        return JsValue::Null();
    u32 targetIdx = static_cast<u32>(idxArg.as.num.ival);
    const char* cur = ReadAttr(I, nb->node, "class");
    u32 total = Slen(cur);
    u32 i = 0;
    u32 curIdx = 0;
    while (i < total)
    {
        while (i < total && (cur[i] == ' ' || cur[i] == '\t' || cur[i] == '\n'))
            ++i;
        u32 s = i;
        while (i < total && cur[i] != ' ' && cur[i] != '\t' && cur[i] != '\n')
            ++i;
        u32 wl = i - s;
        if (wl == 0)
            continue;
        if (curIdx == targetIdx)
            return js::MakeStrVal(I.arena, cur + s, wl);
        ++curIdx;
    }
    return JsValue::Null();
}

u32 ClassListCount(const char* cur)
{
    u32 total = Slen(cur);
    u32 i = 0;
    u32 count = 0;
    while (i < total)
    {
        while (i < total && (cur[i] == ' ' || cur[i] == '\t' || cur[i] == '\n'))
            ++i;
        u32 s = i;
        while (i < total && cur[i] != ' ' && cur[i] != '\t' && cur[i] != '\n')
            ++i;
        if (i > s)
            ++count;
    }
    return count;
}

// Build the classList host object. Its hostData is the SAME NodeBind as
// the owning element (so its methods operate on that element).
Result<JsValue> ClassListHostGet(Interp&, JsObject* self, const char* key, u32 keyLen);

JsValue MakeClassList(DomCtx& ctx, NodeBind* owner)
{
    JsObject* o = js::ObjNew(*ctx.js, false);
    if (!o)
        return JsValue::Undefined();
    js::ObjSetHost(o, js::JsHostKind::DomClassList, owner, ClassListHostGet, nullptr);
    return JsValue::Obj(o);
}

Result<JsValue> ClassListHostGet(Interp& I, JsObject* self, const char* key, u32 keyLen)
{
    auto* nb = static_cast<NodeBind*>(js::ObjHostData(self, js::JsHostKind::DomClassList));
    if (!nb)
        return JsValue::Undefined();
    DomCtx& ctx = *nb->ctx;
    if (KeyIs(key, keyLen, "add"))
        return Method(ctx, MClassListAdd, "add");
    if (KeyIs(key, keyLen, "remove"))
        return Method(ctx, MClassListRemove, "remove");
    if (KeyIs(key, keyLen, "contains"))
        return Method(ctx, MClassListContains, "contains");
    if (KeyIs(key, keyLen, "toggle"))
        return Method(ctx, MClassListToggle, "toggle");
    if (KeyIs(key, keyLen, "replace"))
        return Method(ctx, MClassListReplace, "replace");
    if (KeyIs(key, keyLen, "item"))
        return Method(ctx, MClassListItem, "item");
    if (KeyIs(key, keyLen, "length"))
        return JsValue::Int(static_cast<i64>(ClassListCount(ReadAttr(I, nb->node, "class"))));
    return JsValue::Undefined();
}

// element.style / element.dataset / geometry / getComputedStyle live in
// js_dom_cssom.cpp (declared in js_dom_internal.h).

// ---------------------------------------------------------------------------
// DOM event model — addEventListener / removeEventListener / dispatchEvent
// / click(). Programmatic only: a script registers a listener, then
// dispatchEvent()/click() fires it on the target through a CAPTURE phase
// (outermost ancestor → target) followed by a BUBBLE phase (target →
// outermost ancestor, dom.h `parent` links). A listener registered with
// `capture: true` (or addEventListener(type, fn, true)) fires only in the
// capture phase; a default listener fires only in the bubble phase. The
// event object exposes type / target / preventDefault() / defaultPrevented
// / stopPropagation(); stopPropagation halts BOTH phases. `once: true`
// listeners are removed after their first fire (in whichever phase). All
// listeners run via the engine's normal call path (CallFunction) at +1
// interpreter depth — the native-stack guard in CallFunction bounds
// runaway recursion; we add no C++ recursion per listener beyond that
// single call.
//
// `passive: true` is enforced: calling preventDefault() inside a passive
//   listener is ignored per the DOM specification. Event delegation works
//   through normal bubbling paired with element.matches() / element.closest().
// Real user input is routed: window-manager mouse (mousedown/mouseup/click)
//   and keyboard (keydown) events reach page listeners through the retained
//   JsDomContext (JsDomContextDispatchClick / JsDomContextDispatchEvent /
//   JsDomContextDispatchKey).
// ---------------------------------------------------------------------------

// Per-dispatch event state, backing the JS event host object. Lives on
// the JS arena for the duration of the eval (a dispatch completes before
// the eval returns, so the bool flags are only read during bubbling).
struct EventState
{
    DomCtx* ctx = nullptr;
    Node* target = nullptr;
    Node* currentTarget = nullptr;
    const char* type = nullptr; // JS-arena copy
    const char* key = nullptr;  // JS-arena copy for keyboard events
    u32 keyCode = 0;
    JsDomKeyInfo keyInfo{}; // `code` is a JS-arena copy
    bool bubbles = true;
    bool defaultPrevented = false;
    bool propagationStopped = false; // stopPropagation: no further nodes
    bool immediateStopped = false;   // stopImmediatePropagation: no further listeners at all
    bool inPassiveListener = false;
    // First listener failure of this dispatch (BS38): the walk continues past a
    // throwing listener so an earlier preventDefault() is not lost and later
    // listeners still run; the error is reported once the walk is over.
    bool hadError = false;
    bool fatalError = false; // Timeout / OutOfMemory / Overflow: stop walking
    ErrorCode firstError = ErrorCode::Unsupported;
    bool firstHadThrow = false;
    JsValue firstThrow{};
};

// The EventState behind an event object of context `nctx` (D-S1).
EventState* EventOf(const JsValue& v, const void* nctx)
{
    auto* ev = static_cast<EventState*>(js::JsValueHostData(v, js::JsHostKind::DomEvent));
    return (ev && ev->ctx == nctx) ? ev : nullptr;
}

Result<JsValue> MEventPreventDefault(Interp& I, const JsValue& recv, const JsValue*, u32, void* nctx)
{
    EventState* ev = EventOf(recv, nctx);
    if (!ev)
        return IllegalInvocation(I);
    if (!ev->inPassiveListener)
        ev->defaultPrevented = true;
    return JsValue::Undefined();
}

Result<JsValue> MEventStopPropagation(Interp& I, const JsValue& recv, const JsValue*, u32, void* nctx)
{
    EventState* ev = EventOf(recv, nctx);
    if (!ev)
        return IllegalInvocation(I);
    ev->propagationStopped = true;
    return JsValue::Undefined();
}

Result<JsValue> MEventStopImmediatePropagation(Interp& I, const JsValue& recv, const JsValue*, u32, void* nctx)
{
    EventState* ev = EventOf(recv, nctx);
    if (!ev)
        return IllegalInvocation(I);
    ev->propagationStopped = true;
    ev->immediateStopped = true;
    return JsValue::Undefined();
}

// hostGet for the event object: type / target / currentTarget /
// defaultPrevented / bubbles / key / keyCode as properties,
// preventDefault / stopPropagation as bound methods.
Result<JsValue> EventHostGet(Interp& I, JsObject* self, const char* key, u32 keyLen)
{
    auto* ev = static_cast<EventState*>(js::ObjHostData(self, js::JsHostKind::DomEvent));
    if (!ev)
        return JsValue::Undefined();
    if (KeyIs(key, keyLen, "type"))
        return js::MakeStrVal(I.arena, ev->type ? ev->type : "", Slen(ev->type));
    if (KeyIs(key, keyLen, "target"))
        return WrapNode(*ev->ctx, ev->target);
    if (KeyIs(key, keyLen, "currentTarget"))
        return WrapNode(*ev->ctx, ev->currentTarget);
    if (KeyIs(key, keyLen, "defaultPrevented"))
        return JsValue::Bool(ev->defaultPrevented);
    if (KeyIs(key, keyLen, "bubbles"))
        return JsValue::Bool(ev->bubbles);
    if (KeyIs(key, keyLen, "key"))
        return js::MakeStrVal(I.arena, ev->key ? ev->key : "", Slen(ev->key));
    if (KeyIs(key, keyLen, "keyCode") || KeyIs(key, keyLen, "which"))
        return JsValue::Int(static_cast<i64>(ev->keyCode));
    if (KeyIs(key, keyLen, "code"))
        return js::MakeStrVal(I.arena, ev->keyInfo.code, Slen(ev->keyInfo.code));
    if (KeyIs(key, keyLen, "ctrlKey"))
        return JsValue::Bool(ev->keyInfo.ctrl);
    if (KeyIs(key, keyLen, "shiftKey"))
        return JsValue::Bool(ev->keyInfo.shift);
    if (KeyIs(key, keyLen, "altKey"))
        return JsValue::Bool(ev->keyInfo.alt);
    if (KeyIs(key, keyLen, "metaKey"))
        return JsValue::Bool(ev->keyInfo.meta);
    if (KeyIs(key, keyLen, "preventDefault"))
        return Method(*ev->ctx, MEventPreventDefault, "preventDefault");
    if (KeyIs(key, keyLen, "stopPropagation"))
        return Method(*ev->ctx, MEventStopPropagation, "stopPropagation");
    if (KeyIs(key, keyLen, "stopImmediatePropagation"))
        return Method(*ev->ctx, MEventStopImmediatePropagation, "stopImmediatePropagation");
    return JsValue::Undefined();
}

// Build the JS event host object wrapping `ev`.
JsValue MakeEventObject(DomCtx& ctx, EventState* ev)
{
    JsObject* o = js::ObjNew(*ctx.js, false);
    if (!o)
        return JsValue::Undefined();
    js::ObjSetHost(o, js::JsHostKind::DomEvent, ev, EventHostGet, nullptr);
    return JsValue::Obj(o);
}

// Find an existing live registration for (node, type, fn, capture), or -1.
// `capture` is part of listener identity per the DOM spec: the same fn
// registered for both phases is two distinct listeners, and
// removeEventListener with a mismatched capture flag must NOT remove.
i32 FindListener(DomCtx& ctx, Node* node, const char* type, js::JsFunction* fn, bool capture)
{
    for (u32 i = 0; i < ctx.listenerCount; ++i)
    {
        Listener& l = ctx.listeners[i];
        if (l.live && !l.handler && l.node == node && l.fn == fn && l.capture == capture && l.type &&
            duetos::core::StrEqual(l.type, type))
            return i32(i);
    }
    return -1;
}

// Invoke one stored listener with the event object as the sole argument.
// Every callable (JS closures, engine builtins, and host callbacks) runs
// through CallFunction so the native re-entry depth limit and stack guard
// remain active. Any script throw or engine fault is returned to FireNodePhase.
Result<JsValue> InvokeListener(Interp& I, js::JsFunction* fn, const JsValue& eventVal, const JsValue& recv)
{
    if (!fn)
        return JsValue::Undefined();
    // Every callable goes through CallFunction: closures, engine builtins
    // (US10) and host callbacks (kNativeCallback). That keeps the native
    // re-entry depth limit and the kernel-stack check in force, so
    // `b.addEventListener('click', b.click); b.click()` stops with a
    // RangeError instead of recursing until the stack or arena runs out.
    if (fn->node || fn->nativeCall || fn->nativeId != 0)
        return js::CallFunction(I, fn, &eventVal, 1, recv);
    return JsValue::Undefined();
}

// Drop tombstoned (removed / fired-once) listener slots, keeping the live
// ones in registration order (dispatch order). A no-op while any dispatch
// loop is walking the table by index. Runs when the outermost dispatch loop
// starts and ends (DispatchDepthGuard in FireNodePhase) and when a top-level
// registration finds the table full, so tombstones never outlive the
// dispatch that made them: a registration made from inside a listener only
// sees dead slots created during that same dispatch.
// Cost: one pass over at most kMaxListeners slots, no allocation; slots move
// only after the first dead one.
void CompactListeners(DomCtx& ctx)
{
    if (ctx.dispatchDepth != 0)
        return;
    u32 w = 0;
    for (u32 r = 0; r < ctx.listenerCount; ++r)
    {
        if (!ctx.listeners[r].live)
            continue;
        if (w != r)
            ctx.listeners[w] = ctx.listeners[r];
        ++w;
    }
    for (u32 i = w; i < ctx.listenerCount; ++i)
        ctx.listeners[i] = {};
    ctx.listenerCount = w;
}

constexpr u8 kWarnListenerCap = 1u << 0;
constexpr u8 kWarnTimerCap = 1u << 1;

// Report a dropped registration ONCE per context in the page console (the
// user-visible channel). Deliberately not a klog line: a page exceeding a
// documented bound is a legitimate outcome, not a kernel fault.
void WarnCapOnce(DomCtx& ctx, Interp& I, u8 bit, const char* msg)
{
    if ((ctx.capWarned & bit) != 0)
        return;
    ctx.capWarned = static_cast<u8>(ctx.capWarned | bit);
    I.console.PutZ(msg);
    I.console.PutC('\n');
    if (I.console.cap != 0)
        I.console.data[I.console.len < I.console.cap ? I.console.len : I.console.cap - 1] = '\0';
}

// Claim the next listener slot, compacting tombstones and growing the
// arena table as needed. nullptr = hard cap reached or arena exhausted.
Listener* ReserveListenerSlot(DomCtx& ctx)
{
    if (ctx.listenerCount == ctx.listenerCap)
        CompactListeners(ctx); // no-op while a dispatch walks the table
    if (ctx.listenerCount == ctx.listenerCap)
    {
        if (ctx.listenerCap >= DomCtx::kMaxListeners)
            return nullptr;
        u32 newCap = (ctx.listenerCap == 0) ? DomCtx::kInitialListeners : ctx.listenerCap * 2;
        if (newCap > DomCtx::kMaxListeners)
            newCap = DomCtx::kMaxListeners;
        Listener* grown = ctx.js->NewArray<Listener>(newCap);
        if (grown == nullptr)
            return nullptr;
        for (u32 i = 0; i < ctx.listenerCount; ++i)
            grown[i] = ctx.listeners[i];
        ctx.listeners = grown;
        ctx.listenerCap = newCap;
    }
    // DP-13: DomCtx (outside the arena) references the table, and the caller is
    // about to store in-scope type / fn pointers into it; no enclosing call scope
    // may rewind any of that.
    ctx.js->Poison();
    return &ctx.listeners[ctx.listenerCount++];
}

} // namespace

namespace js_dom_detail
{

Listener* ReserveListener(Interp& I, DomCtx& ctx)
{
    Listener* slot = ReserveListenerSlot(ctx);
    if (slot == nullptr)
        WarnCapOnce(ctx, I, kWarnListenerCap, "[web] addEventListener dropped: listener table full");
    return slot;
}

} // namespace js_dom_detail

namespace
{

// Fire the matching listeners on a single node for one phase. `wantCapture`
// selects capture-phase listeners (true) vs bubble/target-phase listeners
// (false). Records the first listener error (or any fatal Timeout/OOM/Overflow
// fault) on `ev` and continues past script throws (BS38) until all matching
// listeners on this node have run or `ev->immediateStopped` / `ev->fatalError`
// is set.
//
// The listener set is snapshotted by index up front (snap = listenerCount)
// so a listener that *adds* a registration during this fire is not itself
// fired until a future dispatch. `live` is re-checked per slot so a removal
// mid-dispatch — including a `once` self-removal — still takes effect for
// not-yet-fired slots. A `once` listener is tombstoned the instant it fires
// (before InvokeListener so a re-entrant dispatch of the same event can't
// double-fire it), regardless of which phase fired it.
Result<void> FireNodePhase(Interp& I, DomCtx& ctx, Node* node, const char* type, bool wantCapture,
                           const JsValue& eventVal, EventState* ev)
{
    // One interpreter step per node visited: the native scan of the listener
    // table below is O(listener slots) and an unbounded event path (BS50) would
    // otherwise do depth x slots work for a single script step.
    if (!I.Tick())
    {
        ev->hadError = true;
        ev->firstError = ErrorCode::Timeout;
        ev->firstHadThrow = false;
        ev->fatalError = true;
        return {};
    }
    JsValue recv = WrapNode(ctx, node);
    ev->currentTarget = node;
    // Pins the slot indices this loop walks (no compaction while it runs),
    // released on every exit including a listener error. The outermost loop
    // compacts before it takes its snapshot and again once it is done, so
    // tombstones left by listeners are reclaimed without waiting for a
    // top-level addEventListener.
    struct DispatchDepthGuard
    {
        DomCtx& c;
        explicit DispatchDepthGuard(DomCtx& x) : c(x)
        {
            CompactListeners(c); // no-op unless this is the outermost loop
            ++c.dispatchDepth;
        }
        ~DispatchDepthGuard()
        {
            --c.dispatchDepth;
            CompactListeners(c); // no-op unless the outermost loop just ended
        }
        DispatchDepthGuard(const DispatchDepthGuard&) = delete;
        DispatchDepthGuard& operator=(const DispatchDepthGuard&) = delete;
    } depthGuard(ctx);
    u32 snap = ctx.listenerCount;
    I.ChargeBulk(1u + static_cast<u64>(snap)); // the whole table is scanned for every node on the path
    for (u32 i = 0; i < snap; ++i)
    {
        Listener& l = ctx.listeners[i];
        if (!l.live || l.node != node || l.capture != wantCapture || !l.type || !duetos::core::StrEqual(l.type, type))
            continue;
        js::JsFunction* fn = l.fn;
        const bool isPassive = l.passive;
        const bool isHandler = l.handler;
        if (l.once)
            l.live = false; // remove-before-invoke: a once listener fires exactly once
        const bool prevPassive = ev->inPassiveListener;
        ev->inPassiveListener = isPassive;
        Result<JsValue> callRes = InvokeListener(I, fn, eventVal, recv);
        ev->inPassiveListener = prevPassive;
        if (isHandler && callRes && callRes.value().type == JsType::Boolean && !callRes.value().as.boolean)
            ev->defaultPrevented = true; // HTML 8.1.8.1: a handler cancels with `return false`
        if (!callRes)
        {
            const ErrorCode code = callRes.error();
            // Same rule as the interpreter's catch: Timeout and OutOfMemory are
            // never catchable, and an Overflow is only an engine fault when no
            // RangeError is pending.
            const bool fatal = code == ErrorCode::Timeout || code == ErrorCode::OutOfMemory ||
                               (code == ErrorCode::Overflow && !I.hasPendingThrow);
            if (fatal || !ev->hadError)
            {
                // A fatal fault replaces an earlier script throw: the budget /
                // arena is gone, so the eval must fail with that code.
                ev->hadError = true;
                ev->firstError = code;
                ev->firstHadThrow = I.hasPendingThrow;
                ev->firstThrow = I.pendingThrow;
            }
            if (fatal)
            {
                ev->fatalError = true;
                return {};
            }
            // A script throw in one listener must not discard preventDefault()
            // or starve the remaining listeners (BS38): clear the throw state
            // and keep walking; the first error is re-raised after the walk.
            I.hasPendingThrow = false;
            I.pendingThrow = JsValue::Undefined();
            I.flow = js::Flow::Normal;
            I.returnValue = JsValue::Undefined();
        }
        if (ev->immediateStopped)
            break;
    }
    return {};
}

// Is any listener for `type` registered, on whatever node?
bool HasListenerFor(Interp& I, const DomCtx& ctx, const char* type)
{
    I.ChargeBulk(1u + static_cast<u64>(ctx.listenerCount));
    for (u32 i = 0; i < ctx.listenerCount; ++i)
    {
        const Listener& l = ctx.listeners[i];
        if (l.live && l.type && duetos::core::StrEqual(l.type, type))
            return true;
    }
    return false;
}

Result<void> DispatchEvent(Interp& I, DomCtx& ctx, Node* target, const char* type, bool& outPrevented,
                           const char* key = nullptr, u32 keyCode = 0, const JsDomKeyInfo& keyInfo = {})
{
    outPrevented = false;
    CompileHandlersOnPath(I, ctx, target, type);
    if (!HasListenerFor(I, ctx, type))
        return {}; // most clicks and keys: no event object, no path
    EventState* ev = ctx.js->New<EventState>();
    if (!ev)
        return Err{ErrorCode::OutOfMemory};
    // Arena::New returns zero-filled storage without running member initializers;
    // explicitly construct EventState so defaults (e.g. bubbles = true) hold.
    *ev = EventState{};
    ev->ctx = &ctx;
    ev->target = target;
    ev->currentTarget = nullptr;
    ev->type = type;
    ev->key = key;
    ev->keyCode = keyCode;
    ev->keyInfo = keyInfo;
    ev->bubbles = true;
    struct CurrentTargetReset
    {
        EventState* state;
        ~CurrentTargetReset() { state->currentTarget = nullptr; }
    } resetCurrentTarget{ev};
    JsValue eventVal = MakeEventObject(ctx, ev);

    // Materialize the strict ancestor chain (target's parent up to the
    // root), nearest-first, in a JS-arena array sized to the real depth (a
    // fixed 64-entry buffer silently dropped the outer ancestors, so
    // document/body listeners never fired on deep trees: BS50). The walk is
    // bounded by the DOM node cap so a cyclic or hostile parent chain cannot
    // loop or over-allocate.
    static constexpr u32 kInlinePath = 64;
    u32 nAnc = 0;
    for (Node* cur = target->parent; cur && nAnc < Arena::kMaxNodes; cur = cur->parent)
        ++nAnc;
    // Typical pages stay within the inline buffer (no arena allocation per
    // dispatch); deeper paths reuse a pinned scratch buffer on DomCtx so
    // repeated deep dispatches do not accumulate in the retained tab arena.
    // A stack-like watermark (`ancScratchUsed`) keeps nested re-entrant deep
    // dispatches from clobbering an outer dispatch's snapshot.
    struct AncScratchGuard
    {
        DomCtx& c;
        u32 savedUsed;
        bool active;
        ~AncScratchGuard()
        {
            if (active)
                c.ancScratchUsed = savedUsed;
        }
    } ancGuard{ctx, ctx.ancScratchUsed, false};

    Node* inlineAncestors[kInlinePath];
    Node** ancestors = inlineAncestors;
    if (nAnc > kInlinePath)
    {
        if (ctx.ancScratch != nullptr && ctx.ancScratchUsed <= ctx.ancScratchCap &&
            nAnc <= ctx.ancScratchCap - ctx.ancScratchUsed)
        {
            ancestors = ctx.ancScratch + ctx.ancScratchUsed;
            ctx.ancScratchUsed += nAnc;
            ancGuard.active = true;
        }
        else if (ctx.ancScratchUsed == 0)
        {
            u32 newCap = ctx.ancScratchCap ? ctx.ancScratchCap : kInlinePath * 2u;
            while (newCap < nAnc && newCap < Arena::kMaxNodes / 2u)
                newCap *= 2u;
            if (newCap < nAnc)
                newCap = nAnc;
            if (newCap > Arena::kMaxNodes)
                newCap = Arena::kMaxNodes;
            // Preflight remaining capacity before speculative geometric growth
            // so Arena::m_oom is not latched if exact-size `nAnc` still fits.
            const u64 alignedUsed = (ctx.js->Used() + 15ULL) & ~15ULL;
            const u64 avail = (alignedUsed <= ctx.js->Capacity()) ? (ctx.js->Capacity() - alignedUsed) : 0ULL;
            if (static_cast<u64>(newCap) * sizeof(Node*) > avail)
                newCap = nAnc;
            Node** grown = ctx.js->NewArray<Node*>(newCap);
            if (!grown)
                return Err{ErrorCode::OutOfMemory};
            ctx.js->Pin();
            ctx.ancScratch = grown;
            ctx.ancScratchCap = newCap;
            ctx.ancScratchUsed = nAnc;
            ancGuard.active = true;
            ancestors = grown;
        }
        else
        {
            // Nested deep dispatch exceeded remaining scratch headroom; carve a
            // separate slice so the active outer dispatch stays untouched.
            ancestors = ctx.js->NewArray<Node*>(nAnc);
            if (!ancestors)
                return Err{ErrorCode::OutOfMemory};
        }
    }
    if (nAnc != 0)
    {
        u32 k = 0;
        for (Node* cur = target->parent; cur && k < nAnc; cur = cur->parent)
            ancestors[k++] = cur;
    }

    // Capture phase: outermost ancestor → toward the target (skips target).
    // A fatal listener fault (Timeout / OOM / Overflow) ends the walk early;
    // stopPropagation() ends it after the current node's listeners all ran.
    for (u32 remaining = nAnc; remaining > 0 && !ev->propagationStopped && !ev->fatalError; --remaining)
    {
        const u32 i = remaining - 1;
        JS_TRY(FireNodePhase(I, ctx, ancestors[i], type, /*wantCapture=*/true, eventVal, ev));
    }

    // Target + bubble phase: target → outermost ancestor. At the target,
    // both capture and bubble listeners fire on the same node, so ordinary
    // stopPropagation() in a target capture listener must NOT suppress target
    // bubble listeners (BS49) — only stopImmediatePropagation() / fatalError
    // halts remaining listeners on the same node. Ancestors fire only their
    // bubble listeners and stop if propagationStopped is set.
    if (!ev->propagationStopped && !ev->fatalError)
    {
        JS_TRY(FireNodePhase(I, ctx, target, type, /*wantCapture=*/true, eventVal, ev));
        if (!ev->immediateStopped && !ev->fatalError)
            JS_TRY(FireNodePhase(I, ctx, target, type, /*wantCapture=*/false, eventVal, ev));
    }
    for (u32 i = 0; i < nAnc && !ev->propagationStopped && !ev->fatalError; ++i)
        JS_TRY(FireNodePhase(I, ctx, ancestors[i], type, /*wantCapture=*/false, eventVal, ev));
    ev->currentTarget = nullptr;

    outPrevented = ev->defaultPrevented;
    if (ev->hadError)
    {
        // Re-raise the first listener failure now that every listener ran:
        // the script-level throw state is restored, so a scripted
        // dispatchEvent()/click() still sees the exception while the host
        // paths (which only want `outPrevented`) can ignore it.
        if (!ev->fatalError && ev->firstHadThrow)
        {
            I.hasPendingThrow = true;
            I.pendingThrow = ev->firstThrow;
        }
        return Err{ev->firstError};
    }
    return {};
}

// Parse addEventListener's 3rd argument. Per the DOM it may be omitted, a
// boolean (true == capture, the legacy form), or an options object
// { capture, once, passive } (each a truthy/falsy member; absent == false).
// `opt` may be Undefined. `outOnce`/`outPassive` are left untouched for the
// boolean/omitted forms (only the options-object form sets them).
void ParseListenerOptions(const JsValue& opt, bool& outCapture, bool& outOnce, bool& outPassive)
{
    if (opt.type == JsType::Object && opt.as.obj)
    {
        JsValue v{};
        if (js::ObjGet(opt.as.obj, "capture", 7, v))
            outCapture = js::ToBoolean(v);
        if (js::ObjGet(opt.as.obj, "once", 4, v))
            outOnce = js::ToBoolean(v);
        if (js::ObjGet(opt.as.obj, "passive", 7, v))
            outPassive = js::ToBoolean(v);
        return;
    }
    // Boolean or omitted/undefined: ToBoolean(undefined) == false, so the
    // omitted form correctly yields the default (bubble-phase) listener.
    outCapture = js::ToBoolean(opt);
}

// ---- timers ---------------------------------------------------------------

// Delay argument -> non-negative milliseconds (missing / NaN / negative -> 0).
u32 DelayMsOf(const JsValue& v)
{
    if (!v.IsNumber())
        return 0;
    i64 ms = 0;
    if (v.as.num.isInt)
        ms = v.as.num.ival;
    else
        ms = duetos::core::Sf64ToI64(v.as.num.fval);
    if (ms < 0)
        return 0;
    if (ms > 0x7FFFFFFF)
        return 0x7FFFFFFFu;
    return static_cast<u32>(ms);
}

// Shared body of setTimeout / setInterval. Returns the timer id (a positive
// integer), or undefined when the callback is not callable or the table is
// full. Extra arguments after the delay are not forwarded to the callback.
Result<JsValue> AddTimer(Interp& I, void* nativeCtx, const JsValue* args, u32 argc, bool repeat)
{
    DomCtx& ctx = *CtxOf(nativeCtx);
    JsValue fnArg = ArgOr(args, argc, 0);
    if (!fnArg.IsCallable())
        return JsValue::Undefined();
    u32 slot = DomCtx::kMaxTimers;
    for (u32 i = 0; i < DomCtx::kMaxTimers; ++i)
    {
        if (!ctx.timers[i].live)
        {
            slot = i;
            break;
        }
    }
    if (slot == DomCtx::kMaxTimers)
    {
        // GAP: at most kMaxTimers (64) pending timers; the first drop per context is
        // reported in the page console, the call returns undefined.
        WarnCapOnce(ctx, I, kWarnTimerCap, "[web] setTimeout dropped: timer table full");
        return JsValue::Undefined();
    }
    const u32 delay = DelayMsOf(ArgOr(args, argc, 1));
    const u32 effective = delay == 0 ? 1u : delay;
    DomCtx::Timer& t = ctx.timers[slot];
    ctx.js->RetainOutside(fnArg.as.fn); // DP-13: the timer table lives in DomCtx
    t.fn = fnArg.as.fn;
    t.dueMs = ctx.clockMs + effective;
    t.intervalMs = repeat ? effective : 0u;
    t.id = ctx.nextTimerId++;
    t.live = true;
    return JsValue::Int(static_cast<i64>(t.id));
}

Result<JsValue> MSetTimeout(Interp& I, const JsValue&, const JsValue* args, u32 argc, void* nativeCtx)
{
    return AddTimer(I, nativeCtx, args, argc, false);
}

Result<JsValue> MSetInterval(Interp& I, const JsValue&, const JsValue* args, u32 argc, void* nativeCtx)
{
    return AddTimer(I, nativeCtx, args, argc, true);
}

// clearTimeout / clearInterval share one table, so either clears either kind.
Result<JsValue> MClearTimer(Interp&, const JsValue&, const JsValue* args, u32 argc, void* nativeCtx)
{
    DomCtx& ctx = *CtxOf(nativeCtx);
    const JsValue idArg = ArgOr(args, argc, 0);
    if (!idArg.IsNumber() || !idArg.as.num.isInt)
        return JsValue::Undefined();
    for (u32 i = 0; i < DomCtx::kMaxTimers; ++i)
    {
        if (ctx.timers[i].live && static_cast<i64>(ctx.timers[i].id) == idArg.as.num.ival)
        {
            ctx.timers[i].live = false;
            break;
        }
    }
    return JsValue::Undefined();
}

Result<JsValue> MAddEventListener(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    JsValue fnArg = ArgOr(args, argc, 1);
    if (!fnArg.IsCallable())
        return JsValue::Undefined(); // non-callable listener: no-op (DOM coerces; we drop)
    bool capture = false;
    bool once = false;
    bool passive = false;
    ParseListenerOptions(ArgOr(args, argc, 2), capture, once, passive);
    DomCtx& ctx = *nb->ctx;
    JS_TRY_ASSIGN(js::JsString * typeStr, ArgStr(I, args, argc, 0));
    const char* type = JsCopyStr(*ctx.js, typeStr->data, typeStr->len);
    if (!type)
        return Err{ErrorCode::OutOfMemory};
    // De-dupe: the DOM ignores a repeat (type, listener, capture)
    // registration. capture is part of identity; once/passive are not — a
    // duplicate that only changes once/passive is still ignored per spec.
    if (FindListener(ctx, nb->node, type, fnArg.as.fn, capture) >= 0)
        return JsValue::Undefined();
    // GAP: registrations past kMaxListeners (512) LIVE listeners (plus tombstones
    // made during the current dispatch, which only the dispatch's end reclaims) are
    // dropped; the first drop per context is reported in the page console.
    Listener* slot = ReserveListener(I, ctx);
    if (slot == nullptr)
        return JsValue::Undefined();
    Listener& l = *slot;
    l.node = nb->node;
    l.type = type;
    l.fn = fnArg.as.fn;
    l.live = true;
    l.capture = capture;
    l.once = once;
    l.passive = passive;
    return JsValue::Undefined();
}

Result<JsValue> MRemoveEventListener(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    JsValue fnArg = ArgOr(args, argc, 1);
    if (!fnArg.IsCallable())
        return JsValue::Undefined();
    // removeEventListener matches on (type, fn, capture). Only the capture
    // flag of the options arg matters here (once/passive are not identity).
    bool capture = false;
    bool ignoredOnce = false;
    bool ignoredPassive = false;
    ParseListenerOptions(ArgOr(args, argc, 2), capture, ignoredOnce, ignoredPassive);
    DomCtx& ctx = *nb->ctx;
    JS_TRY_ASSIGN(js::JsString * typeStr, ArgStr(I, args, argc, 0));
    const char* type = JsCopyStr(*ctx.js, typeStr->data, typeStr->len);
    if (!type)
        return Err{ErrorCode::OutOfMemory};
    i32 idx = FindListener(ctx, nb->node, type, fnArg.as.fn, capture);
    if (idx >= 0)
        ctx.listeners[idx].live = false; // tombstone; CompactListeners reclaims it
    return JsValue::Undefined();
}

Result<JsValue> MDispatchEvent(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    DomCtx& ctx = *nb->ctx;
    // The event argument may be a string ("click") or an event-like
    // object exposing a `type`. Pull the type out; default to the empty
    // string (no listener will match, returns true).
    // The type is taken at full length (D-S20: no 64-byte buffer, so two
    // long types sharing a prefix never alias).
    JsValue arg = ArgOr(args, argc, 0);
    const char* type = "";
    if (arg.type == JsType::Object && arg.as.obj)
    {
        JsValue t{};
        if (js::ObjGet(arg.as.obj, "type", 4, t))
        {
            JS_TRY_ASSIGN(js::JsString * typeStr, js::ToJsStringResult(I, t));
            type = JsCopyStr(*ctx.js, typeStr->data, typeStr->len);
        }
        else if (const EventState* src = EventOf(arg, nctx))
        {
            // A host event object (re-dispatch): read its type directly.
            // Only a tag-checked event is read; other host objects have no
            // `type` and dispatch the empty type.
            type = JsCopyStr(*ctx.js, src->type ? src->type : "", Slen(src->type));
        }
    }
    else
    {
        JS_TRY_ASSIGN(js::JsString * typeStr, js::ToJsStringResult(I, arg));
        type = JsCopyStr(*ctx.js, typeStr->data, typeStr->len);
    }
    if (!type)
        return Err{ErrorCode::OutOfMemory};
    bool prevented = false;
    JS_TRY(DispatchEvent(I, ctx, nb->node, type, prevented));
    // DOM dispatchEvent returns false iff a listener called
    // preventDefault (the event is treated as cancelable), else true.
    return JsValue::Bool(!prevented);
}

Result<JsValue> MClick(Interp& I, const JsValue& recv, const JsValue*, u32, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    DomCtx& ctx = *nb->ctx;
    const char* type = JsCopyStr(*ctx.js, "click", 5);
    if (!type)
        return Err{ErrorCode::OutOfMemory};
    bool prevented = false;
    JS_TRY(DispatchEvent(I, ctx, nb->node, type, prevented));
    return JsValue::Undefined();
}

// ---------------------------------------------------------------------------
// document methods (recv = the document host object; ctx via nativeCtx).
// ---------------------------------------------------------------------------

// The DomCtx of a document-method call, or nullptr when `this` is not this
// context's document wrapper (D-S1: `document.getElementById.call(x, ...)`
// with any other `this` is an illegal invocation, as in a browser).
DomCtx* DocCtxOf(const JsValue& recv, void* ctxp)
{
    NodeBind* nb = NodeOf(recv, ctxp);
    return (nb && nb->node->kind == NodeKind::Document) ? nb->ctx : nullptr;
}

Result<JsValue> DGetElementById(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* ctxp)
{
    DomCtx* ctx = DocCtxOf(recv, ctxp);
    if (!ctx)
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(js::JsString * id, ArgStr(I, args, argc, 0));
    u32 visited = 0;
    Node* hit = FindById(ctx->doc, id->data, visited);
    JS_TRY(ChargeQueryBudget(I, 0, 0, visited));
    return WrapNode(*ctx, hit); // Null when not found
}

Result<JsValue> DGetElementsByTagName(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* ctxp)
{
    DomCtx* ctx = DocCtxOf(recv, ctxp);
    if (!ctx)
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(js::JsString * tagStr, ArgStr(I, args, argc, 0));
    char tagBuf[64];
    const char* tag = CaseFoldCopy(*ctx, tagBuf, sizeof(tagBuf), tagStr->data, tagStr->len, false);
    if (!tag)
        return Err{ErrorCode::OutOfMemory};
    NodeListBuilder list(*ctx);
    const u32 visited = ForEachByTag(ctx->doc, tag, [&](Node* n) { return list.Add(n); });
    JS_TRY(ChargeQueryBudget(I, 0, 0, visited));
    return list.Finish();
}

Result<JsValue> DGetElementsByClassName(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* ctxp)
{
    DomCtx* ctx = DocCtxOf(recv, ctxp);
    if (!ctx)
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(js::JsString * cls, ArgStr(I, args, argc, 0));
    NodeListBuilder list(*ctx);
    const u32 visited = ForEachByClass(ctx->doc, cls->data, [&](Node* n) { return list.Add(n); });
    JS_TRY(ChargeQueryBudget(I, 0, 0, visited));
    return list.Finish();
}

// querySelector: first descendant matching any CSS selector (including
// combinators, multi-class, attribute, structural/relational pseudos, and
// comma-separated selector lists).
Result<JsValue> DQuerySelector(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* ctxp)
{
    DomCtx* ctx = DocCtxOf(recv, ctxp);
    if (!ctx)
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(js::JsString * selStr, ArgStr(I, args, argc, 0));
    const char* sel = selStr->data;
    const u32 sl = selStr->len;
    JS_TRY_ASSIGN(Node * hit, QueryFindFirst(I, ctx->doc, sel, sl));
    return WrapNode(*ctx, hit);
}

// querySelectorAll: a JS array of every descendant matching the selector.
Result<JsValue> DQuerySelectorAll(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* ctxp)
{
    DomCtx* ctx = DocCtxOf(recv, ctxp);
    if (!ctx)
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(js::JsString * selStr, ArgStr(I, args, argc, 0));
    const char* sel = selStr->data;
    const u32 sl = selStr->len;
    NodeListBuilder list(*ctx);
    JS_TRY(ForEachQueryMatch(I, ctx->doc, sel, sl, [&](Node* n) { return list.Add(n); }));
    return list.Finish();
}

Result<JsValue> DCreateElement(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* ctxp)
{
    DomCtx* ctx = DocCtxOf(recv, ctxp);
    if (!ctx)
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(js::JsString * tag, ArgStr(I, args, argc, 0));
    Node* el = MakeElement(*ctx, tag->data, tag->len);
    if (!el)
        return Err{ErrorCode::OutOfMemory};
    return WrapNode(*ctx, el);
}

Result<JsValue> DCreateTextNode(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* ctxp)
{
    DomCtx* ctx = DocCtxOf(recv, ctxp);
    if (!ctx)
        return IllegalInvocation(I);
    // Full-length text (no fixed buffer, D-S20).
    JS_TRY_ASSIGN(js::JsString * text, js::ToJsStringResult(I, ArgOr(args, argc, 0)));
    if (!text)
        return Err{ErrorCode::OutOfMemory};
    Node* t = MakeTextNode(*ctx, text->data, text->len);
    if (!t)
        return Err{ErrorCode::OutOfMemory};
    return WrapNode(*ctx, t);
}

// ---------------------------------------------------------------------------
// Host property hooks. One hook covers Document, Element, and Text
// wrappers (branch on node kind). Returns Undefined for a miss so the
// interpreter falls through to the plain property map (ad-hoc JS props).
// ---------------------------------------------------------------------------

// document.documentElement: the <html> element, else the first child
// element of the Document root.
Node* DocumentElement(Node* doc)
{
    Node* html = doc->FirstChildByTag("html");
    if (html)
        return html;
    for (Node* c = doc->firstChild; c; c = c->nextSibling)
        if (c->kind == NodeKind::Element)
            return c;
    return nullptr;
}

// document.body: <body> under <html> (or anywhere as a fallback).
Node* DocumentBody(Interp& I, Node* doc)
{
    Node* html = DocumentElement(doc);
    if (html)
    {
        Node* body = html->FirstChildByTag("body");
        if (body)
            return body;
    }
    Node* first = nullptr;
    I.ChargeBulk(ForEachByTag(doc, "body",
                              [&](Node* n)
                              {
                                  first = n;
                                  return false; // first match only
                              }));
    return first;
}

// The sibling walks below are plain pointer chases, charged at the engine's
// bulk rate (Interp::ChargeBulk).
Node* PrevSibling(Interp& I, Node* node)
{
    if (!node || !node->parent)
        return nullptr;
    Node* prev = nullptr;
    for (Node* c = node->parent->firstChild; c; prev = c, c = c->nextSibling)
    {
        I.ChargeBulk(1);
        if (c == node)
            return prev;
    }
    return nullptr;
}

Node* FirstElemChild(Interp& I, Node* node)
{
    if (!node)
        return nullptr;
    for (Node* c = node->firstChild; c; c = c->nextSibling)
    {
        I.ChargeBulk(1);
        if (c->kind == NodeKind::Element)
            return c;
    }
    return nullptr;
}

Node* LastElemChild(Interp& I, Node* node)
{
    if (!node)
        return nullptr;
    Node* last = nullptr;
    for (Node* c = node->firstChild; c; c = c->nextSibling)
    {
        I.ChargeBulk(1);
        if (c->kind == NodeKind::Element)
            last = c;
    }
    return last;
}

Node* NextElemSibling(Interp& I, Node* node)
{
    if (!node)
        return nullptr;
    for (Node* c = node->nextSibling; c; c = c->nextSibling)
    {
        I.ChargeBulk(1);
        if (c->kind == NodeKind::Element)
            return c;
    }
    return nullptr;
}

Node* PrevElemSibling(Interp& I, Node* node)
{
    if (!node || !node->parent)
        return nullptr;
    Node* prevEl = nullptr;
    for (Node* c = node->parent->firstChild; c; c = c->nextSibling)
    {
        I.ChargeBulk(1);
        if (c == node)
            return prevEl;
        if (c->kind == NodeKind::Element)
            prevEl = c;
    }
    return nullptr;
}

// textContent getter body (D-S20): the concatenated text of `node` and its
// descendants, in document order, at full length. Measure, then copy into an
// exactly-sized JS-arena string. Comment nodes contribute nothing, matching
// web::CollectText; OutOfMemory when the JS arena cannot hold the result.
Result<JsValue> TextContentOf(Interp& I, Node* node)
{
    u64 need = 0;
    u32 guard = 0;
    for (Node* c = node; c && guard <= Arena::kMaxNodes; c = NextInSubtree(node, c), ++guard)
        if (c->kind == NodeKind::Text && c->text)
            need += Slen(c->text);
    // Nodes looked at; the text itself is charged through the arena bytes the
    // result takes (ArenaWorkGuard at the hostGet call).
    JS_TRY(ChargeQueryBudget(I, 0, 0, guard));
    if (need >= 0xFFFFFFFFull)
        return Err{ErrorCode::OutOfMemory};
    char* buf = static_cast<char*>(I.arena.Alloc(need + 1, 1));
    js::JsString* str = I.arena.New<js::JsString>();
    if (!buf || !str)
        return Err{ErrorCode::OutOfMemory};
    u64 o = 0;
    guard = 0;
    for (Node* c = node; c && guard <= Arena::kMaxNodes; c = NextInSubtree(node, c), ++guard)
    {
        if (c->kind != NodeKind::Text || !c->text)
            continue;
        for (const char* p = c->text; *p && o < need; ++p)
            buf[o++] = *p;
    }
    buf[o] = '\0';
    str->data = buf;
    str->len = static_cast<u32>(o);
    return JsValue::Str(str);
}

Result<JsValue> ElemHostGet(Interp& I, JsObject* self, const char* key, u32 keyLen)
{
    auto* nb = static_cast<NodeBind*>(js::ObjHostData(self, js::JsHostKind::DomNode));
    if (!nb)
        return JsValue::Undefined();
    DomCtx& ctx = *nb->ctx;
    Node* node = nb->node;

    // ---- document-only surface ----
    if (node->kind == NodeKind::Document)
    {
        if (KeyIs(key, keyLen, "getElementById"))
            return Method(ctx, DGetElementById, "getElementById");
        if (KeyIs(key, keyLen, "getElementsByTagName"))
            return Method(ctx, DGetElementsByTagName, "getElementsByTagName");
        if (KeyIs(key, keyLen, "getElementsByClassName"))
            return Method(ctx, DGetElementsByClassName, "getElementsByClassName");
        if (KeyIs(key, keyLen, "querySelector"))
            return Method(ctx, DQuerySelector, "querySelector");
        if (KeyIs(key, keyLen, "querySelectorAll"))
            return Method(ctx, DQuerySelectorAll, "querySelectorAll");
        if (KeyIs(key, keyLen, "createElement"))
            return Method(ctx, DCreateElement, "createElement");
        if (KeyIs(key, keyLen, "createTextNode"))
            return Method(ctx, DCreateTextNode, "createTextNode");
        if (KeyIs(key, keyLen, "body"))
            return WrapNode(ctx, DocumentBody(I, node));
        if (KeyIs(key, keyLen, "documentElement"))
            return WrapNode(ctx, DocumentElement(node));
    }

    // ---- shared Node surface ----
    if (KeyIs(key, keyLen, "parentNode"))
        return WrapNode(ctx, node->parent);
    if (KeyIs(key, keyLen, "parentElement"))
        return WrapNode(ctx, (node->parent && node->parent->kind == NodeKind::Element) ? node->parent : nullptr);
    if (KeyIs(key, keyLen, "firstChild"))
        return WrapNode(ctx, node->firstChild);
    if (KeyIs(key, keyLen, "lastChild"))
        return WrapNode(ctx, node->lastChild);
    if (KeyIs(key, keyLen, "nextSibling"))
        return WrapNode(ctx, node->nextSibling);
    if (KeyIs(key, keyLen, "previousSibling"))
        return WrapNode(ctx, PrevSibling(I, node));
    if (KeyIs(key, keyLen, "firstElementChild"))
        return WrapNode(ctx, FirstElemChild(I, node));
    if (KeyIs(key, keyLen, "lastElementChild"))
        return WrapNode(ctx, LastElemChild(I, node));
    if (KeyIs(key, keyLen, "nextElementSibling"))
        return WrapNode(ctx, NextElemSibling(I, node));
    if (KeyIs(key, keyLen, "previousElementSibling"))
        return WrapNode(ctx, PrevElemSibling(I, node));
    if (KeyIs(key, keyLen, "childNodes"))
    {
        // Snapshot of all child nodes (text + element), uncapped (D-S20).
        NodeListBuilder list(ctx);
        u32 guard = 0;
        for (Node* k = node->firstChild; k && guard < Arena::kMaxNodes && list.Add(k); k = k->nextSibling)
            ++guard;
        I.ChargeBulk(guard);
        return list.Finish();
    }
    if (KeyIs(key, keyLen, "textContent") && node->kind != NodeKind::Comment)
        return TextContentOf(I, node);
    if (KeyIs(key, keyLen, "cloneNode"))
        return Method(ctx, MCloneNode, "cloneNode");
    if (KeyIs(key, keyLen, "contains"))
        return Method(ctx, MContains, "contains");
    if (KeyIs(key, keyLen, "appendChild"))
        return Method(ctx, MAppendChild, "appendChild");
    if (KeyIs(key, keyLen, "removeChild"))
        return Method(ctx, MRemoveChild, "removeChild");
    if (KeyIs(key, keyLen, "insertBefore"))
        return Method(ctx, MInsertBefore, "insertBefore");
    if (KeyIs(key, keyLen, "replaceChild"))
        return Method(ctx, MReplaceChild, "replaceChild");
    if (KeyIs(key, keyLen, "remove"))
        return Method(ctx, MRemove, "remove");

    if (node->kind != NodeKind::Text && node->kind != NodeKind::Comment && KeyIs(key, keyLen, "children"))
    {
        // Element children only (skip text nodes), uncapped (D-S20).
        NodeListBuilder list(ctx);
        u32 guard = 0;
        for (Node* k = node->firstChild; k && guard < Arena::kMaxNodes; k = k->nextSibling, ++guard)
            if (k->kind == NodeKind::Element && !list.Add(k))
                break;
        I.ChargeBulk(guard);
        return list.Finish();
    }
    if (node->kind == NodeKind::DocumentFragment)
    {
        if (KeyIs(key, keyLen, "querySelector"))
            return Method(ctx, MQuerySelector, "querySelector");
        if (KeyIs(key, keyLen, "querySelectorAll"))
            return Method(ctx, MQuerySelectorAll, "querySelectorAll");
    }

    // ---- element-only surface ----
    if (node->kind == NodeKind::Element)
    {
        if (KeyIs(key, keyLen, "tagName"))
        {
            // tagName is conventionally upper-case.
            // Folded at full length (D-S20: no 64-byte cut).
            char upBuf[64];
            const u32 tl = Slen(node->tag);
            const char* up = CaseFoldCopy(ctx, upBuf, sizeof(upBuf), node->tag, tl, true);
            if (!up)
                return Err{ErrorCode::OutOfMemory};
            return js::MakeStrVal(I.arena, up, tl);
        }
        if (KeyIs(key, keyLen, "id"))
        {
            const char* v = ReadAttr(I, node, "id");
            return js::MakeStrVal(I.arena, v ? v : "", Slen(v));
        }
        if (KeyIs(key, keyLen, "className"))
        {
            const char* v = ReadAttr(I, node, "class");
            return js::MakeStrVal(I.arena, v ? v : "", Slen(v));
        }
        if (node->templateContent != nullptr && KeyIs(key, keyLen, "content"))
            return WrapNode(ctx, node->templateContent);
        if (KeyIs(key, keyLen, "innerHTML"))
        {
            return SerializeInnerHtml(I, ContentRoot(node));
        }
        if (KeyIs(key, keyLen, "getAttribute"))
            return Method(ctx, MGetAttribute, "getAttribute");
        if (KeyIs(key, keyLen, "setAttribute"))
            return Method(ctx, MSetAttribute, "setAttribute");
        if (KeyIs(key, keyLen, "hasAttribute"))
            return Method(ctx, MHasAttribute, "hasAttribute");
        if (KeyIs(key, keyLen, "removeAttribute"))
            return Method(ctx, MRemoveAttribute, "removeAttribute");
        if (KeyIs(key, keyLen, "querySelector"))
            return Method(ctx, MQuerySelector, "querySelector");
        if (KeyIs(key, keyLen, "querySelectorAll"))
            return Method(ctx, MQuerySelectorAll, "querySelectorAll");
        if (KeyIs(key, keyLen, "matches"))
            return Method(ctx, MMatches, "matches");
        if (KeyIs(key, keyLen, "closest"))
            return Method(ctx, MClosest, "closest");
        if (KeyIs(key, keyLen, "getElementsByTagName"))
            return Method(ctx, MGetElementsByTagName, "getElementsByTagName");
        if (KeyIs(key, keyLen, "getElementsByClassName"))
            return Method(ctx, MGetElementsByClassName, "getElementsByClassName");
        if (KeyIs(key, keyLen, "classList"))
            return MakeClassList(ctx, nb);
        if (KeyIs(key, keyLen, "style"))
            return MakeStyleFacade(ctx, nb);
        if (KeyIs(key, keyLen, "getBoundingClientRect"))
            return Method(ctx, MGetBoundingClientRect, "getBoundingClientRect");
        if (KeyIs(key, keyLen, "offsetWidth") || KeyIs(key, keyLen, "clientWidth"))
            return BoxExtent(I, ctx, node, true);
        if (KeyIs(key, keyLen, "offsetHeight") || KeyIs(key, keyLen, "clientHeight"))
            return BoxExtent(I, ctx, node, false);
        if (KeyIs(key, keyLen, "dataset"))
            return MakeDatasetFacade(ctx, nb);
    }

    // ---- event model (EventTarget surface — element + document) ----
    if (KeyIs(key, keyLen, "addEventListener"))
        return Method(ctx, MAddEventListener, "addEventListener");
    if (KeyIs(key, keyLen, "removeEventListener"))
        return Method(ctx, MRemoveEventListener, "removeEventListener");
    if (KeyIs(key, keyLen, "dispatchEvent"))
        return Method(ctx, MDispatchEvent, "dispatchEvent");
    if (node->kind == NodeKind::Element && KeyIs(key, keyLen, "click"))
        return Method(ctx, MClick, "click");

    JsValue prop = JsValue::Undefined();
    JS_TRY(DomPropGet(I, ctx, node, key, keyLen, prop));
    return prop; // undefined on a miss: fall through to plain props
}

Result<bool> ElemHostSet(Interp& I, JsObject* self, const char* key, u32 keyLen, const JsValue& v)
{
    auto* nb = static_cast<NodeBind*>(js::ObjHostData(self, js::JsHostKind::DomNode));
    if (!nb)
        return false;
    DomCtx& ctx = *nb->ctx;
    Node* node = nb->node;
    JS_TRY_ASSIGN(const bool done, DomPropSet(I, ctx, node, key, keyLen, v));
    if (done)
        return true;
    const bool fragmentText = node->kind == NodeKind::DocumentFragment && KeyIs(key, keyLen, "textContent");
    if (node->kind != NodeKind::Element && !fragmentText)
        return false;

    // id / className / textContent take the assigned value at full length
    // (D-S20: no fixed 1 KiB buffer); non-strings go through JS ToString.
    const bool isId = KeyIs(key, keyLen, "id");
    const bool isClass = !isId && KeyIs(key, keyLen, "className");
    const bool isText = !isId && !isClass && KeyIs(key, keyLen, "textContent");
    if (isId || isClass || isText)
    {
        JS_TRY_ASSIGN(js::JsString * str, js::ToJsStringResult(I, v));
        if (!str)
            return Err{ErrorCode::OutOfMemory};
        bool ok = false;
        if (isId)
            ok = SetAttribute(I, ctx, node, "id", 2, str->data, str->len);
        else if (isClass)
            ok = SetAttribute(I, ctx, node, "class", 5, str->data, str->len);
        else
            ok = SetTextContent(I, ctx, node, str->data, str->len);
        return ok ? Result<bool>{true} : Err{ErrorCode::OutOfMemory};
    }
    if (KeyIs(key, keyLen, "innerHTML"))
    {
        // Parse-and-replace. The value goes through JS ToString (a string is
        // returned as-is) and is parsed straight from its arena buffer at
        // full length (the parser copies everything it keeps into the DOM
        // arena), so assigned markup is never truncated, a non-string value
        // (an array, an object with toString) included (D-S20); the only
        // bound is the DOM arena itself.
        JS_TRY_ASSIGN(js::JsString * html, js::ToJsStringResult(I, v));
        return SetInnerHtml(I, ctx, node, html->data, html->len) ? Result<bool>{true} : Err{ErrorCode::OutOfMemory};
    }
    return false; // not handled → plain property map takes the write
}

// Per-tab JS engine scratch arenas (bounded table of kJsDomMaxTabs independent
// tabs) plus one dedicated scratch arena for one-shot `JsRunOnDocument` calls
// so one-shot evaluations never disturb live tab contexts.
constexpr u32 kJsDomTabArenaBytes = 256u * 1024u;
alignas(16) u8 g_jsDomTabArenas[kJsDomMaxTabs][kJsDomTabArenaBytes];
alignas(16) u8 g_jsDomOneShotArena[kJsDomTabArenaBytes];

} // namespace

// ---------------------------------------------------------------------------
// Retained per-tab DOM+JS contexts. See js_dom.h for the lifetime contract.
//
// CRITICAL lifetime invariant: Interp holds `Arena&` and `ConsoleBuf&` by
// reference (interp.h), so those referents MUST outlive the Interp and
// MUST be the context's OWN members — not stack temporaries. Hence the
// member declaration order below is load-bearing: `jsArena` and `console`
// are declared (and so constructed) BEFORE `interp`, and the constructor
// member-initializes `interp(jsArena, console)` against THIS object's own
// members.
//
// Each slot's JS arena is bound in place to its own `g_jsDomTabArenas[slot]`
// slice on CreateForTab and reset cleanly on DestroyForTab — never shared
// across tabs.
// ---------------------------------------------------------------------------

struct JsDomContext
{
    // --- declaration order matters: jsArena + console BEFORE interp ---
    char consoleBuf[1024] = {};                                     // context-owned console backing store
    js::Arena jsArena{nullptr, 0};                                  // bound in place to per-slot arena slice
    js::ConsoleBuf console{consoleBuf, u32(sizeof(consoleBuf)), 0}; // writes into consoleBuf
    Interp interp{jsArena, console};                                // refs THIS object's jsArena + console
    DomCtx domCtx{};                                                // listeners + wrapper cache PERSIST here
    Document* doc = nullptr;
    u32 tabId = kJsDomInvalidTabId;
    u32 slotIndex = 0;
    bool inUse = false;
    bool live = false;

    // Optional mirror of the captured console output for the browser app.
    char* consoleOut = nullptr;
    u32 consoleOutCap = 0;
};

namespace
{

// Bounded table of independent per-tab JS+DOM contexts + dedicated one-shot
// context for JsRunOnDocument.
JsDomContext g_domContexts[kJsDomMaxTabs];
JsDomContext g_oneShotContext;
u32 g_activeTabId = kJsDomInvalidTabId;

void ResetContextSlot(JsDomContext& c, u8* arenaBuf, u32 arenaBytes)
{
    c.jsArena = js::Arena(arenaBuf, arenaBytes);
    c.console.len = 0;
    c.consoleBuf[0] = '\0';
    c.domCtx = DomCtx{};
    c.interp.global = nullptr;
    c.interp.objectProto = nullptr;
    c.interp.errorProto = nullptr;
    c.interp.arrayProto = nullptr;
    c.interp.symToPrimitive = nullptr;
    c.interp.nextSymbolId = 16;
    c.interp.frameChunks = nullptr;
    c.interp.frameChunkCount = 0;
    c.interp.frameTop = 0;
    c.interp.frameArenaBase = nullptr;
    c.interp.frameArenaStamp = 0;
    c.interp.argChunks = nullptr;
    c.interp.argChunkCount = 0;
    c.interp.argTop = 0;
    c.interp.argArenaBase = nullptr;
    c.interp.argArenaStamp = 0;
    c.interp.reScratch = js::ReScratch{};
    c.interp.depth = 0;
    c.interp.bulkItems = 0;
    c.interp.nativeDepth = 0;
    c.interp.flow = js::Flow::Normal;
    c.interp.returnValue = JsValue::Undefined();
    c.interp.pendingThrow = JsValue::Undefined();
    c.interp.hasPendingThrow = false;
    c.interp.promiseProto = nullptr;
    for (u32 k = 0; k < 4; ++k)
    {
        c.interp.collectionCtors[k] = nullptr;
        c.interp.collectionProtos[k] = nullptr;
    }
    c.interp.mtHead = nullptr;
    c.interp.mtTail = nullptr;
    c.interp.mtFree = nullptr;
    c.interp.mtCount = 0;
    c.interp.mtDraining = false;
    c.interp.curCo = nullptr;
    c.interp.coSuspended = false;
    c.interp.coReturnMarker = nullptr;
    c.interp.generatorProto = nullptr;
    c.doc = nullptr;
    c.tabId = kJsDomInvalidTabId;
    c.inUse = false;
    c.live = false;
    c.consoleOut = nullptr;
    c.consoleOutCap = 0;
}

// Mirror the (cumulative) console output into the caller's buffer.
void MirrorConsole(JsDomContext& c)
{
    if (!c.consoleOut || !c.consoleOutCap)
        return;
    const u32 n = c.console.len < c.consoleOutCap ? c.console.len : c.consoleOutCap - 1;
    for (u32 i = 0; i < n; ++i)
        c.consoleOut[i] = c.consoleBuf[i];
    c.consoleOut[n] = '\0';
}

// Wire a freshly (re)constructed context's interpreter: install the
// language builtins and the live `document` binding. Returns the status;
// on failure the context is left not-live.
Result<void> ContextInstall(JsDomContext& c, Document* doc, Arena& domArena)
{
    Interp& I = c.interp;
    I.stepBudget = js::kDefaultStepBudget;
    I.maxDepth = js::kMaxCallDepth;
    I.depth = 0;
    I.flow = js::Flow::Normal;
    I.returnValue = JsValue::Undefined();
    I.global = js::EnvNew(c.jsArena, nullptr);
    if (!I.global)
        return Err{ErrorCode::OutOfMemory};
    RESULT_TRY(js::InstallBuiltins(I));

    // Point the retained DomCtx at this tab's page. The DomCtx is a member, so
    // its listener table + wrapper cache live for this tab's context lifetime,
    // isolated from all other tabs.
    c.domCtx.doc = doc;
    c.domCtx.js = &c.jsArena;
    c.domCtx.dom = &domArena;

    JsValue documentVal = WrapNode(c.domCtx, doc);
    js::EnvDefine(I.global, c.jsArena, "document", 8, documentVal);
    js::EnvDefine(I.global, c.jsArena, "setTimeout", 10, Method(c.domCtx, MSetTimeout, "setTimeout"));
    js::EnvDefine(I.global, c.jsArena, "setInterval", 11, Method(c.domCtx, MSetInterval, "setInterval"));
    js::EnvDefine(I.global, c.jsArena, "clearTimeout", 12, Method(c.domCtx, MClearTimer, "clearTimeout"));
    js::EnvDefine(I.global, c.jsArena, "clearInterval", 13, Method(c.domCtx, MClearTimer, "clearInterval"));
    js::EnvDefine(I.global, c.jsArena, "getComputedStyle", 16, Method(c.domCtx, MGetComputedStyle, "getComputedStyle"));

    c.doc = doc;
    return {};
}

} // namespace

// ---------------------------------------------------------------------------
// Public entry points.
// ---------------------------------------------------------------------------

JsDomContext* JsDomContextCreateForTab(u32 tab_id, Document* doc, Arena& domArena, char* console_out, u32 console_cap)
{
    if (!doc || tab_id == kJsDomInvalidTabId)
        return nullptr;

    // Locate an existing slot for `tab_id` (navigation/reload replacement) or
    // claim the first free slot in the bounded table.
    u32 slot = kJsDomMaxTabs;
    for (u32 i = 0; i < kJsDomMaxTabs; ++i)
    {
        if (g_domContexts[i].inUse && g_domContexts[i].tabId == tab_id)
        {
            slot = i;
            break;
        }
    }
    if (slot == kJsDomMaxTabs)
    {
        for (u32 i = 0; i < kJsDomMaxTabs; ++i)
        {
            if (!g_domContexts[i].inUse)
            {
                slot = i;
                break;
            }
        }
    }
    if (slot == kJsDomMaxTabs)
        return nullptr;

    JsDomContext& c = g_domContexts[slot];
    ResetContextSlot(c, g_jsDomTabArenas[slot], kJsDomTabArenaBytes);
    c.slotIndex = slot;
    c.consoleOut = console_out;
    c.consoleOutCap = console_cap;
    if (console_out && console_cap)
        console_out[0] = '\0';

    if (Result<void> r = ContextInstall(c, doc, domArena); !r)
    {
        ResetContextSlot(c, g_jsDomTabArenas[slot], kJsDomTabArenaBytes);
        return nullptr;
    }
    c.tabId = tab_id;
    c.inUse = true;
    c.live = true;
    g_activeTabId = tab_id;
    return &c;
}

JsDomContext* JsDomContextCreate(Document* doc, Arena& domArena, char* console_out, u32 console_cap)
{
    return JsDomContextCreateForTab(kJsDomDefaultTabId, doc, domArena, console_out, console_cap);
}

JsDomContext* JsDomContextFindForTab(u32 tab_id)
{
    if (tab_id == kJsDomInvalidTabId)
        return nullptr;
    for (u32 i = 0; i < kJsDomMaxTabs; ++i)
    {
        if (g_domContexts[i].inUse && g_domContexts[i].live && g_domContexts[i].tabId == tab_id)
            return &g_domContexts[i];
    }
    return nullptr;
}

JsDomContext* JsDomContextSwitchTab(u32 tab_id)
{
    JsDomContext* ctx = JsDomContextFindForTab(tab_id);
    if (!ctx)
        return nullptr;
    g_activeTabId = tab_id;
    return ctx;
}

JsDomContext* JsDomContextActive()
{
    return JsDomContextFindForTab(g_activeTabId);
}

u32 JsDomContextActiveTabId()
{
    return JsDomContextActive() ? g_activeTabId : kJsDomInvalidTabId;
}

void JsDomContextDestroyForTab(u32 tab_id)
{
    if (tab_id == kJsDomInvalidTabId)
        return;
    for (u32 i = 0; i < kJsDomMaxTabs; ++i)
    {
        if (g_domContexts[i].inUse && g_domContexts[i].tabId == tab_id)
        {
            ResetContextSlot(g_domContexts[i], g_jsDomTabArenas[i], kJsDomTabArenaBytes);
            break;
        }
    }
    if (g_activeTabId == tab_id)
        g_activeTabId = kJsDomInvalidTabId;
}

void JsDomContextDestroy(JsDomContext* ctx)
{
    if (!ctx)
        return;
    for (u32 i = 0; i < kJsDomMaxTabs; ++i)
    {
        if (&g_domContexts[i] == ctx)
        {
            const u32 tid = ctx->tabId;
            ResetContextSlot(g_domContexts[i], g_jsDomTabArenas[i], kJsDomTabArenaBytes);
            if (g_activeTabId == tid)
                g_activeTabId = kJsDomInvalidTabId;
            return;
        }
    }
}

void JsDomContextDestroyAll()
{
    for (u32 i = 0; i < kJsDomMaxTabs; ++i)
        ResetContextSlot(g_domContexts[i], g_jsDomTabArenas[i], kJsDomTabArenaBytes);
    g_activeTabId = kJsDomInvalidTabId;
}

u32 JsDomContextLiveCount()
{
    u32 n = 0;
    for (u32 i = 0; i < kJsDomMaxTabs; ++i)
    {
        if (g_domContexts[i].inUse && g_domContexts[i].live)
            ++n;
    }
    return n;
}

Result<void> JsDomContextRunScript(JsDomContext* ctx, const char* script, u32 len)
{
    if (!ctx || !ctx->live)
        return Err{ErrorCode::InvalidArgument};

    Interp& I = ctx->interp;

    // Parse this script into the RETAINED JS arena: its closures (listeners,
    // timers) run the tree later. The source is copied there too, because
    // `script` is usually the <script> element's own text, which page code can
    // overwrite in place. The arena is reset only by the next Create.
    js::ParseResult pr = js::ParseScript(script, len, ctx->jsArena, true);
    if (!pr.ok)
    {
        ctx->console.PutZ("[web] script error, line ");
        char digits[10];
        u32 nd = 0;
        u32 line = pr.errLine;
        do
        {
            digits[nd++] = static_cast<char>('0' + line % 10u);
            line /= 10u;
        } while (line != 0);
        while (nd != 0)
            ctx->console.PutC(digits[--nd]);
        ctx->console.PutZ(": ");
        ctx->console.PutZ(pr.errMsg ? pr.errMsg : "syntax error");
        ctx->console.PutC('\n');
        MirrorConsole(*ctx);
        return Err{ErrorCode::InvalidArgument};
    }

    // Each RunScript gets a fresh step budget and starts from the normal
    // flow state; the global env + DomCtx (listeners) carry over.
    I.stepBudget = js::kDefaultStepBudget;
    I.depth = 0;
    I.nativeDepth = 0;
    I.flow = js::Flow::Normal;
    I.returnValue = JsValue::Undefined();
    I.pendingThrow = JsValue::Undefined();
    I.hasPendingThrow = false;

    Result<JsValue> r = js::EvalStmt(I, pr.program, I.global);
    // Microtask checkpoint: the script finished, run its promise jobs. A drain
    // fault (Timeout / OutOfMemory) is reported like a script fault.
    bool drainFailed = false;
    ErrorCode drainCode = ErrorCode::Unsupported;
    if (r)
    {
        Result<u32> d = js::DrainMicrotasks(I);
        if (!d)
        {
            drainFailed = true;
            drainCode = d.error();
        }
    }

    MirrorConsole(*ctx);

    if (!r)
        return Err{r.error()};
    if (drainFailed)
        return Err{drainCode};
    return {};
}

// One timer callback or event dispatch with its microtask checkpoint, as a turn
// of the script arena (arena.h): what the callback did not store anywhere is
// given back, so a page can run callbacks for as long as it is open.
// GAP: what a callback stores and later replaces stays allocated until the
// page goes away (there is no collector), and so does the closure of a timer
// that a callback creates.
struct HostTurn
{
    Interp& I;
    const js::Arena::Turn turn;
    explicit HostTurn(Interp& interp) : I(interp), turn(interp.arena.TurnBegin()) {}
    ~HostTurn()
    {
        // These may point into the memory that goes away.
        I.returnValue = JsValue::Undefined();
        I.pendingThrow = JsValue::Undefined();
        I.hasPendingThrow = false;
        if (I.mtHead != nullptr)
            I.arena.Poison(); // a faulted checkpoint left jobs behind
        I.arena.TurnEnd(turn);
    }
    HostTurn(const HostTurn&) = delete;
    HostTurn& operator=(const HostTurn&) = delete;
};

// Microtask checkpoint after a host event dispatch. Tops the step budget up to
// the pump slice so a listener that spent the dispatch budget does not starve
// its own then-callbacks; a faulting job is dropped (the rest stay queued).
static void DrainAfterDispatch(Interp& I)
{
    if (I.stepBudget < kJsDomTimerPumpStepBudget)
        I.stepBudget = kJsDomTimerPumpStepBudget;
    I.depth = 0;
    I.nativeDepth = 0;
    I.pendingThrow = JsValue::Undefined();
    I.hasPendingThrow = false;
    if (!js::DrainMicrotasks(I))
    {
        I.pendingThrow = JsValue::Undefined();
        I.hasPendingThrow = false;
    }
}

bool JsDomContextDispatchEvent(JsDomContext* ctx, Node* target, const char* type)
{
    if (!ctx || !ctx->live || !target || !type || !type[0])
        return false;

    Interp& I = ctx->interp;
    I.stepBudget = js::kDefaultStepBudget;
    I.depth = 0;
    I.nativeDepth = 0;
    I.flow = js::Flow::Normal;
    I.returnValue = JsValue::Undefined();
    I.pendingThrow = JsValue::Undefined();
    I.hasPendingThrow = false;

    const HostTurn turn(I);
    const char* typeCopy = JsCopyStr(ctx->jsArena, type, Slen(type));
    if (!typeCopy)
        return false;
    bool prevented = false;
    Result<void> r = DispatchEvent(I, ctx->domCtx, target, typeCopy, prevented);
    // Microtask checkpoint after the listener walk; a faulting job is dropped
    // like a throwing listener (its remaining jobs run at the next checkpoint).
    DrainAfterDispatch(I);
    // A throwing listener does not discard an earlier preventDefault() (BS38):
    // DispatchEvent sets `prevented` even when it reports a listener error.
    (void)r;
    return prevented;
}

bool JsDomContextHasListener(const JsDomContext* ctx, const char* type)
{
    if (!ctx || !ctx->live || !type)
        return false;
    for (u32 i = 0; i < ctx->domCtx.listenerCount; ++i)
    {
        const Listener& l = ctx->domCtx.listeners[i];
        if (l.live && l.fn && l.type && duetos::core::StrEqual(l.type, type))
            return true;
    }
    // GAP: of the `on<type>` attributes only those from <body> up count, where
    // key events go -- revisit when an event has another default target.
    const Node* html = ctx->doc ? DocumentElement(ctx->doc) : nullptr;
    const Node* body = html ? html->FirstChildByTag("body") : nullptr;
    return PathHasHandlerAttr(ctx->domCtx, body ? body : html, type);
}

void JsDomContextSetUrlResolver(JsDomContext* ctx, JsDomUrlResolver resolver)
{
    if (ctx && ctx->live)
        ctx->domCtx.resolveUrl = resolver;
}

bool JsDomContextDispatchKey(JsDomContext* ctx, Node* target, const char* type, const char* key, u32 keyCode,
                             const JsDomKeyInfo& info)
{
    if (!ctx || !ctx->live || !type || !type[0])
        return false;

    Interp& I = ctx->interp;
    I.stepBudget = js::kDefaultStepBudget;
    I.depth = 0;
    I.nativeDepth = 0;
    I.flow = js::Flow::Normal;
    I.returnValue = JsValue::Undefined();
    I.pendingThrow = JsValue::Undefined();
    I.hasPendingThrow = false;

    const HostTurn turn(I);
    const char* typeCopy = JsCopyStr(ctx->jsArena, type, Slen(type));
    const char* keyCopy = key ? JsCopyStr(ctx->jsArena, key, Slen(key)) : "";
    JsDomKeyInfo infoCopy = info;
    infoCopy.code = info.code ? JsCopyStr(ctx->jsArena, info.code, Slen(info.code)) : "";
    if (!target && ctx->doc)
        target = DocumentBody(I, ctx->doc);
    if (!target)
        target = ctx->doc;
    if (!typeCopy || !keyCopy || !infoCopy.code || !target)
        return false;
    bool prevented = false;
    Result<void> r = DispatchEvent(I, ctx->domCtx, target, typeCopy, prevented, keyCopy, keyCode, infoCopy);
    DrainAfterDispatch(I);
    // A throwing listener does not discard an earlier preventDefault() (BS38):
    // DispatchEvent sets `prevented` even when it reports a listener error.
    (void)r;
    return prevented;
}

bool JsDomContextDispatchClick(JsDomContext* ctx, Node* target)
{
    return JsDomContextDispatchEvent(ctx, target, "click");
}

void JsDomContextSetClock(JsDomContext* ctx, u64 nowMs)
{
    if (ctx && ctx->live && nowMs > ctx->domCtx.clockMs)
        ctx->domCtx.clockMs = nowMs;
}

u32 JsDomContextRunTimers(JsDomContext* ctx, u64 nowMs)
{
    if (!ctx || !ctx->live)
        return 0;
    DomCtx& d = ctx->domCtx;
    JsDomContextSetClock(ctx, nowMs);
    const u64 now = d.clockMs;
    // Bound the work of one pump so a flood of due timers cannot monopolise
    // the event loop; leftovers fire on the next pump.
    constexpr u32 kMaxFirePerPump = 32;
    // One step budget for the whole pump, refilled on every pump. The pump
    // runs under the compositor lock, so it gets the much smaller
    // kJsDomTimerPumpStepBudget rather than a script's full budget. Refilling
    // here (not inheriting whatever the last RunScript/Dispatch left behind)
    // means a load script that exhausted its budget cannot silently kill every
    // later timer, and a runaway interval is cut for THIS pump only: it is
    // re-armed and gets a fresh slice on the next pump like everyone else.
    Interp& I = ctx->interp;
    I.stepBudget = kJsDomTimerPumpStepBudget;
    u32 fired = 0;
    while (fired < kMaxFirePerPump && I.stepBudget != 0)
    {
        // Earliest due timer (ties: lowest slot = oldest registration).
        u32 pick = DomCtx::kMaxTimers;
        for (u32 i = 0; i < DomCtx::kMaxTimers; ++i)
        {
            const DomCtx::Timer& t = d.timers[i];
            if (t.live && t.dueMs <= now && (pick == DomCtx::kMaxTimers || t.dueMs < d.timers[pick].dueMs))
                pick = i;
        }
        if (pick == DomCtx::kMaxTimers)
            break;
        DomCtx::Timer& t = d.timers[pick];
        js::JsFunction* fn = t.fn;
        if (t.intervalMs != 0)
        {
            // Re-arm from `now`, not from the old due time: a stalled loop must
            // not replay every missed period back to back.
            t.dueMs = now + t.intervalMs;
        }
        else
        {
            t.live = false;
        }
        ++fired;
        if (fn != nullptr)
        {
            // Every callback starts from a clean call state (a previous one
            // may have unwound on Timeout / Overflow mid-call); only the step
            // budget is shared across the pump.
            I.depth = 0;
            I.nativeDepth = 0;
            I.flow = js::Flow::Normal;
            I.returnValue = JsValue::Undefined();
            I.pendingThrow = JsValue::Undefined();
            I.hasPendingThrow = false;
            const HostTurn turn(I);
            // A throwing / runaway callback is dropped like a browser's
            // uncaught-error-in-timer: the loop keeps running (until the
            // pump's budget is spent; the rest fire on the next pump).
            if (!js::CallFunction(I, fn, nullptr, 0, JsValue::Undefined()))
            {
                I.hasPendingThrow = false;
                I.pendingThrow = JsValue::Undefined();
            }
            // Microtask checkpoint after EVERY timer callback (HTML 8.1.7.3),
            // sharing this pump's step budget. A fault (Timeout) stops the pump:
            // the remaining jobs and due timers run on the next pump.
            if (!js::DrainMicrotasks(I))
            {
                I.hasPendingThrow = false;
                I.pendingThrow = JsValue::Undefined();
                break;
            }
        }
    }
    return fired;
}

bool JsDomContextNextTimerDue(JsDomContext* ctx, u64* dueMs)
{
    if (!ctx || !ctx->live || !dueMs)
        return false;
    bool any = false;
    u64 best = 0;
    for (u32 i = 0; i < DomCtx::kMaxTimers; ++i)
    {
        const DomCtx::Timer& t = ctx->domCtx.timers[i];
        if (t.live && (!any || t.dueMs < best))
        {
            best = t.dueMs;
            any = true;
        }
    }
    if (any)
        *dueMs = best;
    return any;
}

void JsDomContextSetLayout(JsDomContext* ctx, const DisplayList* dl, const StyleMap* styles, i32 scrollY)
{
    if (!ctx)
        return;
    DomCtx& d = ctx->domCtx;
    d.layout = dl;
    d.layoutStyles = (dl != nullptr && styles != nullptr) ? *styles : StyleMap{};
    d.layoutScrollY = dl != nullptr ? scrollY : 0;
}

void JsDomContextSetScrollY(JsDomContext* ctx, i32 scrollY)
{
    if (!ctx || ctx->domCtx.layout == nullptr)
        return;
    ctx->domCtx.layoutScrollY = scrollY;
}

bool JsDomContextConsumeDirty(JsDomContext* ctx)
{
    if (!ctx)
        return false;
    const bool dirty = ctx->domCtx.domMutated;
    ctx->domCtx.domMutated = false;
    return dirty;
}

u32 JsDomContextPendingMicrotasks(const JsDomContext* ctx)
{
    if (!ctx)
        return 0;
    u32 n = 0;
    for (const js::Microtask* m = ctx->interp.mtHead; m != nullptr && n <= js::kMaxPendingMicrotasks; m = m->next)
        ++n;
    return n;
}

bool JsDomContextInstallPrivBinding(JsDomContext* ctx, priv::PrivBind* bind)
{
    if (!ctx || !ctx->live || bind == nullptr)
        return false;
    // Install `duetos` + `window.duetos` onto this context's live global env.
    // PrivBindingInstall carves the host objects out of I.arena (== ctx->jsArena),
    // so they persist until the next Create (navigation/reload) reclaims the arena.
    return priv::PrivBindingInstall(ctx->interp, bind);
}

// JsRunOnDocument runs against a dedicated one-shot scratch context so
// one-shot evaluations never evict or disturb live per-tab contexts.
JsDomResult JsRunOnDocument(Document* doc, const char* script, u32 len, Arena& domArena, char* console_out,
                            u32 console_cap)
{
    JsDomResult out{};
    if (console_out && console_cap)
        console_out[0] = '\0';
    if (!doc)
    {
        out.status = Err{ErrorCode::InvalidArgument};
        return out;
    }

    JsDomContext& c = g_oneShotContext;
    ResetContextSlot(c, g_jsDomOneShotArena, kJsDomTabArenaBytes);
    c.consoleOut = console_out;
    c.consoleOutCap = console_cap;
    if (Result<void> r = ContextInstall(c, doc, domArena); !r)
    {
        ResetContextSlot(c, g_jsDomOneShotArena, kJsDomTabArenaBytes);
        out.status = Err{r.error()};
        return out;
    }
    c.live = true;

    out.status = JsDomContextRunScript(&c, script, len);

    // Report the console byte count (excluding NUL), bounded like before.
    const u32 cap = console_cap;
    out.consoleLen = c.console.len < cap ? c.console.len : (cap ? cap - 1 : 0);

    ResetContextSlot(c, g_jsDomOneShotArena, kJsDomTabArenaBytes);
    return out;
}

} // namespace duetos::web
