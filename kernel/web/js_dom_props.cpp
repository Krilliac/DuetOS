#include "web/js_dom_internal.h"

#include "util/string.h"
#include "web/html.h"
#include "web/js/ast.h"

/*
 * DuetOS - kernel/web: element properties of the JS DOM binding, split out of
 * js_dom.cpp.
 *
 *   - Properties that mirror an attribute (HTML 2.6.1): one table, read and
 *     written through ReadAttr / SetAttribute, so a write reaches the layout.
 *   - Event handlers (HTML 8.1.8): `el.onclick = f` and `onclick="..."`. A
 *     handler is one Listener slot marked `handler`. An attribute is compiled
 *     when the first event of its type passes its element.
 *   - Node facts (nodeType, nodeName, nodeValue, data, ownerDocument).
 *   - ParentNode / ChildNode methods (append, prepend, replaceChildren,
 *     before, after, replaceWith) and insertAdjacent*.
 *
 * GAP: `value`, `checked` and `selected` of form controls (they are state, not
 * a mirror), URL parts (a.host, a.pathname), enumerated attributes other than
 * `type`, and the element and document scopes of an attribute handler (its
 * free names are globals) -- revisit with form controls.
 *
 * Shared types and helpers come from js_dom_internal.h. Context: kernel; every
 * entry runs under the lock that serialises the owning context's JS (the
 * browser's CompositorLock). Memory comes from the context's JS arena (wrappers,
 * compiled handlers) and the page's DOM arena (nodes, attribute text).
 */

namespace duetos::web
{

using namespace duetos::core;
using namespace js_dom_detail;
using duetos::web::js::Interp;
using duetos::web::js::JsType;
using duetos::web::js::JsValue;

namespace
{

// ---- names ----

bool EqualsNoCase(const char* s, u32 len, const char* lower)
{
    if (len != Slen(lower))
        return false;
    for (u32 i = 0; i < len; ++i)
    {
        const char c = (s[i] >= 'A' && s[i] <= 'Z') ? static_cast<char>(s[i] + 32) : s[i];
        if (c != lower[i])
            return false;
    }
    return true;
}

// Is `word` one of the space-separated words of `list`?
bool InWords(const char* list, const char* word)
{
    const u32 n = Slen(word);
    for (const char* p = list; *p != '\0';)
    {
        const char* end = p;
        while (*end != '\0' && *end != ' ')
            ++end;
        if (KeyIs(p, static_cast<u32>(end - p), word))
            return n != 0;
        p = *end == ' ' ? end + 1 : end;
    }
    return false;
}

// ---- properties that mirror an attribute ----

enum class Mirror : u8
{
    Text,
    Url,  // reads as an absolute address
    Bool, // the attribute is there or not
    Int,  // `fallback` when absent or no number
    Type, // `type`: a fixed set of words on <input> and <button>
};

struct MirrorRow
{
    const char* prop;
    const char* attr;
    Mirror kind;
    const char* tags; // nullptr = every element
    i32 fallback;
};

constexpr MirrorRow kMirrors[] = {
    {"title", "title", Mirror::Text, nullptr, 0},
    {"lang", "lang", Mirror::Text, nullptr, 0},
    {"dir", "dir", Mirror::Text, nullptr, 0},
    {"hidden", "hidden", Mirror::Bool, nullptr, 0},
    {"tabIndex", "tabindex", Mirror::Int, nullptr, -1},
    {"href", "href", Mirror::Url, "a area link base", 0},
    {"src", "src", Mirror::Url, "img script iframe source input audio video embed track", 0},
    {"poster", "poster", Mirror::Url, "video", 0},
    {"alt", "alt", Mirror::Text, "img input area", 0},
    {"name", "name", Mirror::Text,
     "a button fieldset form iframe img input map meta object output param select slot textarea", 0},
    {"type", "type", Mirror::Type, "a button embed input li link object ol script source style ul", 0},
    {"rel", "rel", Mirror::Text, "a area form link", 0},
    {"target", "target", Mirror::Text, "a area base form link", 0},
    {"download", "download", Mirror::Text, "a area", 0},
    {"media", "media", Mirror::Text, "link meta source style", 0},
    {"content", "content", Mirror::Text, "meta", 0},
    {"srcset", "srcset", Mirror::Text, "img source", 0},
    {"sizes", "sizes", Mirror::Text, "img link source", 0},
    {"placeholder", "placeholder", Mirror::Text, "input textarea", 0},
    {"pattern", "pattern", Mirror::Text, "input", 0},
    {"min", "min", Mirror::Text, "input", 0},
    {"max", "max", Mirror::Text, "input", 0},
    {"step", "step", Mirror::Text, "input", 0},
    {"accept", "accept", Mirror::Text, "input", 0},
    {"htmlFor", "for", Mirror::Text, "label output", 0},
    {"disabled", "disabled", Mirror::Bool, "button fieldset input link optgroup option select textarea", 0},
    {"readOnly", "readonly", Mirror::Bool, "input textarea", 0},
    {"required", "required", Mirror::Bool, "input select textarea", 0},
    {"multiple", "multiple", Mirror::Bool, "input select", 0},
    {"autofocus", "autofocus", Mirror::Bool, "button input select textarea", 0},
    {"defaultChecked", "checked", Mirror::Bool, "input", 0},
    {"defaultSelected", "selected", Mirror::Bool, "option", 0},
    {"noValidate", "novalidate", Mirror::Bool, "form", 0},
    {"open", "open", Mirror::Bool, "details dialog", 0},
    {"async", "async", Mirror::Bool, "script", 0},
    {"defer", "defer", Mirror::Bool, "script", 0},
    {"controls", "controls", Mirror::Bool, "audio video", 0},
    {"loop", "loop", Mirror::Bool, "audio video", 0},
    {"autoplay", "autoplay", Mirror::Bool, "audio video", 0},
    {"reversed", "reversed", Mirror::Bool, "ol", 0},
    {"start", "start", Mirror::Int, "ol", 1},
    {"colSpan", "colspan", Mirror::Int, "td th", 1},
    {"rowSpan", "rowspan", Mirror::Int, "td th", 1},
    {"maxLength", "maxlength", Mirror::Int, "input textarea", -1},
    {"minLength", "minlength", Mirror::Int, "input textarea", -1},
};

const MirrorRow* FindMirror(const Node* node, const char* key, u32 keyLen)
{
    if (node->kind != NodeKind::Element)
        return nullptr;
    for (const MirrorRow& row : kMirrors)
        if (KeyIs(key, keyLen, row.prop))
            return (!row.tags || (node->tag && InWords(row.tags, node->tag))) ? &row : nullptr;
    return nullptr;
}

// HTML "rules for parsing integers", saturating; false = no number there.
bool ParseHtmlInt(const char* s, i32& out)
{
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\f' || *s == '\r')
        ++s;
    const bool negative = *s == '-';
    if (*s == '-' || *s == '+')
        ++s;
    if (*s < '0' || *s > '9')
        return false;
    i64 v = 0;
    for (; *s >= '0' && *s <= '9'; ++s)
        v = v > 0x7FFFFFFF ? v : v * 10 + (*s - '0');
    if (v > 0x7FFFFFFF)
        return false;
    out = static_cast<i32>(negative ? -v : v);
    return true;
}

Result<JsValue> ReadUrl(Interp& I, const DomCtx& ctx, const char* raw)
{
    // GAP: an address that does not fit comes back as it was written, like one
    // that is not on the web (mailto:) -- revisit when the browser takes longer
    // addresses than its own limit of 255 bytes.
    char resolved[512];
    if (ctx.resolveUrl != nullptr && ctx.resolveUrl(raw, resolved, sizeof(resolved)))
        return js::MakeStrVal(I.arena, resolved, Slen(resolved));
    return js::MakeStrVal(I.arena, raw, Slen(raw));
}

Result<JsValue> ReadType(Interp& I, const Node* node, const char* raw)
{
    const bool input = StrEqual(node->tag, "input");
    const bool button = StrEqual(node->tag, "button");
    if (!input && !button)
        return js::MakeStrVal(I.arena, raw ? raw : "", Slen(raw));
    static constexpr const char* kInput[] = {"text",     "button", "checkbox", "color", "date",   "datetime-local",
                                             "email",    "file",   "hidden",   "image", "month",  "number",
                                             "password", "radio",  "range",    "reset", "search", "submit",
                                             "tel",      "time",   "url",      "week"};
    static constexpr const char* kButton[] = {"submit", "reset", "button"};
    const char* found = input ? kInput[0] : kButton[0];
    if (raw)
    {
        const u32 len = Slen(raw);
        const char* const* words = input ? kInput : kButton;
        const u32 count = input ? sizeof(kInput) / sizeof(kInput[0]) : sizeof(kButton) / sizeof(kButton[0]);
        for (u32 i = 0; i < count; ++i)
            if (EqualsNoCase(raw, len, words[i]))
                found = words[i];
    }
    return js::MakeStrVal(I.arena, found, Slen(found));
}

Result<JsValue> ReadMirror(Interp& I, const DomCtx& ctx, const Node* node, const MirrorRow& row)
{
    const char* raw = ReadAttr(I, node, row.attr);
    switch (row.kind)
    {
    case Mirror::Bool:
        return JsValue::Bool(raw != nullptr);
    case Mirror::Int:
    {
        i32 v = 0;
        if (raw && ParseHtmlInt(raw, v) && (row.fallback != 1 || v > 0 || StrEqual(row.attr, "start")))
            return JsValue::Int(v);
        // What the user can reach with Tab has index 0 without an attribute.
        const bool focusable =
            StrEqual(row.attr, "tabindex") && (InWords("button input select textarea iframe", node->tag) ||
                                               (InWords("a area", node->tag) && ReadAttr(I, node, "href") != nullptr));
        return JsValue::Int(focusable ? 0 : row.fallback);
    }
    case Mirror::Url:
        if (raw)
            return ReadUrl(I, ctx, raw);
        break;
    case Mirror::Type:
        return ReadType(I, node, raw);
    case Mirror::Text:
        break;
    }
    return js::MakeStrVal(I.arena, raw ? raw : "", Slen(raw));
}

Result<void> WriteMirror(Interp& I, DomCtx& ctx, Node* node, const MirrorRow& row, const JsValue& v)
{
    const u32 attrLen = Slen(row.attr);
    if (row.kind == Mirror::Bool)
    {
        if (!js::ToBoolean(v))
            RemoveAttributeOf(I, ctx, node, row.attr);
        else if (ReadAttr(I, node, row.attr) == nullptr && !SetAttribute(I, ctx, node, row.attr, attrLen, "", 0))
            return Err{ErrorCode::OutOfMemory};
        return {};
    }
    JsValue text = v;
    if (row.kind == Mirror::Int)
    {
        JS_TRY_ASSIGN(const JsValue num, js::ToNumber(I, v));
        text = JsValue::Int(static_cast<i32>(js::NumToU32(num)));
    }
    JS_TRY_ASSIGN(const js::JsString* s, js::ToJsStringResult(I, text));
    if (!SetAttribute(I, ctx, node, row.attr, attrLen, s->data, s->len))
        return Err{ErrorCode::OutOfMemory};
    return {};
}

// ---- event handlers ----

// The events that have an `on...` property. The browser delivers the mouse
// events and keydown; a script can dispatch any of them.
constexpr const char* kHandlerEvents[] = {
    "click",      "dblclick",    "mousedown",   "mouseup",   "mousemove",   "mouseover", "mouseout",   "mouseenter",
    "mouseleave", "wheel",       "contextmenu", "keydown",   "keyup",       "keypress",  "input",      "change",
    "submit",     "reset",       "invalid",     "focus",     "blur",        "load",      "error",      "abort",
    "scroll",     "resize",      "select",      "toggle",    "copy",        "cut",       "paste",      "drag",
    "dragstart",  "dragend",     "dragenter",   "dragleave", "dragover",    "drop",      "touchstart", "touchmove",
    "touchend",   "touchcancel", "pointerdown", "pointerup", "pointermove", "play",      "pause",      "ended"};
constexpr u32 kMaxHandlerName = 32; // "on" + the longest name + NUL

const char* HandlerEvent(const char* type, u32 len)
{
    for (const char* e : kHandlerEvents)
        if (KeyIs(type, len, e))
            return e;
    return nullptr;
}

// The event of an "on..." name, or nullptr.
const char* HandlerEventOfName(const char* name, u32 len)
{
    return (len > 2 && name[0] == 'o' && name[1] == 'n') ? HandlerEvent(name + 2, len - 2) : nullptr;
}

// The text of the `on<event>` attribute, or nullptr. With `I` the look at the
// attributes is charged to the script.
const char* HandlerAttr(Interp* I, const Node* node, const char* event)
{
    char name[kMaxHandlerName] = {'o', 'n'};
    const u32 len = Slen(event);
    if (node->kind != NodeKind::Element || len + 3 > kMaxHandlerName)
        return nullptr;
    for (u32 i = 0; i < len; ++i)
        name[2 + i] = event[i];
    return I ? ReadAttr(*I, node, name) : node->GetAttr(name);
}

Listener* FindHandler(const DomCtx& ctx, const Node* node, const char* event)
{
    for (u32 i = 0; i < ctx.listenerCount; ++i)
    {
        Listener& l = ctx.listeners[i];
        if (l.live && l.handler && l.node == node && StrEqual(l.type, event))
            return &l;
    }
    return nullptr;
}

// A new handler slot. One that comes from the page's markup was there before
// any script ran, so it goes in front of the listeners that scripts added.
// GAP: also for an attribute that a script set later -- revisit when a page
// depends on that order.
Listener* AddHandlerSlot(Interp& I, DomCtx& ctx, Node* node, const char* event, js::JsFunction* fn, bool fromMarkup)
{
    Listener* slot = ReserveListener(I, ctx);
    if (!slot)
        return nullptr;
    Listener added{};
    added.node = node;
    added.type = event;
    added.fn = fn;
    added.live = true;
    added.handler = true;
    if (fromMarkup && ctx.dispatchDepth == 0) // a running dispatch walks the table by index
    {
        for (; slot != ctx.listeners; --slot)
            *slot = *(slot - 1);
    }
    *slot = added;
    return slot;
}

// `onclick="body"` as `function(event) { body }`, or nullptr when the text is
// no function body (or memory is short, which the parser does not tell apart).
js::JsFunction* CompileHandler(Interp& I, const char* event, const char* body)
{
    static constexpr char kHead[] = "(function(event){\n";
    static constexpr char kTail[] = "\n})"; // on its own line: the body may end in a comment
    const u32 headLen = sizeof(kHead) - 1;
    const u32 tailLen = sizeof(kTail) - 1;
    const u32 bodyLen = Slen(body);
    const u32 len = headLen + bodyLen + tailLen;
    char* src = static_cast<char*>(I.arena.Alloc(static_cast<u64>(len) + 1, 1));
    if (!src)
        return nullptr;
    I.ChargeBulk(bodyLen / js::kBulkBytesPerItem);
    memcpy(src, kHead, headLen);
    memcpy(src + headLen, body, bodyLen);
    memcpy(src + headLen + bodyLen, kTail, tailLen);
    const js::ParseResult pr = js::ParseScript(src, len, I.arena, false);
    // A body like "}) (function(){" closes the wrapper early: not one function.
    const js::AstNode* stmt = pr.ok && pr.program && pr.program->kidCount == 1 ? pr.program->kids[0] : nullptr;
    const js::AstNode* fnNode = stmt && stmt->kind == js::Ast::ExprStmt ? stmt->a : nullptr;
    if (!fnNode || fnNode->kind != js::Ast::Function)
        return nullptr;
    js::JsFunction* fn = I.arena.New<js::JsFunction>();
    if (!fn)
        return nullptr;
    fn->node = fnNode;
    fn->closure = I.global;
    fn->name = event;
    return fn;
}

// The handler slot of (node, event), compiling the attribute when it has not
// been. nullptr: neither property nor attribute, or the listener table is full.
Listener* HandlerSlot(Interp& I, DomCtx& ctx, Node* node, const char* event)
{
    I.ChargeBulk(1u + static_cast<u64>(ctx.listenerCount));
    if (Listener* l = FindHandler(ctx, node, event))
        return l;
    const char* body = HandlerAttr(&I, node, event);
    if (!body)
        return nullptr;
    // The slot first: without one every event would compile the text again.
    Listener* slot = AddHandlerSlot(I, ctx, node, event, nullptr, true);
    if (!slot)
        return nullptr;
    slot->fn = CompileHandler(I, event, body);
    if (!slot->fn)
    {
        I.console.PutZ("[web] on");
        I.console.PutZ(event);
        I.console.PutZ("=\"...\" is not run: syntax error or no memory\n");
    }
    return slot;
}

void WriteHandler(Interp& I, DomCtx& ctx, Node* node, const char* event, js::JsFunction* fn)
{
    const bool hasAttr = HandlerAttr(&I, node, event) != nullptr;
    I.ChargeBulk(1u + static_cast<u64>(ctx.listenerCount));
    Listener* l = FindHandler(ctx, node, event);
    if (l && (fn || hasAttr))
    {
        if (fn)
            ctx.js->RetainOutside(fn); // DP-13: the table is outside every scope
        l->fn = fn;                    // an empty slot keeps the attribute from coming back
    }
    else if (l)
    {
        l->live = false;
    }
    else if (fn || hasAttr)
    {
        (void)AddHandlerSlot(I, ctx, node, event, fn, hasAttr);
    }
}

// ---- insertion methods ----

NodeBind* ArgNode(const JsValue* args, u32 argc, u32 i, const void* nctx)
{
    return i < argc ? NodeOf(args[i], nctx) : nullptr;
}

bool ArgsName(const JsValue* args, u32 argc, const void* nctx, const Node* node)
{
    for (u32 i = 0; i < argc; ++i)
        if (const NodeBind* nb = NodeOf(args[i], nctx); nb && nb->node == node)
            return true;
    return false;
}

// DOM "convert nodes into a node": strings become Text; several arguments are
// collected in a fragment. nullptr for no arguments.
Result<Node*> NodesFromArgs(Interp& I, DomCtx& ctx, const JsValue* args, u32 argc)
{
    Node* fragment = nullptr;
    if (argc > 1)
    {
        fragment = NewFragment(ctx);
        if (!fragment)
            return Err{ErrorCode::OutOfMemory};
    }
    for (u32 i = 0; i < argc; ++i)
    {
        Node* n = nullptr;
        if (const NodeBind* nb = NodeOf(args[i], &ctx))
        {
            n = nb->node;
        }
        else
        {
            JS_TRY_ASSIGN(const js::JsString* s, js::ToJsStringResult(I, args[i]));
            n = NewTextNode(ctx, s->data, s->len);
            if (!n)
                return Err{ErrorCode::OutOfMemory};
        }
        if (!fragment)
            return n;
        JS_TRY(InsertChecked(I, ctx, fragment, n, nullptr));
    }
    return fragment;
}

bool IsParentNode(const Node* n)
{
    return n->kind == NodeKind::Element || n->kind == NodeKind::Document || n->kind == NodeKind::DocumentFragment;
}

bool IsChildNode(const Node* n)
{
    return n->kind == NodeKind::Element || n->kind == NodeKind::Text || n->kind == NodeKind::Comment;
}

Result<JsValue> InsertArgsAt(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx, bool atEnd)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb || !IsParentNode(nb->node))
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(Node * node, NodesFromArgs(I, *nb->ctx, args, argc));
    if (node)
        JS_TRY(InsertChecked(I, *nb->ctx, nb->node, node, atEnd ? nullptr : nb->node->firstChild));
    return JsValue::Undefined();
}

Result<JsValue> MAppend(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    return InsertArgsAt(I, recv, args, argc, nctx, true);
}

Result<JsValue> MPrepend(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    return InsertArgsAt(I, recv, args, argc, nctx, false);
}

Result<JsValue> MReplaceChildren(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb || !IsParentNode(nb->node))
        return IllegalInvocation(I);
    DomCtx& ctx = *nb->ctx;
    Node* self = nb->node;
    JS_TRY_ASSIGN(Node * node, NodesFromArgs(I, ctx, args, argc));
    if (node && node->parent == self)
        DetachNode(I, ctx, node);
    // Behind the old children first: a refused insertion leaves them in place.
    Node* oldLast = self->lastChild;
    if (node)
        JS_TRY(InsertChecked(I, ctx, self, node, nullptr));
    for (bool more = oldLast != nullptr; more;)
    {
        Node* child = self->firstChild;
        more = child != oldLast;
        DetachNode(I, ctx, child);
    }
    return JsValue::Undefined();
}

enum class Beside : u8
{
    Before,
    After,
    Instead,
};

// before() / after() / replaceWith(): the place is found among the siblings
// that are not arguments themselves, because the arguments move first.
Result<JsValue> InsertBeside(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx, Beside where)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb || !IsChildNode(nb->node))
        return IllegalInvocation(I);
    DomCtx& ctx = *nb->ctx;
    Node* self = nb->node;
    Node* parent = self->parent;
    if (!parent)
        return JsValue::Undefined();
    Node* ref = nullptr;
    if (where == Beside::Before)
    {
        Node* previous = nullptr;
        for (Node* c = parent->firstChild; c && c != self; c = c->nextSibling)
        {
            I.ChargeBulk(1u + argc);
            if (!ArgsName(args, argc, nctx, c))
                previous = c;
        }
        JS_TRY_ASSIGN(Node * node, NodesFromArgs(I, ctx, args, argc));
        ref = previous ? previous->nextSibling : parent->firstChild;
        if (node)
            JS_TRY(InsertChecked(I, ctx, parent, node, ref));
        return JsValue::Undefined();
    }
    for (ref = self->nextSibling; ref && ArgsName(args, argc, nctx, ref); ref = ref->nextSibling)
        I.ChargeBulk(1u + argc);
    JS_TRY_ASSIGN(Node * node, NodesFromArgs(I, ctx, args, argc));
    if (node == self)
    {
        if (where == Beside::After)
            JS_TRY(InsertChecked(I, ctx, parent, node, ref));
        return JsValue::Undefined();
    }
    if (node)
        JS_TRY(InsertChecked(I, ctx, parent, node, ref));
    if (where == Beside::Instead && self->parent == parent && !ArgsName(args, argc, nctx, self))
        DetachNode(I, ctx, self);
    return JsValue::Undefined();
}

Result<JsValue> MBefore(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    return InsertBeside(I, recv, args, argc, nctx, Beside::Before);
}

Result<JsValue> MAfter(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    return InsertBeside(I, recv, args, argc, nctx, Beside::After);
}

Result<JsValue> MReplaceWith(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    return InsertBeside(I, recv, args, argc, nctx, Beside::Instead);
}

// The parent and the following sibling that an insertAdjacent* position names.
// `parent` is nullptr for a place beside an element that has no parent.
struct AdjacentPlace
{
    Node* parent = nullptr;
    Node* ref = nullptr;
};

Result<AdjacentPlace> FindAdjacent(Interp& I, Node* el, const JsValue* args, u32 argc)
{
    JS_TRY_ASSIGN(const js::JsString* where, ArgStr(I, args, argc, 0));
    if (EqualsNoCase(where->data, where->len, "beforebegin"))
        return AdjacentPlace{el->parent, el};
    if (EqualsNoCase(where->data, where->len, "afterbegin"))
        return AdjacentPlace{el, el->firstChild};
    if (EqualsNoCase(where->data, where->len, "beforeend"))
        return AdjacentPlace{el, nullptr};
    if (EqualsNoCase(where->data, where->len, "afterend"))
        return AdjacentPlace{el->parent, el->nextSibling};
    const Result<JsValue> e =
        js::ThrowError(I, "SyntaxError", "The position is not beforebegin, afterbegin, beforeend or afterend");
    return Err{e.error()};
}

Result<JsValue> MInsertAdjacentHtml(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb || nb->node->kind != NodeKind::Element)
        return IllegalInvocation(I);
    DomCtx& ctx = *nb->ctx;
    JS_TRY_ASSIGN(const AdjacentPlace place, FindAdjacent(I, nb->node, args, argc));
    if (!place.parent || place.parent->kind == NodeKind::Document)
        return js::ThrowError(I, "NoModificationAllowedError", "The element has no parent element");
    JS_TRY_ASSIGN(const js::JsString* html, ArgStr(I, args, argc, 1));
    I.ChargeBulk(html->len / js::kBulkBytesPerItem);
    Node* parsed = ParseHtmlFragment(html->data, html->len, *ctx.dom, place.parent->tag);
    if (!parsed)
        return Err{ErrorCode::OutOfMemory};
    while (Node* child = parsed->firstChild)
        JS_TRY(InsertChecked(I, ctx, place.parent, child, place.ref));
    return JsValue::Undefined();
}

Result<JsValue> MInsertAdjacentElement(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb || nb->node->kind != NodeKind::Element)
        return IllegalInvocation(I);
    NodeBind* child = ArgNode(args, argc, 1, nctx);
    if (!child || child->node->kind != NodeKind::Element)
        return NotANode(I);
    JS_TRY_ASSIGN(const AdjacentPlace place, FindAdjacent(I, nb->node, args, argc));
    if (!place.parent)
        return JsValue::Null();
    JS_TRY(InsertChecked(I, *nb->ctx, place.parent, child->node, place.ref));
    return args[1];
}

Result<JsValue> MInsertAdjacentText(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb || nb->node->kind != NodeKind::Element)
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(const AdjacentPlace place, FindAdjacent(I, nb->node, args, argc));
    JS_TRY_ASSIGN(const js::JsString* text, ArgStr(I, args, argc, 1));
    if (!place.parent)
        return JsValue::Undefined();
    Node* node = NewTextNode(*nb->ctx, text->data, text->len);
    if (!node)
        return Err{ErrorCode::OutOfMemory};
    JS_TRY(InsertChecked(I, *nb->ctx, place.parent, node, place.ref));
    return JsValue::Undefined();
}

Result<JsValue> MCreateDocumentFragment(Interp& I, const JsValue& recv, const JsValue*, u32, void* nctx)
{
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb || nb->node->kind != NodeKind::Document)
        return IllegalInvocation(I);
    Node* fragment = NewFragment(*nb->ctx);
    if (!fragment)
        return Err{ErrorCode::OutOfMemory};
    return WrapDomNode(*nb->ctx, fragment);
}

struct MethodRow
{
    const char* name;
    js::JsNativeCall call;
};
constexpr MethodRow kParentMethods[] = {
    {"append", MAppend}, {"prepend", MPrepend}, {"replaceChildren", MReplaceChildren}};
constexpr MethodRow kChildMethods[] = {{"before", MBefore}, {"after", MAfter}, {"replaceWith", MReplaceWith}};
constexpr MethodRow kElementMethods[] = {{"insertAdjacentHTML", MInsertAdjacentHtml},
                                         {"insertAdjacentElement", MInsertAdjacentElement},
                                         {"insertAdjacentText", MInsertAdjacentText}};
constexpr MethodRow kDocumentMethods[] = {{"createDocumentFragment", MCreateDocumentFragment}};

template <u32 N> bool FindMethod(DomCtx& ctx, const MethodRow (&rows)[N], const char* key, u32 keyLen, JsValue& out)
{
    for (const MethodRow& m : rows)
    {
        if (KeyIs(key, keyLen, m.name))
        {
            out = Method(ctx, m.call, m.name);
            return true;
        }
    }
    return false;
}

// ---- node facts ----

Result<JsValue> NodeNameOf(Interp& I, DomCtx& ctx, const Node* node)
{
    const char* fixed = node->kind == NodeKind::Text               ? "#text"
                        : node->kind == NodeKind::Comment          ? "#comment"
                        : node->kind == NodeKind::Document         ? "#document"
                        : node->kind == NodeKind::DocumentFragment ? "#document-fragment"
                                                                   : nullptr;
    if (fixed)
        return js::MakeStrVal(I.arena, fixed, Slen(fixed));
    char stackBuf[64];
    const u32 len = Slen(node->tag);
    char* up = ScratchChars(ctx, stackBuf, sizeof(stackBuf), len + 1);
    if (!up)
        return Err{ErrorCode::OutOfMemory};
    for (u32 i = 0; i < len; ++i)
        up[i] = (node->tag[i] >= 'a' && node->tag[i] <= 'z') ? static_cast<char>(node->tag[i] - 32) : node->tag[i];
    return js::MakeStrVal(I.arena, up, len);
}

i64 NodeTypeOf(const Node* node)
{
    switch (node->kind)
    {
    case NodeKind::Element:
        return 1;
    case NodeKind::Text:
        return 3;
    case NodeKind::Comment:
        return 8;
    case NodeKind::Document:
        return 9;
    case NodeKind::DocumentFragment:
        return 11;
    }
    return 1;
}

bool IsCharacterData(const Node* node)
{
    return node->kind == NodeKind::Text || node->kind == NodeKind::Comment;
}

} // namespace

namespace js_dom_detail
{

Result<bool> DomPropGet(Interp& I, DomCtx& ctx, Node* node, const char* key, u32 keyLen, JsValue& out)
{
    if (IsCharacterData(node) &&
        (KeyIs(key, keyLen, "nodeValue") || KeyIs(key, keyLen, "data") || KeyIs(key, keyLen, "textContent")))
    {
        JS_TRY_ASSIGN(out, js::MakeStrVal(I.arena, node->text ? node->text : "", Slen(node->text)));
        return true;
    }
    if (KeyIs(key, keyLen, "nodeType"))
    {
        out = JsValue::Int(NodeTypeOf(node));
        return true;
    }
    if (KeyIs(key, keyLen, "nodeName"))
    {
        JS_TRY_ASSIGN(out, NodeNameOf(I, ctx, node));
        return true;
    }
    if (KeyIs(key, keyLen, "nodeValue"))
    {
        out = JsValue::Null();
        return true;
    }
    if (KeyIs(key, keyLen, "ownerDocument"))
    {
        out = node->kind == NodeKind::Document ? JsValue::Null() : WrapDomNode(ctx, ctx.doc);
        return true;
    }
    if (const MirrorRow* row = FindMirror(node, key, keyLen))
    {
        JS_TRY_ASSIGN(out, ReadMirror(I, ctx, node, *row));
        return true;
    }
    if (const char* event = IsParentNode(node) ? HandlerEventOfName(key, keyLen) : nullptr)
    {
        const Listener* l = HandlerSlot(I, ctx, node, event);
        out = l && l->fn ? JsValue::Fn(l->fn) : JsValue::Null();
        return true;
    }
    return (IsParentNode(node) && FindMethod(ctx, kParentMethods, key, keyLen, out)) ||
           (IsChildNode(node) && FindMethod(ctx, kChildMethods, key, keyLen, out)) ||
           (node->kind == NodeKind::Element && FindMethod(ctx, kElementMethods, key, keyLen, out)) ||
           (node->kind == NodeKind::Document && FindMethod(ctx, kDocumentMethods, key, keyLen, out));
}

Result<bool> DomPropSet(Interp& I, DomCtx& ctx, Node* node, const char* key, u32 keyLen, const JsValue& v)
{
    if (IsCharacterData(node) &&
        (KeyIs(key, keyLen, "nodeValue") || KeyIs(key, keyLen, "data") || KeyIs(key, keyLen, "textContent")))
    {
        const char* text = "";
        u32 len = 0;
        if (v.type != JsType::Null)
        {
            JS_TRY_ASSIGN(const js::JsString* s, js::ToJsStringResult(I, v));
            text = s->data;
            len = s->len;
        }
        const char* copy = ctx.dom->CopyString(text, len);
        if (!copy)
            return Err{ErrorCode::OutOfMemory};
        node->text = copy;
        ctx.domMutated = true;
        return true;
    }
    if (KeyIs(key, keyLen, "nodeType") || KeyIs(key, keyLen, "nodeName") || KeyIs(key, keyLen, "nodeValue") ||
        KeyIs(key, keyLen, "ownerDocument"))
        return true; // read-only: a write is ignored
    if (const MirrorRow* row = FindMirror(node, key, keyLen))
    {
        JS_TRY(WriteMirror(I, ctx, node, *row, v));
        return true;
    }
    if (const char* event = IsParentNode(node) ? HandlerEventOfName(key, keyLen) : nullptr)
    {
        WriteHandler(I, ctx, node, event, v.IsCallable() ? v.as.fn : nullptr);
        return true;
    }
    return false;
}

void CompileHandlersOnPath(Interp& I, DomCtx& ctx, Node* target, const char* type)
{
    const char* event = HandlerEvent(type, Slen(type));
    if (!event)
        return;
    u32 guard = 0;
    for (Node* n = target; n && guard <= Arena::kMaxNodes; n = n->parent, ++guard)
        if (HandlerAttr(&I, n, event))
            (void)HandlerSlot(I, ctx, n, event);
    I.ChargeBulk(guard);
}

void HandlerAttrChanged(DomCtx& ctx, const Node* node, const char* attr)
{
    const char* event = HandlerEventOfName(attr, Slen(attr));
    if (Listener* l = event ? FindHandler(ctx, node, event) : nullptr)
        l->live = false; // the attribute, if there is one now, compiles afresh
}

bool PathHasHandlerAttr(const DomCtx& ctx, const Node* target, const char* type)
{
    const char* event = HandlerEvent(type, Slen(type));
    if (!event)
        return false;
    u32 guard = 0;
    for (const Node* n = target; n && guard <= Arena::kMaxNodes; n = n->parent, ++guard)
        if (HandlerAttr(nullptr, n, event) && !FindHandler(ctx, n, event))
            return true;
    return false;
}

} // namespace js_dom_detail

} // namespace duetos::web
