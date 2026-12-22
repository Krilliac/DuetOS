#include "web/js_dom_internal.h"

#include "util/string.h"
#include "web/css.h"
#include "web/display_list.h"
#include "web/js/interp.h"
#include "web/js/object.h"
#include "web/stack_guard.h"

/*
 * DuetOS - kernel/web: CSSOM-lite JS DOM bindings, split out of js_dom.cpp.
 *
 *   - element.style: a live facade over the inline `style` attribute
 *     (camelCase property get/set, cssText, getPropertyValue / setProperty /
 *     removeProperty). Writes go through SetAttribute, so they mark the page
 *     dirty and the browser re-lays out.
 *   - element.dataset: a live facade over `data-*` attributes.
 *   - getBoundingClientRect / offset* / client* and window.getComputedStyle
 *     over the browser's last published layout (JsDomContextSetLayout).
 *
 * Shared types and helpers (DomCtx, NodeBind, SetAttribute, Method, ...) come
 * from js_dom_internal.h. Context: kernel; every entry runs under the lock that
 * serialises the owning context's JS (the browser's CompositorLock). No
 * allocation beyond the context's JS arena; no global state.
 */

namespace duetos::web
{

using namespace duetos::core;
using namespace js_dom_detail;
using duetos::web::js::Interp;
using duetos::web::js::JsObject;
using duetos::web::js::JsValue;

namespace
{

// ---------------------------------------------------------------------------
// element.style / element.dataset facades (CSSOM-lite). Both are live views
// over an attribute of the owner element: `style` over the inline `style`
// declaration list, `dataset` over `data-*` attributes. Writes go through
// SetAttribute, so they mark the document dirty and the browser re-lays out.
// GAP: no shorthand expansion, no !important, no value validation or
// serialization; `delete el.dataset.x` is not supported.
// ---------------------------------------------------------------------------

// "backgroundColor" -> "background-color" (and "data-" prefix handled by the caller).
// Returns the kebab length, or 0 when it does not fit `cap` (incl. NUL).
u32 CamelToKebab(const char* key, u32 len, char* out, u32 cap)
{
    u32 n = 0;
    for (u32 i = 0; i < len; ++i)
    {
        const char c = key[i];
        if (c >= 'A' && c <= 'Z')
        {
            if (n + 2 >= cap)
                return 0;
            out[n++] = '-';
            out[n++] = static_cast<char>(c - 'A' + 'a');
        }
        else
        {
            if (n + 1 >= cap)
                return 0;
            out[n++] = c;
        }
    }
    out[n] = '\0';
    return n;
}

bool IsSpaceCh(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

// One "name: value" declaration inside a style attribute.
struct StyleDecl
{
    const char* name;
    u32 nameLen;
    const char* val;
    u32 valLen;
    const char* end; // one past the terminating ';' (or the end of the attribute)
};

// Parse the next declaration at `p` (end-of-string safe). False only when the
// attribute is exhausted. A declaration with an empty name (`:x`) is returned with
// nameLen == 0 so callers skip it and keep going.
bool NextStyleDecl(const char*& p, StyleDecl& d)
{
    while (*p != '\0' && (*p == ';' || IsSpaceCh(*p)))
        ++p;
    if (*p == '\0')
        return false;
    const char* ns = p;
    while (*p != '\0' && *p != ':' && *p != ';')
        ++p;
    const char* ne = p;
    while (ne > ns && IsSpaceCh(ne[-1]))
        --ne;
    const char* vs = p;
    const char* ve = p;
    if (*p == ':')
    {
        ++p;
        while (*p != '\0' && IsSpaceCh(*p))
            ++p;
        vs = p;
        while (*p != '\0' && *p != ';')
            ++p;
        ve = p;
        while (ve > vs && IsSpaceCh(ve[-1]))
            --ve;
    }
    if (*p == ';')
        ++p;
    d.name = ns;
    d.nameLen = static_cast<u32>(ne - ns);
    d.val = vs;
    d.valLen = static_cast<u32>(ve - vs);
    d.end = p;
    return true;
}

bool NameEq(const StyleDecl& d, const char* name, u32 nameLen)
{
    if (d.nameLen != nameLen)
        return false;
    for (u32 i = 0; i < nameLen; ++i)
    {
        char a = d.name[i];
        if (a >= 'A' && a <= 'Z')
            a = static_cast<char>(a - 'A' + 'a');
        if (a != name[i])
            return false;
    }
    return true;
}

// Rewrite the style attribute: drop every declaration named `name`, then append
// "name: val;" unless `val` is empty (which deletes the property).
bool StyleWrite(Interp& I, DomCtx& ctx, Node* el, const char* name, u32 nameLen, const char* val, u32 valLen)
{
    const char* cur = ReadAttr(I, el, "style");
    // Exact size: every kept declaration is "name: val;" plus one joining space.
    u64 need = 1; // NUL
    if (cur)
    {
        const char* p = cur;
        StyleDecl d{};
        while (NextStyleDecl(p, d))
        {
            if (d.nameLen == 0 || NameEq(d, name, nameLen))
                continue;
            need += static_cast<u64>(d.nameLen) + d.valLen + 4;
        }
    }
    if (valLen != 0)
        need += static_cast<u64>(nameLen) + valLen + 4;
    need += 1; // the joining space is counted per declaration; one spare byte for slack
    char* buf = static_cast<char*>(ctx.js->Alloc(need, 1));
    if (!buf)
        return false;
    const u64 cap = need;
    u64 n = 0;
    // Every store goes through Put: a sizing bug fails the write instead of corrupting memory.
    bool ok = true;
    auto Put = [&](char c)
    {
        if (n + 1 >= cap)
        {
            ok = false;
            return;
        }
        buf[n++] = c;
    };
    auto PutDecl = [&](const char* nm, u32 nl, const char* vl, u32 vlen)
    {
        if (n != 0)
            Put(' ');
        for (u32 i = 0; i < nl; ++i)
            Put(nm[i]);
        Put(':');
        Put(' ');
        for (u32 i = 0; i < vlen; ++i)
            Put(vl[i]);
        Put(';');
    };
    if (cur)
    {
        const char* p = cur;
        StyleDecl d{};
        while (NextStyleDecl(p, d))
        {
            if (d.nameLen == 0 || NameEq(d, name, nameLen))
                continue;
            PutDecl(d.name, d.nameLen, d.val, d.valLen);
        }
    }
    if (valLen != 0)
        PutDecl(name, nameLen, val, valLen);
    if (!ok)
        return false;
    buf[n] = '\0';
    return SetAttribute(I, ctx, el, "style", 5, buf, static_cast<u32>(n));
}

// The declared value of `name` (kebab-case) as a JS string; "" when absent.
JsValue StyleRead(Interp& I, const Node* el, const char* name, u32 nameLen)
{
    const char* cur = ReadAttr(I, el, "style");
    if (cur)
    {
        const char* p = cur;
        StyleDecl d{};
        const char* hit = nullptr;
        u32 hitLen = 0;
        while (NextStyleDecl(p, d))
        {
            if (d.nameLen != 0 && NameEq(d, name, nameLen))
            {
                hit = d.val; // the last declaration wins
                hitLen = d.valLen;
            }
        }
        if (hit)
            return JsValue::Str(js::MakeString(I.arena, hit, hitLen));
    }
    return JsValue::Str(js::MakeString(I.arena, "", 0));
}

// Keys on the style facade that are not CSS properties (fall through to Object.prototype).
bool IsReservedFacadeKey(const char* key, u32 keyLen)
{
    static const char* const kReserved[] = {"toString",
                                            "valueOf",
                                            "constructor",
                                            "hasOwnProperty",
                                            "toLocaleString",
                                            "isPrototypeOf",
                                            "propertyIsEnumerable",
                                            "length",
                                            "then"};
    for (const char* r : kReserved)
        if (KeyIs(key, keyLen, r))
            return true;
    return false;
}

// A camelCase CSS property key: ASCII letters only, bounded.
bool IsStylePropKey(const char* key, u32 keyLen)
{
    if (keyLen == 0 || keyLen > 48 || IsReservedFacadeKey(key, keyLen))
        return false;
    for (u32 i = 0; i < keyLen; ++i)
        if (!((key[i] >= 'a' && key[i] <= 'z') || (key[i] >= 'A' && key[i] <= 'Z')))
            return false;
    return true;
}

Result<JsValue> MStyleGetPropertyValue(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = StyleOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(js::JsString * name, ArgStr(I, args, argc, 0));
    return StyleRead(I, nb->node, name->data, name->len);
}

Result<JsValue> MStyleSetProperty(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = StyleOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(js::JsString * name, ArgStr(I, args, argc, 0));
    JS_TRY_ASSIGN(js::JsString * val, ArgStr(I, args, argc, 1));
    if (!StyleWrite(I, *nb->ctx, nb->node, name->data, name->len, val->data, val->len))
        return Err{ErrorCode::OutOfMemory};
    return JsValue::Undefined();
}

Result<JsValue> MStyleRemoveProperty(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = StyleOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    JS_TRY_ASSIGN(js::JsString * name, ArgStr(I, args, argc, 0));
    const JsValue old = StyleRead(I, nb->node, name->data, name->len);
    if (!StyleWrite(I, *nb->ctx, nb->node, name->data, name->len, "", 0))
        return Err{ErrorCode::OutOfMemory};
    return old;
}

Result<JsValue> StyleHostGet(Interp& I, JsObject* self, const char* key, u32 keyLen)
{
    auto* nb = static_cast<NodeBind*>(js::ObjHostData(self, js::JsHostKind::DomStyle));
    if (!nb)
        return JsValue::Undefined();
    DomCtx& ctx = *nb->ctx;
    if (KeyIs(key, keyLen, "getPropertyValue"))
        return Method(ctx, MStyleGetPropertyValue, "getPropertyValue");
    if (KeyIs(key, keyLen, "setProperty"))
        return Method(ctx, MStyleSetProperty, "setProperty");
    if (KeyIs(key, keyLen, "removeProperty"))
        return Method(ctx, MStyleRemoveProperty, "removeProperty");
    if (KeyIs(key, keyLen, "cssText"))
    {
        const char* v = ReadAttr(I, nb->node, "style");
        return JsValue::Str(js::MakeString(I.arena, v ? v : "", Slen(v)));
    }
    if (!IsStylePropKey(key, keyLen))
        return JsValue::Undefined();
    char kebab[112];
    const u32 kl = CamelToKebab(key, keyLen, kebab, sizeof(kebab));
    if (kl == 0)
        return JsValue::Undefined();
    return StyleRead(I, nb->node, kebab, kl);
}

Result<bool> StyleHostSet(Interp& I, JsObject* self, const char* key, u32 keyLen, const JsValue& v)
{
    auto* nb = static_cast<NodeBind*>(js::ObjHostData(self, js::JsHostKind::DomStyle));
    if (!nb)
        return false;
    DomCtx& ctx = *nb->ctx;
    if (KeyIs(key, keyLen, "cssText"))
    {
        JS_TRY_ASSIGN(js::JsString * str, js::ToJsStringResult(I, v));
        return SetAttribute(I, ctx, nb->node, "style", 5, str->data, str->len) ? Result<bool>{true}
                                                                               : Err{ErrorCode::OutOfMemory};
    }
    if (!IsStylePropKey(key, keyLen))
        return false;
    char kebab[112];
    const u32 kl = CamelToKebab(key, keyLen, kebab, sizeof(kebab));
    if (kl == 0)
        return false;
    JS_TRY_ASSIGN(js::JsString * str, js::ToJsStringResult(I, v));
    return StyleWrite(I, ctx, nb->node, kebab, kl, str->data, str->len) ? Result<bool>{true}
                                                                        : Err{ErrorCode::OutOfMemory};
}

} // namespace

namespace js_dom_detail
{

JsValue MakeStyleFacade(DomCtx& ctx, NodeBind* owner)
{
    JsObject* o = js::ObjNew(*ctx.js, false);
    if (!o)
        return JsValue::Undefined();
    js::ObjSetHost(o, js::JsHostKind::DomStyle, owner, StyleHostGet, StyleHostSet);
    return JsValue::Obj(o);
}

} // namespace js_dom_detail

namespace
{

// dataset: "fooBar" <-> attribute "data-foo-bar".
Result<JsValue> DatasetHostGet(Interp& I, JsObject* self, const char* key, u32 keyLen)
{
    auto* nb = static_cast<NodeBind*>(js::ObjHostData(self, js::JsHostKind::DomDataset));
    if (!nb || IsReservedFacadeKey(key, keyLen))
        return JsValue::Undefined();
    char attr[120] = "data-";
    const u32 kl = CamelToKebab(key, keyLen, attr + 5, sizeof(attr) - 5);
    if (kl == 0)
        return JsValue::Undefined();
    const char* v = ReadAttr(I, nb->node, attr);
    if (v == nullptr)
        return JsValue::Undefined();
    return JsValue::Str(js::MakeString(I.arena, v, Slen(v)));
}

Result<bool> DatasetHostSet(Interp& I, JsObject* self, const char* key, u32 keyLen, const JsValue& v)
{
    auto* nb = static_cast<NodeBind*>(js::ObjHostData(self, js::JsHostKind::DomDataset));
    if (!nb || IsReservedFacadeKey(key, keyLen))
        return false;
    char attr[120] = "data-";
    const u32 kl = CamelToKebab(key, keyLen, attr + 5, sizeof(attr) - 5);
    if (kl == 0)
        return false;
    JS_TRY_ASSIGN(js::JsString * str, js::ToJsStringResult(I, v));
    return SetAttribute(I, *nb->ctx, nb->node, attr, 5 + kl, str->data, str->len) ? Result<bool>{true}
                                                                                  : Err{ErrorCode::OutOfMemory};
}

} // namespace

namespace js_dom_detail
{

JsValue MakeDatasetFacade(DomCtx& ctx, NodeBind* owner)
{
    JsObject* o = js::ObjNew(*ctx.js, false);
    if (!o)
        return JsValue::Undefined();
    js::ObjSetHost(o, js::JsHostKind::DomDataset, owner, DatasetHostGet, DatasetHostSet);
    return JsValue::Obj(o);
}

} // namespace js_dom_detail

namespace
{

// ---------------------------------------------------------------------------
// Geometry + computed style over the LAST published layout (CSSOM-lite).
// GAP: no forced synchronous reflow; values reflect the browser's last layout.
// An element that paints nothing itself measures as the union of its
// descendants' boxes; an element with no painted box reports zeros.
// ---------------------------------------------------------------------------

struct ElemBox
{
    bool any = false;
    i64 x0 = 0, y0 = 0, x1 = 0, y1 = 0;
};

// Union of the display items generated by `el` (pass 0: its own items only;
// pass 1 when it has none: its descendants' too). Each examined item and each
// ancestor hop is charged against the interpreter step budget, so a hostile
// loop over a huge list cannot stall the pump.
Result<ElemBox> ElementBox(Interp& I, const DomCtx& ctx, const Node* el)
{
    ElemBox out{};
    const DisplayList* dl = ctx.layout;
    if (dl == nullptr || dl->items == nullptr || el == nullptr)
        return out;
    auto charge = [&](u64 n) -> bool
    {
        if (I.stepBudget < n)
        {
            I.stepBudget = 0;
            return false;
        }
        I.stepBudget -= n;
        return true;
    };
    for (u32 pass = 0; pass < 2 && !out.any; ++pass)
    {
        for (u32 i = 0; i < dl->count; ++i)
        {
            if (!charge(1))
                return Err{ErrorCode::Timeout};
            const DisplayItem& it = dl->items[i];
            if (it.node == nullptr || it.rect.w <= 0 || it.rect.h <= 0)
                continue;
            bool match = (it.node == el);
            if (!match && pass == 1)
            {
                u32 guard = 0;
                for (const Node* p = it.node->parent; p != nullptr && guard < kWebMaxWalkDepth; p = p->parent, ++guard)
                {
                    if (!charge(1))
                        return Err{ErrorCode::Timeout};
                    if (p == el)
                    {
                        match = true;
                        break;
                    }
                }
            }
            if (!match)
                continue;
            const i64 ix0 = it.rect.x, iy0 = it.rect.y;
            const i64 ix1 = ix0 + it.rect.w, iy1 = iy0 + it.rect.h;
            out.x0 = (out.any && out.x0 < ix0) ? out.x0 : ix0;
            out.y0 = (out.any && out.y0 < iy0) ? out.y0 : iy0;
            out.x1 = (out.any && out.x1 > ix1) ? out.x1 : ix1;
            out.y1 = (out.any && out.y1 > iy1) ? out.y1 : iy1;
            out.any = true;
        }
    }
    return out;
}

JsValue NumVal(i64 v)
{
    return JsValue::Int(v);
}

} // namespace

namespace js_dom_detail
{

Result<JsValue> MGetBoundingClientRect(Interp& I, const JsValue& recv, const JsValue* args, u32 argc, void* nctx)
{
    (void)args;
    (void)argc;
    NodeBind* nb = NodeOf(recv, nctx);
    if (!nb)
        return IllegalInvocation(I);
    DomCtx& ctx = *nb->ctx;
    JS_TRY_ASSIGN(ElemBox box, ElementBox(I, ctx, nb->node));
    const i64 x = box.any ? box.x0 : 0;
    const i64 y = box.any ? box.y0 - ctx.layoutScrollY : 0;
    const i64 w = box.any ? box.x1 - box.x0 : 0;
    const i64 h = box.any ? box.y1 - box.y0 : 0;
    JsObject* o = js::ObjNew(*ctx.js, false);
    if (!o)
        return Err{ErrorCode::OutOfMemory};
    struct Field
    {
        const char* name;
        i64 v;
    };
    const Field fields[] = {{"x", x},   {"y", y},    {"width", w},     {"height", h},
                            {"top", y}, {"left", x}, {"right", x + w}, {"bottom", y + h}};
    for (const Field& f : fields)
        if (!js::ObjSet(o, *ctx.js, f.name, Slen(f.name), NumVal(f.v)))
            return Err{ErrorCode::OutOfMemory};
    return JsValue::Obj(o);
}

// offsetWidth / offsetHeight / clientWidth / clientHeight from the last layout.
Result<JsValue> BoxExtent(Interp& I, const DomCtx& ctx, const Node* el, bool width)
{
    JS_TRY_ASSIGN(ElemBox box, ElementBox(I, ctx, el));
    if (!box.any)
        return NumVal(0);
    return NumVal(width ? box.x1 - box.x0 : box.y1 - box.y0);
}

} // namespace js_dom_detail

namespace
{

const ComputedStyle* LayoutStyleOf(const DomCtx& ctx, const Node* el)
{
    if (ctx.layout == nullptr || ctx.layoutStyles.keys == nullptr)
        return nullptr;
    return ctx.layoutStyles.Get(el);
}

const char* DisplayName(Display d)
{
    switch (d)
    {
    case Display::Block:
        return "block";
    case Display::Inline:
        return "inline";
    case Display::InlineBlock:
        return "inline-block";
    case Display::Flex:
        return "flex";
    case Display::InlineFlex:
        return "inline-flex";
    case Display::None:
        return "none";
    case Display::Grid:
        return "grid";
    case Display::InlineGrid:
        return "inline-grid";
    case Display::Table:
        return "table";
    case Display::TableRowGroup:
        return "table-row-group";
    case Display::TableHeaderGroup:
        return "table-header-group";
    case Display::TableFooterGroup:
        return "table-footer-group";
    case Display::TableRow:
        return "table-row";
    case Display::TableCell:
        return "table-cell";
    }
    return "";
}

const char* PositionName(Position p)
{
    switch (p)
    {
    case Position::Static:
        return "static";
    case Position::Relative:
        return "relative";
    case Position::Absolute:
        return "absolute";
    case Position::Fixed:
        return "fixed";
    case Position::Sticky:
        return "sticky";
    }
    return "";
}

// Append decimal `v` (>= 0) to `buf` at `n`; returns the new length.
u32 PutDec(char* buf, u32 n, u32 v)
{
    char tmp[12];
    u32 t = 0;
    if (v == 0)
        tmp[t++] = '0';
    while (v != 0)
    {
        tmp[t++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    }
    while (t != 0)
        buf[n++] = tmp[--t];
    return n;
}

JsValue ColorString(Interp& I, const Color& c)
{
    char buf[40];
    u32 n = 0;
    const char* head = c.a == 255 ? "rgb(" : "rgba(";
    for (const char* p = head; *p != '\0'; ++p)
        buf[n++] = *p;
    n = PutDec(buf, n, c.r);
    buf[n++] = ',';
    buf[n++] = ' ';
    n = PutDec(buf, n, c.g);
    buf[n++] = ',';
    buf[n++] = ' ';
    n = PutDec(buf, n, c.b);
    if (c.a != 255)
    {
        buf[n++] = ',';
        buf[n++] = ' ';
        n = PutDec(buf, n, c.a);
    }
    buf[n++] = ')';
    return JsValue::Str(js::MakeString(I.arena, buf, n));
}

JsValue PxString(Interp& I, i64 v)
{
    char buf[24];
    u32 n = 0;
    if (v < 0)
    {
        buf[n++] = '-';
        v = -v;
    }
    n = PutDec(buf, n, static_cast<u32>(v > 0x7FFFFFFF ? 0x7FFFFFFF : v));
    buf[n++] = 'p';
    buf[n++] = 'x';
    return JsValue::Str(js::MakeString(I.arena, buf, n));
}

// getComputedStyle(el): a read-only view. GAP: computed values beyond display,
// position, color, background-color, font-size, width and height return ''
// (width / height come from the laid-out box) - extend with CSSOM serialization.
Result<JsValue> ComputedStyleHostGet(Interp& I, JsObject* self, const char* key, u32 keyLen)
{
    auto* nb = static_cast<NodeBind*>(js::ObjHostData(self, js::JsHostKind::DomComputedStyle));
    if (!nb)
        return JsValue::Undefined();
    if (KeyIs(key, keyLen, "getPropertyValue"))
        return JsValue::Undefined(); // GAP: only camelCase property reads
    if (!IsStylePropKey(key, keyLen))
        return JsValue::Undefined();
    DomCtx& ctx = *nb->ctx;
    const ComputedStyle* cs = LayoutStyleOf(ctx, nb->node);
    if (KeyIs(key, keyLen, "width") || KeyIs(key, keyLen, "height"))
    {
        JS_TRY_ASSIGN(ElemBox box, ElementBox(I, ctx, nb->node));
        if (!box.any)
            return JsValue::Str(js::MakeString(I.arena, "", 0));
        return PxString(I, KeyIs(key, keyLen, "width") ? box.x1 - box.x0 : box.y1 - box.y0);
    }
    if (cs != nullptr)
    {
        if (KeyIs(key, keyLen, "display"))
            return JsValue::Str(js::MakeString(I.arena, DisplayName(cs->display), Slen(DisplayName(cs->display))));
        if (KeyIs(key, keyLen, "position"))
            return JsValue::Str(js::MakeString(I.arena, PositionName(cs->position), Slen(PositionName(cs->position))));
        if (KeyIs(key, keyLen, "color"))
            return ColorString(I, cs->color);
        if (KeyIs(key, keyLen, "backgroundColor"))
            return ColorString(I, cs->backgroundColor);
        if (KeyIs(key, keyLen, "fontSize"))
            return PxString(I, cs->fontSize);
    }
    return JsValue::Str(js::MakeString(I.arena, "", 0));
}

Result<bool> ComputedStyleHostSet(Interp&, JsObject*, const char*, u32, const JsValue&)
{
    return true; // read-only: writes are swallowed
}

} // namespace

namespace js_dom_detail
{

Result<JsValue> MGetComputedStyle(Interp& I, const JsValue&, const JsValue* args, u32 argc, void* nctx)
{
    NodeBind* nb = NodeOf(ArgOr(args, argc, 0), nctx);
    if (!nb || nb->node->kind != NodeKind::Element)
        return js::ThrowTypeError(I, "getComputedStyle: parameter 1 is not of type 'Element'");
    DomCtx& ctx = *nb->ctx;
    JsObject* o = js::ObjNew(*ctx.js, false);
    if (!o)
        return Err{ErrorCode::OutOfMemory};
    js::ObjSetHost(o, js::JsHostKind::DomComputedStyle, nb, ComputedStyleHostGet, ComputedStyleHostSet);
    return JsValue::Obj(o);
}

} // namespace js_dom_detail

} // namespace duetos::web
