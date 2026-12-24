#include "web/js/interp.h"
#include "web/js/coroutine.h"

#include "mm/frame_allocator.h"
#include "mm/kstack.h"
#include "util/string.h"
#include "web/js/builtins.h"
#include "web/js/collections.h"
#include "web/js/engine.h"
#include "web/js/promise.h"
#include "web/js/utf16.h"
#include "web/stack_guard.h"

/*
 * DuetOS — kernel/web/js: iterative arena-backed JS interpreter VM.
 *
 * All JS-to-JS calls and AST evaluations execute on a chunked, lazily
 * grown arena-backed execution-frame stack (EvalFrame) and call-argument
 * stack inside Interp. Native C++ stack usage is O(1) with respect to JS
 * recursion depth, so deep recursion (256..512+ frames) runs cleanly on
 * the kernel's 64 KiB stack and raises a catchable RangeError at
 * EvalConfig::maxDepth instead of overflowing the kernel stack.
 *
 * Completion signals (break/continue/return) propagate via Interp::flow
 * and catchable exceptions (explicit throw, TypeError, RangeError) via
 * Interp::pendingThrow / Interp::hasPendingThrow. Genuine engine faults
 * (Timeout, OutOfMemory, native-stack guard) leave hasPendingThrow false
 * and unwind uncaught through try/catch.
 */

namespace duetos::web::js
{

using namespace duetos::core;

namespace
{

constexpr u32 kFrameChunkShift = 7;
constexpr u32 kFrameChunkSize = 1u << kFrameChunkShift; // 128 frames per chunk
constexpr u32 kMaxFrameChunks = 64;                     // up to 8192 live AST/call frames
constexpr u32 kMaxEvalFrames = kFrameChunkSize * kMaxFrameChunks;

constexpr u32 kArgChunkShift = 6;
constexpr u32 kArgChunkSize = 1u << kArgChunkShift; // 64 args per chunk
constexpr u32 kMaxArgChunks = 64;                   // up to 4096 live call args
constexpr u32 kMaxArgSlots = kArgChunkSize * kMaxArgChunks;

constexpr u32 kStackCallArgs = 64; // builtin arguments copied to the C++ stack; longer lists use the arena

enum class FrameKind : u8
{
    ArrayLit,
    ObjectLit,
    Template,
    Unary,
    Binary,
    Logical,
    Assign,
    Update,
    Ternary,
    Member,
    Index,
    Call,
    VarDecl,
    ExprStmt,
    Block,
    If,
    While,
    For,
    Return,
    Try,
    Throw,
    JsCall,
    Seq,
    ForOf,
    ForIn,
    Labeled,
    Class,
    SuperCall,
    FieldInit,
    Delete,
    OptChain,
    Yield, // `yield` and `await`: the point where a coroutine suspends
};

} // namespace

struct EvalFrame
{
    const AstNode* node;
    Env* env;
    FrameKind kind;
    u8 phase;
    bool flag;
    Flow savedFlow;
    Flow pendingFlow;
    ErrorCode savedErr;
    u32 idx;
    u32 extra;
    u32 argBase;
    JsValue valA;
    JsValue valB;
    JsValue savedReturnValue;
    JsObject* obj;
    char* tmplBuf;
    u32 tmplLen;
    u32 tmplCap;
    JsValue valC;               // ForOf iterator `next` / Class key / SuperCall scratch
    Env* env2;                  // Class: instance-member scope / loop: per-iteration env
    Env* env3;                  // Class: static-member scope
    const AstNode* savedTarget; // Try: I.flowTarget saved with pendingFlow
    // JsCall: per-call arena scope (DP-13, see arena.h). `scoped` is false for
    // frames built by CallFunction.
    bool scoped;
    u64 scopeMark;
    u64 scopeSaved;
};

namespace
{

u32 StrLenU32(const char* s)
{
    const duetos::usize len = duetos::core::StrLen(s);
    return len > 0xFFFFFFFFULL ? 0xFFFFFFFFu : static_cast<u32>(len);
}

bool IsNameEq(const char* a, u32 an, const char* lit)
{
    const u32 ln = StrLenU32(lit);
    if (an != ln)
        return false;
    for (u32 i = 0; i < an; ++i)
        if (a[i] != lit[i])
            return false;
    return true;
}

bool SliceEq2(const char* a, u32 an, const char* b, u32 bn)
{
    if (an != bn || !a || !b)
        return false;
    for (u32 i = 0; i < an; ++i)
        if (a[i] != b[i])
            return false;
    return true;
}

// Does the propagating break / continue (I.flowTarget) bind to `stmt`?
// An unlabelled jump binds to the innermost loop; a labelled one only to
// the statement carrying that label.
bool JumpTargets(const Interp& I, const AstNode* stmt, bool viaLoopLabel)
{
    const AstNode* t = I.flowTarget;
    if (!t || !t->str)
        return viaLoopLabel;
    if (viaLoopLabel)
        return stmt->label && SliceEq2(stmt->label, stmt->labelLen, t->str, t->strLen);
    return SliceEq2(stmt->str, stmt->strLen, t->str, t->strLen);
}

// Detect in-place arena rewind (e.g. JsDomContext::Create) and clear stale pointers.
void CheckFrameStackValid(Interp& I)
{
    if (I.frameTop == 0 && I.frameChunks != nullptr &&
        (I.frameArenaBase != I.arena.Base() || I.arena.Used() < I.frameArenaStamp))
    {
        I.frameChunks = nullptr;
        I.frameChunkCount = 0;
        I.frameArenaBase = nullptr;
        I.frameArenaStamp = 0;
    }
    if (I.argTop == 0 && I.argChunks != nullptr &&
        (I.argArenaBase != I.arena.Base() || I.arena.Used() < I.argArenaStamp))
    {
        I.argChunks = nullptr;
        I.argChunkCount = 0;
        I.argArenaBase = nullptr;
        I.argArenaStamp = 0;
    }
}

Result<EvalFrame*> AllocFrame(Interp& I)
{
    CheckFrameStackValid(I);
    if (I.frameTop >= kMaxEvalFrames)
    {
        Result<JsValue> re = ThrowRangeError(I, "Maximum call stack size exceeded", ErrorCode::Overflow);
        return Err{re.error()};
    }
    if (!I.frameChunks)
    {
        I.frameChunks = I.arena.NewArray<EvalFrame*>(kMaxFrameChunks);
        if (!I.frameChunks)
            return Err{ErrorCode::OutOfMemory};
        I.frameChunkCount = 0;
        I.frameArenaBase = I.arena.Base();
        I.frameArenaStamp = I.arena.Used();
        I.arena.Pin(); // DP-13: the stack chunks outlive every call scope
    }
    const u32 chunkIdx = I.frameTop >> kFrameChunkShift;
    const u32 slotIdx = I.frameTop & (kFrameChunkSize - 1u);
    while (chunkIdx >= I.frameChunkCount)
    {
        EvalFrame* chunk = I.arena.NewArray<EvalFrame>(kFrameChunkSize);
        if (!chunk)
            return Err{ErrorCode::OutOfMemory};
        I.frameChunks[I.frameChunkCount++] = chunk;
        I.frameArenaBase = I.arena.Base();
        I.frameArenaStamp = I.arena.Used();
        I.arena.Pin(); // DP-13: the stack chunks outlive every call scope
    }
    EvalFrame* f = &I.frameChunks[chunkIdx][slotIdx];
    *f = EvalFrame{};
    I.frameTop++;
    return f;
}

EvalFrame& TopFrame(Interp& I)
{
    const u32 idx = I.frameTop - 1u;
    return I.frameChunks[idx >> kFrameChunkShift][idx & (kFrameChunkSize - 1u)];
}

Result<void> PushArg(Interp& I, const JsValue& v)
{
    CheckFrameStackValid(I);
    if (I.argTop >= kMaxArgSlots)
    {
        Result<JsValue> re = ThrowRangeError(I, "Maximum call stack size exceeded", ErrorCode::Overflow);
        return Err{re.error()};
    }
    if (!I.argChunks)
    {
        I.argChunks = I.arena.NewArray<JsValue*>(kMaxArgChunks);
        if (!I.argChunks)
            return Err{ErrorCode::OutOfMemory};
        I.argChunkCount = 0;
        I.argArenaBase = I.arena.Base();
        I.argArenaStamp = I.arena.Used();
        I.arena.Pin(); // DP-13: the stack chunks outlive every call scope
    }
    const u32 chunkIdx = I.argTop >> kArgChunkShift;
    const u32 slotIdx = I.argTop & (kArgChunkSize - 1u);
    while (chunkIdx >= I.argChunkCount)
    {
        JsValue* chunk = I.arena.NewArray<JsValue>(kArgChunkSize);
        if (!chunk)
            return Err{ErrorCode::OutOfMemory};
        I.argChunks[I.argChunkCount++] = chunk;
        I.argArenaBase = I.arena.Base();
        I.argArenaStamp = I.arena.Used();
        I.arena.Pin(); // DP-13: the stack chunks outlive every call scope
    }
    I.argChunks[chunkIdx][slotIdx] = v;
    I.argTop++;
    return {};
}

JsValue ArgAt(const Interp& I, u32 idx)
{
    return I.argChunks[idx >> kArgChunkShift][idx & (kArgChunkSize - 1u)];
}

void SetArgAt(Interp& I, u32 idx, const JsValue& v)
{
    I.argChunks[idx >> kArgChunkShift][idx & (kArgChunkSize - 1u)] = v;
}

// Push every value of an iterable onto the argument stack (call spread).
Result<void> SpreadIntoArgs(Interp& I, const JsValue& v)
{
    if (v.type == JsType::Object && v.as.obj && v.as.obj->isArray)
    {
        // Re-read length each step: a getter-free array cannot change here,
        // but stay robust to it anyway.
        I.ChargeBulk(v.as.obj->length);
        for (u32 i = 0; i < v.as.obj->length; ++i)
            JS_TRY(PushArg(I, v.as.obj->elems[i]));
        return {};
    }
    IterCursor c{};
    JS_TRY(IterOpen(I, v, c));
    for (;;)
    {
        if (!I.Tick()) // a step for each value, as in IterToArray
        {
            I.hasPendingThrow = false;
            return Err{ErrorCode::Timeout};
        }
        JsValue x{};
        JS_TRY_ASSIGN(bool more, IterStep(I, c, x));
        if (!more)
            break;
        JS_TRY(PushArg(I, x));
    }
    return {};
}

// Close a call's arena scope (DP-13). Releases the call's temporaries when the
// arena proves nothing outside the scope points into them; a returned string
// that lives in the scope is moved down so it survives. A result that is an
// object / function / symbol living in the scope keeps the whole scope.
JsValue EndCallScope(Interp& I, u64 mark, u64 saved, JsValue ret)
{
    Arena& a = I.arena;
    switch (ret.type)
    {
    case JsType::Object:
    case JsType::Function:
    case JsType::Symbol:
    {
        const void* p = ret.type == JsType::Object     ? static_cast<const void*>(ret.as.obj)
                        : ret.type == JsType::Function ? static_cast<const void*>(ret.as.fn)
                                                       : static_cast<const void*>(ret.as.sym);
        // InScope, not InReleasable: a Pin() taken mid-call can leave the
        // result below the release floor while its property chunk / strings
        // sit above it; ScopeEnd would then free them under a live result.
        if (p && a.InScope(p, mark))
        {
            a.ScopeAbandon(saved);
            return ret;
        }
        break;
    }
    case JsType::String:
    {
        const JsString* s = ret.as.str;
        if (!s || (!a.InReleasable(s, mark) && !a.InReleasable(s->data, mark)))
            break;
        const u64 need = sizeof(JsString) + static_cast<u64>(s->len) + 1;
        if (!a.CanRelease(mark) || a.Available() < need + 16)
        {
            a.ScopeAbandon(saved);
            return ret;
        }
        I.ChargeBulk(2 * static_cast<u64>(s->len) / kBulkBytesPerItem); // copied out, then moved down
        u8* blob = static_cast<u8*>(a.Alloc(need, 16));
        JsString* copy = reinterpret_cast<JsString*>(blob);
        *copy = *s;
        copy->owned = 0; // a plain copy, whatever `s` was
        char* data = reinterpret_cast<char*>(blob + sizeof(JsString));
        for (u32 i = 0; i < s->len; ++i)
            data[i] = s->data[i];
        data[s->len] = '\0';
        // Invariant: CanRelease and the capacity check above guarantee
        // ScopeEndKeeping succeeds, so `moved` is non-null (and `blob` too:
        // Alloc had need + 16 bytes of headroom).
        u8* moved = a.ScopeEndKeeping(mark, saved, blob, need, 16);
        JsString* ns = reinterpret_cast<JsString*>(moved);
        ns->data = reinterpret_cast<const char*>(moved + sizeof(JsString));
        I.returnValue = JsValue::Undefined();
        return JsValue::Str(ns);
    }
    default:
        break;
    }
    if (a.ScopeEnd(mark, saved))
        I.returnValue = JsValue::Undefined();
    return ret;
}

// DP-13: loop-iteration scopes. A loop frame owns at most one open scope at a
// time (kept in the frame's scoped / scopeMark / scopeSaved fields). While and
// non-per-iteration For loops open BeginIterScope immediately before pushing
// the body; classic `for (let ...)` and `for-in`/`for-of` lexical loops open
// it before cloning/allocating the per-iteration `iterEnv` so non-escaping
// iterations rewind `iterEnv` as well. EndIterScope runs first in the
// body-done phase (and on false `cond` for per-iteration `for (let ...)`). A
// pending Return or throw keeps the scope (I.returnValue / pendingThrow may
// point into it). Note that reassigning an enclosing pointer-bearing `var` or
// a pointer-bearing `for (let ...)` header binding triggers NoteMutation on
// the outer/carry slot, retaining that iteration's allocation so the value
// survives the loop.
void BeginIterScope(Interp& I, EvalFrame& f)
{
    f.scopeMark = I.arena.Mark();
    f.scopeSaved = I.arena.ScopeBegin();
    f.scoped = true;
}

void EndIterScope(Interp& I, EvalFrame& f)
{
    if (!f.scoped)
        return;
    f.scoped = false;
    if (I.flow == Flow::Return || I.hasPendingThrow)
    {
        I.arena.ScopeAbandon(f.scopeSaved);
        return;
    }
    EndCallScope(I, f.scopeMark, f.scopeSaved, JsValue::Undefined());
}

// Bind a closure's parameters (rest-aware) and `this` into a fresh call
// environment. `getArg(i)` yields actual argument i (< argc).
template <typename GetArg>
Result<Env*> BindCallEnv(Interp& I, JsFunction* fn, u32 argc, GetArg getArg, const JsValue& thisVal)
{
    Env* callEnv = EnvNew(I.arena, fn->closure);
    if (!callEnv)
        return Err{ErrorCode::OutOfMemory};
    callEnv->isVarScope = true;
    const AstNode* fnode = fn->node;
    if (fnode->fnUses & kFnUsesArguments)
    {
        // First, so that a parameter of the same name replaces it.
        // GAP: not linked to the parameters: writing `arguments[0]` leaves the
        // first parameter alone, as in strict mode.
        // GAP: `length` follows the elements as in an Array: writing past the end
        // of `arguments` raises it.
        JsObject* list = ObjNew(I.arena, true);
        if (!list)
            return Err{ErrorCode::OutOfMemory};
        list->isArguments = true;
        I.ChargeBulk(argc);
        for (u32 k = 0; k < argc; ++k)
            if (!ArrPush(list, I.arena, getArg(k)))
                return Err{ErrorCode::OutOfMemory};
        if (!EnvDefine(callEnv, I.arena, "arguments", 9, JsValue::Obj(list)))
            return Err{ErrorCode::OutOfMemory};
    }
    ScopeMeter meter(I); // one for all: each parameter is looked up among those before it
    for (u32 i = 0; i < fnode->kidCount; ++i)
    {
        const AstNode* p = fnode->kids[i];
        if (p->kind == Ast::Spread)
        {
            JsObject* rest = ObjNew(I.arena, true);
            if (!rest)
                return Err{ErrorCode::OutOfMemory};
            I.ChargeBulk(argc);
            for (u32 k = i; k < argc; ++k)
                if (!ArrPush(rest, I.arena, getArg(k)))
                    return Err{ErrorCode::OutOfMemory};
            if (!EnvDefine(callEnv, I.arena, p->a->str, p->a->strLen, JsValue::Obj(rest), meter))
                return Err{ErrorCode::OutOfMemory};
            break;
        }
        const JsValue v = (i < argc) ? getArg(i) : JsValue::Undefined();
        if (!EnvDefine(callEnv, I.arena, p->str, p->strLen, v, meter))
            return Err{ErrorCode::OutOfMemory};
    }
    // Bind `this` on method / constructor calls (regular functions only; an
    // arrow resolves `this` lexically through its closure chain).
    if (fnode->kind == Ast::Function && thisVal.type != JsType::Undefined)
    {
        if (!EnvDefine(callEnv, I.arena, "this", 4, thisVal))
            return Err{ErrorCode::OutOfMemory};
    }
    return callEnv;
}

bool ClassHasInstanceFields(Interp& I, const AstNode* cls)
{
    if (!cls)
        return false;
    I.ChargeBulk(cls->kidCount);
    for (u32 i = 0; i < cls->kidCount; ++i)
        if (cls->kids[i]->declKind == 3 && !cls->kids[i]->boolVal)
            return true;
    return false;
}

// ECMA-262 7.2.4: arrows, methods, generators and async functions cannot be
// built with `new`, so no class can extend one either. A generator's body run by
// super() would suspend the coroutine around the `new`.
bool IsConstructor(Interp& I, const JsFunction* fn)
{
    for (; fn && fn->fnKind == kFnBound && fn->nativeCtx; fn = static_cast<const JsBoundFn*>(fn->nativeCtx)->target)
        I.ChargeBulk(1);
    return fn && fn->fnKind != kFnMethod &&
           !(fn->node && (fn->node->kind == Ast::Arrow || (fn->node->fnUses & (kFnIsGenerator | kFnIsAsync)) != 0));
}

// Define `key` (a normalized property key: string, int index or symbol)
// on `o` as a data property with `attrs`.
Result<void> DefineByKey(Interp& I, JsObject* o, const JsValue& key, const JsValue& v, u8 attrs)
{
    if (key.type == JsType::Symbol && key.as.sym)
    {
        PropMeter meter(I);
        if (!ObjSetSym(o, I.arena, key.as.sym->id, v, meter))
            return Err{ErrorCode::OutOfMemory};
        if (Prop* pr = ObjFindOwnSym(o, key.as.sym->id, meter))
            pr->attrs = attrs;
        return {};
    }
    JS_TRY_ASSIGN(JsString * ks, ToJsStringResult(I, key));
    if (o->isArray)
    {
        u32 idx = 0;
        bool isIdx = ks->len > 0 && ks->len <= 8;
        for (u32 i = 0; isIdx && i < ks->len; ++i)
            isIdx = ks->data[i] >= '0' && ks->data[i] <= '9' && !(i == 0 && ks->data[0] == '0' && ks->len > 1);
        if (isIdx)
        {
            for (u32 i = 0; i < ks->len; ++i)
                idx = idx * 10u + static_cast<u32>(ks->data[i] - '0');
            if (!ArrSet(o, I.arena, idx, v))
                return Err{ErrorCode::OutOfMemory};
            return {};
        }
    }
    if (!ObjDefine(o, I.arena, ks->data, ks->len, v, attrs, PropMeter(I)))
        return Err{ErrorCode::OutOfMemory};
    return {};
}

Result<void> DefineAccessorByKey(Interp& I, JsObject* o, const JsValue& key, JsFunction* g, JsFunction* st, u8 attrs)
{
    if (key.type == JsType::Symbol)
        return {}; // symbol-keyed accessors: GAP (rare); silently skipped
    JS_TRY_ASSIGN(JsString * ks, ToJsStringResult(I, key));
    if (!ObjDefineAccessor(o, I.arena, ks->data, ks->len, g, st, attrs, PropMeter(I)))
        return Err{ErrorCode::OutOfMemory};
    return {};
}

bool TemplateAppend(Interp& I, char*& buf, u32& len, u32& cap, const char* src, u32 n)
{
    I.ChargeBulk(n / kBulkBytesPerItem); // the literal parts are not worth a step each
    if (len + n + 1 > cap)
    {
        u32 newCap = cap ? cap * 2 : 64;
        while (newCap < len + n + 1)
            newCap *= 2;
        char* nb = static_cast<char*>(I.arena.Alloc(newCap, 1));
        if (!nb)
            return false;
        for (u32 i = 0; i < len; ++i)
            nb[i] = buf[i];
        buf = nb;
        cap = newCap;
    }
    for (u32 i = 0; i < n; ++i)
        buf[len + i] = src[i];
    len += n;
    return true;
}

JsFunction* MakeClosure(Interp& I, const AstNode* n, Env* env)
{
    JsFunction* fn = I.arena.New<JsFunction>();
    if (!fn)
        return nullptr;
    fn->node = n;
    fn->closure = env;
    fn->nativeId = 0;
    fn->name = n->str;
    fn->fnKind = (n->kind == Ast::Function && n->declKind == 3) ? kFnMethod : kFnPlain;
    if (n->fnUses & kFnUsesSelfName)
    {
        // A scope of its own between the closure and the call: parameters and
        // `var`s of the same name shadow it, the code around it never sees it.
        Env* self = EnvNew(I.arena, env);
        if (!self || !EnvDefineReadOnly(self, I.arena, n->str, n->strLen, JsValue::Fn(fn), ScopeMeter(I)))
            return nullptr;
        fn->closure = self;
    }
    return fn;
}

Env* VarScopeOf(Env* e)
{
    for (Env* s = e; s; s = s->parent)
        if (s->isVarScope || !s->parent)
            return s;
    return e;
}

bool BlockNeedsScope(Interp& I, const AstNode* n)
{
    I.ChargeBulk(n->kidCount);
    for (u32 i = 0; i < n->kidCount; ++i)
    {
        const AstNode* s = n->kids[i];
        if (!s)
            continue;
        if (s->kind == Ast::VarDecl && s->declKind != 0)
            return true;
        if ((s->kind == Ast::Function && s->str) || (s->kind == Ast::Class && s->boolVal))
            return true;
        if (s->kind == Ast::Block && s->boolVal && BlockNeedsScope(I, s))
            return true;
    }
    return false;
}

bool ForInitHasLexical(const AstNode* n)
{
    if (!n)
        return false;
    if (n->kind == Ast::VarDecl)
        return n->declKind == 1 || n->declKind == 2;
    if (n->kind == Ast::Block && n->boolVal)
    {
        for (u32 i = 0; i < n->kidCount; ++i)
            if (ForInitHasLexical(n->kids[i]))
                return true;
    }
    return false;
}

bool ForInitNeedsPerIterEnv(const AstNode* n)
{
    if (!n)
        return false;
    // ECMA-262 14.7.4.2: classic `for` creates per-iteration bindings for `let`
    // (`declKind == 1`), not `const` (`declKind == 2`, which uses a single
    // lexical loop env via ForInitHasLexical) or compiler-internal `%` temps.
    if (n->kind == Ast::VarDecl)
        return n->declKind == 1 && n->str && n->strLen > 0 && n->str[0] != '%';
    if (n->kind == Ast::Block && n->boolVal)
    {
        for (u32 i = 0; i < n->kidCount; ++i)
            if (ForInitNeedsPerIterEnv(n->kids[i]))
                return true;
    }
    return false;
}

// Runs over the whole body at every call, also over what the call never reaches,
// so each statement is charged as a few items. `meter` spans the whole walk.
Result<void> HoistVars(Interp& I, const AstNode* n, Env* varEnv, ScopeMeter& meter, u32 depth = 0)
{
    if (!n)
        return {};
    I.ChargeBulk(4);
    if (NativeStackLow() || depth > 512u)
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Overflow};
    }
    switch (n->kind)
    {
    case Ast::Function:
    case Ast::Arrow:
    case Ast::Class:
        // Do not cross function / arrow / class scope boundaries.
        return {};
    case Ast::VarDecl:
        if (n->declKind == 0 && n->str && !EnvHasOwn(varEnv, n->str, n->strLen, meter))
        {
            if (!EnvDefine(varEnv, I.arena, n->str, n->strLen, JsValue::Undefined(), meter))
                return Err{ErrorCode::OutOfMemory};
        }
        return {};
    case Ast::Program:
    case Ast::Block:
        for (u32 i = 0; i < n->kidCount; ++i)
            JS_TRY(HoistVars(I, n->kids[i], varEnv, meter, depth + 1));
        return {};
    case Ast::If:
        JS_TRY(HoistVars(I, n->b, varEnv, meter, depth + 1));
        JS_TRY(HoistVars(I, n->c, varEnv, meter, depth + 1));
        return {};
    case Ast::While:
        return HoistVars(I, n->b, varEnv, meter, depth + 1);
    case Ast::For:
        if (n->a && (n->a->kind == Ast::VarDecl || n->a->kind == Ast::Block))
            JS_TRY(HoistVars(I, n->a, varEnv, meter, depth + 1));
        return HoistVars(I, n->d, varEnv, meter, depth + 1);
    case Ast::ForIn:
    case Ast::ForOf:
        if (n->declKind == 0 && n->str && !EnvHasOwn(varEnv, n->str, n->strLen, meter))
        {
            if (!EnvDefine(varEnv, I.arena, n->str, n->strLen, JsValue::Undefined(), meter))
                return Err{ErrorCode::OutOfMemory};
        }
        return HoistVars(I, n->d, varEnv, meter, depth + 1);
    case Ast::Labeled:
        return HoistVars(I, n->a, varEnv, meter, depth + 1);
    case Ast::Try:
        JS_TRY(HoistVars(I, n->a, varEnv, meter, depth + 1));
        JS_TRY(HoistVars(I, n->b, varEnv, meter, depth + 1));
        return HoistVars(I, n->c, varEnv, meter, depth + 1);
    default:
        return {};
    }
}

// Build the strings array of a tagged template: cooked chunks with a
// non-enumerable `raw` array of the raw chunks.
Result<JsValue> MakeTemplateObject(Interp& I, const AstNode* n)
{
    const ArenaWorkGuard work(I);
    JsObject* cooked = ObjNew(I.arena, true);
    JsObject* raw = ObjNew(I.arena, true);
    if (!cooked || !raw)
        return Err{ErrorCode::OutOfMemory};
    for (u32 i = 0; i < n->kidCount; ++i)
    {
        JsString* c = MakeString(I.arena, n->keys[i], n->keyLens[i]);
        JsString* r = MakeString(I.arena, n->kids[i]->str, n->kids[i]->strLen);
        if (!c || !r || !ArrPush(cooked, I.arena, JsValue::Str(c)) || !ArrPush(raw, I.arena, JsValue::Str(r)))
            return Err{ErrorCode::OutOfMemory};
    }
    if (!ObjDefine(cooked, I.arena, "raw", 3, JsValue::Obj(raw), kPropNonEnum | kPropReadOnly))
        return Err{ErrorCode::OutOfMemory};
    return JsValue::Obj(cooked);
}

Result<JsValue> ConcatStrings(Interp& I, const JsString* sa, const JsString* sb)
{
    I.ChargeBulk((static_cast<u64>(sa->len) + sb->len) / kBulkBytesPerItem);
    // WTF-8 concatenation: a trailing lone high surrogate (ED A0..AF 80..BF)
    // followed by a leading lone low surrogate (ED B0..BF 80..BF) fuses into
    // the 4-byte UTF-8 form of the astral code point.
    if (sa->len >= 3 && sb->len >= 3 && static_cast<u8>(sa->data[sa->len - 3]) == 0xEDu &&
        (static_cast<u8>(sa->data[sa->len - 2]) & 0xF0u) == 0xA0u &&
        (static_cast<u8>(sa->data[sa->len - 1]) & 0xC0u) == 0x80u && static_cast<u8>(sb->data[0]) == 0xEDu &&
        (static_cast<u8>(sb->data[1]) & 0xF0u) == 0xB0u && (static_cast<u8>(sb->data[2]) & 0xC0u) == 0x80u)
    {
        const u32 hi = 0xD000u | ((static_cast<u32>(static_cast<u8>(sa->data[sa->len - 2])) & 0x3Fu) << 6) |
                       (static_cast<u32>(static_cast<u8>(sa->data[sa->len - 1])) & 0x3Fu);
        const u32 lo = 0xD000u | ((static_cast<u32>(static_cast<u8>(sb->data[1])) & 0x3Fu) << 6) |
                       (static_cast<u32>(static_cast<u8>(sb->data[2])) & 0x3Fu);
        const u32 cp = 0x10000u + ((hi - 0xD800u) << 10) + (lo - 0xDC00u);
        const u64 ln2 = static_cast<u64>(sa->len - 3u) + 4u + static_cast<u64>(sb->len - 3u);
        if (ln2 > 0xFFFFFFFFULL - 1u)
            return Err{ErrorCode::OutOfMemory};
        char* b2 = static_cast<char*>(I.arena.Alloc(ln2 + 1u, 1));
        JsString* js2 = I.arena.New<JsString>();
        if (!b2 || !js2)
            return Err{ErrorCode::OutOfMemory};
        u32 o = 0;
        for (u32 i = 0; i < sa->len - 3; ++i)
            b2[o++] = sa->data[i];
        b2[o++] = static_cast<char>(0xF0u | (cp >> 18));
        b2[o++] = static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu));
        b2[o++] = static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu));
        b2[o++] = static_cast<char>(0x80u | (cp & 0x3Fu));
        for (u32 i = 3; i < sb->len; ++i)
            b2[o++] = sb->data[i];
        b2[o] = '\0';
        js2->data = b2;
        js2->len = o;
        return JsValue::Str(js2);
    }
    const u64 ln64 = static_cast<u64>(sa->len) + static_cast<u64>(sb->len);
    if (ln64 > 0xFFFFFFFFULL - 1u)
        return Err{ErrorCode::OutOfMemory};
    const u32 ln = static_cast<u32>(ln64);
    char* buf = static_cast<char*>(I.arena.Alloc(ln64 + 1u, 1));
    if (!buf)
        return Err{ErrorCode::OutOfMemory};
    for (u32 i = 0; i < sa->len; ++i)
        buf[i] = sa->data[i];
    for (u32 i = 0; i < sb->len; ++i)
        buf[sa->len + i] = sb->data[i];
    buf[ln] = '\0';
    JsString* js = I.arena.New<JsString>();
    if (!js)
        return Err{ErrorCode::OutOfMemory};
    js->data = buf;
    js->len = ln;
    return JsValue::Str(js);
}

Result<JsValue> EvalBinaryOp(Interp& I, Op op, JsValue a, JsValue b)
{
    if (op == Op::EqEq)
    {
        JS_TRY_ASSIGN(bool eq, LooseEqualsResult(I, a, b));
        return JsValue::Bool(eq);
    }
    if (op == Op::NotEq)
    {
        JS_TRY_ASSIGN(bool eq, LooseEqualsResult(I, a, b));
        return JsValue::Bool(!eq);
    }
    if (op == Op::In)
    {
        JS_TRY_ASSIGN(bool has, HasPropertyOp(I, b, a));
        return JsValue::Bool(has);
    }
    if (op == Op::Instanceof)
    {
        JS_TRY_ASSIGN(bool is, InstanceOfOp(I, a, b));
        return JsValue::Bool(is);
    }
    if (op == Op::StrictEq)
        return JsValue::Bool(StrictEquals(I, a, b));
    if (op == Op::StrictNotEq)
        return JsValue::Bool(!StrictEquals(I, a, b));

    if (op == Op::Add)
    {
        if (a.type == JsType::Object)
        {
            JS_TRY_ASSIGN(JsValue pa, ToPrimitive(I, a, PrimHint::Default));
            a = pa;
        }
        if (b.type == JsType::Object)
        {
            JS_TRY_ASSIGN(JsValue pb, ToPrimitive(I, b, PrimHint::Default));
            b = pb;
        }
        if (a.type == JsType::String || b.type == JsType::String)
        {
            JS_TRY_ASSIGN(JsString * sa, ToJsStringResult(I, a));
            JS_TRY_ASSIGN(JsString * sb, ToJsStringResult(I, b));
            return ConcatStrings(I, sa, sb);
        }
        JS_TRY_ASSIGN(JsValue na, ToNumber(I, a));
        JS_TRY_ASSIGN(JsValue nb, ToNumber(I, b));
        return NumAdd(na, nb);
    }

    if (op == Op::Sub || op == Op::Mul || op == Op::Div || op == Op::Mod)
    {
        JS_TRY_ASSIGN(JsValue na, ToNumber(I, a));
        JS_TRY_ASSIGN(JsValue nb, ToNumber(I, b));
        switch (op)
        {
        case Op::Sub:
            return NumSub(na, nb);
        case Op::Mul:
            return NumMul(na, nb);
        case Op::Div:
            return NumDiv(na, nb);
        case Op::Mod:
            return NumMod(na, nb);
        default:
            break;
        }
    }

    switch (op)
    {
    case Op::Pow:
    case Op::BitAnd:
    case Op::BitOr:
    case Op::BitXor:
    case Op::Shl:
    case Op::Shr:
    case Op::UShr:
    {
        JS_TRY_ASSIGN(const JsValue na, ToNumber(I, a));
        JS_TRY_ASSIGN(const JsValue nb, ToNumber(I, b));
        if (op == Op::Pow)
            return NumPow(na, nb);
        const u32 x = NumToU32(na);
        const u32 y = NumToU32(nb);
        if (op == Op::UShr)
            return JsValue::Int(x >> (y & 31u)); // the only one with an unsigned result
        u32 bits = 0;
        if (op == Op::BitAnd)
            bits = x & y;
        else if (op == Op::BitOr)
            bits = x | y;
        else if (op == Op::BitXor)
            bits = x ^ y;
        else if (op == Op::Shl)
            bits = x << (y & 31u);
        else
            bits = static_cast<u32>(static_cast<i32>(x) >> (y & 31u));
        return JsValue::Int(static_cast<i32>(bits));
    }
    default:
        break;
    }

    if (op == Op::Lt || op == Op::Gt || op == Op::Le || op == Op::Ge)
    {
        if (a.type == JsType::Object)
        {
            JS_TRY_ASSIGN(JsValue pa, ToPrimitive(I, a, PrimHint::Number));
            a = pa;
        }
        if (b.type == JsType::Object)
        {
            JS_TRY_ASSIGN(JsValue pb, ToPrimitive(I, b, PrimHint::Number));
            b = pb;
        }
        int cmp = 0;
        if (a.type == JsType::String && b.type == JsType::String)
        {
            cmp = CompareStringsCharged(I, a.as.str, b.as.str);
        }
        else
        {
            JS_TRY_ASSIGN(JsValue na, ToNumber(I, a));
            JS_TRY_ASSIGN(JsValue nb, ToNumber(I, b));
            cmp = NumCompare(na, nb);
            if (cmp == 2)
                return JsValue::Bool(false);
        }
        switch (op)
        {
        case Op::Lt:
            return JsValue::Bool(cmp < 0);
        case Op::Gt:
            return JsValue::Bool(cmp > 0);
        case Op::Le:
            return JsValue::Bool(cmp <= 0);
        case Op::Ge:
            return JsValue::Bool(cmp >= 0);
        default:
            break;
        }
    }

    return Err{ErrorCode::BadState};
}

static bool IsNullish(const JsValue& v)
{
    return v.type == JsType::Undefined || v.type == JsType::Null;
}

// Does `left` already decide `&&`, `||`, `??` or their assignment form?
static bool LogicalStops(Op op, const JsValue& left)
{
    switch (op)
    {
    case Op::And:
    case Op::AssignAnd:
        return !ToBoolean(left);
    case Op::Or:
    case Op::AssignOr:
        return ToBoolean(left);
    case Op::Nullish:
    case Op::AssignNullish:
        return !IsNullish(left);
    default:
        return false;
    }
}

Result<JsValue> EvalCompoundOp(Interp& I, Op assignOp, const JsValue& cur, const JsValue& rhs)
{
    switch (assignOp)
    {
    case Op::AssignAdd:
        return EvalBinaryOp(I, Op::Add, cur, rhs);
    case Op::AssignSub:
        return EvalBinaryOp(I, Op::Sub, cur, rhs);
    case Op::AssignMul:
        return EvalBinaryOp(I, Op::Mul, cur, rhs);
    case Op::AssignDiv:
        return EvalBinaryOp(I, Op::Div, cur, rhs);
    case Op::AssignMod:
        return EvalBinaryOp(I, Op::Mod, cur, rhs);
    case Op::AssignPow:
        return EvalBinaryOp(I, Op::Pow, cur, rhs);
    case Op::AssignBitAnd:
        return EvalBinaryOp(I, Op::BitAnd, cur, rhs);
    case Op::AssignBitOr:
        return EvalBinaryOp(I, Op::BitOr, cur, rhs);
    case Op::AssignBitXor:
        return EvalBinaryOp(I, Op::BitXor, cur, rhs);
    case Op::AssignShl:
        return EvalBinaryOp(I, Op::Shl, cur, rhs);
    case Op::AssignShr:
        return EvalBinaryOp(I, Op::Shr, cur, rhs);
    case Op::AssignUShr:
        return EvalBinaryOp(I, Op::UShr, cur, rhs);
    case Op::AssignAnd:
    case Op::AssignOr:
    case Op::AssignNullish:
        return rhs; // the short-circuit was decided before `rhs` was evaluated
    default:
        return Err{ErrorCode::BadState};
    }
}

// Parse a canonical decimal non-negative array index strictly below
// kMaxArrayIndex ("0", "1", "42", ...; rejects "", "01", "-1", ">= kMaxArrayIndex").
bool ParseCanonicalArrayIndex(const char* s, u32 len, u32& outIdx)
{
    if (!s || len == 0 || len > 10)
        return false;
    if (len == 1)
    {
        if (s[0] < '0' || s[0] > '9')
            return false;
        outIdx = static_cast<u32>(s[0] - '0');
        return true;
    }
    if (s[0] < '1' || s[0] > '9')
        return false;
    u64 v = 0;
    for (u32 i = 0; i < len; ++i)
    {
        if (s[i] < '0' || s[i] > '9')
            return false;
        v = v * 10u + static_cast<u64>(s[i] - '0');
        if (v >= static_cast<u64>(kMaxArrayIndex))
            return false;
    }
    outIdx = static_cast<u32>(v);
    return true;
}

// ES2023 §7.1.19 ToPropertyKey: preserve Symbol keys and in-range dense int
// indices; coerce everything else via ToJsStringResult once so side-effecting
// [Symbol.toPrimitive] / toString() runs once on compound assign & ++/--.
Result<JsValue> NormalizePropertyKey(Interp& I, const JsValue& idx)
{
    if (idx.type == JsType::Symbol)
        return idx;
    if (idx.IsNumber() && idx.as.num.isInt && idx.as.num.ival >= 0 &&
        idx.as.num.ival < static_cast<i64>(kMaxArrayIndex))
        return idx;
    JS_TRY_ASSIGN(JsString * k, ToJsStringResult(I, idx));
    return JsValue::Str(k);
}

Result<JsValue> ReadIndex(Interp& I, const JsValue& obj, const JsValue& idx)
{
    if (obj.type == JsType::Null)
        return ThrowTypeError(I, "Cannot read properties of null");
    if (obj.type == JsType::Undefined)
        return ThrowTypeError(I, "Cannot read properties of undefined");
    if (idx.type == JsType::Symbol && idx.as.sym)
        return GetSymbolMember(I, obj, idx.as.sym->id);
    // SEC-002: mirror the write-path bound so an index >= kMaxArrayIndex
    // (stored under a string key) reads back via the string-key path.
    if (idx.IsNumber() && idx.as.num.isInt && idx.as.num.ival >= 0 &&
        idx.as.num.ival < static_cast<i64>(kMaxArrayIndex))
    {
        const u32 uIdx = static_cast<u32>(idx.as.num.ival);
        if (obj.type == JsType::Object && obj.as.obj && obj.as.obj->isArray)
        {
            JsValue out;
            if (ArrGet(obj.as.obj, uIdx, out))
                return out;
            return JsValue::Undefined();
        }
        if (obj.type == JsType::String && obj.as.str)
        {
            if (uIdx < JsStrUnitLen(obj.as.str))
                return JsStrSliceUnits(I, obj.as.str, uIdx, uIdx + 1u);
            return JsValue::Undefined();
        }
    }
    JS_TRY_ASSIGN(JsString * k, ToJsStringResult(I, idx));
    u32 uIdx = 0;
    if (ParseCanonicalArrayIndex(k->data, k->len, uIdx))
    {
        if (obj.type == JsType::Object && obj.as.obj && obj.as.obj->isArray)
        {
            JsValue out;
            if (ArrGet(obj.as.obj, uIdx, out))
                return out;
            return JsValue::Undefined();
        }
        if (obj.type == JsType::String && obj.as.str)
        {
            if (uIdx < JsStrUnitLen(obj.as.str))
                return JsStrSliceUnits(I, obj.as.str, uIdx, uIdx + 1u);
            return JsValue::Undefined();
        }
    }
    return GetMember(I, obj, k->data, k->len);
}

Result<JsValue> WriteMember(Interp& I, const JsValue& obj, const char* key, u32 keyLen, const JsValue& val)
{
    if (obj.type == JsType::Null)
        return ThrowTypeError(I, "Cannot set properties of null");
    if (obj.type == JsType::Undefined)
        return ThrowTypeError(I, "Cannot set properties of undefined");
    if (obj.type == JsType::String || obj.type == JsType::Number || obj.type == JsType::Boolean ||
        obj.type == JsType::Symbol)
        return val; // sloppy mode: a write to a primitive is silently dropped
    JsObject* o = nullptr;
    if (obj.type == JsType::Function && obj.as.fn)
    {
        o = FunctionProps(I, obj.as.fn);
        if (!o)
            return Err{ErrorCode::OutOfMemory};
    }
    else if (obj.type == JsType::Object && obj.as.obj)
        o = obj.as.obj;
    else
        return ThrowTypeError(I, "Cannot set properties of non-object");
    PropMeter meter(I);
    // `__proto__` accessor (Object.prototype.__proto__ setter).
    if (IsNameEq(key, keyLen, "__proto__") && obj.type == JsType::Object && !ObjFindOwn(o, key, keyLen, meter))
    {
        I.arena.NoteMutation(o); // DP-13: [[Prototype]] link is a stored pointer
        if (val.type == JsType::Null)
        {
            o->proto = nullptr;
            o->nullProto = true;
        }
        else if (val.type == JsType::Object && val.as.obj)
        {
            if (ProtoChainHas(I, val.as.obj, o))
                return ThrowTypeError(I, "Cyclic __proto__ value");
            o->proto = val.as.obj;
            o->nullProto = false;
        }
        return val;
    }
    // Accessor / read-only lookup along the prototype chain ([[Set]]).
    for (JsObject* cur = o; cur; cur = cur->proto)
    {
        Prop* pr = ObjFindOwn(cur, key, keyLen, meter);
        if (!pr)
            continue;
        if (pr->attrs & kPropAccessor)
        {
            if (pr->setter)
            {
                JsValue arg = val;
                JS_TRY(CallFunction(I, pr->setter, &arg, 1, obj));
            }
            return val; // no setter: silently ignored (sloppy mode)
        }
        if (pr->attrs & kPropReadOnly)
            return val;
        break; // ordinary data property: own -> overwrite, inherited -> shadow
    }
    if (o->nonExtensible && !ObjFindOwn(o, key, keyLen, meter))
        return val;
    if (o->hostSet)
    {
        NoteHostHook(I, o);
        const ArenaWorkGuard work(I);
        if (val.type == JsType::String && val.as.str) // innerHTML / textContent / attributes read it all
            I.ChargeBulk(val.as.str->len / kBulkBytesPerItem);
        JS_TRY_ASSIGN(bool handled, o->hostSet(I, o, key, keyLen, val));
        if (handled)
            return val;
    }
    if (o->isArray && IsNameEq(key, keyLen, "length"))
    {
        JS_TRY_ASSIGN(JsValue num, ToNumber(I, val));
        // -0 is the only number not stored as an integer that is a length.
        const i64 newLen = num.as.num.isInt ? num.as.num.ival : (Sf64IsZero(num.as.num.fval) ? 0 : -1);
        if (newLen < 0 || newLen >= static_cast<i64>(kMaxArrayIndex))
            return ThrowRangeError(I, "Invalid array length", ErrorCode::InvalidArgument);
        if (newLen > static_cast<i64>(o->length))
            I.ChargeBulk(static_cast<u64>(newLen) - o->length); // the gap is filled with undefined
        if (!ArrResize(o, I.arena, static_cast<u32>(newLen)))
            return Err{ErrorCode::OutOfMemory};
        return val;
    }
    if (!ObjSet(o, I.arena, key, keyLen, val, meter))
        return Err{ErrorCode::OutOfMemory};
    return val;
}

Result<JsValue> WriteIndex(Interp& I, const JsValue& obj, const JsValue& idx, const JsValue& val)
{
    if (obj.type == JsType::Null)
        return ThrowTypeError(I, "Cannot set properties of null");
    if (obj.type == JsType::Undefined)
        return ThrowTypeError(I, "Cannot set properties of undefined");
    if (obj.type == JsType::Function && obj.as.fn)
    {
        if (idx.type == JsType::Symbol && idx.as.sym)
        {
            JsObject* fp = FunctionProps(I, obj.as.fn);
            if (!fp || !ObjSetSym(fp, I.arena, idx.as.sym->id, val, PropMeter(I)))
                return Err{ErrorCode::OutOfMemory};
            return val;
        }
        JS_TRY_ASSIGN(JsString * fk, ToJsStringResult(I, idx));
        return WriteMember(I, obj, fk->data, fk->len, val);
    }
    if (obj.type != JsType::Object || !obj.as.obj)
        return val; // primitive receiver: silently dropped (sloppy mode)
    if (idx.type == JsType::Symbol && idx.as.sym)
    {
        if (obj.as.obj->nonExtensible && !ObjFindOwnSym(obj.as.obj, idx.as.sym->id, PropMeter(I)))
            return val;
        if (!ObjSetSym(obj.as.obj, I.arena, idx.as.sym->id, val, PropMeter(I)))
            return Err{ErrorCode::OutOfMemory};
        return val;
    }
    // Frozen arrays: element writes are silently ignored (sloppy mode).
    if (obj.as.obj->isArray && obj.as.obj->frozen)
    {
        JS_TRY_ASSIGN(JsString * fk, ToJsStringResult(I, idx));
        u32 fIdx = 0;
        if (ParseCanonicalArrayIndex(fk->data, fk->len, fIdx))
            return val;
        return WriteMember(I, obj, fk->data, fk->len, val);
    }
    // SEC-002: dense fast path for in-range array indices.
    if (obj.as.obj->isArray && idx.IsNumber() && idx.as.num.isInt && idx.as.num.ival >= 0 &&
        idx.as.num.ival < static_cast<i64>(kMaxArrayIndex))
    {
        const u32 at = static_cast<u32>(idx.as.num.ival);
        if (at > obj.as.obj->length)
            I.ChargeBulk(at - obj.as.obj->length); // the gap is filled with undefined
        if (!ArrSet(obj.as.obj, I.arena, at, val))
            return Err{ErrorCode::OutOfMemory};
        return val;
    }
    JS_TRY_ASSIGN(JsString * k, ToJsStringResult(I, idx));
    u32 uIdx = 0;
    if (obj.as.obj->isArray && ParseCanonicalArrayIndex(k->data, k->len, uIdx))
    {
        if (uIdx > obj.as.obj->length)
            I.ChargeBulk(uIdx - obj.as.obj->length);
        if (!ArrSet(obj.as.obj, I.arena, uIdx, val))
            return Err{ErrorCode::OutOfMemory};
        return val;
    }
    return WriteMember(I, obj, k->data, k->len, val);
}

// Keep the small stack-copied native argument array in a separate helper so
// RunVm's own C++ frame stays minimal. A longer list (spread, apply) goes to an
// exact arena array: builtins need contiguous arguments and must see them all.
Result<JsValue> InvokeNativeFromArgStack(Interp& I, JsFunction* fn, const JsValue& recv, u32 argBase, u32 argc)
{
    JsValue localArgs[kStackCallArgs];
    JsValue* args = localArgs;
    if (argc > kStackCallArgs)
    {
        I.ChargeBulk(argc);
        args = I.arena.NewArray<JsValue>(argc);
        if (!args)
        {
            I.argTop = argBase;
            return Err{ErrorCode::OutOfMemory};
        }
    }
    for (u32 i = 0; i < argc; ++i)
        args[i] = ArgAt(I, argBase + i);
    I.argTop = argBase;
    if (fn->nativeId == kNativeCallback && fn->nativeCall)
    {
        NoteHostCall(I, fn);
        return fn->nativeCall(I, recv, args, argc, fn->nativeCtx);
    }
    return CallNative(I, fn->nativeId, recv, args, argc);
}

// Prepare an Env for a Block/Program, hoisting named function declarations
// and (at function/program var-scope roots) function-scoped `var` bindings.
Result<Env*> SetupBlockEnv(Interp& I, const AstNode* n, Env* parent, bool newScope)
{
    Env* env = parent;
    if (newScope && BlockNeedsScope(I, n))
    {
        env = EnvNew(I.arena, parent);
        if (!env)
            return Err{ErrorCode::OutOfMemory};
    }
    I.ChargeBulk(n->kidCount);
    ScopeMeter meter(I);
    for (u32 i = 0; i < n->kidCount; ++i)
    {
        const AstNode* s = n->kids[i];
        if (s && s->kind == Ast::Function && s->str)
        {
            JsFunction* fn = I.arena.New<JsFunction>();
            if (!fn)
                return Err{ErrorCode::OutOfMemory};
            fn->node = s;
            fn->closure = env;
            fn->name = s->str;
            if (!EnvDefine(env, I.arena, s->str, s->strLen, JsValue::Fn(fn), meter))
                return Err{ErrorCode::OutOfMemory};
        }
    }
    if (!newScope && env && env->isVarScope)
        JS_TRY(HoistVars(I, n, env, meter));
    return env;
}

// Push an expression AST node onto the iterative frame stack (or evaluate
// leaf expressions inline without pushing a frame).
Result<void> PushExpr(Interp& I, const AstNode* n, Env* env, bool& immediate, JsValue& immVal);
Result<void> PushStmt(Interp& I, const AstNode* n, Env* env, bool& immediate, JsValue& immVal);

Result<void> PushExpr(Interp& I, const AstNode* n, Env* env, bool& immediate, JsValue& immVal)
{
    immediate = false;
    if (!I.Tick())
        return Err{ErrorCode::Timeout};
    if (!n)
    {
        immediate = true;
        immVal = JsValue::Undefined();
        return {};
    }

    switch (n->kind)
    {
    case Ast::NumberLit:
        immediate = true;
        immVal = n->numIsInt ? JsValue::Int(n->numI) : JsValue::Float(n->numF);
        return {};
    case Ast::StringLit:
    {
        I.ChargeBulk(n->strLen / kBulkBytesPerItem);
        JsString* s = MakeString(I.arena, n->str, n->strLen);
        if (!s)
            return Err{ErrorCode::OutOfMemory};
        immediate = true;
        immVal = JsValue::Str(s);
        return {};
    }
    case Ast::RegexLit:
    {
        JS_TRY_ASSIGN(JsValue rv, MakeRegExp(I, n->str, n->strLen, n->reFlags, n->reFlagsLen));
        immediate = true;
        immVal = rv;
        return {};
    }
    case Ast::BoolLit:
        immediate = true;
        immVal = JsValue::Bool(n->boolVal);
        return {};
    case Ast::NullLit:
        immediate = true;
        immVal = JsValue::Null();
        return {};
    case Ast::UndefinedLit:
        immediate = true;
        immVal = JsValue::Undefined();
        return {};
    case Ast::Ident:
    {
        JsValue v = JsValue::Undefined();
        EnvGet(env, n->str, n->strLen, v, ScopeMeter(I));
        immediate = true;
        immVal = v;
        return {};
    }
    case Ast::Function:
    case Ast::Arrow:
    {
        JsFunction* fn = MakeClosure(I, n, env);
        if (!fn)
            return Err{ErrorCode::OutOfMemory};
        immediate = true;
        immVal = JsValue::Fn(fn);
        return {};
    }
    case Ast::ArrayLit:
    {
        JsObject* arr = ObjNew(I.arena, true);
        if (!arr)
            return Err{ErrorCode::OutOfMemory};
        if (n->kidCount == 0)
        {
            immediate = true;
            immVal = JsValue::Obj(arr);
            return {};
        }
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::ArrayLit;
        f->node = n;
        f->env = env;
        f->obj = arr;
        f->idx = 0;
        f->phase = 0;
        return {};
    }
    case Ast::ObjectLit:
    {
        if (n->boolVal)
        {
            Result<JsValue> se = ThrowError(I, "SyntaxError", "Invalid shorthand property initializer");
            return Err{se.error()};
        }
        JsObject* obj = NewPlainObject(I);
        if (!obj)
            return Err{ErrorCode::OutOfMemory};
        if (n->kidCount == 0)
        {
            immediate = true;
            immVal = JsValue::Obj(obj);
            return {};
        }
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::ObjectLit;
        f->node = n;
        f->env = env;
        f->obj = obj;
        f->idx = 0;
        f->phase = 0;
        return {};
    }
    case Ast::Template:
    {
        char* buf = nullptr;
        u32 len = 0;
        u32 cap = 0;
        if (!TemplateAppend(I, buf, len, cap, n->keys[0], n->keyLens[0]))
            return Err{ErrorCode::OutOfMemory};
        if (n->kidCount == 0)
        {
            JsString* s = MakeString(I.arena, buf ? buf : "", len);
            if (!s)
                return Err{ErrorCode::OutOfMemory};
            immediate = true;
            immVal = JsValue::Str(s);
            return {};
        }
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::Template;
        f->node = n;
        f->env = env;
        f->idx = 0;
        f->phase = 0;
        f->tmplBuf = buf;
        f->tmplLen = len;
        f->tmplCap = cap;
        return {};
    }
    case Ast::Unary:
    {
        if (n->op == Op::Typeof && n->a && n->a->kind == Ast::Ident)
        {
            JsValue tmp{};
            if (!EnvGet(env, n->a->str, n->a->strLen, tmp, ScopeMeter(I)))
            {
                JsString* s = MakeString(I.arena, "undefined", 9);
                if (!s)
                    return Err{ErrorCode::OutOfMemory};
                immediate = true;
                immVal = JsValue::Str(s);
                return {};
            }
        }
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::Unary;
        f->node = n;
        f->env = env;
        f->phase = 0;
        return {};
    }
    case Ast::Binary:
    {
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::Binary;
        f->node = n;
        f->env = env;
        f->phase = 0;
        return {};
    }
    case Ast::Logical:
    {
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::Logical;
        f->node = n;
        f->env = env;
        f->phase = 0;
        return {};
    }
    case Ast::OptChain:
    {
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::OptChain;
        f->node = n;
        f->env = env;
        f->phase = 0;
        return {};
    }
    case Ast::Assign:
    {
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::Assign;
        f->node = n;
        f->env = env;
        f->phase = 0;
        f->argBase = I.argTop;
        return {};
    }
    case Ast::Update:
    {
        // Fast path for identifier ++ / -- (no child expression to evaluate).
        if (n->a && n->a->kind == Ast::Ident)
        {
            JsValue cur = JsValue::Undefined();
            EnvGet(env, n->a->str, n->a->strLen, cur, ScopeMeter(I));
            JS_TRY_ASSIGN(JsValue oldNum, ToNumber(I, cur));
            const JsValue one = JsValue::Int(1);
            const JsValue res = (n->op == Op::Sub) ? NumSub(oldNum, one) : NumAdd(oldNum, one);
            if (!EnvAssign(env, I.arena, n->a->str, n->a->strLen, res, ScopeMeter(I)))
            {
                if (!EnvDefine(I.global, I.arena, n->a->str, n->a->strLen, res, ScopeMeter(I)))
                    return Err{ErrorCode::OutOfMemory};
            }
            immediate = true;
            immVal = n->boolVal ? res : oldNum;
            return {};
        }
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::Update;
        f->node = n;
        f->env = env;
        f->phase = 0;
        return {};
    }
    case Ast::Ternary:
    {
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::Ternary;
        f->node = n;
        f->env = env;
        f->phase = 0;
        return {};
    }
    case Ast::Member:
    {
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::Member;
        f->node = n;
        f->env = env;
        f->phase = 0;
        return {};
    }
    case Ast::Index:
    {
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::Index;
        f->node = n;
        f->env = env;
        f->phase = 0;
        return {};
    }
    case Ast::Call:
    {
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::Call;
        f->node = n;
        f->env = env;
        f->phase = 0;
        f->idx = 0;
        f->argBase = I.argTop;
        return {};
    }
    case Ast::Hole:
        immediate = true;
        immVal = JsValue::Undefined();
        return {};
    case Ast::TemplateObj:
    {
        JS_TRY_ASSIGN(JsValue tv, MakeTemplateObject(I, n));
        immediate = true;
        immVal = tv;
        return {};
    }
    case Ast::Seq:
    case Ast::Class:
    case Ast::SuperCall:
    case Ast::Delete:
    {
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = n->kind == Ast::Seq         ? FrameKind::Seq
                  : n->kind == Ast::Class     ? FrameKind::Class
                  : n->kind == Ast::SuperCall ? FrameKind::SuperCall
                                              : FrameKind::Delete;
        f->node = n;
        f->env = env;
        f->phase = 0;
        f->idx = 0;
        f->argBase = I.argTop;
        return {};
    }
    case Ast::Yield:
    case Ast::Await:
    {
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::Yield;
        f->node = n;
        f->env = env;
        f->phase = 0;
        f->argBase = I.argTop;
        return {};
    }
    case Ast::Spread:
    {
        Result<JsValue> se = ThrowError(I, "SyntaxError", "Unexpected spread element");
        return Err{se.error()};
    }
    default:
        return Err{ErrorCode::BadState};
    }
}

Result<void> PushBlock(Interp& I, const AstNode* n, Env* parent, bool newScope, bool& immediate, JsValue& immVal)
{
    immediate = false;
    JS_TRY_ASSIGN(Env * env, SetupBlockEnv(I, n, parent, newScope));
    if (n->kidCount == 0)
    {
        immediate = true;
        immVal = JsValue::Undefined();
        return {};
    }
    JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
    f->kind = FrameKind::Block;
    f->node = n;
    f->env = env;
    f->idx = 0;
    f->phase = 0;
    f->valA = JsValue::Undefined();
    return {};
}

Result<void> PushFunctionBody(Interp& I, const AstNode* body, Env* callEnv, bool& immediate, JsValue& immVal)
{
    if (body && body->kind == Ast::Block && !body->boolVal)
        return PushBlock(I, body, callEnv, false, immediate, immVal);
    return PushStmt(I, body, callEnv, immediate, immVal);
}

Result<void> PushStmt(Interp& I, const AstNode* n, Env* env, bool& immediate, JsValue& immVal)
{
    immediate = false;
    if (!I.Tick())
        return Err{ErrorCode::Timeout};
    if (!n)
    {
        immediate = true;
        immVal = JsValue::Undefined();
        return {};
    }

    switch (n->kind)
    {
    case Ast::VarDecl:
    {
        if (!n->a)
        {
            Env* target = (n->declKind == 0) ? VarScopeOf(env) : env;
            if (n->declKind != 0 || !EnvHasOwn(target, n->str, n->strLen, ScopeMeter(I)))
            {
                if (!EnvDefine(target, I.arena, n->str, n->strLen, JsValue::Undefined(), ScopeMeter(I)))
                    return Err{ErrorCode::OutOfMemory};
            }
            immediate = true;
            immVal = JsValue::Undefined();
            return {};
        }
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::VarDecl;
        f->node = n;
        f->env = env;
        f->phase = 0;
        return {};
    }
    case Ast::ExprStmt:
    {
        JS_TRY(PushExpr(I, n->a, env, immediate, immVal));
        // `s += x` whose value no expression takes: it may append in place
        // (EnvAppendString in object.h). PushExpr left the Assign frame on top.
        const AstNode* e = n->a;
        if (!immediate && e->kind == Ast::Assign && e->op == Op::AssignAdd && e->a && e->a->kind == Ast::Ident)
            TopFrame(I).flag = true;
        return {};
    }
    case Ast::Block:
        return PushBlock(I, n, env, !n->boolVal, immediate, immVal);
    case Ast::ForOf:
    case Ast::ForIn:
    case Ast::Labeled:
    {
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind =
            n->kind == Ast::ForOf ? FrameKind::ForOf : (n->kind == Ast::ForIn ? FrameKind::ForIn : FrameKind::Labeled);
        f->node = n;
        f->env = env;
        f->phase = 0;
        f->idx = 0;
        return {};
    }
    case Ast::Program:
        return PushBlock(I, n, env, false, immediate, immVal);
    case Ast::Function:
        // Function declaration: already hoisted at block entry.
        immediate = true;
        immVal = JsValue::Undefined();
        return {};
    case Ast::If:
    {
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::If;
        f->node = n;
        f->env = env;
        f->phase = 0;
        return {};
    }
    case Ast::While:
    {
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::While;
        f->node = n;
        f->env = env;
        f->phase = 0;
        return {};
    }
    case Ast::For:
    {
        const bool hasLex = ForInitHasLexical(n->a);
        const bool perIter = hasLex && ForInitNeedsPerIterEnv(n->a);
        Env* frameEnv = env;
        Env* initEnv = nullptr;
        if (perIter)
        {
            initEnv = EnvNew(I.arena, env);
            if (!initEnv)
                return Err{ErrorCode::OutOfMemory};
        }
        else if (hasLex)
        {
            frameEnv = EnvNew(I.arena, env);
            if (!frameEnv)
                return Err{ErrorCode::OutOfMemory};
        }
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::For;
        f->node = n;
        f->env = frameEnv;
        f->env2 = initEnv;
        f->env3 = nullptr;
        f->flag = perIter;
        f->extra = 0;
        f->phase = 0;
        return {};
    }
    case Ast::Return:
    {
        if (!n->a)
        {
            I.returnValue = JsValue::Undefined();
            I.flow = Flow::Return;
            immediate = true;
            immVal = JsValue::Undefined();
            return {};
        }
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::Return;
        f->node = n;
        f->env = env;
        f->phase = 0;
        return {};
    }
    case Ast::Break:
        I.flow = Flow::Break;
        I.flowTarget = n;
        immediate = true;
        immVal = JsValue::Undefined();
        return {};
    case Ast::Continue:
        I.flow = Flow::Continue;
        I.flowTarget = n;
        immediate = true;
        immVal = JsValue::Undefined();
        return {};
    case Ast::Throw:
    {
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::Throw;
        f->node = n;
        f->env = env;
        f->phase = 0;
        return {};
    }
    case Ast::Try:
    {
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::Try;
        f->node = n;
        f->env = env;
        f->phase = 0;
        f->extra = 0;
        return {};
    }
    default:
        return PushExpr(I, n, env, immediate, immVal);
    }
}

// Push a FieldInit frame that defines `ctor`'s instance fields on `inst`
// (evaluated in a scope whose `this` is the instance, child of the class
// scope). No-op when the class declares no instance fields.
Result<void> PushFieldInit(Interp& I, JsFunction* ctor, JsObject* inst)
{
    if (!ctor || !inst || !ClassHasInstanceFields(I, ctor->cls))
        return {};
    Env* fe = EnvNew(I.arena, ctor->closure);
    if (!fe)
        return Err{ErrorCode::OutOfMemory};
    fe->isVarScope = true;
    if (!EnvDefine(fe, I.arena, "this", 4, JsValue::Obj(inst)))
        return Err{ErrorCode::OutOfMemory};
    JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
    f->kind = FrameKind::FieldInit;
    f->node = ctor->cls;
    f->env = fe;
    f->obj = inst;
    f->idx = 0;
    f->phase = 0;
    return {};
}

EvalFrame& FrameAt(Interp& I, u32 idx)
{
    return I.frameChunks[idx >> kFrameChunkShift][idx & (kFrameChunkSize - 1u)];
}

// The value that generator.return() throws through the body: it runs the
// `finally` blocks on its way and no `catch` block ever sees it.
Result<JsValue> CoReturnMarker(Interp& I)
{
    if (!I.coReturnMarker)
    {
        I.coReturnMarker = NewPlainObject(I);
        if (!I.coReturnMarker)
            return Err{ErrorCode::OutOfMemory};
        I.arena.Pin(); // held by the Interp, not by a script value
    }
    return JsValue::Obj(I.coReturnMarker);
}

bool IsCoReturn(const Interp& I)
{
    return I.hasPendingThrow && I.coReturnMarker != nullptr && I.pendingThrow.type == JsType::Object &&
           I.pendingThrow.as.obj == I.coReturnMarker;
}

// The inner iterator of a `yield*` frame.
void LoadInner(const EvalFrame& f, IterCursor& inner)
{
    inner.kind = static_cast<u8>(f.extra);
    inner.src = f.valB;
    inner.iter = f.valB;
    inner.next = f.valC;
    inner.idx = f.idx;
}

// ECMA-262 15.5.5, `yield*` resumed by throw(f.valA) or return(f.valA): call
// the inner iterator's method of that name. True: it ran, `out` is its value
// and `finished` its `done`. False: it has no return(), so the outer body
// returns at once. One without throw() is closed and a TypeError thrown.
Result<bool> YieldStarForward(Interp& I, const EvalFrame& f, bool isReturn, JsValue& out, bool& finished)
{
    IterCursor inner{};
    LoadInner(f, inner);
    JsValue method = JsValue::Undefined();
    if (inner.kind == kIterGeneric)
    {
        JS_TRY_ASSIGN(method, GetMember(I, inner.iter, isReturn ? "return" : "throw", isReturn ? 6 : 5));
    }
    if (!method.IsCallable())
    {
        if (isReturn)
            return false;
        JS_TRY(IterClose(I, inner));
        Result<JsValue> te = ThrowTypeError(I, "The iterator does not provide a 'throw' method");
        return Err{te.error()};
    }
    JS_TRY_ASSIGN(const JsValue res, CallFunction(I, method.as.fn, &f.valA, 1, inner.iter));
    if (res.type != JsType::Object)
    {
        Result<JsValue> te = ThrowTypeError(I, "Iterator result is not an object");
        return Err{te.error()};
    }
    JS_TRY_ASSIGN(const JsValue done, GetMember(I, res, "done", 4));
    finished = ToBoolean(done);
    JS_TRY_ASSIGN(out, GetMember(I, res, "value", 5));
    return true;
}

// Move the frames and pending call arguments of the running coroutine, which
// RunVm entered at `entryBase`, into its own block and leave both stacks as
// they were before it was resumed.
Result<void> CoSuspend(Interp& I, u32 entryBase)
{
    Coroutine* co = I.curCo;
    // `yield` and `await` are only parsed directly in a coroutine's own body,
    // which always runs in the RunVm that CoResume started.
    if (!co || co->entryBase != entryBase || I.argTop < co->argEntry)
    {
        Result<JsValue> te = ThrowTypeError(I, "yield or await outside of its function");
        return Err{te.error()};
    }
    const u32 frameCount = I.frameTop - entryBase;
    const u32 argCount = I.argTop - co->argEntry;
    if (frameCount > co->frameCap)
    {
        const u32 cap = frameCount > 2u * co->frameCap ? frameCount : 2u * co->frameCap;
        EvalFrame* block = I.arena.NewArray<EvalFrame>(cap);
        if (!block)
            return Err{ErrorCode::OutOfMemory};
        co->frames = block;
        co->frameCap = cap;
    }
    if (argCount > co->argCap)
    {
        const u32 cap = argCount > 2u * co->argCap ? argCount : 2u * co->argCap;
        JsValue* block = I.arena.NewArray<JsValue>(cap);
        if (!block)
            return Err{ErrorCode::OutOfMemory};
        co->args = block;
        co->argCap = cap;
    }
    EvalFrame* frames = static_cast<EvalFrame*>(co->frames);
    for (u32 i = I.frameTop; i-- > entryBase;)
    {
        EvalFrame& f = FrameAt(I, i);
        if (f.scoped)
        {
            // DP-13: an open loop scope is kept for good; the body goes on
            // using what it allocated after any number of other calls.
            I.arena.ScopeAbandon(f.scopeSaved);
            f.scoped = false;
        }
        frames[i - entryBase] = f;
    }
    for (u32 i = 0; i < argCount; ++i)
        co->args[i] = ArgAt(I, co->argEntry + i);
    // For this copy and the one back in CoResume: a body that yields in the
    // middle of a long argument list moves all of it for a handful of steps.
    I.ChargeBulk(2 * (static_cast<u64>(frameCount) * sizeof(EvalFrame) + static_cast<u64>(argCount) * sizeof(JsValue)) /
                 kBulkBytesPerItem);
    co->frameCount = frameCount;
    co->argCount = argCount;
    I.flow = frames[0].savedFlow; // the JsCall frame at the bottom
    I.frameTop = entryBase;
    I.argTop = co->argEntry;
    I.depth--;
    // DP-13: `co` now holds pointers to values of any age. Every open scope is
    // the caller's; one that began after `co` was made is kept.
    I.arena.NoteMutation(co);
    I.coSuspended = true;
    return {};
}

// Run the iterative VM loop until I.frameTop unwinds back to `entryBase`, or
// until the coroutine body that starts there suspends (I.coSuspended).
Result<JsValue> RunVm(Interp& I, u32 entryBase, bool hasResult, JsValue result)
{
    ErrorCode pendingErr = ErrorCode::Ok;
    bool hasErr = false;

    for (;;)
    {
        // ---- Error / Exception unwind phase ----
        if (hasErr)
        {
            hasResult = false;
            // Genuine engine faults (Timeout, OutOfMemory, NativeStackLow Overflow)
            // are NEVER catchable and NEVER execute `finally` blocks, so a hostile
            // script cannot swallow them via `finally { return; }`.
            bool catchable =
                I.hasPendingThrow && pendingErr != ErrorCode::Timeout && pendingErr != ErrorCode::OutOfMemory;
            if (!catchable)
            {
                I.hasPendingThrow = false;
                I.pendingThrow = JsValue::Undefined();
            }
            bool caught = false;
            while (I.frameTop > entryBase)
            {
                EvalFrame& f = TopFrame(I);
                if (f.scoped && f.kind != FrameKind::JsCall)
                {
                    // DP-13: a loop frame popped mid-body closes its iteration scope kept
                    // (merging the enclosing scope's dirt back), never released.
                    I.arena.ScopeAbandon(f.scopeSaved);
                    f.scoped = false;
                }
                if (f.kind == FrameKind::JsCall)
                {
                    I.depth--;
                    if (f.scoped)
                        I.arena.ScopeAbandon(f.scopeSaved);
                    I.flow = f.savedFlow;
                    I.frameTop--;
                    continue;
                }
                if (f.kind == FrameKind::Call || f.kind == FrameKind::Assign || f.kind == FrameKind::SuperCall)
                {
                    if (I.argTop > f.argBase)
                        I.argTop = f.argBase;
                    I.frameTop--;
                    continue;
                }
                if (f.kind == FrameKind::ForOf && catchable && f.phase == 3 && f.extra == kIterGeneric)
                {
                    // IteratorClose on a throw out of the loop body: the
                    // original throw wins and return()'s own throw is
                    // suppressed; uncatchable faults from it still escalate.
                    const JsValue thrown = I.pendingThrow;
                    I.hasPendingThrow = false;
                    IterCursor c{};
                    c.kind = kIterGeneric;
                    c.iter = f.valB;
                    c.next = f.valC;
                    f.extra = 0;
                    Result<void> cr = IterClose(I, c);
                    if (!cr && !I.hasPendingThrow)
                    {
                        pendingErr = cr.error();
                        catchable = false;
                        I.pendingThrow = JsValue::Undefined();
                    }
                    else
                    {
                        I.pendingThrow = thrown;
                        I.hasPendingThrow = true;
                    }
                    I.frameTop--;
                    continue;
                }
                if (f.kind == FrameKind::Try && catchable)
                {
                    if (f.phase == 1)
                    {
                        // Catchable JS throw came out of the try block.
                        f.extra = 1; // hasOutcomeErr
                        f.savedErr = pendingErr;
                        f.pendingFlow = I.flow;
                        f.savedTarget = I.flowTarget;
                        if (f.node->b && !IsCoReturn(I))
                        {
                            const JsValue thrown = I.pendingThrow;
                            I.hasPendingThrow = false;
                            I.flow = Flow::Normal;
                            Env* catchEnv = f.env;
                            if (f.node->str)
                            {
                                catchEnv = EnvNew(I.arena, f.env);
                                if (!catchEnv ||
                                    !EnvDefine(catchEnv, I.arena, f.node->str, f.node->strLen, thrown, ScopeMeter(I)))
                                {
                                    pendingErr = ErrorCode::OutOfMemory;
                                    catchable = false;
                                    I.hasPendingThrow = false;
                                    I.frameTop--;
                                    continue;
                                }
                            }
                            f.phase = 2; // catch block active
                            f.extra = 0;
                            bool imm = false;
                            JsValue iv{};
                            Result<void> pr = PushBlock(I, f.node->b, catchEnv, true, imm, iv);
                            if (!pr)
                            {
                                pendingErr = pr.error();
                                catchable = I.hasPendingThrow && pendingErr != ErrorCode::Timeout &&
                                            pendingErr != ErrorCode::OutOfMemory;
                                if (!catchable)
                                    I.hasPendingThrow = false;
                                continue;
                            }
                            hasErr = false;
                            if (imm)
                            {
                                hasResult = true;
                                result = iv;
                            }
                            caught = true;
                            break;
                        }
                        if (f.node->c)
                        {
                            f.flag = I.hasPendingThrow;
                            f.valA = I.pendingThrow;
                            f.savedReturnValue = I.returnValue;
                            I.hasPendingThrow = false;
                            I.flow = Flow::Normal;
                            f.phase = 3; // finally block active
                            bool imm = false;
                            JsValue iv{};
                            Result<void> pr = PushBlock(I, f.node->c, f.env, true, imm, iv);
                            if (!pr)
                            {
                                pendingErr = pr.error();
                                catchable = I.hasPendingThrow && pendingErr != ErrorCode::Timeout &&
                                            pendingErr != ErrorCode::OutOfMemory;
                                if (!catchable)
                                    I.hasPendingThrow = false;
                                continue;
                            }
                            hasErr = false;
                            if (imm)
                            {
                                hasResult = true;
                                result = iv;
                            }
                            caught = true;
                            break;
                        }
                        I.frameTop--;
                        continue;
                    }
                    if (f.phase == 2 && f.node->c)
                    {
                        // Catchable JS throw came out of the catch block; still run finally.
                        f.extra = 1;
                        f.savedErr = pendingErr;
                        f.pendingFlow = I.flow;
                        f.savedTarget = I.flowTarget;
                        f.flag = I.hasPendingThrow;
                        f.valA = I.pendingThrow;
                        f.savedReturnValue = I.returnValue;
                        I.hasPendingThrow = false;
                        I.flow = Flow::Normal;
                        f.phase = 3;
                        bool imm = false;
                        JsValue iv{};
                        Result<void> pr = PushBlock(I, f.node->c, f.env, true, imm, iv);
                        if (!pr)
                        {
                            pendingErr = pr.error();
                            catchable = I.hasPendingThrow && pendingErr != ErrorCode::Timeout &&
                                        pendingErr != ErrorCode::OutOfMemory;
                            if (!catchable)
                                I.hasPendingThrow = false;
                            continue;
                        }
                        hasErr = false;
                        if (imm)
                        {
                            hasResult = true;
                            result = iv;
                        }
                        caught = true;
                        break;
                    }
                    // Phase 3 (finally itself threw/errored) or no finally: propagate.
                    I.frameTop--;
                    continue;
                }
                I.frameTop--;
            }
            if (!caught)
                return Err{pendingErr};
            continue;
        }

        if (I.frameTop <= entryBase)
            return result;

        // Capture a pointer via index each step (allocating a new chunk never moves existing chunks).
        EvalFrame& f = TopFrame(I);
        const AstNode* n = f.node;
        Env* env = f.env;

        auto failWith = [&](ErrorCode e)
        {
            if (e == ErrorCode::Timeout || e == ErrorCode::OutOfMemory)
                I.hasPendingThrow = false;
            pendingErr = e;
            hasErr = true;
        };

        auto completeWith = [&](const JsValue& v)
        {
            I.frameTop--;
            result = v;
            hasResult = true;
        };

        // `link` is a `?.` link and its object (or callee) is missing: drop every
        // frame of the chain and finish the chain itself. Each frame above it is a
        // link still waiting for its object, so none holds arguments or a scope.
        auto endsChain = [&](const AstNode* link, const JsValue& object)
        {
            if (link->op != Op::Optional || !IsNullish(object))
                return false;
            while (TopFrame(I).kind != FrameKind::OptChain)
                I.frameTop--;
            completeWith(TopFrame(I).node->boolVal ? JsValue::Bool(true) : JsValue::Undefined());
            return true;
        };

        auto pushChildExpr = [&](const AstNode* child, Env* cenv)
        {
            bool imm = false;
            JsValue iv{};
            Result<void> pr = PushExpr(I, child, cenv, imm, iv);
            if (!pr)
            {
                failWith(pr.error());
                return;
            }
            if (imm)
            {
                hasResult = true;
                result = iv;
            }
            else
            {
                hasResult = false;
            }
        };

        auto pushChildStmt = [&](const AstNode* child, Env* cenv)
        {
            bool imm = false;
            JsValue iv{};
            Result<void> pr = PushStmt(I, child, cenv, imm, iv);
            if (!pr)
            {
                failWith(pr.error());
                return;
            }
            if (imm)
            {
                hasResult = true;
                result = iv;
            }
            else
            {
                hasResult = false;
            }
        };

        switch (f.kind)
        {
        case FrameKind::ArrayLit:
        {
            // phase 1: element value ready; phase 2: spread source ready.
            if (f.phase == 1)
            {
                if (!ArrPush(f.obj, I.arena, result))
                {
                    failWith(ErrorCode::OutOfMemory);
                    break;
                }
                f.idx++;
            }
            else if (f.phase == 2)
            {
                Result<JsObject*> items = IterToArray(I, result);
                if (!items)
                {
                    failWith(items.error());
                    break;
                }
                bool oom = false;
                for (u32 i = 0; i < items.value()->length && !oom; ++i)
                    oom = !ArrPush(f.obj, I.arena, items.value()->elems[i]);
                if (oom)
                {
                    failWith(ErrorCode::OutOfMemory);
                    break;
                }
                f.idx++;
            }
            if (f.idx >= n->kidCount)
            {
                completeWith(JsValue::Obj(f.obj));
                break;
            }
            const AstNode* el = n->kids[f.idx];
            if (el && el->kind == Ast::Spread)
            {
                f.phase = 2;
                pushChildExpr(el->a, env);
            }
            else
            {
                f.phase = 1;
                pushChildExpr(el, env);
            }
            break;
        }

        case FrameKind::ObjectLit:
        {
            const u8 kind = n->entryKinds ? n->entryKinds[f.idx] : kObjEntryValue;
            if (f.phase == 0)
            {
                if (kind == kObjEntrySpread)
                {
                    f.phase = 4; // wait for spread source
                    pushChildExpr(n->kids[f.idx]->a, env);
                }
                else if (n->keyExprs && n->keyExprs[f.idx])
                {
                    f.phase = 1; // wait for computed key
                    pushChildExpr(n->keyExprs[f.idx], env);
                }
                else
                {
                    JsString* ks = MakeString(I.arena, n->keys[f.idx] ? n->keys[f.idx] : "", n->keyLens[f.idx]);
                    if (!ks)
                    {
                        failWith(ErrorCode::OutOfMemory);
                        break;
                    }
                    f.valA = JsValue::Str(ks);
                    f.phase = 3; // wait for value
                    pushChildExpr(n->kids[f.idx], env);
                }
                break;
            }
            if (f.phase == 1)
            {
                // ES2023 §13.2.5.5: coerce computed property key via ToPropertyKey
                // BEFORE evaluating the property value expression.
                Result<JsValue> pk = NormalizePropertyKey(I, result);
                if (!pk)
                {
                    failWith(pk.error());
                    break;
                }
                f.valA = pk.value();
                f.phase = 3;
                pushChildExpr(n->kids[f.idx], env);
                break;
            }
            if (f.phase == 3) // key in valA, value in result
            {
                Result<void> dr{};
                if (kind == kObjEntryGetter || kind == kObjEntrySetter)
                {
                    JsFunction* af = result.type == JsType::Function ? result.as.fn : nullptr;
                    dr = DefineAccessorByKey(I, f.obj, f.valA, kind == kObjEntryGetter ? af : nullptr,
                                             kind == kObjEntrySetter ? af : nullptr, 0);
                }
                else if (kind == kObjEntryProto)
                {
                    if (result.type == JsType::Object && result.as.obj)
                    {
                        f.obj->proto = result.as.obj;
                        f.obj->nullProto = false;
                    }
                    else if (result.type == JsType::Null)
                    {
                        f.obj->proto = nullptr;
                        f.obj->nullProto = true;
                    }
                }
                else
                {
                    dr = DefineByKey(I, f.obj, f.valA, result, 0);
                }
                if (!dr)
                {
                    failWith(dr.error());
                    break;
                }
            }
            else // phase == 4: spread source in result
            {
                Result<void> cr = CopyDataProperties(I, f.obj, result, nullptr);
                if (!cr)
                {
                    failWith(cr.error());
                    break;
                }
            }
            f.idx++;
            if (f.idx < n->kidCount)
            {
                f.phase = 0;
                hasResult = false;
            }
            else
                completeWith(JsValue::Obj(f.obj));
            break;
        }

        case FrameKind::Template:
            if (f.phase == 0)
            {
                f.phase = 1;
                pushChildExpr(n->kids[f.idx], env);
            }
            else
            {
                Result<JsString*> s = ToJsStringResult(I, result);
                if (!s)
                {
                    failWith(s.error());
                    break;
                }
                if (!TemplateAppend(I, f.tmplBuf, f.tmplLen, f.tmplCap, s.value()->data, s.value()->len) ||
                    !TemplateAppend(I, f.tmplBuf, f.tmplLen, f.tmplCap, n->keys[f.idx + 1], n->keyLens[f.idx + 1]))
                {
                    failWith(ErrorCode::OutOfMemory);
                    break;
                }
                f.idx++;
                if (f.idx < n->kidCount)
                    pushChildExpr(n->kids[f.idx], env);
                else
                {
                    I.ChargeBulk(f.tmplLen / kBulkBytesPerItem);
                    JsString* out = MakeString(I.arena, f.tmplBuf ? f.tmplBuf : "", f.tmplLen);
                    if (!out)
                        failWith(ErrorCode::OutOfMemory);
                    else
                        completeWith(JsValue::Str(out));
                }
            }
            break;

        case FrameKind::Unary:
            if (f.phase == 0)
            {
                f.phase = 1;
                pushChildExpr(n->a, env);
            }
            else
            {
                switch (n->op)
                {
                case Op::Typeof:
                {
                    const char* ts = TypeofString(result);
                    JsString* s = MakeString(I.arena, ts, StrLenU32(ts));
                    if (!s)
                        failWith(ErrorCode::OutOfMemory);
                    else
                        completeWith(JsValue::Str(s));
                    break;
                }
                case Op::Pos:
                {
                    Result<JsValue> nr = ToNumber(I, result);
                    if (!nr)
                        failWith(nr.error());
                    else
                        completeWith(nr.value());
                    break;
                }
                case Op::Neg:
                {
                    Result<JsValue> nr = ToNumber(I, result);
                    if (!nr)
                        failWith(nr.error());
                    else
                        completeWith(NumNeg(nr.value()));
                    break;
                }
                case Op::NotOp:
                    completeWith(JsValue::Bool(!ToBoolean(result)));
                    break;
                case Op::BitNot:
                {
                    Result<JsValue> nr = ToNumber(I, result);
                    if (!nr)
                        failWith(nr.error());
                    else
                        completeWith(JsValue::Int(static_cast<i32>(~NumToU32(nr.value()))));
                    break;
                }
                case Op::Void:
                    completeWith(JsValue::Undefined());
                    break;
                default:
                    failWith(ErrorCode::BadState);
                    break;
                }
            }
            break;

        case FrameKind::Binary:
            if (f.phase == 0)
            {
                f.phase = 1;
                pushChildExpr(n->a, env);
            }
            else if (f.phase == 1)
            {
                f.valA = result;
                f.phase = 2;
                pushChildExpr(n->b, env);
            }
            else
            {
                Result<JsValue> br = EvalBinaryOp(I, n->op, f.valA, result);
                if (!br)
                    failWith(br.error());
                else
                    completeWith(br.value());
            }
            break;

        case FrameKind::Logical:
            if (f.phase == 0)
            {
                f.phase = 1;
                pushChildExpr(n->a, env);
            }
            else if (f.phase == 1)
            {
                if (LogicalStops(n->op, result))
                    completeWith(result);
                else
                {
                    f.phase = 2;
                    pushChildExpr(n->b, env);
                }
            }
            else
            {
                completeWith(result);
            }
            break;

        case FrameKind::Ternary:
            if (f.phase == 0)
            {
                f.phase = 1;
                pushChildExpr(n->a, env);
            }
            else if (f.phase == 1)
            {
                f.phase = 2;
                pushChildExpr(ToBoolean(result) ? n->b : n->c, env);
            }
            else
            {
                completeWith(result);
            }
            break;

        case FrameKind::OptChain:
            if (f.phase == 0)
            {
                f.phase = 1;
                pushChildExpr(n->a, env);
            }
            else
            {
                completeWith(result);
            }
            break;

        case FrameKind::Member:
            if (f.phase == 0)
            {
                f.phase = 1;
                pushChildExpr(n->a, env);
            }
            else if (!endsChain(n, result))
            {
                Result<JsValue> mr = GetMember(I, result, n->str, n->strLen);
                if (!mr)
                    failWith(mr.error());
                else
                    completeWith(mr.value());
            }
            break;

        case FrameKind::Index:
            if (f.phase == 0)
            {
                f.phase = 1;
                pushChildExpr(n->a, env);
            }
            else if (f.phase == 1)
            {
                if (endsChain(n, result))
                    break;
                f.valA = result;
                f.phase = 2;
                pushChildExpr(n->b, env);
            }
            else
            {
                Result<JsValue> ir = ReadIndex(I, f.valA, result);
                if (!ir)
                    failWith(ir.error());
                else
                    completeWith(ir.value());
            }
            break;

        case FrameKind::Assign:
        {
            const AstNode* target = n->a;
            if (f.phase == 0)
            {
                if (target->kind == Ast::Ident)
                {
                    if (n->op != Op::AssignPlain)
                    {
                        f.valB = JsValue::Undefined();
                        if (f.flag) // a `s += x` statement: read without ending the slot's ownership
                        {
                            EnvPeek(env, target->str, target->strLen, f.valB, ScopeMeter(I));
                            if (f.valB.type == JsType::String && f.valB.as.str)
                                f.extra = f.valB.as.str->len; // the text as read, see phase 10
                        }
                        else
                            EnvGet(env, target->str, target->strLen, f.valB, ScopeMeter(I));
                        if (LogicalStops(n->op, f.valB))
                        {
                            completeWith(f.valB);
                            break;
                        }
                    }
                    f.phase = 10;
                    pushChildExpr(n->b, env);
                }
                else if (target->kind == Ast::Member)
                {
                    f.phase = 1;
                    pushChildExpr(target->a, env);
                }
                else if (target->kind == Ast::Index)
                {
                    f.phase = 2;
                    pushChildExpr(target->a, env);
                }
                else
                {
                    Result<JsValue> te = ThrowTypeError(I, "Invalid assignment target");
                    failWith(te.error());
                }
            }
            else if (f.phase == 1) // Member: got obj
            {
                f.valA = result;
                if (n->op != Op::AssignPlain)
                {
                    Result<JsValue> cur = GetMember(I, f.valA, target->str, target->strLen);
                    if (!cur)
                    {
                        failWith(cur.error());
                        break;
                    }
                    f.valB = cur.value();
                    if (LogicalStops(n->op, f.valB))
                    {
                        completeWith(f.valB);
                        break;
                    }
                }
                f.phase = 11;
                pushChildExpr(n->b, env);
            }
            else if (f.phase == 2) // Index: got obj
            {
                f.valA = result;
                f.phase = 3;
                pushChildExpr(target->b, env);
            }
            else if (f.phase == 3) // Index: got idx
            {
                JsValue keyVal = result;
                if (n->op != Op::AssignPlain)
                {
                    if (f.valA.type == JsType::Null)
                    {
                        Result<JsValue> te = ThrowTypeError(I, "Cannot read properties of null");
                        failWith(te.error());
                        break;
                    }
                    if (f.valA.type == JsType::Undefined)
                    {
                        Result<JsValue> te = ThrowTypeError(I, "Cannot read properties of undefined");
                        failWith(te.error());
                        break;
                    }
                    Result<JsValue> pk = NormalizePropertyKey(I, result);
                    if (!pk)
                    {
                        failWith(pk.error());
                        break;
                    }
                    keyVal = pk.value();
                }
                f.argBase = I.argTop;
                Result<void> pa = PushArg(I, keyVal);
                if (!pa)
                {
                    failWith(pa.error());
                    break;
                }
                if (n->op != Op::AssignPlain)
                {
                    Result<JsValue> cur = ReadIndex(I, f.valA, keyVal);
                    if (!cur)
                    {
                        failWith(cur.error());
                        break;
                    }
                    f.valB = cur.value();
                    if (LogicalStops(n->op, f.valB))
                    {
                        I.argTop = f.argBase;
                        completeWith(f.valB);
                        break;
                    }
                }
                f.phase = 12;
                pushChildExpr(n->b, env);
            }
            else if (f.phase == 10) // Ident: got rhs
            {
                JsValue res = result;
                if (f.flag && f.valB.type == JsType::String && f.valB.as.str && f.valB.as.str->len != f.extra)
                {
                    // The right-hand side ran a `s += y` of its own, which wrote
                    // behind the text read before it. That text counts here, and
                    // it is still the front part: appends never change it.
                    I.ChargeBulk(f.extra / kBulkBytesPerItem);
                    JsString* asRead = MakeString(I.arena, f.valB.as.str->data, f.extra);
                    if (!asRead)
                    {
                        failWith(ErrorCode::OutOfMemory);
                        break;
                    }
                    f.valB = JsValue::Str(asRead);
                }
                // A `s += x` statement on a string, with a right-hand side whose
                // conversion runs no script: append behind the variable's text.
                if (f.flag && f.valB.type == JsType::String && f.valB.as.str &&
                    (result.type == JsType::String || result.type == JsType::Number || result.type == JsType::Boolean ||
                     result.type == JsType::Null || result.type == JsType::Undefined))
                {
                    Result<JsString*> add = ToJsStringResult(I, result);
                    if (!add)
                    {
                        failWith(add.error());
                        break;
                    }
                    u64 copied = 0;
                    const EnvAppend ap = EnvAppendString(env, I.arena, target->str, target->strLen, f.valB.as.str,
                                                         add.value(), res, copied, ScopeMeter(I));
                    if (ap == EnvAppend::OutOfMemory)
                    {
                        failWith(ErrorCode::OutOfMemory);
                        break;
                    }
                    if (ap == EnvAppend::Done)
                    {
                        I.ChargeBulk(copied / kBulkBytesPerItem);
                        completeWith(res);
                        break;
                    }
                    res = result;
                }
                if (n->op != Op::AssignPlain)
                {
                    // valB is a second reference from here on: converting an object
                    // on the right can run script that appends to the variable.
                    if (f.valB.type == JsType::String && f.valB.as.str)
                        f.valB.as.str->owned = 0;
                    Result<JsValue> cr = EvalCompoundOp(I, n->op, f.valB, result);
                    if (!cr)
                    {
                        failWith(cr.error());
                        break;
                    }
                    res = cr.value();
                }
                if (!EnvAssign(env, I.arena, target->str, target->strLen, res, ScopeMeter(I)))
                {
                    if (!EnvDefine(I.global, I.arena, target->str, target->strLen, res, ScopeMeter(I)))
                    {
                        failWith(ErrorCode::OutOfMemory);
                        break;
                    }
                }
                completeWith(res);
            }
            else if (f.phase == 11) // Member: got rhs
            {
                JsValue res = result;
                if (n->op != Op::AssignPlain)
                {
                    Result<JsValue> cr = EvalCompoundOp(I, n->op, f.valB, result);
                    if (!cr)
                    {
                        failWith(cr.error());
                        break;
                    }
                    res = cr.value();
                }
                Result<JsValue> wr = WriteMember(I, f.valA, target->str, target->strLen, res);
                if (!wr)
                    failWith(wr.error());
                else
                    completeWith(wr.value());
            }
            else // phase == 12: Index: got rhs
            {
                JsValue idx = ArgAt(I, f.argBase);
                I.argTop = f.argBase;
                JsValue res = result;
                if (n->op != Op::AssignPlain)
                {
                    Result<JsValue> cr = EvalCompoundOp(I, n->op, f.valB, result);
                    if (!cr)
                    {
                        failWith(cr.error());
                        break;
                    }
                    res = cr.value();
                }
                Result<JsValue> wr = WriteIndex(I, f.valA, idx, res);
                if (!wr)
                    failWith(wr.error());
                else
                    completeWith(wr.value());
            }
            break;
        }

        case FrameKind::Update:
        {
            const AstNode* target = n->a;
            if (f.phase == 0)
            {
                if (target->kind == Ast::Member)
                {
                    f.phase = 1;
                    pushChildExpr(target->a, env);
                }
                else if (target->kind == Ast::Index)
                {
                    f.phase = 2;
                    pushChildExpr(target->a, env);
                }
                else
                {
                    Result<JsValue> te = ThrowTypeError(I, "Invalid update target");
                    failWith(te.error());
                }
            }
            else if (f.phase == 1) // Member: got obj
            {
                Result<JsValue> cur = GetMember(I, result, target->str, target->strLen);
                if (!cur)
                {
                    failWith(cur.error());
                    break;
                }
                Result<JsValue> oldNum = ToNumber(I, cur.value());
                if (!oldNum)
                {
                    failWith(oldNum.error());
                    break;
                }
                const JsValue one = JsValue::Int(1);
                const JsValue res = (n->op == Op::Sub) ? NumSub(oldNum.value(), one) : NumAdd(oldNum.value(), one);
                Result<JsValue> wr = WriteMember(I, result, target->str, target->strLen, res);
                if (!wr)
                    failWith(wr.error());
                else
                    completeWith(n->boolVal ? res : oldNum.value());
            }
            else if (f.phase == 2) // Index: got obj
            {
                f.valA = result;
                f.phase = 3;
                pushChildExpr(target->b, env);
            }
            else // phase == 3: Index: got idx
            {
                if (f.valA.type == JsType::Null)
                {
                    Result<JsValue> te = ThrowTypeError(I, "Cannot read properties of null");
                    failWith(te.error());
                    break;
                }
                if (f.valA.type == JsType::Undefined)
                {
                    Result<JsValue> te = ThrowTypeError(I, "Cannot read properties of undefined");
                    failWith(te.error());
                    break;
                }
                Result<JsValue> pk = NormalizePropertyKey(I, result);
                if (!pk)
                {
                    failWith(pk.error());
                    break;
                }
                const JsValue keyVal = pk.value();
                Result<JsValue> cur = ReadIndex(I, f.valA, keyVal);
                if (!cur)
                {
                    failWith(cur.error());
                    break;
                }
                Result<JsValue> oldNum = ToNumber(I, cur.value());
                if (!oldNum)
                {
                    failWith(oldNum.error());
                    break;
                }
                const JsValue one = JsValue::Int(1);
                const JsValue res = (n->op == Op::Sub) ? NumSub(oldNum.value(), one) : NumAdd(oldNum.value(), one);
                Result<JsValue> wr = WriteIndex(I, f.valA, keyVal, res);
                if (!wr)
                    failWith(wr.error());
                else
                    completeWith(n->boolVal ? res : oldNum.value());
            }
            break;
        }

        case FrameKind::Call:
        {
            const AstNode* ce = n->a;
            if (f.phase == 0)
            {
                if (ce->kind == Ast::Member)
                {
                    f.phase = 1;
                    pushChildExpr(ce->a, env);
                }
                else if (ce->kind == Ast::Index)
                {
                    f.phase = 2;
                    pushChildExpr(ce->a, env);
                }
                else
                {
                    f.phase = 4;
                    pushChildExpr(ce, env);
                }
            }
            else if (f.phase == 1) // Member callee: got obj
            {
                if (endsChain(ce, result))
                    break;
                f.valA = result;
                Result<JsValue> m = GetMember(I, result, ce->str, ce->strLen);
                if (!m)
                {
                    failWith(m.error());
                    break;
                }
                f.valB = m.value();
                if (ce->boolVal) // super.method(...): keep the current `this`
                {
                    f.valA = JsValue::Undefined();
                    EnvGet(env, "this", 4, f.valA);
                }
                f.phase = 5;
                f.idx = 0;
                f.argBase = I.argTop;
                hasResult = false;
            }
            else if (f.phase == 2) // Index callee: got obj
            {
                if (endsChain(ce, result))
                    break;
                f.valA = result;
                f.phase = 3;
                pushChildExpr(ce->b, env);
            }
            else if (f.phase == 3) // Index callee: got idx
            {
                Result<JsValue> m = ReadIndex(I, f.valA, result);
                if (!m)
                {
                    failWith(m.error());
                    break;
                }
                f.valB = m.value();
                if (ce->boolVal)
                {
                    f.valA = JsValue::Undefined();
                    EnvGet(env, "this", 4, f.valA);
                }
                f.phase = 5;
                f.idx = 0;
                f.argBase = I.argTop;
                hasResult = false;
            }
            else if (f.phase == 4) // Direct callee
            {
                f.valA = JsValue::Undefined();
                f.valB = result;
                f.phase = 5;
                f.idx = 0;
                f.argBase = I.argTop;
                hasResult = false;
            }
            else if (f.phase == 5) // Evaluate args[idx] or dispatch
            {
                if (f.idx == 0 && endsChain(n, f.valB))
                    break;
                if (f.idx < n->kidCount)
                {
                    const AstNode* arg = n->kids[f.idx];
                    if (arg && arg->kind == Ast::Spread)
                    {
                        f.phase = 7;
                        pushChildExpr(arg->a, env);
                    }
                    else
                    {
                        f.phase = 6;
                        pushChildExpr(arg, env);
                    }
                    break;
                }
                const bool isConstruct = n->boolVal;
                u32 argc = I.argTop - f.argBase;
                if (!f.valB.IsCallable())
                {
                    I.argTop = f.argBase;
                    Result<JsValue> te =
                        ThrowTypeError(I, isConstruct ? "Value is not a constructor" : "Value is not a function");
                    failWith(te.error());
                    break;
                }
                JsFunction* fn = f.valB.as.fn;
                JsValue recv = f.valA;
                // Unwrap bound functions and Function.prototype.call/apply so a
                // JS -> JS call through them stays on the iterative frame stack.
                bool unwrapErr = false;
                for (u32 guard = 0; guard < 16; ++guard)
                {
                    if (fn->fnKind == kFnBound && fn->nativeCtx)
                    {
                        const JsBoundFn* bd = static_cast<const JsBoundFn*>(fn->nativeCtx);
                        I.ChargeBulk(4u * (static_cast<u64>(bd->argc) + argc));
                        // Insert the bound arguments in front of the actuals.
                        for (u32 k = 0; k < bd->argc; ++k)
                        {
                            Result<void> pa = PushArg(I, JsValue::Undefined());
                            if (!pa)
                            {
                                failWith(pa.error());
                                unwrapErr = true;
                                break;
                            }
                        }
                        if (unwrapErr)
                            break;
                        for (u32 k = argc; k > 0; --k)
                            SetArgAt(I, f.argBase + k - 1 + bd->argc, ArgAt(I, f.argBase + k - 1));
                        for (u32 k = 0; k < bd->argc; ++k)
                            SetArgAt(I, f.argBase + k, bd->args[k]);
                        argc += bd->argc;
                        recv = bd->thisVal;
                        fn = bd->target;
                        continue;
                    }
                    if (!isConstruct && fn->nativeId == kFnCall && recv.type == JsType::Function && recv.as.fn)
                    {
                        JsFunction* target = recv.as.fn;
                        I.ChargeBulk(argc);
                        recv = argc > 0 ? ArgAt(I, f.argBase) : JsValue::Undefined();
                        for (u32 k = 1; k < argc; ++k)
                            SetArgAt(I, f.argBase + k - 1, ArgAt(I, f.argBase + k));
                        if (argc > 0)
                        {
                            --argc;
                            --I.argTop;
                        }
                        fn = target;
                        continue;
                    }
                    if (!isConstruct && fn->nativeId == kFnApply && recv.type == JsType::Function && recv.as.fn)
                    {
                        JsFunction* target = recv.as.fn;
                        const JsValue newThis = argc > 0 ? ArgAt(I, f.argBase) : JsValue::Undefined();
                        const JsValue list = argc > 1 ? ArgAt(I, f.argBase + 1) : JsValue::Undefined();
                        I.argTop = f.argBase;
                        argc = 0;
                        if (list.type == JsType::Object && list.as.obj)
                        {
                            Result<JsObject*> arr =
                                list.as.obj->isArray ? Result<JsObject*>{list.as.obj} : IterToArray(I, list);
                            if (!arr)
                            {
                                failWith(arr.error());
                                unwrapErr = true;
                                break;
                            }
                            I.ChargeBulk(arr.value()->length);
                            for (u32 k = 0; k < arr.value()->length; ++k)
                            {
                                Result<void> pa = PushArg(I, arr.value()->elems[k]);
                                if (!pa)
                                {
                                    failWith(pa.error());
                                    unwrapErr = true;
                                    break;
                                }
                            }
                            if (unwrapErr)
                                break;
                            argc = arr.value()->length;
                        }
                        else if (list.type != JsType::Undefined && list.type != JsType::Null)
                        {
                            Result<JsValue> te = ThrowTypeError(I, "CreateListFromArrayLike called on non-object");
                            failWith(te.error());
                            unwrapErr = true;
                            break;
                        }
                        recv = newThis;
                        fn = target;
                        continue;
                    }
                    break;
                }
                if (unwrapErr)
                {
                    I.argTop = f.argBase;
                    break;
                }
                if (fn->nativeId != 0)
                {
                    if (isConstruct && fn->nativeId == kSymbolCtor)
                    {
                        I.argTop = f.argBase;
                        Result<JsValue> te = ThrowTypeError(I, "Symbol is not a constructor");
                        failWith(te.error());
                        break;
                    }
                    if (!isConstruct && (IsCollectionCtor(fn->nativeId) || fn->nativeId == kExtPromiseCtor))
                    {
                        I.argTop = f.argBase;
                        Result<JsValue> te = ThrowTypeError(I, "Class constructor cannot be invoked without 'new'");
                        failWith(te.error());
                        break;
                    }
                    const bool dateText = fn->nativeId == kDateCtor && !isConstruct;
                    Result<JsValue> nr = InvokeNativeFromArgStack(I, fn, recv, f.argBase, dateText ? 0 : argc);
                    if (nr && dateText) // Date() without `new`: the current time as text
                        nr = CallNative(I, kExtDateTextFirst, nr.value(), nullptr, 0);
                    if (!nr)
                        failWith(nr.error());
                    else
                        completeWith(nr.value());
                    break;
                }
                // JS closure call: execute iteratively on the arena frame stack.
                const AstNode* fnode = fn->node;
                if (isConstruct && !IsConstructor(I, fn))
                {
                    I.argTop = f.argBase;
                    Result<JsValue> te = ThrowTypeError(I, "Value is not a constructor");
                    failWith(te.error());
                    break;
                }
                if (!isConstruct && (fn->fnKind == kFnClassBase || fn->fnKind == kFnClassDerived))
                {
                    I.argTop = f.argBase;
                    Result<JsValue> te = ThrowTypeError(I, "Class constructor cannot be invoked without 'new'");
                    failWith(te.error());
                    break;
                }
                if (I.depth >= I.maxDepth)
                {
                    I.argTop = f.argBase;
                    Result<JsValue> re = ThrowRangeError(I, "Maximum call stack size exceeded", ErrorCode::Overflow);
                    failWith(re.error());
                    break;
                }
                if (isConstruct)
                {
                    JsObject* inst = NewPlainObject(I);
                    if (!inst)
                    {
                        I.argTop = f.argBase;
                        failWith(ErrorCode::OutOfMemory);
                        break;
                    }
                    if (JsObject* protoObj = FunctionPrototypeObject(I, fn))
                        inst->proto = protoObj;
                    recv = JsValue::Obj(inst);
                }
                const u32 argBase = f.argBase;
                // GAP: top-level straight-line temporaries and SuperCall frames still
                // accumulate until the eval ends (closure calls, CallFunction frames and
                // loop-body iterations are scoped; DP-13).
                const u64 scopeMark = I.arena.Mark();
                Result<Env*> ce2 = BindCallEnv(I, fn, argc, [&](u32 k) { return ArgAt(I, argBase + k); }, recv);
                I.argTop = f.argBase;
                if (!ce2)
                {
                    failWith(ce2.error());
                    break;
                }
                Env* callEnv = ce2.value();
                if ((fnode->fnUses & (kFnIsGenerator | kFnIsAsync)) != 0)
                {
                    // The body runs as a coroutine, on frames of its own.
                    Result<JsValue> cr = CoStart(I, fn, callEnv);
                    if (!cr)
                        failWith(cr.error());
                    else
                        completeWith(cr.value());
                    break;
                }
                I.depth++;

                // Replace Call frame in-place with JsCall boundary frame.
                f.kind = FrameKind::JsCall;
                f.node = fnode;
                f.env = callEnv;
                f.flag = isConstruct;
                f.valA = recv;
                f.scoped = true;
                f.scopeMark = scopeMark;
                f.scopeSaved = I.arena.ScopeBegin();
                f.savedFlow = I.flow;
                I.flow = Flow::Normal;
                f.phase = 1;
                {
                    bool imm = false;
                    JsValue iv{};
                    Result<void> pr = PushFunctionBody(I, fnode->a, callEnv, imm, iv);
                    if (!pr)
                    {
                        failWith(pr.error());
                    }
                    else if (imm)
                    {
                        hasResult = true;
                        result = iv;
                    }
                    else
                    {
                        hasResult = false;
                    }
                }
                // A base class runs its instance field initializers before the
                // constructor body (pushed on top so they execute first).
                if (!hasErr && isConstruct && fn->fnKind == kFnClassBase && ClassHasInstanceFields(I, fn->cls))
                {
                    Result<void> fi = PushFieldInit(I, fn, recv.as.obj);
                    if (!fi)
                        failWith(fi.error());
                    else
                        hasResult = false;
                }
            }
            else if (f.phase == 6) // got arg value
            {
                Result<void> pa = PushArg(I, result);
                if (!pa)
                {
                    failWith(pa.error());
                    break;
                }
                f.idx++;
                f.phase = 5;
                hasResult = false;
            }
            else // phase == 7: got a spread argument's iterable
            {
                Result<void> sr = SpreadIntoArgs(I, result);
                if (!sr)
                {
                    failWith(sr.error());
                    break;
                }
                f.idx++;
                f.phase = 5;
                hasResult = false;
            }
            break;
        }

        case FrameKind::JsCall:
        {
            JsValue ret = JsValue::Undefined();
            if (I.flow == Flow::Return)
                ret = I.returnValue;
            if (f.flag && ret.type != JsType::Object && ret.type != JsType::Function)
                ret = f.valA;
            I.flow = f.savedFlow;
            I.depth--;
            if (f.scoped)
                ret = EndCallScope(I, f.scopeMark, f.scopeSaved, ret);
            completeWith(ret);
            break;
        }

        case FrameKind::VarDecl:
            if (f.phase == 0)
            {
                f.phase = 1;
                pushChildExpr(n->a, env);
            }
            else
            {
                if (n->declKind == 0)
                {
                    // Resolve through lexical scopes first so `catch (e) { var e = ...; }`
                    // updates the catch parameter per Annex B.3.5 while normal hoisted `var`
                    // bindings resolve in `VarScopeOf(env)` (preserving DP-13 NoteMutation).
                    if (!EnvAssign(env, I.arena, n->str, n->strLen, result, ScopeMeter(I)) &&
                        !EnvDefine(VarScopeOf(env), I.arena, n->str, n->strLen, result, ScopeMeter(I)))
                        failWith(ErrorCode::OutOfMemory);
                    else
                        completeWith(JsValue::Undefined());
                }
                else if (!EnvDefine(env, I.arena, n->str, n->strLen, result, ScopeMeter(I)))
                {
                    failWith(ErrorCode::OutOfMemory);
                }
                else
                {
                    completeWith(JsValue::Undefined());
                }
            }
            break;

        case FrameKind::ExprStmt:
            if (f.phase == 0)
            {
                f.phase = 1;
                pushChildExpr(n->a, env);
            }
            else
                completeWith(result);
            break;

        case FrameKind::Block:
            if (f.phase == 0)
            {
                f.phase = 1;
                pushChildStmt(n->kids[f.idx++], env);
            }
            else
            {
                f.valA = result;
                if (I.flow != Flow::Normal || f.idx >= n->kidCount)
                    completeWith(f.valA);
                else
                    pushChildStmt(n->kids[f.idx++], env);
            }
            break;

        case FrameKind::If:
            if (f.phase == 0)
            {
                f.phase = 1;
                pushChildExpr(n->a, env);
            }
            else if (f.phase == 1)
            {
                if (ToBoolean(result))
                {
                    f.phase = 2;
                    pushChildStmt(n->b, env);
                }
                else if (n->c)
                {
                    f.phase = 2;
                    pushChildStmt(n->c, env);
                }
                else
                {
                    completeWith(JsValue::Undefined());
                }
            }
            else
            {
                completeWith(result);
            }
            break;

        case FrameKind::While:
            if (f.phase == 0)
            {
                if (!I.Tick())
                {
                    failWith(ErrorCode::Timeout);
                    break;
                }
                f.phase = 1;
                pushChildExpr(n->a, env);
            }
            else if (f.phase == 1)
            {
                if (!ToBoolean(result))
                    completeWith(JsValue::Undefined());
                else
                {
                    f.phase = 2;
                    BeginIterScope(I, f);
                    pushChildStmt(n->b, env);
                }
            }
            else // body finished
            {
                EndIterScope(I, f);
                if (I.flow == Flow::Break)
                {
                    if (JumpTargets(I, n, true))
                    {
                        I.flow = Flow::Normal;
                        I.flowTarget = nullptr;
                    }
                    completeWith(JsValue::Undefined());
                }
                else if (I.flow == Flow::Return || (I.flow == Flow::Continue && !JumpTargets(I, n, true)))
                {
                    completeWith(JsValue::Undefined());
                }
                else
                {
                    if (I.flow == Flow::Continue)
                    {
                        I.flow = Flow::Normal;
                        I.flowTarget = nullptr;
                    }
                    f.phase = 0;
                    hasResult = false;
                }
            }
            break;

        case FrameKind::For:
            if (f.phase == 0)
            {
                if (n->a)
                {
                    f.phase = 1;
                    pushChildStmt(n->a, f.flag ? f.env2 : env);
                }
                else
                {
                    f.phase = 2;
                    hasResult = false;
                }
            }
            else if (f.phase == 1) // init done
            {
                if (I.flow != Flow::Normal)
                    completeWith(JsValue::Undefined());
                else
                {
                    if (f.flag)
                    {
                        // Snapshot the initialized `let`/`const` bindings into a
                        // loop-lifetime carry Env so `initEnv` stays untouched
                        // (closures created inside `init` keep initial values) and
                        // each iteration gets its own lexical Env.
                        Env* carry = EnvCloneOwn(I.arena, f.env2, env);
                        if (!carry)
                        {
                            failWith(ErrorCode::OutOfMemory);
                            break;
                        }
                        f.env3 = carry;
                        f.env2 = nullptr;
                        f.extra = 0;
                    }
                    f.phase = 2;
                    hasResult = false;
                }
            }
            else if (f.phase == 2) // iteration start (cond, or per-iter env + update)
            {
                if (!I.Tick())
                {
                    failWith(ErrorCode::Timeout);
                    break;
                }
                Env* iterEnv = env;
                if (f.flag)
                {
                    // Open the per-iteration arena scope BEFORE allocating the
                    // iteration's fresh lexical Env so iterations that do not
                    // escape a closure or pointer binding rewind cleanly.
                    BeginIterScope(I, f);
                    I.ChargeBulk(4u * static_cast<u64>(f.env3->count)); // copied here, and back after the body
                    iterEnv = EnvCloneOwn(I.arena, f.env3, env);
                    if (!iterEnv)
                    {
                        failWith(ErrorCode::OutOfMemory);
                        break;
                    }
                    f.env2 = iterEnv;
                    if (f.extra == 1 && n->b)
                    {
                        f.extra = 0;
                        f.phase = 5;
                        pushChildExpr(n->b, iterEnv);
                        break;
                    }
                    f.extra = 0;
                }
                if (n->c)
                {
                    f.phase = 3;
                    pushChildExpr(n->c, iterEnv);
                }
                else
                {
                    f.phase = 4;
                    if (!f.scoped)
                        BeginIterScope(I, f);
                    pushChildStmt(n->d, iterEnv);
                }
            }
            else if (f.phase == 3) // cond done
            {
                if (!ToBoolean(result))
                {
                    if (f.scoped)
                        EndIterScope(I, f);
                    if (f.flag)
                        f.env2 = nullptr;
                    completeWith(JsValue::Undefined());
                }
                else
                {
                    f.phase = 4;
                    if (!f.scoped)
                        BeginIterScope(I, f);
                    pushChildStmt(n->d, f.flag ? f.env2 : env);
                }
            }
            else if (f.phase == 4) // body done
            {
                if (f.flag && f.env2 && f.env3)
                    EnvCopyValues(I.arena, f.env3, f.env2);
                EndIterScope(I, f);
                if (f.flag)
                    f.env2 = nullptr;
                if (I.flow == Flow::Break)
                {
                    if (JumpTargets(I, n, true))
                    {
                        I.flow = Flow::Normal;
                        I.flowTarget = nullptr;
                    }
                    completeWith(JsValue::Undefined());
                }
                else if (I.flow == Flow::Return || (I.flow == Flow::Continue && !JumpTargets(I, n, true)))
                {
                    completeWith(JsValue::Undefined());
                }
                else
                {
                    if (I.flow == Flow::Continue)
                    {
                        I.flow = Flow::Normal;
                        I.flowTarget = nullptr;
                    }
                    if (f.flag)
                    {
                        f.extra = 1;
                        f.phase = 2;
                        hasResult = false;
                    }
                    else if (n->b)
                    {
                        f.phase = 5;
                        pushChildExpr(n->b, env);
                    }
                    else
                    {
                        f.phase = 2;
                        hasResult = false;
                    }
                }
            }
            else // phase == 5: update done
            {
                if (f.flag)
                {
                    if (n->c)
                    {
                        f.phase = 3;
                        pushChildExpr(n->c, f.env2);
                    }
                    else
                    {
                        f.phase = 4;
                        pushChildStmt(n->d, f.env2);
                    }
                }
                else
                {
                    f.phase = 2;
                    hasResult = false;
                }
            }
            break;

        case FrameKind::Yield:
        {
            // phase 0: evaluate the operand; 1: operand ready; 2: resumed by
            // next(v); 3: by throw(v); 4: by return(v); 5: `yield*`, resumed by next(v).
            if (f.phase == 0 && n->a)
            {
                f.phase = 1;
                pushChildExpr(n->a, env);
                break;
            }
            if (f.phase == 2)
            {
                completeWith(hasResult ? result : JsValue::Undefined());
                break;
            }
            const bool delegate = n->kind == Ast::Yield && n->boolVal;
            JsValue out = (f.phase == 0 || !hasResult) ? JsValue::Undefined() : result;
            if (f.phase == 3 || f.phase == 4)
            {
                const bool isReturn = f.phase == 4;
                JsValue raised = f.valA;
                bool yields = false;
                if (delegate)
                {
                    // throw() and return() go to the inner iterator first.
                    bool finished = false;
                    Result<bool> asked = YieldStarForward(I, f, isReturn, out, finished);
                    if (!asked)
                    {
                        failWith(asked.error());
                        break;
                    }
                    yields = asked.value() && !finished;
                    if (finished && !isReturn)
                    {
                        completeWith(out); // the inner iterator caught it and ended
                        break;
                    }
                    if (finished)
                        I.curCo->returnValue = out;
                }
                if (!yields)
                {
                    if (isReturn)
                    {
                        Result<JsValue> marker = CoReturnMarker(I);
                        if (!marker)
                        {
                            failWith(marker.error());
                            break;
                        }
                        raised = marker.value();
                    }
                    I.pendingThrow = raised;
                    I.hasPendingThrow = true;
                    failWith(ErrorCode::BadState);
                    break;
                }
                f.phase = 5;
            }
            else if (delegate)
            {
                IterCursor inner{};
                if (f.phase == 1)
                {
                    Result<void> opened = IterOpen(I, out, inner);
                    if (!opened)
                    {
                        failWith(opened.error());
                        break;
                    }
                    out = JsValue::Undefined();
                }
                else
                {
                    LoadInner(f, inner);
                }
                const JsValue sent = out;
                out = JsValue::Undefined();
                Result<bool> more = IterStep(I, inner, out, &sent);
                if (!more)
                {
                    failWith(more.error());
                    break;
                }
                if (!more.value())
                {
                    completeWith(out);
                    break;
                }
                f.extra = inner.kind;
                f.valB = inner.kind == kIterGeneric ? inner.iter : inner.src;
                f.valC = inner.next;
                f.idx = inner.idx;
                f.phase = 5;
            }
            else
            {
                f.phase = 2;
            }
            Result<void> saved = CoSuspend(I, entryBase);
            if (!saved)
            {
                failWith(saved.error());
                break;
            }
            return out;
        }

        case FrameKind::Return:
            if (f.phase == 0)
            {
                f.phase = 1;
                pushChildExpr(n->a, env);
            }
            else
            {
                I.returnValue = result;
                I.flow = Flow::Return;
                completeWith(result);
            }
            break;

        case FrameKind::Throw:
            if (f.phase == 0)
            {
                f.phase = 1;
                pushChildExpr(n->a, env);
            }
            else
            {
                I.pendingThrow = result;
                I.hasPendingThrow = true;
                failWith(ErrorCode::BadState);
            }
            break;

        case FrameKind::Try:
            if (f.phase == 0)
            {
                f.phase = 1; // try block active
                pushChildStmt(n->a, env);
            }
            else if (f.phase == 1 || f.phase == 2)
            {
                // Try or catch completed normally (without error/throw).
                f.valB = result;
                f.pendingFlow = I.flow;
                f.savedTarget = I.flowTarget;
                f.extra = 0;
                if (n->c)
                {
                    f.flag = I.hasPendingThrow;
                    f.valA = I.pendingThrow;
                    f.savedReturnValue = I.returnValue;
                    I.hasPendingThrow = false;
                    I.flow = Flow::Normal;
                    f.phase = 3; // finally active
                    bool imm = false;
                    JsValue iv{};
                    Result<void> pr = PushBlock(I, n->c, env, true, imm, iv);
                    if (!pr)
                    {
                        failWith(pr.error());
                        break;
                    }
                    if (imm)
                    {
                        hasResult = true;
                        result = iv;
                    }
                    else
                    {
                        hasResult = false;
                    }
                }
                else
                {
                    I.flow = f.pendingFlow;
                    I.flowTarget = f.savedTarget;
                    completeWith(f.valB);
                }
            }
            else // phase == 3: finally completed normally
            {
                if (I.flow != Flow::Normal)
                {
                    // Finally's abrupt completion (return/break/continue) wins.
                    completeWith(result);
                }
                else
                {
                    I.hasPendingThrow = f.flag;
                    I.pendingThrow = f.valA;
                    I.flow = f.pendingFlow;
                    I.flowTarget = f.savedTarget;
                    if (f.pendingFlow == Flow::Return)
                        I.returnValue = f.savedReturnValue;
                    if (f.extra != 0)
                    {
                        const ErrorCode savedErr = f.savedErr;
                        I.frameTop--;
                        failWith(savedErr);
                    }
                    else
                    {
                        completeWith(f.valB);
                    }
                }
            }
            break;

        case FrameKind::Seq:
            if (f.phase == 0)
                f.phase = 1;
            if (f.idx < n->kidCount)
                pushChildExpr(n->kids[f.idx++], env);
            else
                completeWith(result);
            break;

        case FrameKind::Labeled:
            if (f.phase == 0)
            {
                f.phase = 1;
                pushChildStmt(n->a, env);
            }
            else
            {
                if (I.flow == Flow::Break && JumpTargets(I, n, false))
                {
                    I.flow = Flow::Normal;
                    I.flowTarget = nullptr;
                }
                completeWith(result);
            }
            break;

        case FrameKind::ForOf:
        case FrameKind::ForIn:
        {
            // phase 0: evaluate the source; 1: open the iterator / key list;
            // 2: step + bind + run body; 3: body finished.
            // Cursor: extra = kind, valA = src, idx, valB = iterator, valC = next.
            auto loadCursor = [&](IterCursor& c)
            {
                c.kind = static_cast<u8>(f.extra);
                c.src = f.valA;
                c.idx = f.idx;
                c.iter = f.valB;
                c.next = f.valC;
            };
            auto storeCursor = [&](const IterCursor& c)
            {
                f.extra = c.kind;
                f.valA = c.src;
                f.idx = c.idx;
                f.valB = c.iter;
                f.valC = c.next;
            };
            if (f.phase == 0)
            {
                f.phase = 1;
                pushChildExpr(n->a, env);
                break;
            }
            if (f.phase == 1)
            {
                IterCursor c{};
                if (f.kind == FrameKind::ForIn)
                {
                    Result<JsObject*> keys = ForInKeys(I, result);
                    if (!keys)
                    {
                        failWith(keys.error());
                        break;
                    }
                    c.kind = kIterArray;
                    c.src = JsValue::Obj(keys.value());
                }
                else
                {
                    Result<void> o = IterOpen(I, result, c);
                    if (!o)
                    {
                        failWith(o.error());
                        break;
                    }
                }
                storeCursor(c);
                // `var` binds in the enclosing function/program var scope (visible after the loop).
                if (n->declKind == 0)
                {
                    Env* varEnv = VarScopeOf(env);
                    if (!EnvHasOwn(varEnv, n->str, n->strLen, ScopeMeter(I)) &&
                        !EnvDefine(varEnv, I.arena, n->str, n->strLen, JsValue::Undefined(), ScopeMeter(I)))
                    {
                        failWith(ErrorCode::OutOfMemory);
                        break;
                    }
                }
                f.phase = 2;
                hasResult = false;
                break;
            }
            if (f.phase == 3)
            {
                EndIterScope(I, f);
                const bool brk = I.flow == Flow::Break;
                const bool ret = I.flow == Flow::Return;
                const bool cont = I.flow == Flow::Continue;
                if (brk || ret || (cont && !JumpTargets(I, n, true)))
                {
                    if (brk && JumpTargets(I, n, true))
                    {
                        I.flow = Flow::Normal;
                        I.flowTarget = nullptr;
                    }
                    if (f.extra == kIterGeneric)
                    {
                        // IteratorClose on an abrupt exit; keep the pending flow.
                        const Flow keepFlow = I.flow;
                        const AstNode* keepTarget = I.flowTarget;
                        const JsValue keepRet = I.returnValue;
                        IterCursor c{};
                        loadCursor(c);
                        Result<void> cr = IterClose(I, c);
                        I.flow = keepFlow;
                        I.flowTarget = keepTarget;
                        I.returnValue = keepRet;
                        if (!cr)
                        {
                            failWith(cr.error());
                            break;
                        }
                    }
                    completeWith(JsValue::Undefined());
                    break;
                }
                if (cont)
                {
                    I.flow = Flow::Normal;
                    I.flowTarget = nullptr;
                }
                f.phase = 2;
            }
            // phase 2: next value
            if (!I.Tick())
            {
                failWith(ErrorCode::Timeout);
                break;
            }
            IterCursor c{};
            loadCursor(c);
            JsValue v{};
            Result<bool> st = IterStep(I, c, v);
            if (!st)
            {
                failWith(st.error());
                break;
            }
            storeCursor(c);
            if (!st.value())
            {
                completeWith(JsValue::Undefined());
                break;
            }
            Env* iterEnv = env;
            if (n->declKind == 1 || n->declKind == 2)
            {
                // Fresh binding per iteration (closures capture this pass's value).
                // The iteration scope opens first: the fresh Env dies with the pass
                // unless a closure / outer store keeps it.
                BeginIterScope(I, f);
                iterEnv = EnvNew(I.arena, env);
                if (!iterEnv || !EnvDefine(iterEnv, I.arena, n->str, n->strLen, v, ScopeMeter(I)))
                {
                    failWith(ErrorCode::OutOfMemory);
                    break;
                }
            }
            else if (n->declKind == 0)
            {
                if (!EnvAssign(env, I.arena, n->str, n->strLen, v, ScopeMeter(I)) &&
                    !EnvDefine(VarScopeOf(env), I.arena, n->str, n->strLen, v, ScopeMeter(I)))
                {
                    failWith(ErrorCode::OutOfMemory);
                    break;
                }
            }
            else if (!EnvAssign(env, I.arena, n->str, n->strLen, v, ScopeMeter(I)) &&
                     !EnvDefine(I.global, I.arena, n->str, n->strLen, v, ScopeMeter(I)))
            {
                failWith(ErrorCode::OutOfMemory);
                break;
            }
            // A `var` binding is stored above, in the enclosing scope (the element
            // predates the iteration, so the store is a barrier on the old slot).
            if (!f.scoped)
                BeginIterScope(I, f);
            f.phase = 3;
            pushChildStmt(n->d, iterEnv);
            break;
        }

        case FrameKind::Delete:
        {
            const AstNode* t = n->a;
            if (f.phase == 0)
            {
                if (t && (t->kind == Ast::Member || t->kind == Ast::Index))
                {
                    f.phase = 1;
                    pushChildExpr(t->a, env);
                }
                else
                {
                    f.phase = 3; // `delete x` / `delete 1`: evaluate, yield true
                    pushChildExpr(t && t->kind == Ast::Ident ? nullptr : t, env);
                }
                break;
            }
            if (f.phase == 1)
            {
                if (endsChain(t, result))
                    break;
                f.valA = result;
                if (t->kind == Ast::Index)
                {
                    f.phase = 2;
                    pushChildExpr(t->b, env);
                    break;
                }
                JsString* ks = MakeString(I.arena, t->str, t->strLen);
                if (!ks)
                {
                    failWith(ErrorCode::OutOfMemory);
                    break;
                }
                result = JsValue::Str(ks);
                f.phase = 2;
            }
            if (f.phase == 2)
            {
                const JsValue o = f.valA;
                if (o.type == JsType::Null || o.type == JsType::Undefined)
                {
                    Result<JsValue> te = ThrowTypeError(I, "Cannot convert undefined or null to object");
                    failWith(te.error());
                    break;
                }
                JsObject* obj = o.type == JsType::Object
                                    ? o.as.obj
                                    : (o.type == JsType::Function ? FunctionProps(I, o.as.fn) : nullptr);
                bool ok = true;
                if (obj)
                {
                    Result<JsValue> pk = ToPropertyKeyValue(I, result);
                    if (!pk)
                    {
                        failWith(pk.error());
                        break;
                    }
                    const JsValue key = pk.value();
                    PropMeter meter(I);
                    if (key.type == JsType::Symbol)
                    {
                        Prop* pr = ObjFindOwnSym(obj, key.as.sym->id, meter);
                        if (pr && (pr->attrs & kPropNonConfig))
                            ok = false;
                        else if (pr)
                            pr->used = false;
                    }
                    else
                    {
                        const JsString* ks = key.as.str;
                        u32 idx = 0;
                        if (obj->isArray && IsNameEq(ks->data, ks->len, "length"))
                            ok = false;
                        else if (obj->isArray && ParseCanonicalArrayIndex(ks->data, ks->len, idx))
                        {
                            if (idx < obj->length)
                                obj->elems[idx] = JsValue::Undefined(); // holes read as undefined
                        }
                        else
                        {
                            Prop* pr = ObjFindOwn(obj, ks->data, ks->len, meter);
                            if (pr && (pr->attrs & kPropNonConfig))
                                ok = false;
                            else if (pr)
                                ObjDeleteOwn(obj, ks->data, ks->len, meter);
                        }
                    }
                }
                completeWith(JsValue::Bool(ok));
                break;
            }
            completeWith(JsValue::Bool(true)); // phase 3
            break;
        }

        case FrameKind::Class:
        {
            // valB = parent ctor value, valC = parent prototype (Obj / Null),
            // flag = has heritage; obj = C.prototype; valA = C; env2 = class
            // scope (instance members), env3 = static scope.
            if (f.phase == 0)
            {
                if (n->a)
                {
                    f.phase = 1;
                    pushChildExpr(n->a, env);
                    break;
                }
                f.flag = false;
                f.valB = JsValue::Undefined();
                f.valC = JsValue::Null();
                f.phase = 2;
            }
            else if (f.phase == 1)
            {
                f.flag = true;
                f.valB = result;
                if (result.type == JsType::Null)
                    f.valC = JsValue::Null();
                else if (result.type == JsType::Function && IsConstructor(I, result.as.fn))
                {
                    Result<JsValue> pp = GetMember(I, result, "prototype", 9);
                    if (!pp)
                    {
                        failWith(pp.error());
                        break;
                    }
                    if (pp.value().type != JsType::Object && pp.value().type != JsType::Null)
                    {
                        Result<JsValue> te = ThrowTypeError(I, "Class extends value does not have valid prototype");
                        failWith(te.error());
                        break;
                    }
                    f.valC = pp.value();
                }
                else
                {
                    Result<JsValue> te = ThrowTypeError(I, "Class extends value is not a constructor or null");
                    failWith(te.error());
                    break;
                }
                f.phase = 2;
            }
            if (f.phase == 2)
            {
                JsObject* proto = NewPlainObject(I);
                Env* ce2 = EnvNew(I.arena, env);
                Env* se = ce2 ? EnvNew(I.arena, ce2) : nullptr;
                JsFunction* C = MakeClosure(I, n->b, ce2);
                JsObject* cprops = C ? FunctionProps(I, C) : nullptr;
                if (!proto || !se || !cprops)
                {
                    failWith(ErrorCode::OutOfMemory);
                    break;
                }
                if (f.flag)
                {
                    if (f.valC.type == JsType::Null)
                    {
                        proto->proto = nullptr;
                        proto->nullProto = true;
                    }
                    else
                        proto->proto = f.valC.as.obj;
                    if (f.valB.type == JsType::Function)
                    {
                        cprops->proto = FunctionProps(I, f.valB.as.fn);
                        // Object.getPrototypeOf(Derived) === Base (hidden key).
                        if (!ObjDefine(cprops, I.arena, "%parent", 7, f.valB, kPropNonEnum | kPropInternal))
                        {
                            failWith(ErrorCode::OutOfMemory);
                            break;
                        }
                    }
                }
                C->fnKind = f.flag ? kFnClassDerived : kFnClassBase;
                C->cls = n;
                C->name = n->str;
                const JsValue cv = JsValue::Fn(C);
                bool ok = ObjDefine(cprops, I.arena, "prototype", 9, JsValue::Obj(proto),
                                    kPropNonEnum | kPropReadOnly | kPropNonConfig) &&
                          ObjDefine(proto, I.arena, "constructor", 11, cv, kPropNonEnum) &&
                          EnvDefine(ce2, I.arena, "%sp", 3, f.flag ? f.valC : JsValue::Obj(I.objectProto)) &&
                          EnvDefine(ce2, I.arena, "%sc", 3, f.flag ? f.valB : JsValue::Undefined()) &&
                          EnvDefine(ce2, I.arena, "%cls", 4, cv) &&
                          EnvDefine(se, I.arena, "%sp", 3, f.flag ? f.valB : JsValue::Undefined());
                if (ok && n->str)
                    ok = EnvDefine(ce2, I.arena, n->str, n->strLen, cv, ScopeMeter(I));
                if (!ok)
                {
                    failWith(ErrorCode::OutOfMemory);
                    break;
                }
                f.obj = proto;
                f.valA = cv;
                f.env2 = ce2;
                f.env3 = se;
                f.idx = 0;
                f.phase = 3;
                hasResult = false;
                break;
            }
            if (f.phase == 4)
            {
                Result<JsValue> pk = NormalizePropertyKey(I, result);
                if (!pk)
                {
                    failWith(pk.error());
                    break;
                }
                f.valB = pk.value();
                f.phase = 5;
            }
            else if (f.phase == 6)
            {
                Result<void> dr = DefineByKey(I, FunctionProps(I, f.valA.as.fn), f.valB, result, 0);
                if (!dr)
                {
                    failWith(dr.error());
                    break;
                }
                f.idx++;
                f.phase = 3;
            }
            if (f.phase == 5)
            {
                const AstNode* m = n->kids[f.idx];
                JsObject* target = m->boolVal ? FunctionProps(I, f.valA.as.fn) : f.obj;
                Env* menv = m->boolVal ? f.env3 : f.env2;
                if (m->declKind == 3) // static field: evaluate with this = C
                {
                    Env* sf = EnvNew(I.arena, f.env3);
                    if (!sf)
                    {
                        failWith(ErrorCode::OutOfMemory);
                        break;
                    }
                    sf->isVarScope = true;
                    if (!EnvDefine(sf, I.arena, "this", 4, f.valA))
                    {
                        failWith(ErrorCode::OutOfMemory);
                        break;
                    }
                    f.phase = 6;
                    pushChildExpr(m->b, sf);
                    break;
                }
                JsFunction* mf = MakeClosure(I, m->b, menv);
                if (!mf)
                {
                    failWith(ErrorCode::OutOfMemory);
                    break;
                }
                Result<void> dr = (m->declKind == 0)
                                      ? DefineByKey(I, target, f.valB, JsValue::Fn(mf), kPropNonEnum)
                                      : DefineAccessorByKey(I, target, f.valB, m->declKind == 1 ? mf : nullptr,
                                                            m->declKind == 2 ? mf : nullptr, kPropNonEnum);
                if (!dr)
                {
                    failWith(dr.error());
                    break;
                }
                f.idx++;
                f.phase = 3;
            }
            // phase 3: next member
            while (f.phase == 3 && f.idx < n->kidCount && n->kids[f.idx]->declKind == 3 && !n->kids[f.idx]->boolVal)
                f.idx++; // instance fields run at construction
            if (f.idx >= n->kidCount)
            {
                if (n->boolVal && !EnvDefine(env, I.arena, n->str, n->strLen, f.valA, ScopeMeter(I)))
                {
                    failWith(ErrorCode::OutOfMemory);
                    break;
                }
                completeWith(f.valA);
                break;
            }
            if (!I.Tick()) // a method makes a function, like a function expression
            {
                failWith(ErrorCode::Timeout);
                break;
            }
            const AstNode* m = n->kids[f.idx];
            if (m->a)
            {
                f.phase = 4;
                pushChildExpr(m->a, f.env2);
                break;
            }
            JsString* ks = MakeString(I.arena, m->str ? m->str : "", m->strLen);
            if (!ks)
            {
                failWith(ErrorCode::OutOfMemory);
                break;
            }
            f.valB = JsValue::Str(ks);
            f.phase = 5;
            hasResult = false;
            break;
        }

        case FrameKind::FieldInit:
        {
            // obj = instance; idx = member cursor; valA = computed key.
            if (f.phase == 1)
            {
                Result<JsValue> pk = NormalizePropertyKey(I, result);
                if (!pk)
                {
                    failWith(pk.error());
                    break;
                }
                f.valA = pk.value();
                f.phase = 2;
                pushChildExpr(n->kids[f.idx]->b, env);
                break;
            }
            if (f.phase == 2)
            {
                Result<void> dr = DefineByKey(I, f.obj, f.valA, result, 0);
                if (!dr)
                {
                    failWith(dr.error());
                    break;
                }
                f.idx++;
            }
            while (f.idx < n->kidCount && !(n->kids[f.idx]->declKind == 3 && !n->kids[f.idx]->boolVal))
                f.idx++;
            if (f.idx >= n->kidCount)
            {
                completeWith(JsValue::Undefined());
                break;
            }
            const AstNode* m = n->kids[f.idx];
            if (m->a)
            {
                f.phase = 1;
                pushChildExpr(m->a, env);
                break;
            }
            JsString* ks = MakeString(I.arena, m->str ? m->str : "", m->strLen);
            if (!ks)
            {
                failWith(ErrorCode::OutOfMemory);
                break;
            }
            f.valA = JsValue::Str(ks);
            f.phase = 2;
            pushChildExpr(m->b, env);
            break;
        }

        case FrameKind::SuperCall:
        {
            // valA = this, valB = parent ctor; phases 5/6/7 = argument
            // evaluation (as Call); 9 = parent returned; 10 = fields pushed.
            if (f.phase == 0)
            {
                f.valB = JsValue::Undefined();
                f.valA = JsValue::Undefined();
                if (!EnvGet(env, "%sc", 3, f.valB) || f.valB.type == JsType::Undefined)
                {
                    Result<JsValue> se = ThrowError(I, "SyntaxError", "'super' keyword unexpected here");
                    failWith(se.error());
                    break;
                }
                EnvGet(env, "this", 4, f.valA);
                f.phase = 5;
                f.idx = 0;
                f.argBase = I.argTop;
                hasResult = false;
                break;
            }
            if (f.phase == 6 || f.phase == 7)
            {
                Result<void> pr = f.phase == 6 ? PushArg(I, result) : SpreadIntoArgs(I, result);
                if (!pr)
                {
                    failWith(pr.error());
                    break;
                }
                f.idx++;
                f.phase = 5;
            }
            if (f.phase == 5)
            {
                if (f.idx < n->kidCount)
                {
                    const AstNode* arg = n->kids[f.idx];
                    if (arg && arg->kind == Ast::Spread)
                    {
                        f.phase = 7;
                        pushChildExpr(arg->a, env);
                    }
                    else
                    {
                        f.phase = 6;
                        pushChildExpr(arg, env);
                    }
                    break;
                }
                const u32 argc = I.argTop - f.argBase;
                if (f.valB.type != JsType::Function || !f.valB.as.fn)
                {
                    I.argTop = f.argBase;
                    Result<JsValue> te = ThrowTypeError(I, "Super constructor is not a constructor");
                    failWith(te.error());
                    break;
                }
                JsFunction* pfn = f.valB.as.fn;
                if (pfn->nativeId != 0)
                {
                    Result<JsValue> nr = InvokeNativeFromArgStack(I, pfn, f.valA, f.argBase, argc);
                    if (!nr)
                    {
                        failWith(nr.error());
                        break;
                    }
                    result = nr.value();
                    f.phase = 9;
                }
                else
                {
                    if (!IsConstructor(I, pfn))
                    {
                        I.argTop = f.argBase;
                        Result<JsValue> te = ThrowTypeError(I, "Super constructor is not a constructor");
                        failWith(te.error());
                        break;
                    }
                    if (I.depth >= I.maxDepth)
                    {
                        I.argTop = f.argBase;
                        Result<JsValue> re =
                            ThrowRangeError(I, "Maximum call stack size exceeded", ErrorCode::Overflow);
                        failWith(re.error());
                        break;
                    }
                    const u32 argBase = f.argBase;
                    Result<Env*> ce2 = BindCallEnv(I, pfn, argc, [&](u32 k) { return ArgAt(I, argBase + k); }, f.valA);
                    I.argTop = f.argBase;
                    if (!ce2)
                    {
                        failWith(ce2.error());
                        break;
                    }
                    const JsValue inst = f.valA;
                    f.phase = 9;
                    Result<EvalFrame*> jf = AllocFrame(I);
                    if (!jf)
                    {
                        failWith(jf.error());
                        break;
                    }
                    EvalFrame* cf = jf.value();
                    cf->kind = FrameKind::JsCall;
                    cf->node = pfn->node;
                    cf->env = ce2.value();
                    cf->flag = false;
                    cf->valA = inst;
                    cf->savedFlow = I.flow;
                    cf->phase = 1;
                    I.flow = Flow::Normal;
                    I.depth++;
                    {
                        bool imm = false;
                        JsValue iv{};
                        Result<void> pr = PushFunctionBody(I, pfn->node->a, ce2.value(), imm, iv);
                        if (!pr)
                        {
                            failWith(pr.error());
                        }
                        else if (imm)
                        {
                            hasResult = true;
                            result = iv;
                        }
                        else
                        {
                            hasResult = false;
                        }
                    }
                    if (!hasErr && pfn->fnKind == kFnClassBase && ClassHasInstanceFields(I, pfn->cls) &&
                        inst.type == JsType::Object)
                    {
                        Result<void> fi = PushFieldInit(I, pfn, inst.as.obj);
                        if (!fi)
                            failWith(fi.error());
                        else
                            hasResult = false;
                    }
                    break;
                }
            }
            if (f.phase == 9)
            {
                // A parent that returned a different object (e.g. a native
                // Error constructor): adopt its own properties onto `this`.
                if (result.type == JsType::Object && result.as.obj && f.valA.type == JsType::Object &&
                    result.as.obj != f.valA.as.obj)
                {
                    JsObject* src = result.as.obj;
                    JsObject* dst = f.valA.as.obj;
                    bool oom = false;
                    if (src->hostKind == JsHostKind::Collection || src->hostKind == JsHostKind::Promise)
                    {
                        // `class X extends Map`: the instance gets the entries
                        // (or the promise's state) that the parent just made.
                        I.arena.NoteMutation(dst); // DP-13: they are younger
                        ObjSetHost(dst, src->hostKind, src->hostData, src->hostGet, src->hostSet);
                    }
                    ChargeOwnSlots(I, src);
                    for (PropChunk* c = src->head; c && !oom; c = c->next)
                        for (u32 i = 0; i < PropChunk::kSlots && !oom; ++i)
                        {
                            const Prop& pr = c->slots[i];
                            if (!pr.used || (pr.attrs & kPropAccessor))
                                continue;
                            oom = pr.symId ? !ObjSetSym(dst, I.arena, pr.symId, pr.value, PropMeter(I))
                                           : !ObjSet(dst, I.arena, pr.key, pr.keyLen, pr.value, PropMeter(I));
                        }
                    if (oom)
                    {
                        failWith(ErrorCode::OutOfMemory);
                        break;
                    }
                }
                // Now the derived class's own instance fields.
                JsValue cls = JsValue::Undefined();
                EnvGet(env, "%cls", 4, cls);
                f.phase = 10;
                if (cls.type == JsType::Function && f.valA.type == JsType::Object)
                {
                    Result<void> fi = PushFieldInit(I, cls.as.fn, f.valA.as.obj);
                    if (!fi)
                    {
                        failWith(fi.error());
                        break;
                    }
                }
                hasResult = false;
                break;
            }
            completeWith(f.valA); // phase 10
            break;
        }
        }
    }
}

} // namespace

// ----------------------- native stack guard -----------------------

bool NativeStackLow()
{
    return duetos::web::WebStackExhausted(kJsStackGuardMargin);
}

// ----------------------- member access -----------------------

Result<JsValue> GetMember(Interp& I, const JsValue& obj, const char* key, u32 keyLen)
{
    return GetMemberImpl(I, obj, key, keyLen);
}

Result<JsValue> SetMember(Interp& I, const JsValue& obj, const char* key, u32 keyLen, const JsValue& v)
{
    // Canonical array indices go through the dense element path.
    u32 idx = 0;
    if (obj.type == JsType::Object && obj.as.obj && obj.as.obj->isArray && ParseCanonicalArrayIndex(key, keyLen, idx))
        return WriteIndex(I, obj, JsValue::Int(static_cast<i64>(idx)), v);
    return WriteMember(I, obj, key, keyLen, v);
}

Result<JsValue> ToPropertyKeyValue(Interp& I, const JsValue& v)
{
    if (v.type == JsType::Symbol)
        return v;
    JS_TRY_ASSIGN(JsString * k, ToJsStringResult(I, v));
    return JsValue::Str(k);
}

// ----------------------- public eval entry points -----------------------

Result<JsValue> EvalExpr(Interp& I, const AstNode* n, Env* env)
{
    const u32 entryBase = I.frameTop;
    if (entryBase == 0)
    {
        I.hasPendingThrow = false;
        I.pendingThrow = JsValue::Undefined();
        I.nativeDepth = 0;
    }
    bool imm = false;
    JsValue iv = JsValue::Undefined();
    JS_TRY(PushExpr(I, n, env, imm, iv));
    if (imm)
        return iv;
    return RunVm(I, entryBase, false, JsValue::Undefined());
}

Result<JsValue> EvalStmt(Interp& I, const AstNode* n, Env* env)
{
    const u32 entryBase = I.frameTop;
    if (entryBase == 0)
    {
        I.hasPendingThrow = false;
        I.pendingThrow = JsValue::Undefined();
        I.nativeDepth = 0;
    }
    bool imm = false;
    JsValue iv = JsValue::Undefined();
    JS_TRY(PushStmt(I, n, env, imm, iv));
    if (imm)
        return iv;
    Result<JsValue> r = RunVm(I, entryBase, false, JsValue::Undefined());
    // The value of a `s += x` statement can be the string that `s` owns alone
    // (JsOwnedStr in object.h); the caller is a second reference to it.
    if (r && r.value().type == JsType::String && r.value().as.str)
        r.value().as.str->owned = 0;
    return r;
}

// ----------------------- function call (re-entrant from C++ builtins) -----------------------

Result<JsValue> CallFunction(Interp& I, JsFunction* fn, const JsValue* args, u32 argc, const JsValue& thisVal)
{
    if (!fn)
        return ThrowTypeError(I, "Value is not a function");
    // Re-entrant C++ native -> JS calls (e.g. nested Array.map callbacks or
    // ToPrimitive -> native toString -> ToPrimitive) add a C++ stack frame per
    // nesting level; guard both nativeDepth and the kstack guard page.
    if (NativeStackLow())
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Overflow};
    }
    if (I.nativeDepth >= kMaxNativeReentry)
        return ThrowRangeError(I, "Maximum call stack size exceeded", ErrorCode::Overflow);
    NativeDepthGuard nativeGuard(I);

    if (fn->nativeId == kNativeCallback && fn->nativeCall)
    {
        NoteHostCall(I, fn);
        return fn->nativeCall(I, thisVal, args, argc, fn->nativeCtx);
    }
    if (fn->nativeId != 0)
        return CallNative(I, fn->nativeId, thisVal, args, argc);
    if (!fn->node)
        return ThrowTypeError(I, "Value is not a function");

    if (I.depth >= I.maxDepth)
        return ThrowRangeError(I, "Maximum call stack size exceeded", ErrorCode::Overflow);
    if (fn->fnKind == kFnClassBase || fn->fnKind == kFnClassDerived)
        return ThrowTypeError(I, "Class constructor cannot be invoked without 'new'");

    const AstNode* node = fn->node;
    // DP-13: the re-entrant call path is arena-scoped like the closure-call path:
    // the scope opens before BindCallEnv and the shared JsCall completion closes it.
    const u64 scopeMark = I.arena.Mark();
    JS_TRY_ASSIGN(Env * callEnv, BindCallEnv(I, fn, argc, [&](u32 k) { return args[k]; }, thisVal));
    if ((node->fnUses & (kFnIsGenerator | kFnIsAsync)) != 0)
        return CoStart(I, fn, callEnv);

    const u32 entryBase = I.frameTop;
    JS_TRY_ASSIGN(EvalFrame * cf, AllocFrame(I));
    cf->kind = FrameKind::JsCall;
    cf->node = node;
    cf->env = callEnv;
    cf->savedFlow = I.flow;
    cf->phase = 1;
    cf->scoped = true;
    cf->scopeMark = scopeMark;
    cf->scopeSaved = I.arena.ScopeBegin();
    I.depth++;
    I.flow = Flow::Normal;

    bool imm = false;
    JsValue iv = JsValue::Undefined();
    Result<void> pr = PushFunctionBody(I, node->a, callEnv, imm, iv);
    if (!pr)
    {
        // Invariant: nothing else opens a scope between ScopeBegin above and here.
        I.arena.ScopeAbandon(cf->scopeSaved);
        I.depth--;
        I.flow = cf->savedFlow;
        I.frameTop = entryBase;
        return Err{pr.error()};
    }
    return RunVm(I, entryBase, imm, iv);
}

Result<JsValue> CoResume(Interp& I, Coroutine* co, CoResumeMode mode, const JsValue& v, bool& suspended)
{
    suspended = false;
    if (co->state == kCoRunning)
        return ThrowTypeError(I, "Generator is already running");
    if (co->state == kCoDone || (co->state == kCoStart && mode != CoResumeMode::Next))
    {
        co->state = kCoDone;
        if (mode == CoResumeMode::Throw)
        {
            I.pendingThrow = v;
            I.hasPendingThrow = true;
            return Err{ErrorCode::BadState};
        }
        return mode == CoResumeMode::Return ? v : JsValue::Undefined();
    }
    // Each body that is running adds a RunVm to the native stack, like a
    // native function that calls back into script (see CallFunction).
    if (NativeStackLow())
    {
        I.hasPendingThrow = false;
        return Err{ErrorCode::Overflow};
    }
    if (I.nativeDepth >= kMaxNativeReentry || I.depth >= I.maxDepth)
        return ThrowRangeError(I, "Maximum call stack size exceeded", ErrorCode::Overflow);
    NativeDepthGuard nativeGuard(I);

    const u32 entryBase = I.frameTop;
    const u32 argEntry = I.argTop;
    const Flow outerFlow = I.flow;
    bool hasResult = false;
    JsValue result = JsValue::Undefined();
    Result<void> pushed{};
    if (co->state == kCoStart)
    {
        Result<EvalFrame*> base = AllocFrame(I);
        if (base)
        {
            EvalFrame* cf = base.value();
            cf->kind = FrameKind::JsCall;
            cf->node = co->fn->node;
            cf->env = co->env;
            cf->savedFlow = outerFlow;
            cf->phase = 1;
            I.flow = Flow::Normal;
            pushed = PushFunctionBody(I, co->fn->node->a, co->env, hasResult, result);
        }
        else
        {
            pushed = Err{base.error()};
        }
    }
    else
    {
        const EvalFrame* frames = static_cast<const EvalFrame*>(co->frames);
        for (u32 i = 0; i < co->frameCount && pushed; ++i)
        {
            Result<EvalFrame*> slot = AllocFrame(I);
            if (!slot)
            {
                pushed = Err{slot.error()};
                break;
            }
            *slot.value() = frames[i];
            // Positions on the argument stack, which starts elsewhere now.
            slot.value()->argBase = frames[i].argBase - co->argEntry + argEntry;
        }
        for (u32 i = 0; i < co->argCount && pushed; ++i)
            pushed = PushArg(I, co->args[i]);
        if (pushed)
        {
            FrameAt(I, entryBase).savedFlow = outerFlow;
            I.flow = Flow::Normal;
            EvalFrame& top = TopFrame(I); // the `yield` / `await` that suspended it
            if (mode == CoResumeMode::Next)
            {
                hasResult = true;
                result = v;
            }
            else
            {
                top.phase = mode == CoResumeMode::Throw ? 3 : 4;
                top.valA = v;
                if (mode == CoResumeMode::Return)
                    co->returnValue = v;
            }
        }
    }
    if (!pushed)
    {
        I.frameTop = entryBase;
        I.argTop = argEntry;
        I.flow = outerFlow;
        co->state = kCoDone;
        return Err{pushed.error()};
    }
    co->state = kCoRunning;
    co->entryBase = entryBase;
    co->argEntry = argEntry;
    Coroutine* const outer = I.curCo;
    I.curCo = co;
    I.depth++;
    I.coSuspended = false;
    Result<JsValue> r = RunVm(I, entryBase, hasResult, result);
    I.curCo = outer;
    if (I.coSuspended)
    {
        I.coSuspended = false;
        suspended = true;
        co->state = kCoSuspended;
        return r;
    }
    co->state = kCoDone;
    if (!r && IsCoReturn(I))
    {
        // return(v) went through every `finally` and none replaced it.
        I.hasPendingThrow = false;
        I.pendingThrow = JsValue::Undefined();
        return co->returnValue;
    }
    return r;
}

} // namespace duetos::web::js
