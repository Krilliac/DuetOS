#include "web/js/interp.h"

#include "mm/frame_allocator.h"
#include "mm/kstack.h"
#include "util/string.h"
#include "web/js/builtins.h"
#include "web/js/engine.h"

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

constexpr u32 kMaxCallArgs = 64;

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
};

namespace
{

bool IsNameEq(const char* a, u32 an, const char* lit)
{
    const u32 ln = static_cast<u32>(duetos::core::StrLen(lit));
    if (an != ln)
        return false;
    for (u32 i = 0; i < an; ++i)
        if (a[i] != lit[i])
            return false;
    return true;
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
    }
    I.argChunks[chunkIdx][slotIdx] = v;
    I.argTop++;
    return {};
}

JsValue ArgAt(const Interp& I, u32 idx)
{
    return I.argChunks[idx >> kArgChunkShift][idx & (kArgChunkSize - 1u)];
}

bool TemplateAppend(Arena& a, char*& buf, u32& len, u32& cap, const char* src, u32 n)
{
    if (len + n + 1 > cap)
    {
        u32 newCap = cap ? cap * 2 : 64;
        while (newCap < len + n + 1)
            newCap *= 2;
        char* nb = static_cast<char*>(a.Alloc(newCap, 1));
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
    return fn;
}

bool BlockNeedsScope(const AstNode* n)
{
    for (u32 i = 0; i < n->kidCount; ++i)
    {
        const AstNode* s = n->kids[i];
        if (s && (s->kind == Ast::VarDecl || (s->kind == Ast::Function && s->str)))
            return true;
    }
    return false;
}

Result<JsValue> ConcatStrings(Interp& I, const JsString* sa, const JsString* sb)
{
    const u32 ln = sa->len + sb->len;
    char* buf = static_cast<char*>(I.arena.Alloc(ln + 1, 1));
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
    if (op == Op::StrictEq)
        return JsValue::Bool(StrictEquals(a, b));
    if (op == Op::StrictNotEq)
        return JsValue::Bool(!StrictEquals(a, b));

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
        int cmp;
        if (a.type == JsType::String && b.type == JsType::String)
        {
            const JsString* x = a.as.str;
            const JsString* y = b.as.str;
            const u32 m = x->len < y->len ? x->len : y->len;
            cmp = 0;
            for (u32 i = 0; i < m; ++i)
            {
                if (x->data[i] != y->data[i])
                {
                    cmp = static_cast<unsigned char>(x->data[i]) < static_cast<unsigned char>(y->data[i]) ? -1 : 1;
                    break;
                }
            }
            if (cmp == 0)
                cmp = x->len < y->len ? -1 : (x->len > y->len ? 1 : 0);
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
            if (uIdx < obj.as.str->len)
            {
                JsString* ch = MakeString(I.arena, obj.as.str->data + uIdx, 1);
                if (!ch)
                    return Err{ErrorCode::OutOfMemory};
                return JsValue::Str(ch);
            }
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
            if (uIdx < obj.as.str->len)
            {
                JsString* ch = MakeString(I.arena, obj.as.str->data + uIdx, 1);
                if (!ch)
                    return Err{ErrorCode::OutOfMemory};
                return JsValue::Str(ch);
            }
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
    if (obj.type != JsType::Object || !obj.as.obj)
        return ThrowTypeError(I, "Cannot set properties of non-object");
    JsObject* o = obj.as.obj;
    if (o->hostSet)
    {
        JS_TRY_ASSIGN(bool handled, o->hostSet(I, o, key, keyLen, val));
        if (handled)
            return val;
    }
    if (o->isArray && IsNameEq(key, keyLen, "length"))
    {
        JS_TRY_ASSIGN(JsValue num, ToNumber(I, val));
        i64 newLen = -1;
        if (num.as.num.isInt)
        {
            newLen = num.as.num.ival;
        }
        else
        {
            const Sf32 f = num.as.num.fval;
            if (Sf32IsNaN(f) || Sf32IsInf(f) || (Sf32IsNegative(f) && !Sf32IsZero(f)))
                return ThrowRangeError(I, "Invalid array length", ErrorCode::InvalidArgument);
            const Sf32 fl = Sf32Floor(f);
            if (!Sf32Equal(f, fl) || !Sf32LessThan(fl, Sf32FromU32(kMaxArrayIndex)))
                return ThrowRangeError(I, "Invalid array length", ErrorCode::InvalidArgument);
            newLen = static_cast<i64>(Sf32ToU32(fl));
        }
        if (newLen < 0 || newLen >= static_cast<i64>(kMaxArrayIndex))
            return ThrowRangeError(I, "Invalid array length", ErrorCode::InvalidArgument);
        if (!ArrResize(o, I.arena, static_cast<u32>(newLen)))
            return Err{ErrorCode::OutOfMemory};
        return val;
    }
    if (!ObjSet(o, I.arena, key, keyLen, val))
        return Err{ErrorCode::OutOfMemory};
    return val;
}

Result<JsValue> WriteIndex(Interp& I, const JsValue& obj, const JsValue& idx, const JsValue& val)
{
    if (obj.type == JsType::Null)
        return ThrowTypeError(I, "Cannot set properties of null");
    if (obj.type == JsType::Undefined)
        return ThrowTypeError(I, "Cannot set properties of undefined");
    if (obj.type != JsType::Object || !obj.as.obj)
        return ThrowTypeError(I, "Cannot set properties of non-object");
    if (idx.type == JsType::Symbol && idx.as.sym)
    {
        if (!ObjSetSym(obj.as.obj, I.arena, idx.as.sym->id, val))
            return Err{ErrorCode::OutOfMemory};
        return val;
    }
    // SEC-002: dense fast path for in-range array indices.
    if (obj.as.obj->isArray && idx.IsNumber() && idx.as.num.isInt && idx.as.num.ival >= 0 &&
        idx.as.num.ival < static_cast<i64>(kMaxArrayIndex))
    {
        if (!ArrSet(obj.as.obj, I.arena, static_cast<u32>(idx.as.num.ival), val))
            return Err{ErrorCode::OutOfMemory};
        return val;
    }
    JS_TRY_ASSIGN(JsString * k, ToJsStringResult(I, idx));
    u32 uIdx = 0;
    if (obj.as.obj->isArray && ParseCanonicalArrayIndex(k->data, k->len, uIdx))
    {
        if (!ArrSet(obj.as.obj, I.arena, uIdx, val))
            return Err{ErrorCode::OutOfMemory};
        return val;
    }
    return WriteMember(I, obj, k->data, k->len, val);
}

// Keep the small stack-copied native argument array in a separate helper so
// RunVm's own C++ frame stays minimal.
Result<JsValue> InvokeNativeFromArgStack(Interp& I, JsFunction* fn, const JsValue& recv, u32 argBase, u32 argc)
{
    JsValue localArgs[kMaxCallArgs];
    const u32 n = argc < kMaxCallArgs ? argc : kMaxCallArgs;
    for (u32 i = 0; i < n; ++i)
        localArgs[i] = ArgAt(I, argBase + i);
    I.argTop = argBase;
    if (fn->nativeId == kNativeCallback && fn->nativeCall)
        return fn->nativeCall(I, recv, localArgs, n, fn->nativeCtx);
    return CallNative(I, fn->nativeId, recv, localArgs, n);
}

// Prepare an Env for a Block/Program, hoisting named function declarations.
Result<Env*> SetupBlockEnv(Interp& I, const AstNode* n, Env* parent, bool newScope)
{
    Env* env = parent;
    if (newScope && BlockNeedsScope(n))
    {
        env = EnvNew(I.arena, parent);
        if (!env)
            return Err{ErrorCode::OutOfMemory};
    }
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
            if (!EnvDefine(env, I.arena, s->str, s->strLen, JsValue::Fn(fn)))
                return Err{ErrorCode::OutOfMemory};
        }
    }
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
        EnvGet(env, n->str, n->strLen, v);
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
        if (!TemplateAppend(I.arena, buf, len, cap, n->keys[0], n->keyLens[0]))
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
            if (!EnvGet(env, n->a->str, n->a->strLen, tmp))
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
            EnvGet(env, n->a->str, n->a->strLen, cur);
            JS_TRY_ASSIGN(JsValue oldNum, ToNumber(I, cur));
            const JsValue one = JsValue::Int(1);
            const JsValue res = (n->op == Op::Sub) ? NumSub(oldNum, one) : NumAdd(oldNum, one);
            if (!EnvAssign(env, n->a->str, n->a->strLen, res))
            {
                if (!EnvDefine(I.global, I.arena, n->a->str, n->a->strLen, res))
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
            if (!EnvDefine(env, I.arena, n->str, n->strLen, JsValue::Undefined()))
                return Err{ErrorCode::OutOfMemory};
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
        return PushExpr(I, n->a, env, immediate, immVal);
    case Ast::Block:
        return PushBlock(I, n, env, true, immediate, immVal);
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
        Env* loopEnv = EnvNew(I.arena, env);
        if (!loopEnv)
            return Err{ErrorCode::OutOfMemory};
        JS_TRY_ASSIGN(EvalFrame * f, AllocFrame(I));
        f->kind = FrameKind::For;
        f->node = n;
        f->env = loopEnv;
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
        immediate = true;
        immVal = JsValue::Undefined();
        return {};
    case Ast::Continue:
        I.flow = Flow::Continue;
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

// Run the iterative VM loop until I.frameTop unwinds back to `entryBase`.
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
                if (f.kind == FrameKind::JsCall)
                {
                    I.depth--;
                    I.flow = f.savedFlow;
                    I.frameTop--;
                    continue;
                }
                if (f.kind == FrameKind::Call || f.kind == FrameKind::Assign)
                {
                    if (I.argTop > f.argBase)
                        I.argTop = f.argBase;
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
                        if (f.node->b)
                        {
                            const JsValue thrown = I.pendingThrow;
                            I.hasPendingThrow = false;
                            I.flow = Flow::Normal;
                            Env* catchEnv = f.env;
                            if (f.node->str)
                            {
                                catchEnv = EnvNew(I.arena, f.env);
                                if (!catchEnv || !EnvDefine(catchEnv, I.arena, f.node->str, f.node->strLen, thrown))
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
            if (f.phase == 0)
            {
                f.phase = 1;
                pushChildExpr(n->kids[f.idx], env);
            }
            else
            {
                if (!ArrPush(f.obj, I.arena, result))
                {
                    failWith(ErrorCode::OutOfMemory);
                    break;
                }
                f.idx++;
                if (f.idx < n->kidCount)
                    pushChildExpr(n->kids[f.idx], env);
                else
                    completeWith(JsValue::Obj(f.obj));
            }
            break;

        case FrameKind::ObjectLit:
            if (f.phase == 0)
            {
                if (n->keyExprs && n->keyExprs[f.idx])
                {
                    f.phase = 1; // wait for computed key
                    pushChildExpr(n->keyExprs[f.idx], env);
                }
                else
                {
                    f.phase = 2; // wait for value (static key)
                    pushChildExpr(n->kids[f.idx], env);
                }
            }
            else if (f.phase == 1)
            {
                // ES2023 §13.2.5.5: coerce computed property key via ToPropertyKey
                // BEFORE evaluating the property value expression.
                Result<JsValue> pk = NormalizePropertyKey(I, result);
                if (!pk)
                {
                    failWith(pk.error());
                    break;
                }
                f.valA = pk.value(); // normalized computed key
                f.phase = 3;         // wait for value (computed key)
                pushChildExpr(n->kids[f.idx], env);
            }
            else if (f.phase == 2)
            {
                if (!ObjSet(f.obj, I.arena, n->keys[f.idx], n->keyLens[f.idx], result))
                {
                    failWith(ErrorCode::OutOfMemory);
                    break;
                }
                f.idx++;
                if (f.idx < n->kidCount)
                {
                    f.phase = 0;
                    hasResult = false;
                }
                else
                    completeWith(JsValue::Obj(f.obj));
            }
            else // phase == 3: computed key in valA, value in result
            {
                if (f.valA.type == JsType::Symbol && f.valA.as.sym)
                {
                    if (!ObjSetSym(f.obj, I.arena, f.valA.as.sym->id, result))
                    {
                        failWith(ErrorCode::OutOfMemory);
                        break;
                    }
                }
                else
                {
                    Result<JsString*> ks = ToJsStringResult(I, f.valA);
                    if (!ks)
                    {
                        failWith(ks.error());
                        break;
                    }
                    if (!ObjSet(f.obj, I.arena, ks.value()->data, ks.value()->len, result))
                    {
                        failWith(ErrorCode::OutOfMemory);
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
            }
            break;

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
                if (!TemplateAppend(I.arena, f.tmplBuf, f.tmplLen, f.tmplCap, s.value()->data, s.value()->len) ||
                    !TemplateAppend(I.arena, f.tmplBuf, f.tmplLen, f.tmplCap, n->keys[f.idx + 1],
                                    n->keyLens[f.idx + 1]))
                {
                    failWith(ErrorCode::OutOfMemory);
                    break;
                }
                f.idx++;
                if (f.idx < n->kidCount)
                    pushChildExpr(n->kids[f.idx], env);
                else
                {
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
                    JsString* s = MakeString(I.arena, ts, static_cast<u32>(duetos::core::StrLen(ts)));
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
                if ((n->op == Op::And && !ToBoolean(result)) || (n->op == Op::Or && ToBoolean(result)))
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

        case FrameKind::Member:
            if (f.phase == 0)
            {
                f.phase = 1;
                pushChildExpr(n->a, env);
            }
            else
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
                        EnvGet(env, target->str, target->strLen, f.valB);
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
                }
                f.phase = 12;
                pushChildExpr(n->b, env);
            }
            else if (f.phase == 10) // Ident: got rhs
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
                if (!EnvAssign(env, target->str, target->strLen, res))
                {
                    if (!EnvDefine(I.global, I.arena, target->str, target->strLen, res))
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
                f.valA = result;
                Result<JsValue> m = GetMember(I, result, ce->str, ce->strLen);
                if (!m)
                {
                    failWith(m.error());
                    break;
                }
                f.valB = m.value();
                f.phase = 5;
                f.idx = 0;
                f.argBase = I.argTop;
                hasResult = false;
            }
            else if (f.phase == 2) // Index callee: got obj
            {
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
                const u32 argc = n->kidCount < kMaxCallArgs ? n->kidCount : kMaxCallArgs;
                if (f.idx < argc)
                {
                    f.phase = 6;
                    pushChildExpr(n->kids[f.idx], env);
                }
                else
                {
                    if (!f.valB.IsCallable())
                    {
                        I.argTop = f.argBase;
                        Result<JsValue> te =
                            ThrowTypeError(I, n->boolVal ? "Value is not a constructor" : "Value is not a function");
                        failWith(te.error());
                        break;
                    }
                    JsFunction* fn = f.valB.as.fn;
                    if (fn->nativeId != 0)
                    {
                        if (n->boolVal && fn->nativeId == kSymbolCtor)
                        {
                            I.argTop = f.argBase;
                            Result<JsValue> te = ThrowTypeError(I, "Symbol is not a constructor");
                            failWith(te.error());
                            break;
                        }
                        Result<JsValue> nr = InvokeNativeFromArgStack(I, fn, f.valA, f.argBase, argc);
                        if (!nr)
                            failWith(nr.error());
                        else
                            completeWith(nr.value());
                    }
                    else
                    {
                        // JS closure call: execute iteratively on the arena frame stack!
                        const AstNode* fnode = fn->node;
                        const bool isConstruct = n->boolVal;
                        if (isConstruct && fnode->kind == Ast::Arrow)
                        {
                            I.argTop = f.argBase;
                            Result<JsValue> te = ThrowTypeError(I, "Value is not a constructor");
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
                        if (isConstruct)
                        {
                            JsObject* inst = NewPlainObject(I);
                            if (!inst)
                            {
                                I.argTop = f.argBase;
                                failWith(ErrorCode::OutOfMemory);
                                break;
                            }
                            f.valA = JsValue::Obj(inst);
                        }
                        Env* callEnv = EnvNew(I.arena, fn->closure);
                        if (!callEnv)
                        {
                            I.argTop = f.argBase;
                            failWith(ErrorCode::OutOfMemory);
                            break;
                        }
                        for (u32 i = 0; i < fnode->kidCount; ++i)
                        {
                            const AstNode* p = fnode->kids[i];
                            JsValue v = (i < argc) ? ArgAt(I, f.argBase + i) : JsValue::Undefined();
                            if (!EnvDefine(callEnv, I.arena, p->str, p->strLen, v))
                            {
                                I.argTop = f.argBase;
                                failWith(ErrorCode::OutOfMemory);
                                break;
                            }
                        }
                        if (hasErr)
                            break;
                        // Bind `this` on method / constructor calls (only for regular functions,
                        // not arrows, and only when recv is non-undefined to avoid allocating a
                        // PropChunk for 0-param recursive functions).
                        if (fnode->kind == Ast::Function && f.valA.type != JsType::Undefined)
                        {
                            if (!EnvDefine(callEnv, I.arena, "this", 4, f.valA))
                            {
                                I.argTop = f.argBase;
                                failWith(ErrorCode::OutOfMemory);
                                break;
                            }
                        }
                        I.argTop = f.argBase;
                        I.depth++;

                        // Replace Call frame in-place with JsCall boundary frame.
                        f.kind = FrameKind::JsCall;
                        f.node = fnode;
                        f.env = callEnv;
                        f.flag = isConstruct;
                        f.savedFlow = I.flow;
                        I.flow = Flow::Normal;
                        f.phase = 1;
                        pushChildStmt(fnode->a, callEnv);
                    }
                }
            }
            else // phase == 6: got arg value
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
                if (!EnvDefine(env, I.arena, n->str, n->strLen, result))
                    failWith(ErrorCode::OutOfMemory);
                else
                    completeWith(JsValue::Undefined());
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
                    pushChildStmt(n->b, env);
                }
            }
            else // body finished
            {
                if (I.flow == Flow::Break)
                {
                    I.flow = Flow::Normal;
                    completeWith(JsValue::Undefined());
                }
                else if (I.flow == Flow::Return)
                {
                    completeWith(JsValue::Undefined());
                }
                else
                {
                    if (I.flow == Flow::Continue)
                        I.flow = Flow::Normal;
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
                    pushChildStmt(n->a, env);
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
                    f.phase = 2;
                    hasResult = false;
                }
            }
            else if (f.phase == 2) // cond start
            {
                if (!I.Tick())
                {
                    failWith(ErrorCode::Timeout);
                    break;
                }
                if (n->c)
                {
                    f.phase = 3;
                    pushChildExpr(n->c, env);
                }
                else
                {
                    f.phase = 4;
                    pushChildStmt(n->d, env);
                }
            }
            else if (f.phase == 3) // cond done
            {
                if (!ToBoolean(result))
                    completeWith(JsValue::Undefined());
                else
                {
                    f.phase = 4;
                    pushChildStmt(n->d, env);
                }
            }
            else if (f.phase == 4) // body done
            {
                if (I.flow == Flow::Break)
                {
                    I.flow = Flow::Normal;
                    completeWith(JsValue::Undefined());
                }
                else if (I.flow == Flow::Return)
                {
                    completeWith(JsValue::Undefined());
                }
                else
                {
                    if (I.flow == Flow::Continue)
                        I.flow = Flow::Normal;
                    if (n->b)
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
                f.phase = 2;
                hasResult = false;
            }
            break;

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
        }
    }
}

} // namespace

// ----------------------- native stack guard -----------------------

bool NativeStackLow()
{
#if defined(__clang__) || defined(__GNUC__)
    const u64 fr = reinterpret_cast<u64>(__builtin_frame_address(0));
    if (fr >= mm::kKernelStackArenaBase && fr < mm::kKernelStackArenaBase + mm::kKernelStackArenaBytes)
    {
        const u64 offInSlot = (fr - mm::kKernelStackArenaBase) % mm::kKernelStackSlotBytes;
        const u64 floor = mm::kKernelStackGuardPages * mm::kPageSize + kJsStackGuardMargin;
        if (offInSlot <= floor)
            return true;
    }
#endif
    return false;
}

// ----------------------- member access -----------------------

Result<JsValue> GetMember(Interp& I, const JsValue& obj, const char* key, u32 keyLen)
{
    return GetMemberImpl(I, obj, key, keyLen);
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
    return RunVm(I, entryBase, false, JsValue::Undefined());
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
        return fn->nativeCall(I, thisVal, args, argc, fn->nativeCtx);
    if (fn->nativeId != 0)
        return CallNative(I, fn->nativeId, thisVal, args, argc);
    if (!fn->node)
        return ThrowTypeError(I, "Value is not a function");

    if (I.depth >= I.maxDepth)
        return ThrowRangeError(I, "Maximum call stack size exceeded", ErrorCode::Overflow);

    Env* callEnv = EnvNew(I.arena, fn->closure);
    if (!callEnv)
        return Err{ErrorCode::OutOfMemory};

    const AstNode* node = fn->node;
    for (u32 i = 0; i < node->kidCount; ++i)
    {
        const AstNode* p = node->kids[i];
        JsValue v = (i < argc) ? args[i] : JsValue::Undefined();
        if (!EnvDefine(callEnv, I.arena, p->str, p->strLen, v))
            return Err{ErrorCode::OutOfMemory};
    }
    if (node->kind == Ast::Function && thisVal.type != JsType::Undefined)
    {
        if (!EnvDefine(callEnv, I.arena, "this", 4, thisVal))
            return Err{ErrorCode::OutOfMemory};
    }

    const u32 entryBase = I.frameTop;
    JS_TRY_ASSIGN(EvalFrame * cf, AllocFrame(I));
    cf->kind = FrameKind::JsCall;
    cf->node = node;
    cf->env = callEnv;
    cf->savedFlow = I.flow;
    cf->phase = 1;
    I.depth++;
    I.flow = Flow::Normal;

    bool imm = false;
    JsValue iv = JsValue::Undefined();
    Result<void> pr = PushStmt(I, node->a, callEnv, imm, iv);
    if (!pr)
    {
        I.depth--;
        I.flow = cf->savedFlow;
        I.frameTop = entryBase;
        return Err{pr.error()};
    }
    return RunVm(I, entryBase, imm, iv);
}

} // namespace duetos::web::js
