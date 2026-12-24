#include "web/js/coroutine.h"

#include "web/js/builtins.h"
#include "web/js/object.h"
#include "web/js/promise.h"

namespace duetos::web::js
{

using duetos::core::Err;

namespace
{

JsValue ArgOrUndefined(const JsValue* args, u32 argc)
{
    return argc > 0 ? args[0] : JsValue::Undefined();
}

// PRECONDITION: `call` keeps values only in `ctx` or a promise, whose writers
// tell the arena (CoSuspend, promise.cpp): the turn's memory can be reused.
JsFunction* NewCallback(Interp& I, JsNativeCall call, void* ctx)
{
    JsFunction* fn = I.arena.New<JsFunction>();
    if (!fn)
        return nullptr;
    fn->nativeId = kNativeCallback;
    fn->nativeCall = call;
    fn->nativeCtx = ctx;
    fn->hostNotes = true;
    fn->name = "";
    return fn;
}

// ---- generator object ----

// The prototype all generator objects share, made on first use.
Result<JsObject*> GeneratorProto(Interp& I)
{
    if (I.generatorProto)
        return I.generatorProto;
    struct Method
    {
        u16 id;
        const char* name;
        u32 len;
    };
    const Method kMethods[] = {
        {kExtGeneratorNext, "next", 4}, {kExtGeneratorThrow, "throw", 5}, {kExtGeneratorReturn, "return", 6}};
    JsObject* proto = NewPlainObject(I);
    JsFunction* self = I.arena.New<JsFunction>();
    if (!proto || !self)
        return Err{ErrorCode::OutOfMemory};
    for (const Method& m : kMethods)
    {
        JsFunction* fn = I.arena.New<JsFunction>();
        if (!fn)
            return Err{ErrorCode::OutOfMemory};
        fn->nativeId = m.id;
        fn->name = m.name;
        if (!ObjDefine(proto, I.arena, m.name, m.len, JsValue::Fn(fn), kPropNonEnum))
            return Err{ErrorCode::OutOfMemory};
    }
    self->nativeId = kExtGeneratorSelf;
    self->name = "[Symbol.iterator]";
    if (!ObjSetSym(proto, I.arena, kSymIterator, JsValue::Fn(self)))
        return Err{ErrorCode::OutOfMemory};
    if (Prop* sp = ObjFindOwnSym(proto, kSymIterator))
        sp->attrs = kPropNonEnum;
    // DP-13: held by the Interp, not by a script value. Every open scope is kept,
    // also for what the script adds to the prototype before that scope ends; a
    // Pin() would keep only what is there now.
    I.arena.Poison();
    I.generatorProto = proto;
    return proto;
}

Result<JsValue> MakeGenerator(Interp& I, Coroutine* co)
{
    JS_TRY_ASSIGN(JsObject * proto, GeneratorProto(I));
    JsObject* gen = NewPlainObject(I);
    if (!gen || !ObjSetHost(gen, JsHostKind::Generator, co, nullptr, nullptr))
        return Err{ErrorCode::OutOfMemory};
    gen->proto = proto;
    return JsValue::Obj(gen);
}

// ---- async function ----

// Run the body up to its next `await`, or settle the promise with how it ended.
Result<void> AsyncRun(Interp& I, Coroutine* co, CoResumeMode mode, JsValue v)
{
    for (;;)
    {
        bool suspended = false;
        Result<JsValue> r = CoResume(I, co, mode, v, suspended);
        Result<void> next{};
        if (r && !suspended)
            return ResolvePromise(I, co->promise, r.value());
        if (r)
        {
            next = PromiseSubscribe(I, r.value(), co->onFulfilled, co->onRejected);
            if (next)
                return {};
        }
        // A throw the script may catch; step-budget and memory faults are not.
        const ErrorCode e = r ? next.error() : r.error();
        if (!I.hasPendingThrow || e == ErrorCode::Timeout || e == ErrorCode::OutOfMemory)
            return Err{e};
        const JsValue thrown = I.pendingThrow;
        I.hasPendingThrow = false;
        I.pendingThrow = JsValue::Undefined();
        if (!r)
            return RejectPromise(I, co->promise, thrown);
        // Reading `then` of the awaited value threw: the `await` throws it.
        mode = CoResumeMode::Throw;
        v = thrown;
    }
}

Result<JsValue> AsyncFulfilled(Interp& I, const JsValue&, const JsValue* args, u32 argc, void* ctx)
{
    JS_TRY(AsyncRun(I, static_cast<Coroutine*>(ctx), CoResumeMode::Next, ArgOrUndefined(args, argc)));
    return JsValue::Undefined();
}
Result<JsValue> AsyncRejected(Interp& I, const JsValue&, const JsValue* args, u32 argc, void* ctx)
{
    JS_TRY(AsyncRun(I, static_cast<Coroutine*>(ctx), CoResumeMode::Throw, ArgOrUndefined(args, argc)));
    return JsValue::Undefined();
}

} // namespace

Coroutine* GeneratorOf(const JsValue& iter, const JsValue& next)
{
    if (next.type != JsType::Function || !next.as.fn || next.as.fn->nativeId != kExtGeneratorNext)
        return nullptr;
    return static_cast<Coroutine*>(JsValueHostData(iter, JsHostKind::Generator));
}

Result<JsValue> CallGeneratorNative(Interp& I, u16 id, const JsValue& recv, const JsValue* args, u32 argc)
{
    if (id == kExtGeneratorSelf)
        return recv;
    auto* co = static_cast<Coroutine*>(JsValueHostData(recv, JsHostKind::Generator));
    if (!co)
        return ThrowTypeError(I, "Generator method called on incompatible receiver");
    const CoResumeMode mode = id == kExtGeneratorThrow    ? CoResumeMode::Throw
                              : id == kExtGeneratorReturn ? CoResumeMode::Return
                                                          : CoResumeMode::Next;
    bool suspended = false;
    JS_TRY_ASSIGN(const JsValue value, CoResume(I, co, mode, ArgOrUndefined(args, argc), suspended));
    JsObject* r = NewPlainObject(I);
    if (!r || !ObjSet(r, I.arena, "value", 5, value) || !ObjSet(r, I.arena, "done", 4, JsValue::Bool(!suspended)))
        return Err{ErrorCode::OutOfMemory};
    return JsValue::Obj(r);
}

Result<JsValue> CoStart(Interp& I, JsFunction* fn, Env* env)
{
    Coroutine* co = I.arena.New<Coroutine>();
    if (!co)
        return Err{ErrorCode::OutOfMemory};
    co->fn = fn;
    co->env = env;
    co->state = kCoStart;
    if ((fn->node->fnUses & kFnIsAsync) == 0)
        return MakeGenerator(I, co);
    JS_TRY_ASSIGN(co->promise, NewPromise(I));
    co->onFulfilled = NewCallback(I, AsyncFulfilled, co);
    co->onRejected = NewCallback(I, AsyncRejected, co);
    if (!co->onFulfilled || !co->onRejected)
        return Err{ErrorCode::OutOfMemory};
    JS_TRY(AsyncRun(I, co, CoResumeMode::Next, JsValue::Undefined()));
    return JsValue::Obj(co->promise);
}

} // namespace duetos::web::js
