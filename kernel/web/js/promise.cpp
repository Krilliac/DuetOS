#include "web/js/promise.h"

#include "web/js/builtins.h"
#include "web/js/object.h"

namespace duetos::web::js
{

using namespace duetos::core;

namespace
{

enum class PState : u8
{
    Pending,
    Fulfilled,
    Rejected,
};

struct Reaction
{
    MicrotaskKind kind; // Reaction or Finally (Finally keeps its callback in onFulfilled)
    JsFunction* onFulfilled;
    JsFunction* onRejected;
    JsObject* derived;
    Reaction* next;
};

struct PromiseData
{
    PState state;
    JsValue value;
    Reaction* head;
    Reaction* tail;
};

// Shared "already resolved" record behind one resolve/reject pair.
struct ResolvingPair
{
    JsObject* promise;
    bool done;
};

struct AllCtx
{
    JsObject* result;
    JsObject* values;
    u32 remaining;
    bool done;
};

struct AllElem
{
    AllCtx* all;
    u32 index;
    bool called;
};

using HostCall = decltype(JsFunction::nativeCall);

PromiseData* DataOf(const JsValue& v)
{
    return static_cast<PromiseData*>(JsValueHostData(v, JsHostKind::Promise));
}

// PRECONDITION: `call` keeps values only in `ctx`, a promise or a queued job;
// Settle, Enqueue and ArrSet tell the arena, so the turn's memory can be reused.
JsFunction* NewHostFn(Interp& I, HostCall call, void* ctx)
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

JsValue MakeNativeFn(Interp& I, u16 id, const char* name)
{
    JsFunction* fn = I.arena.New<JsFunction>();
    if (!fn)
        return JsValue::Undefined();
    fn->nativeId = id;
    fn->name = name;
    return JsValue::Fn(fn);
}

// Take the exception a failed call left behind. False = engine fault
// (Timeout / OutOfMemory / native-stack guard), which must propagate.
bool TakeThrow(Interp& I, JsValue* out)
{
    if (!I.hasPendingThrow)
        return false;
    *out = I.pendingThrow;
    I.hasPendingThrow = false;
    I.pendingThrow = JsValue::Undefined();
    return true;
}

JsFunction* FnOrNull(const JsValue& v)
{
    return (v.type == JsType::Function) ? v.as.fn : nullptr;
}

Result<void> Enqueue(Interp& I, const Microtask& job)
{
    if (I.mtCount >= kMaxPendingMicrotasks)
        return Err{ErrorCode::OutOfMemory};
    Microtask* m = I.mtFree;
    if (m)
    {
        I.mtFree = m->next;
    }
    else
    {
        m = I.arena.New<Microtask>();
        if (!m)
            return Err{ErrorCode::OutOfMemory};
        I.arena.Pin(); // the node goes to the free list, which outlives the turn
    }
    *m = job;
    m->next = nullptr;
    I.arena.RetainForTurn(); // DP-13: Interp state now retains JsValues, until the job has run
    if (I.mtTail)
        I.mtTail->next = m;
    else
        I.mtHead = m;
    I.mtTail = m;
    ++I.mtCount;
    return {};
}

// GAP: an unhandled rejection is dropped silently (no unhandledrejection event, no console report).
Result<void> Settle(Interp& I, JsObject* p, PState st, const JsValue& v)
{
    PromiseData* pd = DataOf(JsValue::Obj(p));
    if (!pd || pd->state != PState::Pending)
        return {};
    I.arena.NoteMutation(pd);
    pd->state = st;
    pd->value = v;
    const bool rejected = st == PState::Rejected;
    for (Reaction* r = pd->head; r; r = r->next)
    {
        Microtask job{};
        job.kind = r->kind;
        job.rejected = rejected;
        job.handler = (r->kind == MicrotaskKind::Finally || !rejected) ? r->onFulfilled : r->onRejected;
        job.derived = r->derived;
        job.arg = v;
        JS_TRY(Enqueue(I, job));
    }
    pd->head = nullptr;
    pd->tail = nullptr;
    return {};
}

Result<void> AddReaction(Interp& I, PromiseData* pd, MicrotaskKind kind, JsFunction* onF, JsFunction* onR,
                         JsObject* derived)
{
    if (pd->state == PState::Pending)
    {
        Reaction* r = I.arena.New<Reaction>();
        if (!r)
            return Err{ErrorCode::OutOfMemory};
        r->kind = kind;
        r->onFulfilled = onF;
        r->onRejected = onR;
        r->derived = derived;
        I.arena.NoteMutation(pd);
        if (pd->tail)
            pd->tail->next = r;
        else
            pd->head = r;
        pd->tail = r;
        return {};
    }
    const bool rejected = pd->state == PState::Rejected;
    Microtask job{};
    job.kind = kind;
    job.rejected = rejected;
    job.handler = (kind == MicrotaskKind::Finally || !rejected) ? onF : onR;
    job.derived = derived;
    job.arg = pd->value;
    return Enqueue(I, job);
}

Result<JsValue> PairResolveCb(Interp& I, const JsValue&, const JsValue* args, u32 argc, void* ctx)
{
    auto* rp = static_cast<ResolvingPair*>(ctx);
    if (rp->done)
        return JsValue::Undefined();
    rp->done = true;
    JS_TRY(ResolvePromise(I, rp->promise, argc ? args[0] : JsValue::Undefined()));
    return JsValue::Undefined();
}

Result<JsValue> PairRejectCb(Interp& I, const JsValue&, const JsValue* args, u32 argc, void* ctx)
{
    auto* rp = static_cast<ResolvingPair*>(ctx);
    if (rp->done)
        return JsValue::Undefined();
    rp->done = true;
    JS_TRY(Settle(I, rp->promise, PState::Rejected, argc ? args[0] : JsValue::Undefined()));
    return JsValue::Undefined();
}

bool MakePair(Interp& I, JsObject* p, ResolvingPair** out, JsValue fns[2])
{
    ResolvingPair* rp = I.arena.New<ResolvingPair>();
    if (!rp)
        return false;
    rp->promise = p;
    JsFunction* res = NewHostFn(I, PairResolveCb, rp);
    JsFunction* rej = NewHostFn(I, PairRejectCb, rp);
    if (!res || !rej)
        return false;
    fns[0] = JsValue::Fn(res);
    fns[1] = JsValue::Fn(rej);
    *out = rp;
    return true;
}

Result<void> RunJob(Interp& I, const Microtask& job)
{
    JsValue err = JsValue::Undefined();
    if (job.kind == MicrotaskKind::ResolveThenable)
    {
        ResolvingPair* rp = nullptr;
        JsValue fns[2];
        if (!MakePair(I, job.derived, &rp, fns))
            return Err{ErrorCode::OutOfMemory};
        Result<JsValue> r = CallFunction(I, job.handler, fns, 2, job.thenable);
        if (!r && !TakeThrow(I, &err))
            return Err{r.error()};
        if (!r && !rp->done)
        {
            rp->done = true;
            return Settle(I, job.derived, PState::Rejected, err);
        }
        return {};
    }
    if (job.kind == MicrotaskKind::Callback)
    {
        // queueMicrotask: an exception is swallowed (no window.onerror yet).
        Result<JsValue> r = CallFunction(I, job.handler, nullptr, 0, JsValue::Undefined());
        if (!r && !TakeThrow(I, &err))
            return Err{r.error()};
        return {};
    }
    JsValue outcome = job.arg;
    bool rejected = job.rejected;
    if (job.handler)
    {
        const bool fin = job.kind == MicrotaskKind::Finally;
        // GAP: finally() ignores a promise returned by its callback (no await of the callback result) - revisit when PromiseSubscribe-based chaining lands for Finally reactions
        Result<JsValue> r = CallFunction(I, job.handler, fin ? nullptr : &job.arg, fin ? 0u : 1u, JsValue::Undefined());
        if (!r)
        {
            if (!TakeThrow(I, &outcome))
                return Err{r.error()};
            rejected = true;
        }
        else if (!fin)
        {
            outcome = r.value();
            rejected = false;
        }
    }
    if (!job.derived)
        return {};
    return rejected ? Settle(I, job.derived, PState::Rejected, outcome) : ResolvePromise(I, job.derived, outcome);
}

Result<JsValue> AllElemCb(Interp& I, const JsValue&, const JsValue* args, u32 argc, void* ctx)
{
    auto* e = static_cast<AllElem*>(ctx);
    if (e->called || e->all->done)
        return JsValue::Undefined();
    e->called = true;
    if (!ArrSet(e->all->values, I.arena, e->index, argc ? args[0] : JsValue::Undefined()))
        return Err{ErrorCode::OutOfMemory};
    if (--e->all->remaining == 0)
    {
        e->all->done = true;
        JS_TRY(ResolvePromise(I, e->all->result, JsValue::Obj(e->all->values)));
    }
    return JsValue::Undefined();
}

Result<JsValue> AllOrRace(Interp& I, const JsValue& iterable, bool race)
{
    if (iterable.type != JsType::Object || !iterable.as.obj)
        return ThrowTypeError(I, "Promise combinator argument is not iterable");
    Result<JsObject*> arr = iterable.as.obj->isArray ? Result<JsObject*>{iterable.as.obj} : IterToArray(I, iterable);
    if (!arr)
        return Err{arr.error()};
    JsObject* src = arr.value();
    JS_TRY_ASSIGN(JsObject * result, NewPromise(I));
    ResolvingPair* rp = nullptr;
    JsValue fns[2];
    if (!MakePair(I, result, &rp, fns))
        return Err{ErrorCode::OutOfMemory};
    I.ChargeBulk(src->length);
    AllCtx* all = nullptr;
    if (!race)
    {
        all = I.arena.New<AllCtx>();
        JsObject* values = ObjNew(I.arena, true);
        if (!all || !values)
            return Err{ErrorCode::OutOfMemory};
        all->result = result;
        all->values = values;
        all->remaining = 1; // the trailing decrement below; resolves [] immediately
        for (u32 i = 0; i < src->length; ++i)
        {
            if (!ArrPush(values, I.arena, JsValue::Undefined()))
                return Err{ErrorCode::OutOfMemory};
        }
    }
    for (u32 i = 0; i < src->length; ++i)
    {
        JsFunction* onF = fns[0].as.fn;
        if (!race)
        {
            AllElem* e = I.arena.New<AllElem>();
            if (!e)
                return Err{ErrorCode::OutOfMemory};
            e->all = all;
            e->index = i;
            onF = NewHostFn(I, AllElemCb, e);
            if (!onF)
                return Err{ErrorCode::OutOfMemory};
            ++all->remaining;
        }
        JS_TRY(PromiseSubscribe(I, src->elems[i], onF, fns[1].as.fn));
    }
    if (!race && --all->remaining == 0)
    {
        all->done = true;
        JS_TRY(ResolvePromise(I, result, JsValue::Obj(all->values)));
    }
    return JsValue::Obj(result);
}

} // namespace

bool IsPromise(const JsValue& v)
{
    return DataOf(v) != nullptr;
}

Result<JsObject*> NewPromise(Interp& I)
{
    JsObject* o = ObjNew(I.arena, false);
    PromiseData* pd = I.arena.New<PromiseData>();
    if (!o || !pd)
        return Err{ErrorCode::OutOfMemory};
    pd->state = PState::Pending;
    pd->value = JsValue::Undefined();
    o->proto = I.promiseProto;
    if (!ObjSetHost(o, JsHostKind::Promise, pd, nullptr, nullptr))
        return Err{ErrorCode::OutOfMemory};
    return o;
}

Result<void> RejectPromise(Interp& I, JsObject* p, const JsValue& reason)
{
    return Settle(I, p, PState::Rejected, reason);
}

Result<void> ResolvePromise(Interp& I, JsObject* p, const JsValue& v)
{
    JsValue err = JsValue::Undefined();
    if (v.type == JsType::Object && v.as.obj == p)
    {
        (void)ThrowTypeError(I, "Chaining cycle detected for promise");
        if (!TakeThrow(I, &err))
            return Err{ErrorCode::OutOfMemory};
        return Settle(I, p, PState::Rejected, err);
    }
    if ((v.type == JsType::Object && v.as.obj) || (v.type == JsType::Function && v.as.fn))
    {
        Result<JsValue> thenR = GetMember(I, v, "then", 4);
        if (!thenR)
        {
            if (!TakeThrow(I, &err))
                return Err{thenR.error()};
            return Settle(I, p, PState::Rejected, err);
        }
        if (JsFunction* then = FnOrNull(thenR.value()))
        {
            Microtask job{};
            job.kind = MicrotaskKind::ResolveThenable;
            job.handler = then;
            job.derived = p;
            job.thenable = v;
            return Enqueue(I, job);
        }
    }
    return Settle(I, p, PState::Fulfilled, v);
}

Result<void> PromiseSubscribe(Interp& I, const JsValue& value, JsFunction* onF, JsFunction* onR)
{
    PromiseData* pd = DataOf(value);
    if (!pd)
    {
        JS_TRY_ASSIGN(JsObject * wrapped, NewPromise(I));
        JS_TRY(ResolvePromise(I, wrapped, value));
        pd = DataOf(JsValue::Obj(wrapped));
    }
    return AddReaction(I, pd, MicrotaskKind::Reaction, onF, onR, nullptr);
}

Result<JsValue> CallPromiseNative(Interp& I, u16 id, const JsValue& thisVal, const JsValue* args, u32 argc)
{
    const JsValue a0 = argc > 0 ? args[0] : JsValue::Undefined();
    const JsValue a1 = argc > 1 ? args[1] : JsValue::Undefined();
    switch (id)
    {
    case kExtPromiseCtor:
    {
        JsFunction* exec = FnOrNull(a0);
        if (!exec)
            return ThrowTypeError(I, "Promise resolver is not a function");
        JS_TRY_ASSIGN(JsObject * p, NewPromise(I));
        ResolvingPair* rp = nullptr;
        JsValue fns[2];
        if (!MakePair(I, p, &rp, fns))
            return Err{ErrorCode::OutOfMemory};
        Result<JsValue> r = CallFunction(I, exec, fns, 2, JsValue::Undefined());
        JsValue err = JsValue::Undefined();
        if (!r && !TakeThrow(I, &err))
            return Err{r.error()};
        if (!r && !rp->done)
        {
            rp->done = true;
            JS_TRY(Settle(I, p, PState::Rejected, err));
        }
        return JsValue::Obj(p);
    }
    case kExtPromiseResolve:
    case kExtPromiseReject:
    {
        if (id == kExtPromiseResolve && DataOf(a0))
            return a0;
        JS_TRY_ASSIGN(JsObject * p, NewPromise(I));
        if (id == kExtPromiseResolve)
            JS_TRY(ResolvePromise(I, p, a0));
        else
            JS_TRY(Settle(I, p, PState::Rejected, a0));
        return JsValue::Obj(p);
    }
    case kExtPromiseAll:
        return AllOrRace(I, a0, false);
    case kExtPromiseRace:
        return AllOrRace(I, a0, true);
    case kExtPromiseThen:
    case kExtPromiseCatch:
    case kExtPromiseFinally:
    {
        PromiseData* pd = DataOf(thisVal);
        if (!pd)
            return ThrowTypeError(I, "Promise.prototype method called on incompatible receiver");
        JS_TRY_ASSIGN(JsObject * derived, NewPromise(I));
        if (id == kExtPromiseThen)
            JS_TRY(AddReaction(I, pd, MicrotaskKind::Reaction, FnOrNull(a0), FnOrNull(a1), derived));
        else if (id == kExtPromiseCatch)
            JS_TRY(AddReaction(I, pd, MicrotaskKind::Reaction, nullptr, FnOrNull(a0), derived));
        else
            JS_TRY(AddReaction(I, pd, MicrotaskKind::Finally, FnOrNull(a0), nullptr, derived));
        return JsValue::Obj(derived);
    }
    case kExtQueueMicrotask:
    {
        JsFunction* cb = FnOrNull(a0);
        if (!cb)
            return ThrowTypeError(I, "queueMicrotask argument is not a function");
        Microtask job{};
        job.kind = MicrotaskKind::Callback;
        job.handler = cb;
        JS_TRY(Enqueue(I, job));
        return JsValue::Undefined();
    }
    default:
        break;
    }
    return ThrowTypeError(I, "unknown Promise native");
}

Result<u32> DrainMicrotasks(Interp& I)
{
    if (I.mtDraining)
        return 0u;
    I.mtDraining = true;
    u32 ran = 0;
    while (I.mtHead)
    {
        if (I.stepBudget == 0)
        {
            I.mtDraining = false;
            return Err{ErrorCode::Timeout};
        }
        --I.stepBudget;
        Microtask* m = I.mtHead;
        I.mtHead = m->next;
        if (!I.mtHead)
            I.mtTail = nullptr;
        --I.mtCount;
        const Microtask job = *m;
        m->next = I.mtFree;
        I.mtFree = m;
        Result<void> r = RunJob(I, job);
        ++ran;
        if (!r)
        {
            I.mtDraining = false;
            return Err{r.error()};
        }
    }
    I.mtDraining = false;
    return ran;
}

Result<void> InstallPromise(Interp& I)
{
    JsObject* proto = ObjNew(I.arena, false);
    if (!proto)
        return Err{ErrorCode::OutOfMemory};
    proto->proto = I.objectProto;
    struct Method
    {
        u16 id;
        const char* name;
        u32 len;
    };
    const Method kMethods[] = {
        {kExtPromiseThen, "then", 4}, {kExtPromiseCatch, "catch", 5}, {kExtPromiseFinally, "finally", 7}};
    for (const Method& m : kMethods)
    {
        const JsValue fn = MakeNativeFn(I, m.id, m.name);
        if (fn.type != JsType::Function)
            return Err{ErrorCode::OutOfMemory};
        if (!ObjSet(proto, I.arena, m.name, m.len, fn))
            return Err{ErrorCode::OutOfMemory};
    }
    I.promiseProto = proto;
    const JsValue ctor = MakeNativeFn(I, kExtPromiseCtor, "Promise");
    const JsValue qm = MakeNativeFn(I, kExtQueueMicrotask, "queueMicrotask");
    if (ctor.type != JsType::Function || qm.type != JsType::Function)
        return Err{ErrorCode::OutOfMemory};
    // Statics and `prototype` live in the constructor's own props, which member
    // resolution on a Function receiver consults first.
    JsObject* statics = FunctionProps(I, ctor.as.fn);
    if (!statics)
        return Err{ErrorCode::OutOfMemory};
    const Method kStatics[] = {{kExtPromiseResolve, "resolve", 7},
                               {kExtPromiseReject, "reject", 6},
                               {kExtPromiseAll, "all", 3},
                               {kExtPromiseRace, "race", 4}};
    for (const Method& m : kStatics)
    {
        const JsValue fn = MakeNativeFn(I, m.id, m.name);
        if (fn.type != JsType::Function || !ObjSet(statics, I.arena, m.name, m.len, fn))
            return Err{ErrorCode::OutOfMemory};
    }
    if (!ObjSet(statics, I.arena, "prototype", 9, JsValue::Obj(proto)) ||
        !ObjDefine(proto, I.arena, "constructor", 11, ctor, kPropNonEnum))
        return Err{ErrorCode::OutOfMemory};
    if (!EnvDefine(I.global, I.arena, "Promise", 7, ctor) || !EnvDefine(I.global, I.arena, "queueMicrotask", 14, qm))
        return Err{ErrorCode::OutOfMemory};
    return {};
}

} // namespace duetos::web::js
