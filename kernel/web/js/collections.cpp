#include "web/js/collections.h"

#include "web/js/builtins.h"
#include "web/js/object.h"
#include "web/js/utf16.h"

// Map / Set / WeakMap / WeakSet. Design, bounds and GAPs: collections.h.

namespace duetos::web::js
{

using duetos::core::Err;
using duetos::core::ErrorCode;

namespace
{

// Storage of a collection. `keys[e]` (and `vals[e]` in a map) is entry e, in
// insertion order; `index` maps a hash to entry number + 1 with linear probing,
// 0 = empty. A deleted entry keeps its slots, so probe runs stay intact until
// the table is packed.
struct CollData
{
    JsValue* keys;
    JsValue* vals; // maps only
    u32* hash;
    // Twice the number of insertions before this one, plus 1 once it is deleted.
    // It rises from entry to entry and survives packing, which is how an
    // iterator finds its place again; no table has to be kept for one.
    u64* order;
    u32* index;
    u64 inserted; // insertions so far
    u32 cap;      // entry slots
    u32 count;    // slots used, deleted ones included
    u32 indexCap; // power of two, >= 2 * cap
    u32 live;
    u32 packed; // times the entries have moved
    CollKind kind;
};

// Position of an iterator or a forEach.
struct CollCursor
{
    CollData* d;
    u64 next; // order of the first entry not visited yet
    u32 pos;  // its number, as long as `packed` is that of `d`
    u32 packed;
};

struct CollIterState
{
    CollCursor c;
    u8 mode; // 0 keys, 1 values, 2 [key, value]
    bool done;
};

constexpr u32 kFirstCap = 8;

bool IsMapKind(CollKind k)
{
    return k == CollKind::Map || k == CollKind::WeakMap;
}

bool IsWeakKind(CollKind k)
{
    return k == CollKind::WeakMap || k == CollKind::WeakSet;
}

JsValue Arg(const JsValue* args, u32 argc, u32 i)
{
    return i < argc ? args[i] : JsValue::Undefined();
}

bool HoldsPointer(const JsValue& v)
{
    return v.type >= JsType::String;
}

u32 Mix(u32 h)
{
    h ^= h >> 16;
    h *= 0x7FEB352Du;
    h ^= h >> 15;
    h *= 0x846CA68Bu;
    h ^= h >> 16;
    return h;
}

// Equal keys (SameValueZero) must hash alike. Numbers: by their binary64 bits,
// with one zero.
// Strings: by UTF-16 unit, the view StrictEquals compares.
u32 HashKey(Interp& I, const JsValue& k)
{
    switch (k.type)
    {
    case JsType::Undefined:
        return 0x9E3779B1u;
    case JsType::Null:
        return 0x85EBCA6Bu;
    case JsType::Boolean:
        return k.as.boolean ? 0xC2B2AE35u : 0x27D4EB2Fu;
    case JsType::Number:
    {
        if (NumIsNaN(k))
            return 0x165667B1u;
        const Sf64 f = NumberToF64(k);
        return Mix(Sf64IsZero(f) ? 0u : static_cast<u32>(f.bits ^ (f.bits >> 32)));
    }
    case JsType::String:
    {
        u32 h = 0x811C9DC5u;
        Utf16Cursor cur{};
        for (i32 u = NextUtf16Unit(k.as.str, cur); u >= 0; u = NextUtf16Unit(k.as.str, cur))
            h = (h ^ static_cast<u32>(u)) * 0x01000193u;
        I.ChargeBulk((k.as.str ? k.as.str->len : 0u) / kBulkBytesPerItem);
        return Mix(h);
    }
    case JsType::Object:
        return Mix(static_cast<u32>(reinterpret_cast<uptr>(k.as.obj) >> 4));
    case JsType::Function:
        return Mix(static_cast<u32>(reinterpret_cast<uptr>(k.as.fn) >> 4));
    case JsType::Symbol:
        return Mix(k.as.sym ? k.as.sym->id : 0u);
    }
    return 0;
}

bool SameValueZero(Interp& I, const JsValue& a, const JsValue& b)
{
    if (a.type == JsType::Number && b.type == JsType::Number && NumIsNaN(a) && NumIsNaN(b))
        return true;
    return StrictEquals(I, a, b);
}

CollData* DataOf(const JsValue& v)
{
    return static_cast<CollData*>(JsValueHostData(v, JsHostKind::Collection));
}

bool Deleted(const CollData* d, u32 e)
{
    return (d->order[e] & 1u) != 0;
}

// Give `d` empty storage for `cap` entries. On failure `d` is as it was.
bool NewStorage(Interp& I, CollData* d, u32 cap)
{
    Arena& a = I.arena;
    u32 indexCap = 16;
    while (indexCap < cap * 2u)
        indexCap *= 2u;
    JsValue* keys = a.NewArray<JsValue>(cap);
    JsValue* vals = IsMapKind(d->kind) ? a.NewArray<JsValue>(cap) : nullptr;
    u32* hash = a.NewArray<u32>(cap);
    u64* order = a.NewArray<u64>(cap);
    u32* index = a.NewArray<u32>(indexCap);
    if (!keys || (IsMapKind(d->kind) && !vals) || !hash || !order || !index)
        return false;
    a.NoteMutation(d); // DP-13: the collection reaches younger storage
    d->keys = keys;
    d->vals = vals;
    d->hash = hash;
    d->order = order;
    d->index = index;
    d->cap = cap;
    d->indexCap = indexCap;
    return true;
}

// Enter entry `e` (hash already stored) into the index. The index is never
// more than half full, so an empty slot exists.
void IndexInsert(Interp& I, CollData* d, u32 e)
{
    const u32 mask = d->indexCap - 1u;
    u32 i = d->hash[e] & mask;
    u64 probes = 1;
    while (d->index[i] != 0)
    {
        i = (i + 1u) & mask;
        ++probes;
    }
    d->index[i] = e + 1u;
    I.ChargeBulk(probes);
}

// Entry number of `key`, or -1.
i64 Find(Interp& I, const CollData* d, const JsValue& key, u32 h)
{
    const u32 mask = d->indexCap - 1u;
    u64 probes = 1;
    i64 hit = -1;
    for (u32 i = h & mask; d->index[i] != 0; i = (i + 1u) & mask, ++probes)
    {
        const u32 e = d->index[i] - 1u;
        if (!Deleted(d, e) && d->hash[e] == h && SameValueZero(I, d->keys[e], key))
        {
            hit = e;
            break;
        }
    }
    I.ChargeBulk(probes);
    return hit;
}

// The storage is full: drop the deleted entries where that frees a quarter of
// it, else move the live ones to storage of twice their number.
Result<void> MakeRoom(Interp& I, CollData* d)
{
    const CollData old = *d;
    const bool grow = d->live > d->cap - d->cap / 4u;
    if (grow)
    {
        u64 want = static_cast<u64>(d->live) * 2u;
        if (want > kMaxCollectionEntries)
            want = kMaxCollectionEntries;
        if (d->live >= want || !NewStorage(I, d, static_cast<u32>(want)))
            return Err{ErrorCode::OutOfMemory};
    }
    else
    {
        for (u32 i = 0; i < d->indexCap; ++i)
            d->index[i] = 0;
    }
    I.ChargeBulk(static_cast<u64>(old.count) + d->indexCap / 16u);
    d->count = 0;
    ++d->packed;
    for (u32 e = 0; e < old.count; ++e)
    {
        if ((old.order[e] & 1u) != 0)
            continue;
        const u32 n = d->count++; // never above e, so moving down in place is safe
        d->keys[n] = old.keys[e];
        if (d->vals)
            d->vals[n] = old.vals[e];
        d->hash[n] = old.hash[e];
        d->order[n] = old.order[e];
        IndexInsert(I, d, n);
    }
    return {};
}

// Map.clear / Set.clear, in place: a page may do this on every timer tick.
void Clear(Interp& I, CollData* d)
{
    if (d->count == 0)
        return;
    I.ChargeBulk(d->indexCap / 16u);
    for (u32 i = 0; i < d->indexCap; ++i)
        d->index[i] = 0;
    d->count = 0;
    d->live = 0;
    ++d->packed;
}

// Map.set / Set.add. `key` is already normalised (NormKey).
Result<void> Put(Interp& I, CollData* d, const JsValue& key, const JsValue& value)
{
    const u32 h = HashKey(I, key);
    const i64 at = Find(I, d, key, h);
    if (at >= 0)
    {
        if (d->vals)
        {
            if (HoldsPointer(value))
                I.arena.NoteMutation(d->keys); // DP-13 write barrier, the oldest of the arrays
            d->vals[at] = value;
        }
        return {};
    }
    if (d->count == d->cap)
        JS_TRY(MakeRoom(I, d));
    if (HoldsPointer(key) || HoldsPointer(value))
        I.arena.NoteMutation(d->keys); // DP-13 write barrier
    const u32 e = d->count++;
    d->keys[e] = key;
    if (d->vals)
        d->vals[e] = value;
    d->hash[e] = h;
    d->order[e] = 2u * d->inserted++;
    IndexInsert(I, d, e);
    ++d->live;
    return {};
}

// ECMA-262 24.1.3.9 step 6: a key of -0 is stored as +0.
JsValue NormKey(const JsValue& k)
{
    if (k.type == JsType::Number && !k.as.num.isInt && Sf64IsZero(k.as.num.fval))
        return JsValue::Int(0);
    return k;
}

// Move `c` to the next live entry and return its number, or -1 at the end.
i64 CursorNext(Interp& I, CollCursor& c)
{
    const CollData* d = c.d;
    u64 steps = 1;
    if (c.packed != d->packed)
    {
        // The entries moved: the first one that was added after the last visited.
        u32 lo = 0;
        u32 hi = d->count;
        while (lo < hi)
        {
            const u32 mid = lo + (hi - lo) / 2u;
            if (d->order[mid] < c.next)
                lo = mid + 1u;
            else
                hi = mid;
            ++steps;
        }
        c.pos = lo;
        c.packed = d->packed;
    }
    i64 hit = -1;
    while (hit < 0 && c.pos < d->count)
    {
        const u32 e = c.pos++;
        ++steps;
        c.next = (d->order[e] | 1u) + 1u;
        if (!Deleted(d, e))
            hit = e;
    }
    I.ChargeBulk(steps);
    return hit;
}

Result<JsValue> IterResult(Interp& I, const JsValue& value, bool done)
{
    JsObject* r = NewPlainObject(I);
    if (!r || !ObjSet(r, I.arena, "value", 5, value) || !ObjSet(r, I.arena, "done", 4, JsValue::Bool(done)))
        return Err{ErrorCode::OutOfMemory};
    return JsValue::Obj(r);
}

Result<JsValue> PairOf(Interp& I, const JsValue& a, const JsValue& b)
{
    JsObject* pair = ObjNew(I.arena, true);
    if (!pair || !ArrPush(pair, I.arena, a) || !ArrPush(pair, I.arena, b))
        return Err{ErrorCode::OutOfMemory};
    return JsValue::Obj(pair);
}

// next() of a collection iterator. The state it advances holds numbers beside
// its collection, so it keeps nothing new (hostNotes).
Result<JsValue> CollIterNext(Interp& I, const JsValue&, const JsValue*, u32, void* ctx)
{
    auto* st = static_cast<CollIterState*>(ctx);
    if (!st || st->done)
        return IterResult(I, JsValue::Undefined(), true);
    const i64 e = CursorNext(I, st->c);
    if (e < 0)
    {
        st->done = true;
        return IterResult(I, JsValue::Undefined(), true);
    }
    const CollData* d = st->c.d;
    const JsValue key = d->keys[e];
    const JsValue value = d->vals ? d->vals[e] : key;
    if (st->mode == 0)
        return IterResult(I, key, false);
    if (st->mode == 1)
        return IterResult(I, value, false);
    JS_TRY_ASSIGN(JsValue pair, PairOf(I, key, value));
    return IterResult(I, pair, false);
}

Result<JsValue> IterSelf(Interp&, const JsValue& recv, const JsValue*, u32, void*)
{
    return recv;
}

JsFunction* HostFn(Interp& I, JsNativeCall call, void* ctx, const char* name)
{
    JsFunction* fn = I.arena.New<JsFunction>();
    if (!fn)
        return nullptr;
    fn->nativeId = kNativeCallback;
    fn->nativeCall = call;
    fn->nativeCtx = ctx;
    fn->hostNotes = true;
    fn->name = name;
    return fn;
}

Result<JsValue> MakeIterator(Interp& I, CollData* d, u8 mode)
{
    CollIterState* st = I.arena.New<CollIterState>();
    JsObject* it = NewPlainObject(I);
    if (!st || !it)
        return Err{ErrorCode::OutOfMemory};
    st->c = CollCursor{d, 0, 0, d->packed};
    st->mode = mode;
    JsFunction* next = HostFn(I, CollIterNext, st, "next");
    JsFunction* self = HostFn(I, IterSelf, nullptr, "[Symbol.iterator]");
    if (!next || !self || !ObjDefine(it, I.arena, "next", 4, JsValue::Fn(next), kPropNonEnum) ||
        !ObjSetSym(it, I.arena, kSymIterator, JsValue::Fn(self)))
        return Err{ErrorCode::OutOfMemory};
    return JsValue::Obj(it);
}

Result<JsValue> Incompatible(Interp& I)
{
    return ThrowTypeError(I, "Collection method called on incompatible receiver");
}

Result<void> CheckWeakKey(Interp& I, const CollData* d, const JsValue& key)
{
    if (IsWeakKind(d->kind) && key.type != JsType::Object && key.type != JsType::Function)
    {
        Result<JsValue> te = ThrowTypeError(I, "Invalid value used as weak collection key");
        return Err{te.error()};
    }
    return {};
}

// Fill a new collection from the constructor's iterable argument.
Result<void> FillFrom(Interp& I, CollData* d, const JsValue& src)
{
    if (src.type == JsType::Undefined || src.type == JsType::Null)
        return {};
    IterCursor c;
    JS_TRY(IterOpen(I, src, c));
    for (;;)
    {
        JsValue item = JsValue::Undefined();
        JS_TRY_ASSIGN(bool more, IterStep(I, c, item));
        if (!more)
            return {};
        JsValue key = item;
        JsValue value = JsValue::Undefined();
        Result<void> r{};
        if (IsMapKind(d->kind))
        {
            if (item.type != JsType::Object || !item.as.obj)
            {
                Result<JsValue> te = ThrowTypeError(I, "Iterator value is not an entry object");
                r = Err{te.error()};
            }
            else
            {
                Result<JsValue> k = GetMember(I, item, "0", 1);
                Result<JsValue> v = k ? GetMember(I, item, "1", 1) : Result<JsValue>{JsValue::Undefined()};
                if (!k)
                    r = Err{k.error()};
                else if (!v)
                    r = Err{v.error()};
                else
                {
                    key = k.value();
                    value = v.value();
                }
            }
        }
        if (r)
            r = CheckWeakKey(I, d, key);
        if (r)
            r = Put(I, d, NormKey(key), value);
        if (!r)
        {
            // Close the source like a `for-of` left early; its own failure
            // does not replace the one being reported.
            const bool hadThrow = I.hasPendingThrow;
            const JsValue thrown = I.pendingThrow;
            (void)IterClose(I, c);
            I.hasPendingThrow = hadThrow;
            I.pendingThrow = thrown;
            return r;
        }
    }
}

Result<JsValue> Construct(Interp& I, CollKind kind, const JsValue& src)
{
    JsObject* o = ObjNew(I.arena, false);
    CollData* d = I.arena.New<CollData>();
    if (!o || !d)
        return Err{ErrorCode::OutOfMemory};
    d->kind = kind;
    if (!NewStorage(I, d, kFirstCap) || !ObjSetHost(o, JsHostKind::Collection, d, nullptr, nullptr))
        return Err{ErrorCode::OutOfMemory};
    o->proto = CollectionPrototype(I, kind);
    if (!o->proto)
        return Err{ErrorCode::OutOfMemory};
    JS_TRY(FillFrom(I, d, src));
    return JsValue::Obj(o);
}

Result<JsValue> ForEach(Interp& I, CollData* d, const JsValue& recv, const JsValue& cb, const JsValue& thisArg)
{
    if (cb.type != JsType::Function || !cb.as.fn)
        return ThrowTypeError(I, "forEach callback is not a function");
    CollCursor c{d, 0, 0, d->packed};
    for (;;)
    {
        const i64 e = CursorNext(I, c);
        if (e < 0)
            return JsValue::Undefined();
        const JsValue key = d->keys[e];
        const JsValue args[3] = {d->vals ? d->vals[e] : key, key, recv};
        JS_TRY(CallFunction(I, cb.as.fn, args, 3, thisArg));
    }
}

} // namespace

Result<JsValue> CallCollectionNative(Interp& I, u16 id, const JsValue& recv, const JsValue* args, u32 argc)
{
    const JsValue a0 = Arg(args, argc, 0);
    switch (id)
    {
    case kExtMapCtor:
        return Construct(I, CollKind::Map, a0);
    case kExtSetCtor:
        return Construct(I, CollKind::Set, a0);
    case kExtWeakMapCtor:
        return Construct(I, CollKind::WeakMap, a0);
    case kExtWeakSetCtor:
        return Construct(I, CollKind::WeakSet, a0);
    default:
        break;
    }
    // Everything else is a prototype method: the receiver must be a collection,
    // and of a kind that has the method.
    CollData* d = DataOf(recv);
    if (!d)
        return Incompatible(I);
    const bool isMap = IsMapKind(d->kind);
    const bool weak = IsWeakKind(d->kind);
    const JsValue key = NormKey(a0);
    switch (id)
    {
    case kExtCollGet:
    {
        if (!isMap)
            return Incompatible(I);
        const i64 e = Find(I, d, key, HashKey(I, key));
        return e >= 0 ? d->vals[e] : JsValue::Undefined();
    }
    case kExtCollSet:
    case kExtCollAdd:
        if ((id == kExtCollSet) != isMap)
            return Incompatible(I);
        JS_TRY(CheckWeakKey(I, d, key));
        JS_TRY(Put(I, d, key, isMap ? Arg(args, argc, 1) : JsValue::Undefined()));
        return recv;
    case kExtCollHas:
        return JsValue::Bool(Find(I, d, key, HashKey(I, key)) >= 0);
    case kExtCollDelete:
    {
        const i64 e = Find(I, d, key, HashKey(I, key));
        if (e < 0)
            return JsValue::Bool(false);
        d->order[e] |= 1u;
        --d->live;
        return JsValue::Bool(true);
    }
    default:
        break;
    }
    if (weak)
        return Incompatible(I); // not enumerable: no size, clear, forEach or iterators
    switch (id)
    {
    case kExtCollClear:
        Clear(I, d);
        return JsValue::Undefined();
    case kExtCollSize:
        return JsValue::Int(static_cast<i64>(d->live));
    case kExtCollForEach:
        return ForEach(I, d, recv, a0, Arg(args, argc, 1));
    case kExtCollKeys:
        return MakeIterator(I, d, 0);
    case kExtCollValues:
        return MakeIterator(I, d, 1);
    case kExtCollEntries:
        return MakeIterator(I, d, 2); // a set yields [value, value]
    default:
        break;
    }
    return ThrowTypeError(I, "unknown collection native");
}

namespace
{

struct MethodDef
{
    u16 id;
    const char* name;
};

struct KindDef
{
    u16 ctorId;
    const char* name;
    const MethodDef* methods;
    u32 count;
    bool hasSize;
    u16 iterId; // [Symbol.iterator], 0 = none
};

constexpr MethodDef kMapMethods[] = {
    {kExtCollGet, "get"},       {kExtCollSet, "set"},       {kExtCollHas, "has"},
    {kExtCollDelete, "delete"}, {kExtCollClear, "clear"},   {kExtCollForEach, "forEach"},
    {kExtCollKeys, "keys"},     {kExtCollValues, "values"}, {kExtCollEntries, "entries"}};
constexpr MethodDef kSetMethods[] = {
    {kExtCollAdd, "add"},         {kExtCollHas, "has"},     {kExtCollDelete, "delete"}, {kExtCollClear, "clear"},
    {kExtCollForEach, "forEach"}, {kExtCollValues, "keys"}, {kExtCollValues, "values"}, {kExtCollEntries, "entries"}};
constexpr MethodDef kWeakMapMethods[] = {
    {kExtCollGet, "get"}, {kExtCollSet, "set"}, {kExtCollHas, "has"}, {kExtCollDelete, "delete"}};
constexpr MethodDef kWeakSetMethods[] = {{kExtCollAdd, "add"}, {kExtCollHas, "has"}, {kExtCollDelete, "delete"}};

// Indexed by CollKind.
constexpr KindDef kKinds[] = {
    {kExtMapCtor, "Map", kMapMethods, 9, true, kExtCollEntries},
    {kExtSetCtor, "Set", kSetMethods, 8, true, kExtCollValues},
    {kExtWeakMapCtor, "WeakMap", kWeakMapMethods, 4, false, 0},
    {kExtWeakSetCtor, "WeakSet", kWeakSetMethods, 3, false, 0},
};

JsFunction* MakeNative(Interp& I, u16 id, const char* name)
{
    JsFunction* fn = I.arena.New<JsFunction>();
    if (!fn)
        return nullptr;
    fn->nativeId = id;
    fn->name = name;
    return fn;
}

u32 NameLen(const char* s)
{
    u32 n = 0;
    while (s[n] != '\0')
        ++n;
    return n;
}

} // namespace

// The prototype of one kind, built when a page first constructs the kind or
// reads `Map.prototype`: most pages use none of the four, and the methods of
// all of them would take about 8 KiB of every tab's script memory.
JsObject* CollectionPrototype(Interp& I, CollKind kind)
{
    const u32 k = static_cast<u32>(kind);
    if (I.collectionProtos[k])
        return I.collectionProtos[k];
    const KindDef& def = kKinds[k];
    JsFunction* ctor = I.collectionCtors[k];
    JsObject* proto = ObjNew(I.arena, false);
    JsObject* statics = FunctionProps(I, ctor);
    if (!ctor || !proto || !statics)
        return nullptr;
    proto->proto = I.objectProto;
    for (u32 i = 0; i < def.count; ++i)
    {
        const MethodDef& m = def.methods[i];
        JsFunction* fn = MakeNative(I, m.id, m.name);
        if (!fn || !ObjDefine(proto, I.arena, m.name, NameLen(m.name), JsValue::Fn(fn), kPropNonEnum))
            return nullptr;
    }
    if (def.hasSize)
    {
        JsFunction* getter = MakeNative(I, kExtCollSize, "size");
        if (!getter || !ObjDefineAccessor(proto, I.arena, "size", 4, getter, nullptr, kPropNonEnum))
            return nullptr;
    }
    if (def.iterId != 0)
    {
        JsFunction* iter = MakeNative(I, def.iterId, "[Symbol.iterator]");
        if (!iter || !ObjSetSym(proto, I.arena, kSymIterator, JsValue::Fn(iter)))
            return nullptr;
        if (Prop* sp = ObjFindOwnSym(proto, kSymIterator))
            sp->attrs = kPropNonEnum;
    }
    if (!ObjDefine(proto, I.arena, "constructor", 11, JsValue::Fn(ctor), kPropNonEnum) ||
        !ObjDefine(statics, I.arena, "prototype", 9, JsValue::Obj(proto), kPropNonEnum | kPropReadOnly))
        return nullptr;
    // DP-13: Interp state keeps the prototype for the life of the page. (The
    // store into the constructor's properties above already kept every open
    // scope; the pin says so here.)
    I.arena.Pin();
    I.collectionProtos[k] = proto;
    return proto;
}

bool IsCollectionCtor(u16 nativeId)
{
    return nativeId >= kExtMapCtor && nativeId <= kExtWeakSetCtor;
}

Result<void> InstallCollections(Interp& I)
{
    for (u32 k = 0; k < 4; ++k)
    {
        I.collectionProtos[k] = nullptr;
        JsFunction* ctor = MakeNative(I, kKinds[k].ctorId, kKinds[k].name);
        if (!ctor || !EnvDefine(I.global, I.arena, kKinds[k].name, NameLen(kKinds[k].name), JsValue::Fn(ctor)))
            return Err{ErrorCode::OutOfMemory};
        I.collectionCtors[k] = ctor;
    }
    return {};
}

} // namespace duetos::web::js
