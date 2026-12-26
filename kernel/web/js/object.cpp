#include "web/js/object.h"

#include "util/string.h"
#include "web/js/utf16.h"

/*
 * DuetOS — kernel/web/js: object / array / environment storage.
 *
 * Property maps are linked chunks of fixed-size slot arrays out of the
 * arena (no realloc). Lookup is linear within the chunk chain — fine
 * for the small objects typical of scripts; a hash index is a future
 * optimisation, not a correctness need.
 */

namespace duetos::web::js
{

static const char* DupKey(Arena& a, const char* key, u32 keyLen, u32& outLen)
{
    char* p = static_cast<char*>(a.Alloc(static_cast<u64>(keyLen) + 1u, 1));
    if (!p)
        return nullptr;
    outLen = CanonicalizeWtf8Copy(key, keyLen, p);
    p[outLen] = '\0';
    return p;
}

// DP-13 write barrier: a store of a pointer-bearing value (or any store that
// allocated) into container `c` tells the arena the container now reaches
// memory a per-call scope might release (see arena.h).
static bool HoldsPointer(const JsValue& v)
{
    return v.type >= JsType::String;
}

static void NoteStore(Arena& a, const void* c, const JsValue& v, u64 usedBefore)
{
    if (HoldsPointer(v) || a.Used() != usedBefore)
        a.NoteMutation(c);
}

// Find a slot in a chunk chain matching string key; or the first free slot.
static Prop* FindSlot(PropChunk* head, const char* key, u32 keyLen, bool& found, PropWork* work)
{
    found = false;
    Prop* slot = nullptr; // the match, else the first free slot
    u64 slots = 1;
    u64 keyBytes = 0;
    for (PropChunk* c = head; c && !found; c = c->next)
    {
        slots += PropChunk::kSlots;
        for (u32 i = 0; i < PropChunk::kSlots; ++i)
        {
            Prop& s = c->slots[i];
            if (s.used && s.symId == 0 && EqualWtf8Bytes(s.key, s.keyLen, key, keyLen, &keyBytes))
            {
                found = true;
                slot = &s;
                break;
            }
            if (!s.used && !slot)
                slot = &s;
        }
    }
    if (work)
    {
        work->slots += slots;
        work->keyBytes += keyBytes;
    }
    return slot;
}

// Find a slot in a chunk chain matching symbol id; or the first free slot.
static Prop* FindSymSlot(PropChunk* head, u32 symId, bool& found, PropWork* work)
{
    found = false;
    Prop* firstFree = nullptr;
    if (work)
        ++work->slots;
    for (PropChunk* c = head; c; c = c->next)
    {
        if (work)
            work->slots += PropChunk::kSlots;
        for (u32 i = 0; i < PropChunk::kSlots; ++i)
        {
            Prop& s = c->slots[i];
            if (s.used && s.symId == symId)
            {
                found = true;
                return &s;
            }
            if (!s.used && !firstFree)
                firstFree = &s;
        }
    }
    return firstFree;
}

// Generic chunk-map set used by both objects and environments.
static bool ChunkSetImpl(PropChunk** head, u32* count, Arena& a, const char* key, u32 keyLen, const JsValue& v,
                         PropWork* work)
{
    bool found = false;
    Prop* slot = FindSlot(*head, key, keyLen, found, work);
    if (!found && !slot)
    {
        // grow: append a new chunk at the tail so chunk iteration
        // (Object.keys, JSON.stringify) stays in strict insertion order
        // even after an object spills past PropChunk::kSlots (8).
        PropChunk* nc = a.New<PropChunk>();
        if (!nc)
            return false;
        nc->next = nullptr;
        PropChunk** link = head;
        while (*link)
            link = &(*link)->next;
        *link = nc;
        slot = &nc->slots[0];
    }
    if (!found)
    {
        u32 canonLen = 0;
        if (work)
            work->keyBytes += keyLen;
        const char* dk = DupKey(a, key, keyLen, canonLen);
        if (!dk)
            return false;
        slot->key = dk;
        slot->keyLen = canonLen;
        slot->symId = 0;
        slot->used = true;
        slot->attrs = 0;
        slot->getter = nullptr;
        slot->setter = nullptr;
        if (count)
            ++*count;
    }
    else if (slot->attrs & kPropAccessor)
    {
        // A raw store over an accessor turns it back into a data slot
        // (keeps the enumerability bit; drops the getter/setter pair).
        slot->attrs = static_cast<u8>(slot->attrs & kPropNonEnum);
        slot->getter = nullptr;
        slot->setter = nullptr;
    }
    slot->value = v;
    return true;
}

static bool ChunkSet(PropChunk** head, u32* count, Arena& a, const char* key, u32 keyLen, const JsValue& v,
                     PropWork* work)
{
    const u64 before = a.Used();
    const bool ok = ChunkSetImpl(head, count, a, key, keyLen, v, work);
    NoteStore(a, head, v, before);
    return ok;
}

// Find-or-create a string-keyed slot without touching its value.
static Prop* ChunkSlot(PropChunk** head, u32* count, Arena& a, const char* key, u32 keyLen, PropWork* work)
{
    bool found = false;
    Prop* slot = FindSlot(*head, key, keyLen, found, work);
    if (found)
        return slot;
    if (!ChunkSet(head, count, a, key, keyLen, JsValue::Undefined(), work))
        return nullptr;
    slot = FindSlot(*head, key, keyLen, found, work);
    return found ? slot : nullptr;
}

static bool ChunkGet(PropChunk* head, const char* key, u32 keyLen, JsValue& out, PropWork* work)
{
    bool found = false;
    Prop* slot = FindSlot(head, key, keyLen, found, work);
    if (found)
    {
        out = slot->value;
        return true;
    }
    return false;
}

// ---------------- objects ----------------

JsObject* ObjNew(Arena& a, bool isArray)
{
    JsObject* o = a.New<JsObject>();
    if (!o)
        return nullptr;
    o->isArray = isArray;
    return o;
}

// ---------------- host objects ----------------

bool ObjSetHost(JsObject* o, JsHostKind kind, void* data, JsHostGet hostGet, JsHostSet hostSet)
{
    if (!o || !data || kind == JsHostKind::None)
        return false;
    o->hostData = data;
    o->hostKind = kind;
    o->hostGet = hostGet;
    o->hostSet = hostSet;
    return true;
}

void* ObjHostData(const JsObject* o, JsHostKind kind)
{
    if (!o || kind == JsHostKind::None || o->hostKind != kind)
        return nullptr;
    return o->hostData;
}

void* JsValueHostData(const JsValue& v, JsHostKind kind)
{
    if (v.type != JsType::Object)
        return nullptr;
    return ObjHostData(v.as.obj, kind);
}

bool ObjGet(const JsObject* o, const char* key, u32 keyLen, JsValue& out, PropWork* work)
{
    if (!o)
        return false;
    return ChunkGet(o->head, key, keyLen, out, work);
}

bool ObjSet(JsObject* o, Arena& a, const char* key, u32 keyLen, const JsValue& v, PropWork* work)
{
    if (!o)
        return false;
    return ChunkSet(&o->head, &o->propCount, a, key, keyLen, v, work);
}

bool ObjHas(const JsObject* o, const char* key, u32 keyLen, PropWork* work)
{
    JsValue tmp{};
    return ObjGet(o, key, keyLen, tmp, work);
}

bool ObjGetSym(const JsObject* o, u32 symId, JsValue& out, PropWork* work)
{
    if (!o || symId == 0)
        return false;
    bool found = false;
    Prop* slot = FindSymSlot(o->head, symId, found, work);
    if (found)
    {
        out = slot->value;
        return true;
    }
    return false;
}

bool ObjSetSym(JsObject* o, Arena& a, u32 symId, const JsValue& v, PropWork* work)
{
    if (!o || symId == 0)
        return false;
    a.NoteMutation(&o->head); // DP-13: a symbol slot may add a chunk; kept simple (rare path)
    bool found = false;
    Prop* slot = FindSymSlot(o->head, symId, found, work);
    if (!found && !slot)
    {
        PropChunk* nc = a.New<PropChunk>();
        if (!nc)
            return false;
        nc->next = nullptr;
        PropChunk** link = &o->head;
        while (*link)
            link = &(*link)->next;
        *link = nc;
        slot = &nc->slots[0];
    }
    if (!found)
    {
        slot->key = nullptr;
        slot->keyLen = 0;
        slot->symId = symId;
        slot->used = true;
        slot->attrs = 0;
        slot->getter = nullptr;
        slot->setter = nullptr;
        ++o->propCount;
    }
    else if (slot->attrs & kPropAccessor)
    {
        slot->attrs = static_cast<u8>(slot->attrs & kPropNonEnum);
        slot->getter = nullptr;
        slot->setter = nullptr;
    }
    slot->value = v;
    return true;
}

Prop* ObjFindOwn(const JsObject* o, const char* key, u32 keyLen, PropWork* work)
{
    if (!o)
        return nullptr;
    bool found = false;
    Prop* slot = FindSlot(o->head, key, keyLen, found, work);
    return found ? slot : nullptr;
}

Prop* ObjFindOwnSym(const JsObject* o, u32 symId, PropWork* work)
{
    if (!o || symId == 0)
        return nullptr;
    bool found = false;
    Prop* slot = FindSymSlot(o->head, symId, found, work);
    return found ? slot : nullptr;
}

bool ObjDefine(JsObject* o, Arena& a, const char* key, u32 keyLen, const JsValue& v, u8 attrs, PropWork* work)
{
    if (!o)
        return false;
    const u64 before = a.Used();
    Prop* slot = ChunkSlot(&o->head, &o->propCount, a, key, keyLen, work);
    if (!slot)
        return false;
    slot->attrs = static_cast<u8>(attrs & static_cast<u8>(~kPropAccessor));
    slot->getter = nullptr;
    slot->setter = nullptr;
    slot->value = v;
    NoteStore(a, &o->head, v, before);
    return true;
}

bool ObjDefineAccessor(JsObject* o, Arena& a, const char* key, u32 keyLen, JsFunction* getter, JsFunction* setter,
                       u8 attrs, PropWork* work)
{
    if (!o)
        return false;
    a.NoteMutation(&o->head); // getter / setter pointers
    Prop* slot = ChunkSlot(&o->head, &o->propCount, a, key, keyLen, work);
    if (!slot)
        return false;
    if (!(slot->attrs & kPropAccessor))
    {
        slot->getter = nullptr;
        slot->setter = nullptr;
    }
    if (getter)
        slot->getter = getter;
    if (setter)
        slot->setter = setter;
    slot->attrs = static_cast<u8>((attrs & static_cast<u8>(~kPropReadOnly)) | kPropAccessor);
    slot->value = JsValue::Undefined();
    return true;
}

bool ObjDeleteOwn(JsObject* o, const char* key, u32 keyLen, PropWork* work)
{
    Prop* slot = ObjFindOwn(o, key, keyLen, work);
    if (!slot)
        return false;
    slot->used = false;
    slot->key = nullptr;
    slot->keyLen = 0;
    slot->attrs = 0;
    slot->getter = nullptr;
    slot->setter = nullptr;
    slot->value = JsValue::Undefined();
    if (o->propCount)
        --o->propCount;
    return true;
}

bool ObjHasSym(const JsObject* o, u32 symId, PropWork* work)
{
    JsValue tmp{};
    return ObjGetSym(o, symId, tmp, work);
}

// ---------------- arrays ----------------

static bool ArrEnsure(JsObject* arr, Arena& a, u32 needCap)
{
    if (needCap > kMaxArrayIndex)
        return false;
    if (arr->elemsCap >= needCap)
        return true;
    // SEC-002: grow capacity in u64 so the doubling can't wrap a u32 to 0
    // (which would allocate a 0-length array and make every elems[] write
    // OOB), then clamp to the dense-index bound.
    u64 newCap = arr->elemsCap ? static_cast<u64>(arr->elemsCap) * 2 : 4;
    while (newCap < needCap)
        newCap *= 2;
    if (newCap > kMaxArrayIndex)
        newCap = kMaxArrayIndex;
    JsValue* ne = a.NewArray<JsValue>(static_cast<u32>(newCap));
    if (!ne)
        return false;
    for (u32 i = 0; i < arr->length; ++i)
        ne[i] = arr->elems[i];
    arr->elems = ne;
    arr->elemsCap = static_cast<u32>(newCap);
    return true;
}

bool ArrPush(JsObject* arr, Arena& a, const JsValue& v)
{
    if (!arr || arr->length >= kMaxArrayIndex)
        return false;
    const u64 before = a.Used();
    if (!ArrEnsure(arr, a, arr->length + 1))
        return false;
    arr->elems[arr->length++] = v;
    NoteStore(a, arr, v, before);
    return true;
}

bool ArrGet(const JsObject* arr, u32 idx, JsValue& out)
{
    if (idx >= arr->length)
        return false;
    out = arr->elems[idx];
    return true;
}

bool ArrSet(JsObject* arr, Arena& a, u32 idx, const JsValue& v)
{
    // SEC-002: reject out-of-range indices before computing idx+1 so the
    // capacity request can't wrap to 0 (which skips growth and writes OOB at
    // elems[idx]). Callers fall back to a string-keyed property.
    if (idx >= kMaxArrayIndex)
        return false;
    const u64 before = a.Used();
    if (!ArrEnsure(arr, a, idx + 1))
        return false;
    // fill any gap with undefined
    for (u32 i = arr->length; i < idx; ++i)
        arr->elems[i] = JsValue::Undefined();
    arr->elems[idx] = v;
    if (idx >= arr->length)
        arr->length = idx + 1;
    NoteStore(a, arr, v, before);
    return true;
}

bool ArrResize(JsObject* arr, Arena& a, u32 newLen)
{
    if (!arr || !arr->isArray || newLen >= kMaxArrayIndex)
        return false;
    if (newLen > arr->length)
    {
        const u64 before = a.Used();
        if (!ArrEnsure(arr, a, newLen))
            return false;
        for (u32 i = arr->length; i < newLen; ++i)
            arr->elems[i] = JsValue::Undefined();
        if (a.Used() != before)
            a.NoteMutation(arr);
    }
    arr->length = newLen;
    return true;
}

// ---------------- environments ----------------

Env* EnvNew(Arena& a, Env* parent)
{
    Env* e = a.New<Env>();
    if (!e)
        return nullptr;
    e->parent = parent;
    e->isVarScope = (parent == nullptr);
    return e;
}

// A value copied out of an Env slot: its string is no longer referenced by
// that slot alone (JsOwnedStr in object.h).
static void Disown(const JsValue& v)
{
    if (v.type == JsType::String && v.as.str)
        v.as.str->owned = 0;
}

bool EnvPeek(const Env* e, const char* key, u32 keyLen, JsValue& out, PropWork* work)
{
    for (const Env* s = e; s; s = s->parent)
        if (ChunkGet(s->head, key, keyLen, out, work))
            return true;
    return false;
}

bool EnvGet(const Env* e, const char* key, u32 keyLen, JsValue& out, PropWork* work)
{
    if (!EnvPeek(e, key, keyLen, out, work))
        return false;
    Disown(out);
    return true;
}

// WTF-8 lone surrogates: ED A0..AF xx is a high one, ED B0..BF xx a low one.
static bool EndsWithHighSurrogate(const JsString* s)
{
    return s->len >= 3 && static_cast<u8>(s->data[s->len - 3]) == 0xEDu &&
           (static_cast<u8>(s->data[s->len - 2]) & 0xF0u) == 0xA0u;
}

static bool StartsWithLowSurrogate(const JsString* s)
{
    return s->len >= 3 && static_cast<u8>(s->data[0]) == 0xEDu && (static_cast<u8>(s->data[1]) & 0xF0u) == 0xB0u;
}

EnvAppend EnvAppendString(Env* e, Arena& a, const char* key, u32 keyLen, const JsString* cur, const JsString* add,
                          JsValue& out, u64& copied, PropWork* work)
{
    copied = 0;
    Prop* slot = nullptr;
    for (Env* s = e; s && !slot; s = s->parent)
    {
        bool found = false;
        Prop* p = FindSlot(s->head, key, keyLen, found, work);
        if (found)
            slot = p;
    }
    if (!slot || (slot->attrs & kPropReadOnly) || slot->value.type != JsType::String || slot->value.as.str != cur)
        return EnvAppend::NotApplicable;
    if (EndsWithHighSurrogate(cur) && StartsWithLowSurrogate(add))
        return EnvAppend::NotApplicable; // ConcatStrings fuses the pair
    const u64 total = static_cast<u64>(cur->len) + add->len;
    if (total > 0xFFFFFFFFULL - 1u)
        return EnvAppend::OutOfMemory;

    JsOwnedStr* os = cur->owned ? reinterpret_cast<JsOwnedStr*>(slot->value.as.str) : nullptr;
    if (os && os->owner != slot)
    {
        // Cannot happen while the invariant holds; an ordinary string is always safe.
        os->s.owned = 0;
        os = nullptr;
    }
    char* dst = nullptr;
    if (os && total + 1u <= os->cap)
    {
        // In place: no pointer is stored, so no scope is kept for it.
        dst = const_cast<char*>(os->s.data);
        copied = add->len;
    }
    else
    {
        u64 cap = total + 1u;
        if (os && total * 2u + 1u <= a.Available() && total * 2u + 1u <= 0xFFFFFFFFULL)
            cap = total * 2u + 1u;
        dst = static_cast<char*>(a.Alloc(cap, 1));
        if (!dst)
            return EnvAppend::OutOfMemory;
        if (!os)
        {
            os = a.New<JsOwnedStr>();
            if (!os)
                return EnvAppend::OutOfMemory;
            os->owner = slot;
            os->s.owned = 1;
            a.NoteMutation(slot); // DP-13: the slot reaches a younger string
            slot->value = JsValue::Str(&os->s);
        }
        else
        {
            a.NoteMutation(os); // DP-13: the header reaches a younger buffer
        }
        for (u32 i = 0; i < cur->len; ++i)
            dst[i] = cur->data[i];
        os->s.data = dst;
        os->cap = static_cast<u32>(cap);
        copied = total;
    }
    for (u32 i = 0; i < add->len; ++i)
        dst[cur->len + i] = add->data[i];
    dst[total] = '\0';
    os->s.len = static_cast<u32>(total);
    os->s.unitLen = 0;
    os->s.unitState = 0;
    os->s.seekUnit = 0;
    os->s.seekByte = 0;
    out = slot->value;
    return EnvAppend::Done;
}

bool EnvHasOwn(const Env* e, const char* key, u32 keyLen, PropWork* work)
{
    if (!e)
        return false;
    bool found = false;
    (void)FindSlot(e->head, key, keyLen, found, work);
    return found;
}

bool EnvDefine(Env* e, Arena& a, const char* key, u32 keyLen, const JsValue& v, PropWork* work)
{
    return ChunkSet(&e->head, &e->count, a, key, keyLen, v, work);
}

bool EnvAssign(Env* e, Arena& a, const char* key, u32 keyLen, const JsValue& v, PropWork* work)
{
    for (Env* s = e; s; s = s->parent)
    {
        bool found = false;
        Prop* slot = FindSlot(s->head, key, keyLen, found, work);
        if (found)
        {
            if (slot->attrs & kPropReadOnly)
                return true; // a function expression's own name
            if (HoldsPointer(v))
                a.NoteMutation(slot); // DP-13 write barrier
            slot->value = v;
            return true;
        }
    }
    return false;
}

bool EnvDefineReadOnly(Env* e, Arena& a, const char* key, u32 keyLen, const JsValue& v, PropWork* work)
{
    if (!EnvDefine(e, a, key, keyLen, v, work))
        return false;
    bool found = false;
    Prop* slot = FindSlot(e->head, key, keyLen, found, work);
    if (found)
        slot->attrs = kPropReadOnly;
    return found;
}

Env* EnvCloneOwn(Arena& a, const Env* src, Env* parent)
{
    Env* dst = a.New<Env>();
    if (!dst)
        return nullptr;
    dst->parent = parent;
    dst->isVarScope = false;
    if (!src)
        return dst;
    PropChunk** tail = &dst->head;
    for (const PropChunk* sc = src->head; sc; sc = sc->next)
    {
        PropChunk* dc = a.New<PropChunk>();
        if (!dc)
            return nullptr;
        for (u32 i = 0; i < PropChunk::kSlots; ++i)
        {
            const Prop& sp = sc->slots[i];
            if (!sp.used)
                continue;
            Prop& dp = dc->slots[i];
            dp.key = sp.key;
            dp.keyLen = sp.keyLen;
            dp.symId = sp.symId;
            dp.used = true;
            dp.attrs = sp.attrs;
            dp.value = sp.value;
            Disown(sp.value); // two slots hold it now
            ++dst->count;
        }
        *tail = dc;
        tail = &dc->next;
    }
    return dst;
}

void EnvCopyValues(Arena& a, Env* dst, const Env* src)
{
    if (!dst || !src)
        return;
    PropChunk* dc = dst->head;
    const PropChunk* sc = src->head;
    while (dc && sc)
    {
        for (u32 i = 0; i < PropChunk::kSlots; ++i)
        {
            if (dc->slots[i].used && sc->slots[i].used)
            {
                const JsValue& v = sc->slots[i].value;
                JsValue& dstVal = dc->slots[i].value;
                const bool samePtr =
                    (v.type == dstVal.type) && ((v.type == JsType::String && v.as.str == dstVal.as.str) ||
                                                (v.type == JsType::Object && v.as.obj == dstVal.as.obj) ||
                                                (v.type == JsType::Function && v.as.fn == dstVal.as.fn) ||
                                                (v.type == JsType::Symbol && v.as.sym == dstVal.as.sym));
                if (HoldsPointer(v) && !samePtr)
                    a.NoteMutation(&dc->slots[i]); // DP-13 write barrier
                dstVal = v;
                Disown(v); // two slots hold it now
            }
        }
        dc = dc->next;
        sc = sc->next;
    }
}

} // namespace duetos::web::js
