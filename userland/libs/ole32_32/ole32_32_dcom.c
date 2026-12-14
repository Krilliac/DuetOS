/*
 * userland/libs/ole32_32/ole32_32_dcom.c
 *
 * DCOM client for the i386 ole32 companion: remote activation through
 * IRemoteActivation::RemoteActivation, OXID resolution through
 * IObjectExporter::ResolveOxid2, reference management through
 * IRemUnknown, and client-side proxies that forward IUnknown,
 * IDispatch and IClassFactory calls as ORPC requests over the
 * ncacn_ip_tcp transport in ../rpcrt4_32/.
 *
 * Object model
 *   DcomExporter  one remote object exporter (OXID) on one host: its
 *                 endpoint, IRemUnknown IPID, and one lazily (re)opened
 *                 RPC association that every call on that OXID shares,
 *                 serialised by call_lock. Refcounted by the objects
 *                 that live on it.
 *   DcomObject    one remote object identity (OID). Holds up to
 *                 DCOM_IFACES_PER_OBJECT interface proxies; each proxy
 *                 owns the public references the server granted for
 *                 its IPID and returns them with one RemRelease when
 *                 the object's last local reference goes. The same
 *                 (OXID, OID) always maps to the same DcomObject, so
 *                 QueryInterface(IID_IUnknown) is a stable identity.
 *   DcomIface     the COM pointer handed out: {lpVtbl, owner, IPID}.
 *
 * Threading: proxies are free-threaded. AddRef / Release are atomic;
 * the exporter / object tables and the interface slots are guarded by
 * g_dcom_lock, which is never held across network I/O or a call into
 * foreign code. Calls on one exporter are serialised by its call_lock
 * (held across the synchronous round trip). Lock order: call_lock may
 * be taken while holding nothing; g_dcom_lock is a leaf.
 *
 * Security posture: every byte from the peer is parsed by the bounded
 * decoders in ole32_32_dcom.h. The machine a proxy talks to is always
 * the machine the caller named: string bindings returned by the server
 * contribute only a TCP port, never an address, so a hostile server
 * cannot redirect the client to a third host. Authentication is
 * RPC_C_AUTHN_NONE only; requests for anything stronger are refused.
 *
 * GAP (DEFERRED): no ping set (IObjectExporter::SimplePing /
 * ComplexPing) is kept, so a server reclaims objects the client holds
 * idle past its ping timeout (3 x 120 s on Windows) unless they were
 * marshalled SORF_NOPING. There is no ITypeInfo proxy, so
 * IDispatch::GetTypeInfo answers E_NOTIMPL, and by-ref / SAFEARRAY /
 * DECIMAL VARIANTs and non-NULL interface-pointer arguments are refused
 * with DISP_E_BADVARTYPE because DuetOS exports no objects to the peer.
 */

#include "../rpcrt4_32/rpcrt4_32_sock.h"
#include "ole32_32_dcom.h"
#include "ole32_32_internal.h"

typedef int HRESULT;
typedef unsigned ULONG;

#define DCOM_IFACES_PER_OBJECT 4u
#define DCOM_REFS_PER_QI 1u
#define DCOM_SYS_DLL_PROC_ADDRESS 57
#define DCOM_SYS_DLL_BASE_BY_NAME 172
#define DCOM_SYS_RANDOM_BYTES 212
#define DCOM_HR(x) ((HRESULT)(x))
#define DCOM_DISP_E_UNKNOWNINTERFACE 0x80020001u
#define DCOM_CO_S_NOTALLINTERFACES 0x00080012u
#define DCOM_E_ACCESSDENIED 0x80070005u

/* ------------------------------------------------------------------
 * Small helpers
 * ------------------------------------------------------------------ */

static void dcom_guid_to_uuid(const Ole32Guid* g, RpcUuid* u)
{
    u->Data1 = g->Data1;
    u->Data2 = g->Data2;
    u->Data3 = g->Data3;
    for (unsigned i = 0; i < 8; ++i)
        u->Data4[i] = g->Data4[i];
}

#ifndef DUETOS_OLE32_32_DCOM_HOST_TEST
/* 16 bytes from the kernel CSPRNG (SYS_RANDOM_BYTES returns the count
 * written); 1 only on a full fill. Host tests
 * (DUETOS_OLE32_32_DCOM_HOST_TEST) supply their own definition. */
static int dcom_random16(unsigned char b[16])
{
    return duet_syscall2(DCOM_SYS_RANDOM_BYTES, (unsigned)(unsigned long)b, 16u) == 16;
}
#endif

/* Causality IDs come only from the kernel CSPRNG; there is no
 * tick-seeded fallback. Returns 0 when the kernel cannot fill them. */
static int dcom_new_cid(RpcUuid* cid)
{
    unsigned char b[16];
    if (!dcom_random16(b))
        return 0;
    b[7] = (unsigned char)((b[7] & 0x0Fu) | 0x40u); /* RFC 4122 v4, little-endian Data3 */
    b[8] = (unsigned char)((b[8] & 0x3Fu) | 0x80u);
    RpcUuidFromBytes(cid, b);
    return 1;
}

static int dcom_iid_proxyable(const RpcUuid* iid)
{
    const RpcUuid unk = DCOM_IID_IUNKNOWN_INIT;
    const RpcUuid disp = DCOM_IID_IDISPATCH_INIT;
    const RpcUuid cf = DCOM_IID_ICLASSFACTORY_INIT;
    return RpcUuidEq(iid, &unk) || RpcUuidEq(iid, &disp) || RpcUuidEq(iid, &cf);
}

static volatile int g_dcom_lock;
static unsigned g_default_authn_level; /* RPC_C_AUTHN_LEVEL_DEFAULT */

void Ole32DcomSetDefaultAuthnLevel(unsigned level)
{
    __atomic_store_n(&g_default_authn_level, level, __ATOMIC_RELEASE);
}

/* Encode an ORPC stub with a two-pass (size, then fill) encoder. */
typedef struct DcomStub
{
    unsigned char* p;
    unsigned n;
} DcomStub;

static int dcom_stub_alloc(DcomStub* s, const RpcNdrWriter* sizing)
{
    s->p = 0;
    s->n = 0;
    if (sizing->overflow)
        return 0;
    s->p = (unsigned char*)CoTaskMemAlloc(sizing->len);
    if (s->p == 0)
        return 0;
    s->n = sizing->len;
    return 1;
}

/* ------------------------------------------------------------------
 * Exporters (one per remote OXID)
 * ------------------------------------------------------------------ */

typedef struct DcomExporter
{
    struct DcomExporter* next;
    int refs; /* guarded by g_dcom_lock */
    volatile int call_lock;
    unsigned char ip[4];
    unsigned port;
    DcomU64 oxid;
    RpcUuid ipid_remunk;
    unsigned authn_hint;
    int connected;
    Rpc32Sock sock;
    RpcCoConn conn;
} DcomExporter;

static DcomExporter* g_exporters;

static int dcom_ip_eq(const unsigned char* a, const unsigned char* b)
{
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}

/* Find-or-insert under g_dcom_lock. A matching live exporter is
 * reused (its endpoint is authoritative); a new one takes `port` /
 * `ipid_remunk`. Returns a referenced exporter or NULL (OOM). */
static DcomExporter* dcom_exporter_get(const unsigned char ip[4], DcomU64 oxid, unsigned port,
                                       const RpcUuid* ipid_remunk, unsigned authn_hint)
{
    DcomExporter* fresh = (DcomExporter*)CoTaskMemAlloc((unsigned)sizeof(DcomExporter));
    Rpc32SpinLock(&g_dcom_lock);
    for (DcomExporter* e = g_exporters; e != 0; e = e->next)
    {
        if (e->refs > 0 && dcom_ip_eq(e->ip, ip) && DcomU64Eq(e->oxid, oxid))
        {
            ++e->refs;
            Rpc32SpinUnlock(&g_dcom_lock);
            CoTaskMemFree(fresh);
            return e;
        }
    }
    if (fresh == 0)
    {
        Rpc32SpinUnlock(&g_dcom_lock);
        return 0;
    }
    RpcMemZero(fresh, (unsigned)sizeof(*fresh));
    fresh->refs = 1;
    for (unsigned i = 0; i < 4; ++i)
        fresh->ip[i] = ip[i];
    fresh->port = port;
    fresh->oxid = oxid;
    RpcUuidCopy(&fresh->ipid_remunk, ipid_remunk);
    fresh->authn_hint = authn_hint;
    fresh->sock.sock = -1;
    fresh->next = g_exporters;
    g_exporters = fresh;
    Rpc32SpinUnlock(&g_dcom_lock);
    return fresh;
}

/* Existing exporter for (ip, oxid), referenced, or NULL. */
static DcomExporter* dcom_exporter_find(const unsigned char ip[4], DcomU64 oxid)
{
    DcomExporter* found = 0;
    Rpc32SpinLock(&g_dcom_lock);
    for (DcomExporter* e = g_exporters; e != 0; e = e->next)
    {
        if (e->refs > 0 && dcom_ip_eq(e->ip, ip) && DcomU64Eq(e->oxid, oxid))
        {
            ++e->refs;
            found = e;
            break;
        }
    }
    Rpc32SpinUnlock(&g_dcom_lock);
    return found;
}

static void dcom_exporter_disconnect(DcomExporter* e)
{
    if (e->connected)
    {
        RpcCoConnFini(&e->conn);
        Rpc32SockClose(&e->sock);
        e->connected = 0;
    }
}

static void dcom_exporter_release(DcomExporter* e)
{
    int dead = 0;
    Rpc32SpinLock(&g_dcom_lock);
    if (--e->refs == 0)
    {
        DcomExporter** link = &g_exporters;
        while (*link != 0 && *link != e)
            link = &(*link)->next;
        if (*link == e)
            *link = e->next;
        dead = 1;
    }
    Rpc32SpinUnlock(&g_dcom_lock);
    if (dead)
    {
        dcom_exporter_disconnect(e);
        CoTaskMemFree(e);
    }
}

/* One ORPC round trip on the exporter's association. A transport
 * failure drops the association so the next call reconnects. */
static unsigned dcom_exporter_call(DcomExporter* e, const RpcUuid* iid, unsigned opnum, const RpcUuid* ipid,
                                   const DcomStub* in, unsigned char** out, unsigned* out_len)
{
    RpcSyntaxId syn;
    RpcUuidCopy(&syn.uuid, iid);
    syn.ver_major = 0;
    syn.ver_minor = 0;
    Rpc32SpinLock(&e->call_lock);
    unsigned st = RPC32_S_OK;
    if (!e->connected)
    {
        st = Rpc32SockConnect(&e->sock, e->ip, e->port);
        if (st == RPC32_S_OK)
        {
            RpcCoIo io;
            Rpc32SockIo(&e->sock, &io);
            st = RpcCoConnInit(&e->conn, &io, RPC32_C_AUTHN_LEVEL_NONE);
            if (st == RPC32_S_OK)
                e->connected = 1;
            else
            {
                RpcCoConnFini(&e->conn);
                Rpc32SockClose(&e->sock);
            }
        }
    }
    if (st == RPC32_S_OK)
    {
        st = RpcCoCall(&e->conn, &syn, opnum, ipid, in->p, in->n, out, out_len);
        if (st == RPC32_S_CALL_FAILED || st == RPC32_S_PROTOCOL_ERROR || st == RPC32_S_SERVER_UNAVAILABLE ||
            st == RPC32_S_UNSUPPORTED_TYPE || st == RPC32_S_OUT_OF_MEMORY)
            dcom_exporter_disconnect(e);
    }
    Rpc32SpinUnlock(&e->call_lock);
    return st;
}

/* RemRelease of `n` interface references; best effort (a dead server
 * reclaims them by ping timeout anyway). */
static void dcom_rem_release(DcomExporter* e, const DcomRemRef* refs, unsigned n)
{
    if (n == 0)
        return;
    RpcUuid cid;
    if (!dcom_new_cid(&cid))
        return;
    RpcNdrWriter w;
    RpcNdrWInit(&w, 0, 0);
    DcomEncodeRemRefs(&w, &cid, refs, n);
    DcomStub in;
    if (!dcom_stub_alloc(&in, &w))
        return;
    RpcNdrWInit(&w, in.p, in.n);
    DcomEncodeRemRefs(&w, &cid, refs, n);
    const RpcUuid remunk = DCOM_IID_IREMUNKNOWN_INIT;
    unsigned char* out = 0;
    unsigned out_len = 0;
    if (dcom_exporter_call(e, &remunk, DCOM_OPNUM_REM_RELEASE, &e->ipid_remunk, &in, &out, &out_len) == RPC32_S_OK)
        Rpc32HeapFree(out);
    CoTaskMemFree(in.p);
}

/* ------------------------------------------------------------------
 * Objects and interface proxies
 * ------------------------------------------------------------------ */

typedef struct DcomObject DcomObject;

typedef struct DcomIface
{
    const void* lpVtbl; /* MUST stay first: this struct is the COM pointer */
    DcomObject* obj;
    RpcUuid iid;
    RpcUuid ipid;
    unsigned public_refs;
    int used;
} DcomIface;

struct DcomObject
{
    DcomObject* next;
    volatile int refs;
    DcomExporter* ex; /* one reference held for the object's lifetime */
    DcomU64 oid;
    DcomIface ifc[DCOM_IFACES_PER_OBJECT];
};

static DcomObject* g_objects;

static const void* dcom_vtbl_for(const RpcUuid* iid);

static DcomObject* dcom_obj_of(void* This)
{
    return ((DcomIface*)This)->obj;
}

static ULONG __stdcall dcom_AddRef(void* This)
{
    DcomObject* o = dcom_obj_of(This);
    return (ULONG)__atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
}

static ULONG __stdcall dcom_Release(void* This)
{
    DcomObject* o = dcom_obj_of(This);
    Rpc32SpinLock(&g_dcom_lock);
    const int left = __atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    if (left == 0)
    {
        DcomObject** link = &g_objects;
        while (*link != 0 && *link != o)
            link = &(*link)->next;
        if (*link == o)
            *link = o->next;
    }
    Rpc32SpinUnlock(&g_dcom_lock);
    if (left != 0)
        return (ULONG)left;
    DcomRemRef refs[DCOM_IFACES_PER_OBJECT];
    unsigned n = 0;
    for (unsigned i = 0; i < DCOM_IFACES_PER_OBJECT; ++i)
    {
        if (o->ifc[i].used && o->ifc[i].public_refs != 0)
        {
            RpcUuidCopy(&refs[n].ipid, &o->ifc[i].ipid);
            refs[n].public_refs = o->ifc[i].public_refs;
            refs[n].private_refs = 0;
            ++n;
        }
    }
    dcom_rem_release(o->ex, refs, n);
    dcom_exporter_release(o->ex);
    CoTaskMemFree(o);
    return 0;
}

/* Attach an interface the server granted (`public_refs` on `ipid`) to
 * the object (ex, oid), creating the object if needed. Consumes one
 * exporter reference from the caller. Returns the referenced proxy
 * pointer, or NULL; on NULL the server references are released. */
static void* dcom_attach(DcomExporter* ex, DcomU64 oid, const RpcUuid* iid, const RpcUuid* ipid, unsigned public_refs)
{
    DcomObject* fresh = (DcomObject*)CoTaskMemAlloc((unsigned)sizeof(DcomObject));
    DcomObject* obj = 0;
    DcomIface* slot = 0;
    int merged_refs = 0;
    Rpc32SpinLock(&g_dcom_lock);
    for (DcomObject* o = g_objects; o != 0; o = o->next)
    {
        if (o->ex == ex && DcomU64Eq(o->oid, oid) && __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) > 0)
        {
            obj = o;
            break;
        }
    }
    if (obj == 0 && fresh != 0)
    {
        RpcMemZero(fresh, (unsigned)sizeof(*fresh));
        fresh->ex = ex;
        fresh->oid = oid;
        fresh->next = g_objects;
        g_objects = fresh;
        obj = fresh;
        fresh = 0;
    }
    else if (obj != 0)
        merged_refs = 1; /* the object already owns an exporter reference */
    if (obj != 0)
    {
        for (unsigned i = 0; i < DCOM_IFACES_PER_OBJECT && slot == 0; ++i)
        {
            if (obj->ifc[i].used && RpcUuidEq(&obj->ifc[i].iid, iid))
                slot = &obj->ifc[i];
        }
        if (slot != 0)
        {
            /* Same interface again: fold the new references into it if
             * they are for the same IPID, otherwise hand them back. */
            if (RpcUuidEq(&slot->ipid, ipid))
            {
                slot->public_refs += public_refs;
                public_refs = 0;
            }
        }
        else
        {
            for (unsigned i = 0; i < DCOM_IFACES_PER_OBJECT && slot == 0; ++i)
            {
                if (!obj->ifc[i].used)
                {
                    slot = &obj->ifc[i];
                    slot->lpVtbl = dcom_vtbl_for(iid);
                    slot->obj = obj;
                    RpcUuidCopy(&slot->iid, iid);
                    RpcUuidCopy(&slot->ipid, ipid);
                    slot->public_refs = public_refs;
                    slot->used = 1;
                    public_refs = 0;
                }
            }
        }
        if (slot != 0)
            __atomic_add_fetch(&obj->refs, 1, __ATOMIC_ACQ_REL);
    }
    Rpc32SpinUnlock(&g_dcom_lock);
    if (fresh != 0)
        CoTaskMemFree(fresh);
    if (public_refs != 0)
    {
        DcomRemRef r;
        RpcUuidCopy(&r.ipid, ipid);
        r.public_refs = public_refs;
        r.private_refs = 0;
        dcom_rem_release(ex, &r, 1);
    }
    if (obj == 0)
    {
        dcom_exporter_release(ex);
        return 0;
    }
    if (merged_refs)
        dcom_exporter_release(ex);
    if (slot == 0)
    {
        /* A brand-new object always has a free slot, so only a merged
         * object can land here; it keeps its own exporter reference. */
        return 0;
    }
    return slot;
}

/* IObjectExporter::ResolveOxid2 against the resolver on host:135. */
static unsigned dcom_resolve_oxid(const unsigned char ip[4], DcomU64 oxid, DcomOxidInfo* info)
{
    Rpc32Sock s;
    unsigned st = Rpc32SockConnect(&s, ip, 135u);
    if (st != RPC32_S_OK)
        return st;
    RpcCoIo io;
    Rpc32SockIo(&s, &io);
    RpcCoConn c;
    st = RpcCoConnInit(&c, &io, RPC32_C_AUTHN_LEVEL_NONE);
    if (st == RPC32_S_OK)
    {
        unsigned char req[32];
        RpcNdrWriter w;
        RpcNdrWInit(&w, req, (unsigned)sizeof(req));
        DcomEncodeResolveOxid2(&w, oxid);
        const RpcSyntaxId exporter = DCOM_IOBJECTEXPORTER_SYNTAX_INIT;
        unsigned char* out = 0;
        unsigned out_len = 0;
        st = w.overflow ? RPC32_S_INVALID_ARG
                        : RpcCoCall(&c, &exporter, DCOM_OPNUM_RESOLVE_OXID2, 0, req, w.len, &out, &out_len);
        if (st == RPC32_S_OK)
        {
            st = DcomDecodeResolveOxid2(out, out_len, info);
            if (st == RPC32_S_OK && info->status != 0)
                st = info->status;
            else if (st == RPC32_S_OK && !info->has_tcp)
                st = RPC32_S_NO_ENDPOINT_FOUND;
            Rpc32HeapFree(out);
        }
    }
    RpcCoConnFini(&c);
    Rpc32SockClose(&s);
    return st;
}

/* Unmarshal an OBJREF received from `via`'s host into a proxy.
 * `want` (optional) is the IID the caller asked for. */
static HRESULT dcom_unmarshal(DcomExporter* via, const unsigned char* objref, unsigned len, const RpcUuid* want,
                              void** ppv)
{
    *ppv = 0;
    DcomObjRef o;
    const unsigned pst = DcomParseObjRef(objref, len, &o);
    if (pst == RPC32_S_UNSUPPORTED_TYPE)
        return DCOM_HR(DCOM_E_NOINTERFACE);
    if (pst != RPC32_S_OK)
        return DCOM_HR(DcomHresultFromRpc(pst));
    DcomExporter* ex = 0;
    if (DcomU64Eq(o.std.oxid, via->oxid))
    {
        Rpc32SpinLock(&g_dcom_lock);
        ++via->refs;
        Rpc32SpinUnlock(&g_dcom_lock);
        ex = via;
    }
    else
    {
        ex = dcom_exporter_find(via->ip, o.std.oxid);
        if (ex == 0)
        {
            DcomOxidInfo info;
            const unsigned st = dcom_resolve_oxid(via->ip, o.std.oxid, &info);
            if (st != RPC32_S_OK)
                return DCOM_HR(DcomHresultFromRpc(st));
            ex = dcom_exporter_get(via->ip, o.std.oxid, info.port, &info.ipid_remunk, info.authn_hint);
            if (ex == 0)
                return DCOM_HR(DCOM_E_OUTOFMEMORY);
        }
    }
    if (!dcom_iid_proxyable(&o.iid) || (want != 0 && !RpcUuidEq(&o.iid, want)))
    {
        DcomRemRef r;
        RpcUuidCopy(&r.ipid, &o.std.ipid);
        r.public_refs = o.std.public_refs;
        r.private_refs = 0;
        if (r.public_refs != 0)
            dcom_rem_release(ex, &r, 1);
        dcom_exporter_release(ex);
        return DCOM_HR(DCOM_E_NOINTERFACE);
    }
    *ppv = dcom_attach(ex, o.std.oid, &o.iid, &o.std.ipid, o.std.public_refs);
    return (*ppv != 0) ? 0 : DCOM_HR(DCOM_E_OUTOFMEMORY);
}

/* A remote interface pointer for `iid` on `o`: an existing slot, or a
 * RemQueryInterface through any IPID the object already has. */
static HRESULT dcom_query(DcomObject* o, const RpcUuid* iid, void** ppv)
{
    const RpcUuid unk = DCOM_IID_IUNKNOWN_INIT;
    RpcUuid via_ipid;
    int have_via = 0;
    Rpc32SpinLock(&g_dcom_lock);
    for (unsigned i = 0; i < DCOM_IFACES_PER_OBJECT; ++i)
    {
        DcomIface* f = &o->ifc[i];
        if (!f->used)
            continue;
        if (RpcUuidEq(&f->iid, iid))
        {
            __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
            Rpc32SpinUnlock(&g_dcom_lock);
            *ppv = f;
            return 0;
        }
        if (!have_via && !RpcUuidIsNil(&f->ipid))
        {
            RpcUuidCopy(&via_ipid, &f->ipid);
            have_via = 1;
        }
    }
    if (RpcUuidEq(iid, &unk))
    {
        /* Local identity: the proxy's IUnknown needs no remote IPID. */
        for (unsigned i = 0; i < DCOM_IFACES_PER_OBJECT; ++i)
        {
            DcomIface* f = &o->ifc[i];
            if (f->used)
                continue;
            f->lpVtbl = dcom_vtbl_for(iid);
            f->obj = o;
            RpcUuidCopy(&f->iid, iid);
            RpcMemZero(&f->ipid, (unsigned)sizeof(f->ipid));
            f->public_refs = 0;
            f->used = 1;
            __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
            Rpc32SpinUnlock(&g_dcom_lock);
            *ppv = f;
            return 0;
        }
        Rpc32SpinUnlock(&g_dcom_lock);
        return DCOM_HR(DCOM_E_OUTOFMEMORY);
    }
    Rpc32SpinUnlock(&g_dcom_lock);
    if (!have_via)
        return DCOM_HR(DCOM_E_UNEXPECTED);

    RpcUuid cid;
    if (!dcom_new_cid(&cid))
        return DCOM_HR(DCOM_E_UNEXPECTED);
    RpcNdrWriter w;
    RpcNdrWInit(&w, 0, 0);
    DcomEncodeRemQueryInterface(&w, &cid, &via_ipid, DCOM_REFS_PER_QI, iid, 1);
    DcomStub in;
    if (!dcom_stub_alloc(&in, &w))
        return DCOM_HR(DCOM_E_OUTOFMEMORY);
    RpcNdrWInit(&w, in.p, in.n);
    DcomEncodeRemQueryInterface(&w, &cid, &via_ipid, DCOM_REFS_PER_QI, iid, 1);
    const RpcUuid remunk = DCOM_IID_IREMUNKNOWN_INIT;
    unsigned char* out = 0;
    unsigned out_len = 0;
    unsigned st =
        dcom_exporter_call(o->ex, &remunk, DCOM_OPNUM_REM_QUERY_INTERFACE, &o->ex->ipid_remunk, &in, &out, &out_len);
    CoTaskMemFree(in.p);
    if (st != RPC32_S_OK)
        return DCOM_HR(DcomHresultFromRpc(st));
    DcomQiResult res;
    unsigned hr = 0;
    st = DcomDecodeRemQueryInterface(out, out_len, 1, &res, &hr);
    Rpc32HeapFree(out);
    if (st != RPC32_S_OK)
        return DCOM_HR(DcomHresultFromRpc(st));
    if ((hr & 0x80000000u) != 0)
        return DCOM_HR(hr);
    if ((res.hr & 0x80000000u) != 0)
        return DCOM_HR(res.hr);
    if (!DcomU64Eq(res.std.oid, o->oid) || !DcomU64Eq(res.std.oxid, o->ex->oxid) || RpcUuidIsNil(&res.std.ipid))
    {
        /* The server answered for some other object: give the
         * references back and refuse. */
        if (res.std.public_refs != 0 && DcomU64Eq(res.std.oxid, o->ex->oxid))
        {
            DcomRemRef r;
            RpcUuidCopy(&r.ipid, &res.std.ipid);
            r.public_refs = res.std.public_refs;
            r.private_refs = 0;
            dcom_rem_release(o->ex, &r, 1);
        }
        return DCOM_HR(DcomHresultFromRpc(RPC32_X_BAD_STUB_DATA));
    }
    Rpc32SpinLock(&g_dcom_lock);
    ++o->ex->refs; /* dcom_attach consumes one exporter reference */
    Rpc32SpinUnlock(&g_dcom_lock);
    *ppv = dcom_attach(o->ex, o->oid, iid, &res.std.ipid, res.std.public_refs);
    return (*ppv != 0) ? 0 : DCOM_HR(DCOM_E_OUTOFMEMORY);
}

static HRESULT __stdcall dcom_QueryInterface(void* This, const Ole32Guid* riid, void** ppv)
{
    if (ppv == 0)
        return DCOM_HR(DCOM_E_POINTER);
    *ppv = 0;
    if (riid == 0)
        return DCOM_HR(DCOM_E_INVALIDARG);
    RpcUuid iid;
    dcom_guid_to_uuid(riid, &iid);
    if (!dcom_iid_proxyable(&iid))
        return DCOM_HR(DCOM_E_NOINTERFACE);
    return dcom_query(dcom_obj_of(This), &iid, ppv);
}

/* Issue an ORPC call on the interface `This` and hand back the stub. */
static HRESULT dcom_iface_call(void* This, unsigned opnum, const DcomStub* in, unsigned char** out, unsigned* out_len)
{
    DcomIface* f = (DcomIface*)This;
    if (RpcUuidIsNil(&f->ipid))
        return DCOM_HR(DCOM_E_UNEXPECTED);
    const unsigned st = dcom_exporter_call(f->obj->ex, &f->iid, opnum, &f->ipid, in, out, out_len);
    return (st == RPC32_S_OK) ? 0 : DCOM_HR(DcomHresultFromRpc(st));
}

/* ------------------------------------------------------------------
 * BSTR / VARIANT bridging (i386 layouts)
 *   VARIANT (16 bytes): vt u16 @0, wReserved1..3, payload @8.
 *   BSTR: pointer to UTF-16 data, u32 byte length at [-4].
 *   DISPPARAMS: {VARIANT* rgvarg; DISPID* named; UINT cArgs; UINT cNamed}.
 *   EXCEPINFO: wCode, wReserved, 3 x BSTR, dwHelpContext,
 *              pvReserved, pfnDeferredFillIn, scode (32 bytes).
 * ------------------------------------------------------------------ */

typedef void*(__stdcall* DcomSysAllocStringByteLenFn)(const char* psz, unsigned len);

/* BSTR from wire bytes. oleaut32's allocator when the process has it
 * loaded (so SysFreeString owns the result); otherwise the OLE task
 * allocator with the BSTR layout {u32 byte length, data, u16 NUL}, the
 * allocator real oleaut32 itself draws BSTRs from. */
static void* dcom_alloc_bstr(const DcomBstr* b)
{
    if (b->is_null)
        return 0;
    static const char kOleaut[] = "oleaut32.dll";
    const unsigned base = (unsigned)duet_syscall3(DCOM_SYS_DLL_BASE_BY_NAME, (unsigned)(unsigned long)kOleaut,
                                                  (unsigned)(sizeof(kOleaut) - 1u), 0);
    if (base != 0)
    {
        const unsigned proc =
            (unsigned)duet_syscall2(DCOM_SYS_DLL_PROC_ADDRESS, base, (unsigned)(unsigned long)"SysAllocStringByteLen");
        if (proc != 0)
            return ((DcomSysAllocStringByteLenFn)(unsigned long)proc)((const char*)b->data, b->bytes);
    }
    unsigned char* p = (unsigned char*)CoTaskMemAlloc(b->bytes + 6u);
    if (p == 0)
        return 0;
    RpcPutLe32(p, b->bytes);
    RpcMemCopy(p + 4, b->data, b->bytes);
    p[4 + b->bytes] = 0;
    p[5 + b->bytes] = 0;
    return p + 4;
}

/* Local VARIANT -> wire. Returns 0 or DISP_E_BADVARTYPE. */
static HRESULT dcom_variant_in(const unsigned char* v, DcomVariant* out)
{
    RpcMemZero(out, (unsigned)sizeof(*out));
    const unsigned vt = RpcLe16(v);
    if ((vt & 0xF000u) != 0 || !DcomVtSupported(vt))
        return DCOM_HR(DCOM_DISP_E_BADVARTYPE); /* VT_BYREF / VT_ARRAY / VT_VECTOR, DECIMAL, ... */
    out->vt = vt;
    const int sz = DcomVtScalarSize(vt);
    if (sz > 0)
    {
        RpcMemCopy(out->raw, v + 8, (unsigned)sz);
        return 0;
    }
    const unsigned char* ptr = *(const unsigned char* const*)(v + 8);
    if (vt == DCOM_VT_BSTR)
    {
        if (ptr == 0)
            out->bstr.is_null = 1;
        else
        {
            out->bstr.data = ptr;
            out->bstr.bytes = RpcLe32(ptr - 4);
        }
        return 0;
    }
    if ((vt == DCOM_VT_DISPATCH || vt == DCOM_VT_UNKNOWN) && ptr != 0)
        return DCOM_HR(DCOM_DISP_E_BADVARTYPE); /* no local object exporter */
    return 0;
}

/* Wire -> local VARIANT. Interface pointers are unmarshalled into new
 * proxies on `via`'s host. */
static HRESULT dcom_variant_out(DcomExporter* via, const DcomVariant* w, unsigned char* v)
{
    RpcMemZero(v, 16);
    const int sz = DcomVtScalarSize(w->vt);
    if (sz > 0)
        RpcMemCopy(v + 8, w->raw, (unsigned)sz);
    else if (w->vt == DCOM_VT_BSTR)
    {
        void* b = dcom_alloc_bstr(&w->bstr);
        if (b == 0 && !w->bstr.is_null)
            return DCOM_HR(DCOM_E_OUTOFMEMORY);
        *(void**)(v + 8) = b;
    }
    else if (w->vt == DCOM_VT_DISPATCH || w->vt == DCOM_VT_UNKNOWN)
    {
        void* itf = 0;
        if (w->itf != 0)
        {
            const HRESULT hr = dcom_unmarshal(via, w->itf, w->itf_len, 0, &itf);
            if (hr < 0)
                return hr;
        }
        *(void**)(v + 8) = itf;
    }
    RpcPutLe16(v, w->vt);
    return 0;
}

/* ------------------------------------------------------------------
 * IDispatch proxy
 * ------------------------------------------------------------------ */

static HRESULT __stdcall dcom_GetTypeInfoCount(void* This, unsigned* pctinfo)
{
    if (pctinfo == 0)
        return DCOM_HR(DCOM_E_INVALIDARG);
    *pctinfo = 0;
    RpcUuid cid;
    if (!dcom_new_cid(&cid))
        return DCOM_HR(DCOM_E_UNEXPECTED);
    unsigned char req[40];
    RpcNdrWriter w;
    RpcNdrWInit(&w, req, (unsigned)sizeof(req));
    DcomEncodeOrpcOnly(&w, &cid);
    DcomStub in = {req, w.len};
    unsigned char* out = 0;
    unsigned out_len = 0;
    HRESULT hr = dcom_iface_call(This, DCOM_OPNUM_DISP_GET_TYPE_INFO_COUNT, &in, &out, &out_len);
    if (hr < 0)
        return hr;
    unsigned count = 0;
    unsigned rhr = 0;
    const unsigned st = DcomDecodeGetTypeInfoCount(out, out_len, &count, &rhr);
    Rpc32HeapFree(out);
    if (st != RPC32_S_OK)
        return DCOM_HR(DcomHresultFromRpc(st));
    if ((rhr & 0x80000000u) == 0)
        *pctinfo = count;
    return DCOM_HR(rhr);
}

/* ITypeInfo is not among the proxied interfaces. */
static HRESULT __stdcall dcom_GetTypeInfo(void* This, unsigned iTInfo, unsigned lcid, void** ppTInfo)
{
    (void)This;
    (void)iTInfo;
    (void)lcid;
    if (ppTInfo == 0)
        return DCOM_HR(DCOM_E_INVALIDARG);
    *ppTInfo = 0;
    return DCOM_HR(DCOM_E_NOTIMPL);
}

static HRESULT __stdcall dcom_GetIDsOfNames(void* This, const Ole32Guid* riid, unsigned short** rgszNames,
                                            unsigned cNames, unsigned lcid, int* rgDispId)
{
    if (riid == 0 || rgDispId == 0 || (cNames != 0 && rgszNames == 0))
        return DCOM_HR(DCOM_E_INVALIDARG);
    RpcUuid iid;
    dcom_guid_to_uuid(riid, &iid);
    if (!RpcUuidIsNil(&iid))
        return DCOM_HR(DCOM_DISP_E_UNKNOWNINTERFACE);
    if (cNames == 0)
        return 0;
    if (cNames > DCOM_MAX_NAMES)
        return DCOM_HR(DCOM_E_INVALIDARG);
    const unsigned char* names[DCOM_MAX_NAMES];
    unsigned chars[DCOM_MAX_NAMES];
    for (unsigned i = 0; i < cNames; ++i)
    {
        const unsigned short* s = rgszNames[i];
        if (s == 0)
            return DCOM_HR(DCOM_E_INVALIDARG);
        unsigned n = 0;
        while (s[n] != 0)
        {
            if (++n > DCOM_MAX_NAME_CHARS)
                return DCOM_HR(DCOM_E_INVALIDARG);
        }
        names[i] = (const unsigned char*)s;
        chars[i] = n;
    }
    RpcUuid cid;
    if (!dcom_new_cid(&cid))
        return DCOM_HR(DCOM_E_UNEXPECTED);
    RpcNdrWriter w;
    RpcNdrWInit(&w, 0, 0);
    DcomEncodeGetIDsOfNames(&w, &cid, names, chars, cNames, lcid);
    DcomStub in;
    if (!dcom_stub_alloc(&in, &w))
        return DCOM_HR(DCOM_E_OUTOFMEMORY);
    RpcNdrWInit(&w, in.p, in.n);
    DcomEncodeGetIDsOfNames(&w, &cid, names, chars, cNames, lcid);
    unsigned char* out = 0;
    unsigned out_len = 0;
    HRESULT hr = dcom_iface_call(This, DCOM_OPNUM_DISP_GET_IDS_OF_NAMES, &in, &out, &out_len);
    CoTaskMemFree(in.p);
    if (hr < 0)
        return hr;
    unsigned ids[DCOM_MAX_NAMES];
    unsigned rhr = 0;
    const unsigned st = DcomDecodeGetIDsOfNames(out, out_len, cNames, ids, &rhr);
    Rpc32HeapFree(out);
    if (st != RPC32_S_OK)
        return DCOM_HR(DcomHresultFromRpc(st));
    /* DISP_E_UNKNOWNNAME still reports the resolvable entries. */
    for (unsigned i = 0; i < cNames; ++i)
        rgDispId[i] = (int)ids[i];
    return DCOM_HR(rhr);
}

static void dcom_fill_excepinfo(unsigned char* ei, const DcomExcepInfo* x)
{
    RpcMemZero(ei, 32);
    RpcPutLe16(ei, x->code);
    *(void**)(ei + 4) = dcom_alloc_bstr(&x->source);
    *(void**)(ei + 8) = dcom_alloc_bstr(&x->description);
    *(void**)(ei + 12) = dcom_alloc_bstr(&x->help_file);
    RpcPutLe32(ei + 16, x->help_context);
    RpcPutLe32(ei + 28, x->scode);
}

static HRESULT __stdcall dcom_Invoke(void* This, int dispIdMember, const Ole32Guid* riid, unsigned lcid,
                                     unsigned short wFlags, void* pDispParams, void* pVarResult, void* pExcepInfo,
                                     unsigned* puArgErr)
{
    if (riid == 0 || pDispParams == 0)
        return DCOM_HR(DCOM_E_INVALIDARG);
    RpcUuid iid;
    dcom_guid_to_uuid(riid, &iid);
    if (!RpcUuidIsNil(&iid))
        return DCOM_HR(DCOM_DISP_E_UNKNOWNINTERFACE);
    const unsigned char* dp = (const unsigned char*)pDispParams;
    const unsigned char* rgvarg = *(const unsigned char* const*)dp;
    const unsigned* named = *(const unsigned* const*)(dp + 4);
    const unsigned n_args = RpcLe32(dp + 8);
    const unsigned n_named = RpcLe32(dp + 12);
    if (n_named > n_args || (n_args != 0 && rgvarg == 0) || (n_named != 0 && named == 0))
        return DCOM_HR(DCOM_E_INVALIDARG);
    if (n_args > DCOM_MAX_DISP_ARGS)
        return DCOM_HR(DCOM_DISP_E_BADPARAMCOUNT);
    DcomVariant* args = 0;
    if (n_args != 0)
    {
        args = (DcomVariant*)CoTaskMemAlloc(n_args * (unsigned)sizeof(DcomVariant));
        if (args == 0)
            return DCOM_HR(DCOM_E_OUTOFMEMORY);
    }
    for (unsigned i = 0; i < n_args; ++i)
    {
        const HRESULT vhr = dcom_variant_in(rgvarg + 16u * i, &args[i]);
        if (vhr < 0)
        {
            if (puArgErr != 0)
                *puArgErr = i;
            CoTaskMemFree(args);
            return vhr;
        }
    }
    unsigned flags = (unsigned)wFlags & 0x1Fu;
    if (pVarResult == 0)
        flags |= DCOM_DISPATCH_ZERO_VARRESULT;
    if (pExcepInfo == 0)
        flags |= DCOM_DISPATCH_ZERO_EXCEPINFO;
    if (puArgErr == 0)
        flags |= DCOM_DISPATCH_ZERO_ARGERR;

    RpcUuid cid;
    if (!dcom_new_cid(&cid))
        return DCOM_HR(DCOM_E_UNEXPECTED);
    RpcNdrWriter w;
    RpcNdrWInit(&w, 0, 0);
    DcomEncodeInvoke(&w, &cid, (unsigned)dispIdMember, lcid, flags, args, n_args, named, n_named);
    DcomStub in;
    if (!dcom_stub_alloc(&in, &w))
    {
        CoTaskMemFree(args);
        return DCOM_HR(DCOM_E_OUTOFMEMORY);
    }
    RpcNdrWInit(&w, in.p, in.n);
    DcomEncodeInvoke(&w, &cid, (unsigned)dispIdMember, lcid, flags, args, n_args, named, n_named);
    CoTaskMemFree(args);
    unsigned char* out = 0;
    unsigned out_len = 0;
    HRESULT hr = dcom_iface_call(This, DCOM_OPNUM_DISP_INVOKE, &in, &out, &out_len);
    CoTaskMemFree(in.p);
    if (hr < 0)
        return hr;
    DcomInvokeResult* res = (DcomInvokeResult*)CoTaskMemAlloc((unsigned)sizeof(DcomInvokeResult));
    if (res == 0)
    {
        Rpc32HeapFree(out);
        return DCOM_HR(DCOM_E_OUTOFMEMORY);
    }
    const unsigned st = DcomDecodeInvoke(out, out_len, res);
    if (st != RPC32_S_OK)
        hr = DCOM_HR(DcomHresultFromRpc(st));
    else
    {
        hr = DCOM_HR(res->hr);
        if (pVarResult != 0)
        {
            const HRESULT vhr = dcom_variant_out(((DcomIface*)This)->obj->ex, &res->result, (unsigned char*)pVarResult);
            if (vhr < 0 && hr >= 0)
                hr = vhr;
        }
        if (pExcepInfo != 0)
            dcom_fill_excepinfo((unsigned char*)pExcepInfo, &res->excep);
        if (puArgErr != 0)
            *puArgErr = res->arg_err;
    }
    CoTaskMemFree(res);
    Rpc32HeapFree(out);
    return hr;
}

/* ------------------------------------------------------------------
 * IClassFactory proxy
 * ------------------------------------------------------------------ */

static HRESULT __stdcall dcom_CreateInstance(void* This, void* pUnkOuter, const Ole32Guid* riid, void** ppv)
{
    if (ppv == 0)
        return DCOM_HR(DCOM_E_POINTER);
    *ppv = 0;
    if (riid == 0)
        return DCOM_HR(DCOM_E_INVALIDARG);
    if (pUnkOuter != 0)
        return DCOM_HR(DCOM_CLASS_E_NOAGGREGATION); /* no aggregation across machines */
    RpcUuid iid;
    dcom_guid_to_uuid(riid, &iid);
    if (!dcom_iid_proxyable(&iid))
        return DCOM_HR(DCOM_E_NOINTERFACE);
    RpcUuid cid;
    if (!dcom_new_cid(&cid))
        return DCOM_HR(DCOM_E_UNEXPECTED);
    unsigned char req[56];
    RpcNdrWriter w;
    RpcNdrWInit(&w, req, (unsigned)sizeof(req));
    DcomEncodeCfCreateInstance(&w, &cid, &iid);
    DcomStub in = {req, w.len};
    unsigned char* out = 0;
    unsigned out_len = 0;
    HRESULT hr = dcom_iface_call(This, DCOM_OPNUM_CF_CREATE_INSTANCE, &in, &out, &out_len);
    if (hr < 0)
        return hr;
    const unsigned char* itf = 0;
    unsigned itf_len = 0;
    unsigned rhr = 0;
    const unsigned st = DcomDecodeIfPtrResult(out, out_len, &itf, &itf_len, &rhr);
    if (st != RPC32_S_OK)
        hr = DCOM_HR(DcomHresultFromRpc(st));
    else if ((rhr & 0x80000000u) != 0)
        hr = DCOM_HR(rhr);
    else if (itf == 0)
        hr = DCOM_HR(DCOM_E_UNEXPECTED);
    else
        hr = dcom_unmarshal(((DcomIface*)This)->obj->ex, itf, itf_len, &iid, ppv);
    Rpc32HeapFree(out);
    return hr;
}

static HRESULT __stdcall dcom_LockServer(void* This, int fLock)
{
    RpcUuid cid;
    if (!dcom_new_cid(&cid))
        return DCOM_HR(DCOM_E_UNEXPECTED);
    unsigned char req[40];
    RpcNdrWriter w;
    RpcNdrWInit(&w, req, (unsigned)sizeof(req));
    DcomEncodeCfLockServer(&w, &cid, fLock != 0);
    DcomStub in = {req, w.len};
    unsigned char* out = 0;
    unsigned out_len = 0;
    HRESULT hr = dcom_iface_call(This, DCOM_OPNUM_CF_LOCK_SERVER, &in, &out, &out_len);
    if (hr < 0)
        return hr;
    unsigned rhr = 0;
    const unsigned st = DcomDecodeHresultOnly(out, out_len, &rhr);
    Rpc32HeapFree(out);
    return (st != RPC32_S_OK) ? DCOM_HR(DcomHresultFromRpc(st)) : DCOM_HR(rhr);
}

/* ------------------------------------------------------------------
 * vtables (every slot __stdcall, `this` first)
 * ------------------------------------------------------------------ */

typedef struct DcomUnknownVtbl
{
    HRESULT(__stdcall* QueryInterface)(void*, const Ole32Guid*, void**);
    ULONG(__stdcall* AddRef)(void*);
    ULONG(__stdcall* Release)(void*);
} DcomUnknownVtbl;

typedef struct DcomDispatchVtbl
{
    HRESULT(__stdcall* QueryInterface)(void*, const Ole32Guid*, void**);
    ULONG(__stdcall* AddRef)(void*);
    ULONG(__stdcall* Release)(void*);
    HRESULT(__stdcall* GetTypeInfoCount)(void*, unsigned*);
    HRESULT(__stdcall* GetTypeInfo)(void*, unsigned, unsigned, void**);
    HRESULT(__stdcall* GetIDsOfNames)(void*, const Ole32Guid*, unsigned short**, unsigned, unsigned, int*);
    HRESULT(__stdcall* Invoke)(void*, int, const Ole32Guid*, unsigned, unsigned short, void*, void*, void*, unsigned*);
} DcomDispatchVtbl;

typedef struct DcomClassFactoryVtbl
{
    HRESULT(__stdcall* QueryInterface)(void*, const Ole32Guid*, void**);
    ULONG(__stdcall* AddRef)(void*);
    ULONG(__stdcall* Release)(void*);
    HRESULT(__stdcall* CreateInstance)(void*, void*, const Ole32Guid*, void**);
    HRESULT(__stdcall* LockServer)(void*, int);
} DcomClassFactoryVtbl;

static const DcomUnknownVtbl g_unknown_vtbl = {dcom_QueryInterface, dcom_AddRef, dcom_Release};
static const DcomDispatchVtbl g_dispatch_vtbl = {
    dcom_QueryInterface, dcom_AddRef,        dcom_Release, dcom_GetTypeInfoCount,
    dcom_GetTypeInfo,    dcom_GetIDsOfNames, dcom_Invoke};
static const DcomClassFactoryVtbl g_classfactory_vtbl = {dcom_QueryInterface, dcom_AddRef, dcom_Release,
                                                         dcom_CreateInstance, dcom_LockServer};

static const void* dcom_vtbl_for(const RpcUuid* iid)
{
    const RpcUuid disp = DCOM_IID_IDISPATCH_INIT;
    const RpcUuid cf = DCOM_IID_ICLASSFACTORY_INIT;
    if (RpcUuidEq(iid, &disp))
        return &g_dispatch_vtbl;
    if (RpcUuidEq(iid, &cf))
        return &g_classfactory_vtbl;
    return &g_unknown_vtbl;
}

/* ------------------------------------------------------------------
 * Activation
 * ------------------------------------------------------------------ */

/* COSERVERINFO (i386): {dwReserved1; LPWSTR pwszName; COAUTHINFO*
 * pAuthInfo; dwReserved2}. COAUTHINFO: {dwAuthnSvc; dwAuthzSvc;
 * pwszServerPrincName; dwAuthnLevel; dwImpersonationLevel;
 * pAuthIdentityData; dwCapabilities}. */
static unsigned dcom_server_target(const void* server_info, unsigned char ip[4])
{
    const unsigned char* si = (const unsigned char*)server_info;
    const unsigned char* auth = *(const unsigned char* const*)(si + 8);
    unsigned level = __atomic_load_n(&g_default_authn_level, __ATOMIC_ACQUIRE);
    if (auth != 0)
    {
        const unsigned svc = RpcLe32(auth);
        if (svc != RPC32_C_AUTHN_NONE && svc != RPC32_C_AUTHN_DEFAULT)
            return RPC32_S_UNKNOWN_AUTHN_SERVICE;
        level = RpcLe32(auth + 12);
        if (*(void* const*)(auth + 20) != 0)
            return RPC32_S_UNKNOWN_AUTHN_SERVICE; /* credentials need an authentication service */
    }
    if (level != RPC32_C_AUTHN_LEVEL_DEFAULT && level != RPC32_C_AUTHN_LEVEL_NONE)
        return RPC32_S_UNSUPPORTED_AUTHN_LEVEL;
    const unsigned short* w = *(const unsigned short* const*)(si + 4);
    if (w[0] == 0x5C && w[1] == 0x5C)
        w += 2;
    char name[256];
    unsigned n = 0;
    for (; w[n] != 0; ++n)
    {
        if (n + 1u >= (unsigned)sizeof(name) || w[n] > 0x7Eu || w[n] <= 0x20u)
            return RPC32_S_SERVER_UNAVAILABLE; /* not a resolvable DNS / IPv4 name */
        name[n] = (char)w[n];
    }
    name[n] = '\0';
    if (n == 0)
        return RPC32_S_SERVER_UNAVAILABLE;
    return Rpc32ResolveHost(name, ip);
}

typedef struct DcomActivateOut
{
    void* itf[DCOM_MAX_IFACES_PER_CALL];
    HRESULT hr[DCOM_MAX_IFACES_PER_CALL];
} DcomActivateOut;

/* RemoteActivation on an open association. */
static unsigned dcom_remote_activation(RpcCoConn* c, const DcomStub* in, unsigned n_iids, DcomActivation* a,
                                       unsigned char** out)
{
    const RpcSyntaxId act = DCOM_IREMOTEACTIVATION_SYNTAX_INIT;
    unsigned out_len = 0;
    unsigned st = RpcCoCall(c, &act, DCOM_OPNUM_REMOTE_ACTIVATION, 0, in->p, in->n, out, &out_len);
    if (st != RPC32_S_OK)
        return st;
    st = DcomDecodeRemoteActivation(*out, out_len, n_iids, a);
    if (st != RPC32_S_OK)
    {
        Rpc32HeapFree(*out);
        *out = 0;
    }
    return st;
}

static HRESULT dcom_activate(const Ole32Guid* clsid, const void* server_info, unsigned mode, const RpcUuid* iids,
                             unsigned n_iids, DcomActivateOut* res)
{
    for (unsigned i = 0; i < n_iids; ++i)
    {
        res->itf[i] = 0;
        res->hr[i] = DCOM_HR(DCOM_E_NOINTERFACE);
    }
    unsigned char ip[4];
    unsigned st = dcom_server_target(server_info, ip);
    if (st != RPC32_S_OK)
        return DCOM_HR(DcomHresultFromRpc(st));

    RpcUuid cid;
    RpcUuid cls;
    if (!dcom_new_cid(&cid))
        return DCOM_HR(DCOM_E_UNEXPECTED);
    dcom_guid_to_uuid(clsid, &cls);
    RpcNdrWriter w;
    RpcNdrWInit(&w, 0, 0);
    DcomEncodeRemoteActivation(&w, &cid, &cls, mode, iids, n_iids);
    DcomStub in;
    if (!dcom_stub_alloc(&in, &w))
        return DCOM_HR(DCOM_E_OUTOFMEMORY);
    RpcNdrWInit(&w, in.p, in.n);
    DcomEncodeRemoteActivation(&w, &cid, &cls, mode, iids, n_iids);

    DcomActivation* a = (DcomActivation*)CoTaskMemAlloc((unsigned)sizeof(DcomActivation));
    RpcCoConn* c = (RpcCoConn*)CoTaskMemAlloc((unsigned)sizeof(RpcCoConn));
    if (a == 0 || c == 0)
    {
        CoTaskMemFree(a);
        CoTaskMemFree(c);
        CoTaskMemFree(in.p);
        return DCOM_HR(DCOM_E_OUTOFMEMORY);
    }
    unsigned char* out = 0;
    Rpc32Sock s;
    RpcCoIo io;
    /* The activation interfaces live on the well-known endpoint 135;
     * a host whose port 135 does not export IRemoteActivation is asked
     * through the endpoint mapper where it does. */
    st = Rpc32SockConnect(&s, ip, 135u);
    if (st == RPC32_S_OK)
    {
        Rpc32SockIo(&s, &io);
        st = RpcCoConnInit(c, &io, RPC32_C_AUTHN_LEVEL_NONE);
        if (st == RPC32_S_OK)
            st = dcom_remote_activation(c, &in, n_iids, a, &out);
        if (st == RPC32_S_UNKNOWN_IF)
        {
            RpcCoConnFini(c);
            Rpc32SockClose(&s);
            unsigned port = 0;
            st = Rpc32SockConnect(&s, ip, 135u);
            if (st == RPC32_S_OK)
            {
                Rpc32SockIo(&s, &io);
                st = RpcCoConnInit(c, &io, RPC32_C_AUTHN_LEVEL_NONE);
                if (st == RPC32_S_OK)
                {
                    const RpcSyntaxId act = DCOM_IREMOTEACTIVATION_SYNTAX_INIT;
                    st = RpcCoEptMapTcp(c, &act, &port);
                }
                RpcCoConnFini(c);
                Rpc32SockClose(&s);
            }
            if (st == RPC32_S_OK)
                st = Rpc32SockConnect(&s, ip, port);
            if (st == RPC32_S_OK)
            {
                Rpc32SockIo(&s, &io);
                st = RpcCoConnInit(c, &io, RPC32_C_AUTHN_LEVEL_NONE);
                if (st == RPC32_S_OK)
                    st = dcom_remote_activation(c, &in, n_iids, a, &out);
            }
        }
        RpcCoConnFini(c);
        Rpc32SockClose(&s);
    }
    CoTaskMemFree(c);
    CoTaskMemFree(in.p);

    HRESULT hr = 0;
    if (st != RPC32_S_OK)
        hr = DCOM_HR(DcomHresultFromRpc(st));
    else if (a->status != 0)
        hr = DCOM_HR(DcomHresultFromRpc(a->status));
    else if ((a->hr & 0x80000000u) != 0)
        hr = DCOM_HR(a->hr);
    if (hr < 0)
    {
        Rpc32HeapFree(out);
        CoTaskMemFree(a);
        return hr;
    }

    /* Activation succeeded; from here every granted reference must be
     * either attached to a proxy or handed back. */
    DcomExporter* ex = 0;
    if (a->ver_major != DCOM_COM_MAJOR)
        hr = DCOM_HR(DCOM_RPC_E_VERSION_MISMATCH);
    else if (!a->has_tcp)
        hr = DCOM_HR(DcomHresultFromRpc(RPC32_S_NO_ENDPOINT_FOUND));
    else
    {
        ex = dcom_exporter_get(ip, a->oxid, a->oxid_port, &a->ipid_remunk, a->authn_hint);
        if (ex == 0)
            hr = DCOM_HR(DCOM_E_OUTOFMEMORY);
    }
    if (ex == 0)
    {
        /* No route to the exporter: the server reclaims the references
         * when they are never pinged. */
        Rpc32HeapFree(out);
        CoTaskMemFree(a);
        return hr;
    }
    unsigned ok = 0;
    for (unsigned i = 0; i < n_iids; ++i)
    {
        if ((a->results[i] & 0x80000000u) != 0)
        {
            res->hr[i] = DCOM_HR(a->results[i]);
            continue;
        }
        if (a->itf[i] == 0)
        {
            res->hr[i] = DCOM_HR(DCOM_E_NOINTERFACE);
            continue;
        }
        res->hr[i] = dcom_unmarshal(ex, a->itf[i], a->itf_len[i], &iids[i], &res->itf[i]);
        if (res->hr[i] >= 0)
            ++ok;
    }
    dcom_exporter_release(ex);
    Rpc32HeapFree(out);
    CoTaskMemFree(a);
    return ok != 0 ? 0 : DCOM_HR(DCOM_E_NOINTERFACE);
}

/* MULTI_QI (i386): {const IID* pIID; IUnknown* pItf; HRESULT hr}. */
int Ole32DcomCreateInstanceEx(const Ole32Guid* clsid, const void* server_info, unsigned count, void* results)
{
    unsigned char* qi = (unsigned char*)results;
    if (count > DCOM_MAX_IFACES_PER_CALL)
        return DCOM_HR(DCOM_E_INVALIDARG);
    RpcUuid iids[DCOM_MAX_IFACES_PER_CALL];
    unsigned map[DCOM_MAX_IFACES_PER_CALL];
    unsigned n = 0;
    for (unsigned i = 0; i < count; ++i)
    {
        const Ole32Guid* g = *(const Ole32Guid* const*)(qi + 12u * i);
        if (g == 0)
        {
            *(HRESULT*)(qi + 12u * i + 8u) = DCOM_HR(DCOM_E_INVALIDARG);
            continue;
        }
        RpcUuid u;
        dcom_guid_to_uuid(g, &u);
        if (!dcom_iid_proxyable(&u))
            continue; /* stays E_NOINTERFACE: no proxy exists for it */
        RpcUuidCopy(&iids[n], &u);
        map[n] = i;
        ++n;
    }
    if (n == 0)
        return DCOM_HR(DCOM_E_NOINTERFACE);
    DcomActivateOut* res = (DcomActivateOut*)CoTaskMemAlloc((unsigned)sizeof(DcomActivateOut));
    if (res == 0)
        return DCOM_HR(DCOM_E_OUTOFMEMORY);
    const HRESULT hr = dcom_activate(clsid, server_info, 0u, iids, n, res);
    unsigned ok = 0;
    for (unsigned k = 0; k < n; ++k)
    {
        unsigned char* e = qi + 12u * map[k];
        *(void**)(e + 4) = res->itf[k];
        *(HRESULT*)(e + 8) = (hr < 0) ? hr : res->hr[k];
        if (res->itf[k] != 0)
            ++ok;
    }
    CoTaskMemFree(res);
    if (hr < 0)
    {
        for (unsigned i = 0; i < count; ++i)
            *(HRESULT*)(qi + 12u * i + 8u) = hr;
        return hr;
    }
    if (ok == count)
        return 0;
    return ok == 0 ? DCOM_HR(DCOM_E_NOINTERFACE) : DCOM_HR(DCOM_CO_S_NOTALLINTERFACES);
}

int Ole32DcomGetClassObject(const Ole32Guid* clsid, const void* server_info, const Ole32Guid* riid, void** ppv)
{
    *ppv = 0;
    RpcUuid iid;
    dcom_guid_to_uuid(riid, &iid);
    if (!dcom_iid_proxyable(&iid))
        return DCOM_HR(DCOM_E_NOINTERFACE);
    DcomActivateOut* res = (DcomActivateOut*)CoTaskMemAlloc((unsigned)sizeof(DcomActivateOut));
    if (res == 0)
        return DCOM_HR(DCOM_E_OUTOFMEMORY);
    HRESULT hr = dcom_activate(clsid, server_info, DCOM_MODE_GET_CLASS_OBJECT, &iid, 1, res);
    if (hr >= 0)
    {
        hr = res->hr[0];
        *ppv = res->itf[0];
    }
    CoTaskMemFree(res);
    return hr;
}
