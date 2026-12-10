/*
 * userland/libs/ole32_32/ole32_32_dcom.h
 *
 * Freestanding pure-logic DCOM ([MS-DCOM], [MS-OAUT]) wire codecs for
 * the i386 ole32 companion: ORPCTHIS / ORPCTHAT, OBJREF / STDOBJREF /
 * DUALSTRINGARRAY parsing, IRemoteActivation::RemoteActivation,
 * IObjectExporter::ResolveOxid2, IRemUnknown RemQueryInterface /
 * RemAddRef / RemRelease, IClassFactory RemoteCreateInstance /
 * RemoteLockServer, and IDispatch GetTypeInfoCount / GetIDsOfNames /
 * Invoke with wireVARIANT marshalling for the common scalar types,
 * BSTR and (decode-side) interface pointers.
 *
 * Encoders write through an RpcNdrWriter (a NULL-buffer writer sizes
 * the stub first). Decoders take the reassembled response stub and
 * treat it as hostile: every count is bounded against the bytes that
 * are actually present, conformance values must agree with the counts
 * they duplicate, and any disagreement is RPC_X_BAD_STUB_DATA. Decoded
 * strings and OBJREF bytes are returned as pointers INTO the stub, so
 * they live exactly as long as the caller keeps that buffer.
 *
 * 64-bit quantities (OXID, OID) travel as {lo, hi} pairs so the i386
 * DLL never needs a 64-bit local. No syscalls, no globals, no
 * allocation; C that also compiles as C++ for the hosted tests.
 */

#ifndef DUETOS_OLE32_32_DCOM_H
#define DUETOS_OLE32_32_DCOM_H

#include "../rpcrt4_32/rpcrt4_32_ndr.h"

/* HRESULTs (winerror.h values) the DCOM layer produces. */
#define DCOM_S_OK 0x00000000u
#define DCOM_E_NOTIMPL 0x80004001u
#define DCOM_E_NOINTERFACE 0x80004002u
#define DCOM_E_POINTER 0x80004003u
#define DCOM_E_UNEXPECTED 0x8000FFFFu
#define DCOM_E_OUTOFMEMORY 0x8007000Eu
#define DCOM_E_INVALIDARG 0x80070057u
#define DCOM_CLASS_E_NOAGGREGATION 0x80040110u
#define DCOM_RPC_E_VERSION_MISMATCH 0x80010110u
#define DCOM_DISP_E_BADVARTYPE 0x80020008u
#define DCOM_DISP_E_EXCEPTION 0x80020009u
#define DCOM_DISP_E_BADPARAMCOUNT 0x8002000Eu

/* Win32 / RPC status -> HRESULT (HRESULT_FROM_WIN32). A value that is
 * already an HRESULT passes through; an NCA code nothing mapped is a
 * generic call failure. */
static inline unsigned DcomHresultFromRpc(unsigned st)
{
    if (st == 0)
        return 0;
    if ((st & 0x80000000u) != 0)
        return st;
    if (st <= 0xFFFFu)
        return 0x80070000u | st;
    return 0x80070000u | RPC32_S_CALL_FAILED;
}

#define DCOM_IID_IUNKNOWN_INIT                                                                                         \
    {                                                                                                                  \
        0x00000000u, 0x0000u, 0x0000u,                                                                                 \
        {                                                                                                              \
            0xC0u, 0, 0, 0, 0, 0, 0, 0x46u                                                                             \
        }                                                                                                              \
    }
#define DCOM_IID_ICLASSFACTORY_INIT                                                                                    \
    {                                                                                                                  \
        0x00000001u, 0x0000u, 0x0000u,                                                                                 \
        {                                                                                                              \
            0xC0u, 0, 0, 0, 0, 0, 0, 0x46u                                                                             \
        }                                                                                                              \
    }
#define DCOM_IID_IDISPATCH_INIT                                                                                        \
    {                                                                                                                  \
        0x00020400u, 0x0000u, 0x0000u,                                                                                 \
        {                                                                                                              \
            0xC0u, 0, 0, 0, 0, 0, 0, 0x46u                                                                             \
        }                                                                                                              \
    }
#define DCOM_IID_IREMUNKNOWN_INIT                                                                                      \
    {                                                                                                                  \
        0x00000131u, 0x0000u, 0x0000u,                                                                                 \
        {                                                                                                              \
            0xC0u, 0, 0, 0, 0, 0, 0, 0x46u                                                                             \
        }                                                                                                              \
    }
/* 4d9f4ab8-7d1c-11cf-861e-0020af6e7c57 v0.0 */
#define DCOM_IREMOTEACTIVATION_SYNTAX_INIT                                                                             \
    {                                                                                                                  \
        {0x4D9F4AB8u, 0x7D1Cu, 0x11CFu, {0x86u, 0x1Eu, 0x00u, 0x20u, 0xAFu, 0x6Eu, 0x7Cu, 0x57u}}, 0u, 0u              \
    }
/* 99fcfec4-5260-101b-bbcb-00aa0021347a v0.0 */
#define DCOM_IOBJECTEXPORTER_SYNTAX_INIT                                                                               \
    {                                                                                                                  \
        {0x99FCFEC4u, 0x5260u, 0x101Bu, {0xBBu, 0xCBu, 0x00u, 0xAAu, 0x00u, 0x21u, 0x34u, 0x7Au}}, 0u, 0u              \
    }

#define DCOM_OPNUM_REMOTE_ACTIVATION 0u
#define DCOM_OPNUM_RESOLVE_OXID2 4u
#define DCOM_OPNUM_REM_QUERY_INTERFACE 3u
#define DCOM_OPNUM_REM_ADDREF 4u
#define DCOM_OPNUM_REM_RELEASE 5u
#define DCOM_OPNUM_CF_CREATE_INSTANCE 3u
#define DCOM_OPNUM_CF_LOCK_SERVER 4u
#define DCOM_OPNUM_DISP_GET_TYPE_INFO_COUNT 3u
#define DCOM_OPNUM_DISP_GET_IDS_OF_NAMES 5u
#define DCOM_OPNUM_DISP_INVOKE 6u

#define DCOM_COM_MAJOR 5u
#define DCOM_COM_MINOR 7u
#define DCOM_OBJREF_SIGNATURE 0x574F454Du /* "MEOW" */
#define DCOM_OBJREF_STANDARD 0x1u
#define DCOM_OBJREF_HANDLER 0x2u
#define DCOM_OBJREF_CUSTOM 0x4u
#define DCOM_OBJREF_EXTENDED 0x8u
#define DCOM_OBJREF_EXT_SIGNATURE 0x4E535956u
#define DCOM_SORF_NOPING 0x1000u
#define DCOM_TOWERID_NCACN_IP_TCP 0x0007u
#define DCOM_MODE_GET_CLASS_OBJECT 0xFFFFFFFFu
#define DCOM_RPC_C_IMP_LEVEL_IDENTIFY 2u
/* Interfaces one activation / QI may request (the IDL allows 0x8000;
 * DuetOS bounds it so result arrays live on the stack). */
#define DCOM_MAX_IFACES_PER_CALL 16u
#define DCOM_MAX_NAMES 64u
#define DCOM_MAX_NAME_CHARS 1024u
#define DCOM_MAX_DISP_ARGS 32u

/* IDispatch::Invoke remote flags ([MS-OAUT] 3.1.4.4). */
#define DCOM_DISPATCH_ZERO_VARRESULT 0x00020000u
#define DCOM_DISPATCH_ZERO_EXCEPINFO 0x00040000u
#define DCOM_DISPATCH_ZERO_ARGERR 0x00080000u

/* VARTYPE values. */
#define DCOM_VT_EMPTY 0u
#define DCOM_VT_NULL 1u
#define DCOM_VT_I2 2u
#define DCOM_VT_I4 3u
#define DCOM_VT_R4 4u
#define DCOM_VT_R8 5u
#define DCOM_VT_CY 6u
#define DCOM_VT_DATE 7u
#define DCOM_VT_BSTR 8u
#define DCOM_VT_DISPATCH 9u
#define DCOM_VT_ERROR 10u
#define DCOM_VT_BOOL 11u
#define DCOM_VT_UNKNOWN 13u
#define DCOM_VT_I1 16u
#define DCOM_VT_UI1 17u
#define DCOM_VT_UI2 18u
#define DCOM_VT_UI4 19u
#define DCOM_VT_I8 20u
#define DCOM_VT_UI8 21u
#define DCOM_VT_INT 22u
#define DCOM_VT_UINT 23u

typedef struct DcomU64
{
    unsigned lo;
    unsigned hi;
} DcomU64;

static inline int DcomU64Eq(DcomU64 a, DcomU64 b)
{
    return a.lo == b.lo && a.hi == b.hi;
}

/* ------------------------------------------------------------------
 * ORPCTHIS / ORPCTHAT ([MS-DCOM] 2.2.13)
 * ------------------------------------------------------------------ */

/* ORPCTHIS {COMVERSION 5.7; flags ORPCF_NULL; reserved1 0; cid;
 * extensions NULL} - 32 bytes, 4-aligned. */
static inline void DcomPutOrpcThis(RpcNdrWriter* w, const RpcUuid* cid)
{
    RpcNdrWAlign(w, 4);
    RpcNdrWU16(w, DCOM_COM_MAJOR);
    RpcNdrWU16(w, DCOM_COM_MINOR);
    RpcNdrWU32(w, 0);
    RpcNdrWU32(w, 0);
    RpcNdrWUuid(w, cid);
    RpcNdrWU32(w, 0);
}

/* ORPCTHAT {flags; [unique] ORPC_EXTENT_ARRAY* extensions}. Present
 * extensions are bounds-checked and skipped: ORPC_EXTENT_ARRAY {size;
 * reserved; [unique, size_is((size+1)&~1)] ORPC_EXTENT** extent},
 * ORPC_EXTENT {GUID id; size; [size_is((size+7)&~7)] byte data[]}. */
static inline void DcomSkipOrpcThat(RpcNdrReader* r)
{
    (void)RpcNdrRU32(r); /* flags */
    if (RpcNdrRU32(r) == 0)
        return;
    const unsigned size = RpcNdrRU32(r);
    (void)RpcNdrRU32(r);
    const unsigned arr_ref = RpcNdrRU32(r);
    if (arr_ref == 0)
        return;
    const unsigned count = RpcNdrRU32(r);
    if (size > 64u || count != ((size + 1u) & ~1u))
    {
        r->bad = 1;
        return;
    }
    unsigned refs[64];
    for (unsigned i = 0; i < count; ++i)
        refs[i] = RpcNdrRU32(r);
    for (unsigned i = 0; i < count && !r->bad; ++i)
    {
        if (refs[i] == 0)
            continue;
        const unsigned conf = RpcNdrRU32(r);
        RpcUuid id;
        RpcNdrRUuid(r, &id);
        const unsigned esz = RpcNdrRU32(r);
        if (esz > 0xFFFF0000u || conf != ((esz + 7u) & ~7u))
        {
            r->bad = 1;
            return;
        }
        (void)RpcNdrRTake(r, conf);
    }
}

/* ------------------------------------------------------------------
 * DUALSTRINGARRAY ([MS-DCOM] 2.2.19): wNumEntries u16s, string
 * bindings {wTowerId, addr..., 0} terminated by a 0 tower id, then
 * from wSecurityOffset security bindings {authn, authz, name..., 0}
 * terminated by 0.
 * ------------------------------------------------------------------ */

static inline unsigned DcomDsaAt(const unsigned char* arr, unsigned i)
{
    return RpcLe16(arr + 2u * i);
}

/* Validate the array and return the port of the first ncacn_ip_tcp
 * string binding ("addr[port]"; no bracket means the well-known 135).
 * Returns 1 when the array is well-formed and has a TCP binding, 0
 * when it is well-formed without one, -1 when it is malformed. */
static inline int DcomDsaTcpPort(const unsigned char* arr, unsigned entries, unsigned secoff, unsigned* port_out)
{
    if (entries == 0 || secoff == 0 || secoff > entries)
        return -1;
    unsigned i = 0;
    int found = 0;
    for (;;)
    {
        if (i >= secoff)
            return -1;
        const unsigned tower = DcomDsaAt(arr, i++);
        if (tower == 0)
            break;
        const unsigned s = i;
        while (i < secoff && DcomDsaAt(arr, i) != 0)
            ++i;
        if (i >= secoff)
            return -1;
        const unsigned e = i++; /* NUL */
        if (tower != DCOM_TOWERID_NCACN_IP_TCP || found)
            continue;
        unsigned port = 135;
        for (unsigned k = s; k < e; ++k)
        {
            if (DcomDsaAt(arr, k) != '[')
                continue;
            unsigned v = 0;
            unsigned digits = 0;
            ++k;
            while (k < e && DcomDsaAt(arr, k) >= '0' && DcomDsaAt(arr, k) <= '9' && digits < 6)
            {
                v = v * 10u + (DcomDsaAt(arr, k) - '0');
                ++digits;
                ++k;
            }
            if (k >= e || DcomDsaAt(arr, k) != ']' || digits == 0 || v == 0 || v > 0xFFFFu)
                return -1;
            port = v;
            break;
        }
        found = 1;
        *port_out = port;
    }
    if (i != secoff)
        return -1; /* the string-binding terminator must sit right before wSecurityOffset */
    for (;;)
    {
        if (i >= entries)
            return -1;
        if (DcomDsaAt(arr, i++) == 0)
            break;
        if (i >= entries)
            return -1;
        ++i; /* wAuthzSvc */
        while (i < entries && DcomDsaAt(arr, i) != 0)
            ++i;
        if (i >= entries)
            return -1;
        ++i;
    }
    return found;
}

/* ------------------------------------------------------------------
 * OBJREF ([MS-DCOM] 2.2.18), a little-endian byte blob (not NDR
 * aligned) carried inside MInterfacePointer.
 * ------------------------------------------------------------------ */

typedef struct DcomStdObjRef
{
    unsigned flags;
    unsigned public_refs;
    DcomU64 oxid;
    DcomU64 oid;
    RpcUuid ipid;
} DcomStdObjRef;

typedef struct DcomObjRef
{
    unsigned flags;
    RpcUuid iid;
    DcomStdObjRef std;
    unsigned resaddr_port; /* resolver TCP port, 0 if none */
} DcomObjRef;

static inline void DcomGetStdObjRefRaw(const unsigned char* p, DcomStdObjRef* s)
{
    s->flags = RpcLe32(p);
    s->public_refs = RpcLe32(p + 4);
    s->oxid.lo = RpcLe32(p + 8);
    s->oxid.hi = RpcLe32(p + 12);
    s->oid.lo = RpcLe32(p + 16);
    s->oid.hi = RpcLe32(p + 20);
    RpcUuidFromBytes(&s->ipid, p + 24);
}

/* Raw DUALSTRINGARRAY at p[off..n): validates it and advances off. */
static inline int DcomRawDsa(const unsigned char* p, unsigned n, unsigned* off, unsigned* port)
{
    if (n - *off < 4u)
        return 0;
    const unsigned entries = RpcLe16(p + *off);
    const unsigned secoff = RpcLe16(p + *off + 2u);
    *off += 4u;
    if (2u * entries > n - *off)
        return 0;
    unsigned prt = 0;
    const int rc = DcomDsaTcpPort(p + *off, entries, secoff, &prt);
    if (rc < 0)
        return 0;
    *port = (rc > 0) ? prt : 0u;
    *off += 2u * entries;
    return 1;
}

/* Returns RPC32_S_OK, RPC32_X_BAD_STUB_DATA for a malformed blob, or
 * RPC32_S_UNSUPPORTED_TYPE for OBJREF_CUSTOM (needs the class's own
 * IMarshal, which an unmarshalling client without that class cannot
 * have). */
static inline unsigned DcomParseObjRef(const unsigned char* p, unsigned n, DcomObjRef* out)
{
    RpcMemZero(out, (unsigned)sizeof(*out));
    if (p == 0 || n < 24u)
        return RPC32_X_BAD_STUB_DATA;
    if (RpcLe32(p) != DCOM_OBJREF_SIGNATURE)
        return RPC32_X_BAD_STUB_DATA;
    out->flags = RpcLe32(p + 4);
    RpcUuidFromBytes(&out->iid, p + 8);
    unsigned off = 24;
    if (out->flags == DCOM_OBJREF_CUSTOM)
        return RPC32_S_UNSUPPORTED_TYPE;
    if (out->flags != DCOM_OBJREF_STANDARD && out->flags != DCOM_OBJREF_HANDLER && out->flags != DCOM_OBJREF_EXTENDED)
        return RPC32_X_BAD_STUB_DATA;
    if (n - off < 40u)
        return RPC32_X_BAD_STUB_DATA;
    DcomGetStdObjRefRaw(p + off, &out->std);
    off += 40u;
    if (out->flags == DCOM_OBJREF_HANDLER)
    {
        if (n - off < 16u)
            return RPC32_X_BAD_STUB_DATA;
        off += 16u; /* handler clsid */
    }
    if (out->flags == DCOM_OBJREF_EXTENDED)
    {
        if (n - off < 4u || RpcLe32(p + off) != DCOM_OBJREF_EXT_SIGNATURE)
            return RPC32_X_BAD_STUB_DATA;
        off += 4u;
    }
    if (!DcomRawDsa(p, n, &off, &out->resaddr_port))
        return RPC32_X_BAD_STUB_DATA;
    if (out->flags == DCOM_OBJREF_EXTENDED)
    {
        /* nElms (MUST be 1) + Signature2; the DATAELEMENT payload is
         * envoy data DuetOS does not consume. */
        if (n - off < 8u || RpcLe32(p + off) != 1u || RpcLe32(p + off + 4u) != DCOM_OBJREF_EXT_SIGNATURE)
            return RPC32_X_BAD_STUB_DATA;
    }
    if (RpcUuidIsNil(&out->std.ipid))
        return RPC32_X_BAD_STUB_DATA;
    return RPC32_S_OK;
}

/* MInterfacePointer pointee {conformance; ulCntData; abData[]}. */
static inline const unsigned char* DcomGetMIfPtr(RpcNdrReader* r, unsigned* len)
{
    const unsigned conf = RpcNdrRU32(r);
    const unsigned cnt = RpcNdrRU32(r);
    if (r->bad || conf != cnt)
    {
        r->bad = 1;
        *len = 0;
        return 0;
    }
    const unsigned char* p = RpcNdrRTake(r, cnt);
    *len = (p != 0) ? cnt : 0u;
    return p;
}

/* NDR DUALSTRINGARRAY pointee {conformance; wNumEntries; wSecOff;
 * u16[]} -> validated TCP port of its first ncacn_ip_tcp binding. */
static inline int DcomGetNdrDsa(RpcNdrReader* r, unsigned* port, int* has_tcp)
{
    const unsigned conf = RpcNdrRU32(r);
    const unsigned entries = RpcNdrRU16(r);
    const unsigned secoff = RpcNdrRU16(r);
    if (r->bad || conf != entries || entries > 0x7FFFu)
        return 0;
    const unsigned char* arr = RpcNdrRTake(r, 2u * entries);
    if (arr == 0)
        return 0;
    unsigned prt = 0;
    const int rc = DcomDsaTcpPort(arr, entries, secoff, &prt);
    if (rc < 0)
        return 0;
    *has_tcp = rc;
    *port = prt;
    return 1;
}

/* ------------------------------------------------------------------
 * IRemoteActivation::RemoteActivation (opnum 0, [MS-DCOM] 3.1.2.5.2.3)
 * ------------------------------------------------------------------ */

static inline void DcomEncodeRemoteActivation(RpcNdrWriter* w, const RpcUuid* cid, const RpcUuid* clsid, unsigned mode,
                                              const RpcUuid* iids, unsigned n_iids)
{
    DcomPutOrpcThis(w, cid);
    RpcNdrWUuid(w, clsid);
    RpcNdrWU32(w, 0); /* pwszObjectName: NULL */
    RpcNdrWU32(w, 0); /* pObjectStorage: NULL */
    RpcNdrWU32(w, DCOM_RPC_C_IMP_LEVEL_IDENTIFY);
    RpcNdrWU32(w, mode);
    RpcNdrWU32(w, n_iids);
    RpcNdrWU32(w, 0x00020000u); /* pIIDs referent */
    RpcNdrWU32(w, n_iids);
    for (unsigned i = 0; i < n_iids; ++i)
        RpcNdrWUuid(w, &iids[i]);
    RpcNdrWU16(w, 1); /* cRequestedProtseqs */
    RpcNdrWU32(w, 1); /* conformance */
    RpcNdrWU16(w, DCOM_TOWERID_NCACN_IP_TCP);
}

typedef struct DcomActivation
{
    unsigned status; /* error_status_t */
    unsigned hr;     /* *phr */
    DcomU64 oxid;
    int has_tcp;
    unsigned oxid_port;
    RpcUuid ipid_remunk;
    unsigned authn_hint;
    unsigned ver_major;
    unsigned ver_minor;
    unsigned n;
    const unsigned char* itf[DCOM_MAX_IFACES_PER_CALL];
    unsigned itf_len[DCOM_MAX_IFACES_PER_CALL];
    unsigned results[DCOM_MAX_IFACES_PER_CALL];
} DcomActivation;

/* Status of the trailing return value when a stub cannot be parsed:
 * a failing server may leave the out parameters unusable. */
static inline unsigned DcomTailStatus(const unsigned char* stub, unsigned n)
{
    return (n >= 4u) ? RpcLe32(stub + n - 4u) : 0u;
}

static inline unsigned DcomDecodeRemoteActivation(const unsigned char* stub, unsigned n, unsigned n_iids,
                                                  DcomActivation* a)
{
    RpcMemZero(a, (unsigned)sizeof(*a));
    if (n_iids == 0 || n_iids > DCOM_MAX_IFACES_PER_CALL)
        return RPC32_S_INVALID_ARG;
    RpcNdrReader r;
    RpcNdrRInit(&r, stub, n);
    DcomSkipOrpcThat(&r);
    RpcNdrRU64(&r, &a->oxid.lo, &a->oxid.hi);
    if (RpcNdrRU32(&r) != 0 && !DcomGetNdrDsa(&r, &a->oxid_port, &a->has_tcp))
        r.bad = 1;
    RpcNdrRUuid(&r, &a->ipid_remunk);
    a->authn_hint = RpcNdrRU32(&r);
    a->ver_major = RpcNdrRU16(&r);
    a->ver_minor = RpcNdrRU16(&r);
    a->hr = RpcNdrRU32(&r);
    unsigned refs[DCOM_MAX_IFACES_PER_CALL];
    if (RpcNdrRU32(&r) != n_iids)
        r.bad = 1;
    for (unsigned i = 0; i < n_iids; ++i)
        refs[i] = RpcNdrRU32(&r);
    for (unsigned i = 0; i < n_iids && !r.bad; ++i)
    {
        if (refs[i] != 0)
            a->itf[i] = DcomGetMIfPtr(&r, &a->itf_len[i]);
    }
    if (RpcNdrRU32(&r) != n_iids)
        r.bad = 1;
    for (unsigned i = 0; i < n_iids; ++i)
        a->results[i] = RpcNdrRU32(&r);
    a->status = RpcNdrRU32(&r);
    if (r.bad || RpcNdrRRemaining(&r) != 0)
    {
        const unsigned tail = DcomTailStatus(stub, n);
        RpcMemZero(a, (unsigned)sizeof(*a));
        if (tail != 0)
        {
            a->status = tail;
            return RPC32_S_OK;
        }
        return RPC32_X_BAD_STUB_DATA;
    }
    a->n = n_iids;
    return RPC32_S_OK;
}

/* ------------------------------------------------------------------
 * IObjectExporter::ResolveOxid2 (opnum 4, [MS-DCOM] 3.1.2.5.1.5)
 * ------------------------------------------------------------------ */

static inline void DcomEncodeResolveOxid2(RpcNdrWriter* w, DcomU64 oxid)
{
    RpcNdrWU64(w, oxid.lo, oxid.hi);
    RpcNdrWU16(w, 1);
    RpcNdrWU32(w, 1);
    RpcNdrWU16(w, DCOM_TOWERID_NCACN_IP_TCP);
}

typedef struct DcomOxidInfo
{
    unsigned status;
    int has_tcp;
    unsigned port;
    RpcUuid ipid_remunk;
    unsigned authn_hint;
    unsigned ver_major;
    unsigned ver_minor;
} DcomOxidInfo;

static inline unsigned DcomDecodeResolveOxid2(const unsigned char* stub, unsigned n, DcomOxidInfo* o)
{
    RpcMemZero(o, (unsigned)sizeof(*o));
    RpcNdrReader r;
    RpcNdrRInit(&r, stub, n);
    if (RpcNdrRU32(&r) != 0 && !DcomGetNdrDsa(&r, &o->port, &o->has_tcp))
        r.bad = 1;
    RpcNdrRUuid(&r, &o->ipid_remunk);
    o->authn_hint = RpcNdrRU32(&r);
    o->ver_major = RpcNdrRU16(&r);
    o->ver_minor = RpcNdrRU16(&r);
    o->status = RpcNdrRU32(&r);
    if (r.bad || RpcNdrRRemaining(&r) != 0)
    {
        const unsigned tail = DcomTailStatus(stub, n);
        RpcMemZero(o, (unsigned)sizeof(*o));
        if (tail != 0)
        {
            o->status = tail;
            return RPC32_S_OK;
        }
        return RPC32_X_BAD_STUB_DATA;
    }
    return RPC32_S_OK;
}

/* ------------------------------------------------------------------
 * IRemUnknown ([MS-DCOM] 3.1.1.5.6)
 * ------------------------------------------------------------------ */

static inline void DcomEncodeRemQueryInterface(RpcNdrWriter* w, const RpcUuid* cid, const RpcUuid* ipid, unsigned refs,
                                               const RpcUuid* iids, unsigned n)
{
    DcomPutOrpcThis(w, cid);
    RpcNdrWUuid(w, ipid);
    RpcNdrWU32(w, refs);
    RpcNdrWU16(w, n);
    RpcNdrWU32(w, n);
    for (unsigned i = 0; i < n; ++i)
        RpcNdrWUuid(w, &iids[i]);
}

typedef struct DcomQiResult
{
    unsigned hr;
    DcomStdObjRef std;
} DcomQiResult;

/* REMQIRESULT {HRESULT; STDOBJREF} is 8-aligned (STDOBJREF holds
 * hypers): hResult, 4 pad, then the 40-byte STDOBJREF. Returns the
 * call's HRESULT in *hr. */
static inline unsigned DcomDecodeRemQueryInterface(const unsigned char* stub, unsigned n, unsigned n_iids,
                                                   DcomQiResult* res, unsigned* hr)
{
    RpcNdrReader r;
    RpcNdrRInit(&r, stub, n);
    DcomSkipOrpcThat(&r);
    const unsigned ref = RpcNdrRU32(&r);
    if (ref != 0)
    {
        if (RpcNdrRU32(&r) != n_iids)
            r.bad = 1;
        for (unsigned i = 0; i < n_iids && !r.bad; ++i)
        {
            RpcNdrRAlign(&r, 8);
            res[i].hr = RpcNdrRU32(&r);
            RpcNdrRAlign(&r, 8);
            res[i].std.flags = RpcNdrRU32(&r);
            res[i].std.public_refs = RpcNdrRU32(&r);
            RpcNdrRU64(&r, &res[i].std.oxid.lo, &res[i].std.oxid.hi);
            RpcNdrRU64(&r, &res[i].std.oid.lo, &res[i].std.oid.hi);
            RpcNdrRUuid(&r, &res[i].std.ipid);
        }
    }
    *hr = RpcNdrRU32(&r);
    if (r.bad || RpcNdrRRemaining(&r) != 0)
        return RPC32_X_BAD_STUB_DATA;
    if (ref == 0)
    {
        if ((*hr & 0x80000000u) == 0)
            return RPC32_X_BAD_STUB_DATA; /* success needs results */
        for (unsigned i = 0; i < n_iids; ++i)
        {
            RpcMemZero(&res[i], (unsigned)sizeof(res[i]));
            res[i].hr = *hr;
        }
    }
    return RPC32_S_OK;
}

typedef struct DcomRemRef
{
    RpcUuid ipid;
    unsigned public_refs;
    unsigned private_refs;
} DcomRemRef;

/* RemAddRef / RemRelease request: {u16 count; REMINTERFACEREF[]}. */
static inline void DcomEncodeRemRefs(RpcNdrWriter* w, const RpcUuid* cid, const DcomRemRef* refs, unsigned n)
{
    DcomPutOrpcThis(w, cid);
    RpcNdrWU16(w, n);
    RpcNdrWU32(w, n);
    for (unsigned i = 0; i < n; ++i)
    {
        RpcNdrWUuid(w, &refs[i].ipid);
        RpcNdrWU32(w, refs[i].public_refs);
        RpcNdrWU32(w, refs[i].private_refs);
    }
}

/* RemAddRef response: ORPCTHAT; pResults[n]; HRESULT. */
static inline unsigned DcomDecodeRemAddRef(const unsigned char* stub, unsigned n, unsigned count, unsigned* results,
                                           unsigned* hr)
{
    RpcNdrReader r;
    RpcNdrRInit(&r, stub, n);
    DcomSkipOrpcThat(&r);
    if (RpcNdrRU32(&r) != count)
        r.bad = 1;
    for (unsigned i = 0; i < count && !r.bad; ++i)
        results[i] = RpcNdrRU32(&r);
    *hr = RpcNdrRU32(&r);
    if (r.bad || RpcNdrRRemaining(&r) != 0)
        return RPC32_X_BAD_STUB_DATA;
    return RPC32_S_OK;
}

/* Any ORPC response that is just ORPCTHAT + HRESULT (RemRelease,
 * RemoteLockServer). */
static inline unsigned DcomDecodeHresultOnly(const unsigned char* stub, unsigned n, unsigned* hr)
{
    RpcNdrReader r;
    RpcNdrRInit(&r, stub, n);
    DcomSkipOrpcThat(&r);
    *hr = RpcNdrRU32(&r);
    if (r.bad || RpcNdrRRemaining(&r) != 0)
        return RPC32_X_BAD_STUB_DATA;
    return RPC32_S_OK;
}

/* ------------------------------------------------------------------
 * IClassFactory over ORPC: RemoteCreateInstance([in] REFIID riid,
 * [out, iid_is(riid)] IUnknown** ppv) and RemoteLockServer(BOOL).
 * ------------------------------------------------------------------ */

static inline void DcomEncodeCfCreateInstance(RpcNdrWriter* w, const RpcUuid* cid, const RpcUuid* riid)
{
    DcomPutOrpcThis(w, cid);
    RpcNdrWUuid(w, riid);
}

static inline void DcomEncodeCfLockServer(RpcNdrWriter* w, const RpcUuid* cid, unsigned lock)
{
    DcomPutOrpcThis(w, cid);
    RpcNdrWU32(w, lock ? 1u : 0u);
}

/* Response: ORPCTHAT; [unique] MInterfacePointer*; HRESULT. */
static inline unsigned DcomDecodeIfPtrResult(const unsigned char* stub, unsigned n, const unsigned char** itf,
                                             unsigned* itf_len, unsigned* hr)
{
    RpcNdrReader r;
    RpcNdrRInit(&r, stub, n);
    DcomSkipOrpcThat(&r);
    *itf = 0;
    *itf_len = 0;
    if (RpcNdrRU32(&r) != 0)
        *itf = DcomGetMIfPtr(&r, itf_len);
    *hr = RpcNdrRU32(&r);
    if (r.bad || RpcNdrRRemaining(&r) != 0)
    {
        *itf = 0;
        *itf_len = 0;
        return RPC32_X_BAD_STUB_DATA;
    }
    return RPC32_S_OK;
}

/* ------------------------------------------------------------------
 * wireVARIANT / BSTR ([MS-OAUT] 2.2.29, 2.2.23)
 *
 * wireVARIANTStr is 8-aligned: clSize u32 (quad-words of the whole
 * marshalled variant, its BSTR / interface payload included);
 * rpcReserved u32 (0); vt u16; wReserved1..3 u16; then the union's
 * u32 discriminant (== vt) and the arm aligned to its OWN type
 * (1/2/4/8). A BSTR arm is a unique pointer whose FLAGGED_WORD_BLOB
 * {conformance = chars; fFlags = byte length (0xFFFFFFFF: NULL BSTR);
 * clSize = chars; u16 data[]} follows the flat part directly.
 * ------------------------------------------------------------------ */

typedef struct DcomBstr
{
    const unsigned char* data; /* UTF-16LE bytes */
    unsigned bytes;            /* the BSTR's byte length */
    int is_null;
} DcomBstr;

typedef struct DcomVariant
{
    unsigned vt;
    unsigned char raw[8];     /* scalar payload, little-endian */
    DcomBstr bstr;            /* VT_BSTR */
    const unsigned char* itf; /* VT_UNKNOWN / VT_DISPATCH: OBJREF bytes (decode) */
    unsigned itf_len;         /* 0 with itf NULL: a NULL interface pointer */
} DcomVariant;

/* Payload bytes of a scalar VARTYPE; 0 for EMPTY / NULL; -1 for the
 * non-scalar (BSTR, interface) and unsupported types. */
static inline int DcomVtScalarSize(unsigned vt)
{
    switch (vt)
    {
    case DCOM_VT_EMPTY:
    case DCOM_VT_NULL:
        return 0;
    case DCOM_VT_I1:
    case DCOM_VT_UI1:
        return 1;
    case DCOM_VT_I2:
    case DCOM_VT_UI2:
    case DCOM_VT_BOOL:
        return 2;
    case DCOM_VT_I4:
    case DCOM_VT_UI4:
    case DCOM_VT_INT:
    case DCOM_VT_UINT:
    case DCOM_VT_R4:
    case DCOM_VT_ERROR:
        return 4;
    case DCOM_VT_I8:
    case DCOM_VT_UI8:
    case DCOM_VT_R8:
    case DCOM_VT_CY:
    case DCOM_VT_DATE:
        return 8;
    default:
        return -1;
    }
}

static inline int DcomVtSupported(unsigned vt)
{
    return DcomVtScalarSize(vt) >= 0 || vt == DCOM_VT_BSTR || vt == DCOM_VT_DISPATCH || vt == DCOM_VT_UNKNOWN;
}

static inline void DcomPutBstrBlob(RpcNdrWriter* w, const DcomBstr* b)
{
    const unsigned chars = b->is_null ? 0u : (b->bytes + 1u) / 2u;
    RpcNdrWU32(w, chars);
    RpcNdrWU32(w, b->is_null ? 0xFFFFFFFFu : b->bytes);
    RpcNdrWU32(w, chars);
    if (chars == 0)
        return;
    unsigned char* p = RpcNdrWSpace(w, 2u * chars);
    if (p != 0)
    {
        RpcMemCopy(p, b->data, b->bytes);
        if ((b->bytes & 1u) != 0)
            p[b->bytes] = 0;
    }
}

/* Encode one VARIANT as the pointee of its wireVARIANT pointer.
 * Interface pointers can only be sent as NULL (DuetOS exports no
 * objects); the caller rejects a non-NULL one before encoding. */
static inline void DcomPutVariant(RpcNdrWriter* w, const DcomVariant* v)
{
    RpcNdrWAlign(w, 8);
    const unsigned start = w->len;
    unsigned char* cl = RpcNdrWSpace(w, 4);
    RpcNdrWU32(w, 0); /* rpcReserved */
    RpcNdrWU16(w, v->vt);
    RpcNdrWU16(w, 0);
    RpcNdrWU16(w, 0);
    RpcNdrWU16(w, 0);
    RpcNdrWU32(w, v->vt); /* union discriminant */
    const int sz = DcomVtScalarSize(v->vt);
    if (sz == 0)
    {
        /* VT_EMPTY / VT_NULL: the union arm is empty. */
    }
    else if (sz == 1)
        RpcNdrWU8(w, v->raw[0]);
    else if (sz == 2)
        RpcNdrWU16(w, RpcLe16(v->raw));
    else if (sz == 4)
        RpcNdrWU32(w, RpcLe32(v->raw));
    else if (sz == 8)
        RpcNdrWU64(w, RpcLe32(v->raw), RpcLe32(v->raw + 4));
    else if (v->vt == DCOM_VT_BSTR)
    {
        RpcNdrWU32(w, 0x00020008u); /* wireBSTR referent */
        DcomPutBstrBlob(w, &v->bstr);
    }
    else
        RpcNdrWU32(w, 0); /* NULL interface pointer */
    if (cl != 0 && !w->overflow)
        RpcPutLe32(cl, (w->len - start + 7u) / 8u);
}

/* FLAGGED_WORD_BLOB after a non-NULL wireBSTR referent. */
static inline void DcomGetBstrBlob(RpcNdrReader* r, DcomBstr* b)
{
    const unsigned conf = RpcNdrRU32(r);
    const unsigned flags = RpcNdrRU32(r);
    const unsigned chars = RpcNdrRU32(r);
    b->data = 0;
    b->bytes = 0;
    b->is_null = 0;
    if (r->bad || conf != chars || chars > 0x7FFFFFFFu)
    {
        r->bad = 1;
        return;
    }
    b->data = RpcNdrRTake(r, 2u * chars);
    if (b->data == 0)
        return;
    if (flags == 0xFFFFFFFFu && chars == 0)
        b->is_null = 1;
    else if (flags <= 2u * chars && flags + 1u >= 2u * chars)
        b->bytes = flags;
    else
        b->bytes = 2u * chars;
}

static inline unsigned DcomGetVariant(RpcNdrReader* r, DcomVariant* v)
{
    RpcMemZero(v, (unsigned)sizeof(*v));
    RpcNdrRAlign(r, 8);
    (void)RpcNdrRU32(r); /* clSize: never trusted for bounds */
    (void)RpcNdrRU32(r);
    v->vt = RpcNdrRU16(r);
    (void)RpcNdrRU16(r);
    (void)RpcNdrRU16(r);
    (void)RpcNdrRU16(r);
    const unsigned disc = RpcNdrRU32(r);
    if (r->bad || disc != v->vt)
        return RPC32_X_BAD_STUB_DATA;
    const int sz = DcomVtScalarSize(v->vt);
    if (sz == 0)
    {
        /* VT_EMPTY / VT_NULL: no arm. */
    }
    else if (sz == 1)
        v->raw[0] = (unsigned char)RpcNdrRU8(r);
    else if (sz == 2)
        RpcPutLe16(v->raw, RpcNdrRU16(r));
    else if (sz == 4)
        RpcPutLe32(v->raw, RpcNdrRU32(r));
    else if (sz == 8)
    {
        unsigned lo = 0;
        unsigned hi = 0;
        RpcNdrRU64(r, &lo, &hi);
        RpcPutLe32(v->raw, lo);
        RpcPutLe32(v->raw + 4, hi);
    }
    else if (v->vt == DCOM_VT_BSTR)
    {
        if (RpcNdrRU32(r) != 0)
            DcomGetBstrBlob(r, &v->bstr);
        else
            v->bstr.is_null = 1;
    }
    else if (v->vt == DCOM_VT_DISPATCH || v->vt == DCOM_VT_UNKNOWN)
    {
        if (RpcNdrRU32(r) != 0)
        {
            v->itf = DcomGetMIfPtr(r, &v->itf_len);
            if (v->itf == 0 || v->itf_len == 0)
                r->bad = 1;
        }
    }
    else
        return RPC32_S_UNSUPPORTED_TYPE;
    return r->bad ? RPC32_X_BAD_STUB_DATA : RPC32_S_OK;
}

/* ------------------------------------------------------------------
 * IDispatch over ORPC ([MS-OAUT] 3.1.4)
 * ------------------------------------------------------------------ */

static inline void DcomEncodeOrpcOnly(RpcNdrWriter* w, const RpcUuid* cid)
{
    DcomPutOrpcThis(w, cid);
}

/* GetTypeInfoCount response: ORPCTHAT; UINT; HRESULT. */
static inline unsigned DcomDecodeGetTypeInfoCount(const unsigned char* stub, unsigned n, unsigned* count, unsigned* hr)
{
    RpcNdrReader r;
    RpcNdrRInit(&r, stub, n);
    DcomSkipOrpcThat(&r);
    *count = RpcNdrRU32(&r);
    *hr = RpcNdrRU32(&r);
    if (r.bad || RpcNdrRRemaining(&r) != 0)
        return RPC32_X_BAD_STUB_DATA;
    return RPC32_S_OK;
}

/* GetIDsOfNames: ORPCTHIS; riid (IID_NULL); [size_is(cNames)]
 * LPOLESTR* (conformance, referents, then each conformant-varying
 * string incl. its NUL); cNames; lcid. names[i] point at UTF-16LE
 * bytes of name_chars[i] characters (NUL excluded). */
static inline void DcomEncodeGetIDsOfNames(RpcNdrWriter* w, const RpcUuid* cid, const unsigned char* const* names,
                                           const unsigned* name_chars, unsigned n, unsigned lcid)
{
    RpcUuid nil;
    RpcMemZero(&nil, (unsigned)sizeof(nil));
    DcomPutOrpcThis(w, cid);
    RpcNdrWUuid(w, &nil);
    RpcNdrWU32(w, n);
    for (unsigned i = 0; i < n; ++i)
        RpcNdrWU32(w, 0x00020000u + 4u * i);
    for (unsigned i = 0; i < n; ++i)
    {
        RpcNdrWU32(w, name_chars[i] + 1u);
        RpcNdrWU32(w, 0);
        RpcNdrWU32(w, name_chars[i] + 1u);
        RpcNdrWBytes(w, names[i], 2u * name_chars[i]);
        RpcNdrWU16(w, 0);
    }
    RpcNdrWU32(w, n);
    RpcNdrWU32(w, lcid);
}

static inline unsigned DcomDecodeGetIDsOfNames(const unsigned char* stub, unsigned n, unsigned count, unsigned* dispids,
                                               unsigned* hr)
{
    RpcNdrReader r;
    RpcNdrRInit(&r, stub, n);
    DcomSkipOrpcThat(&r);
    if (RpcNdrRU32(&r) != count)
        r.bad = 1;
    for (unsigned i = 0; i < count && !r.bad; ++i)
        dispids[i] = RpcNdrRU32(&r);
    *hr = RpcNdrRU32(&r);
    if (r.bad || RpcNdrRRemaining(&r) != 0)
        return RPC32_X_BAD_STUB_DATA;
    return RPC32_S_OK;
}

/* Invoke (RemoteInvoke): ORPCTHIS; dispIdMember; riid (IID_NULL);
 * lcid; dwFlags; DISPPARAMS {rgvarg*, rgdispidNamedArgs*, cArgs,
 * cNamedArgs} + its deferred arrays; cVarRef (0); rgVarRefIdx[0];
 * rgVarRef[0]. Every args[i] must be a DcomVtSupported type. */
static inline void DcomEncodeInvoke(RpcNdrWriter* w, const RpcUuid* cid, unsigned dispid, unsigned lcid, unsigned flags,
                                    const DcomVariant* args, unsigned n_args, const unsigned* named, unsigned n_named)
{
    RpcUuid nil;
    RpcMemZero(&nil, (unsigned)sizeof(nil));
    DcomPutOrpcThis(w, cid);
    RpcNdrWU32(w, dispid);
    RpcNdrWUuid(w, &nil);
    RpcNdrWU32(w, lcid);
    RpcNdrWU32(w, flags);
    RpcNdrWU32(w, n_args != 0 ? 0x00020000u : 0u);
    RpcNdrWU32(w, n_named != 0 ? 0x00020004u : 0u);
    RpcNdrWU32(w, n_args);
    RpcNdrWU32(w, n_named);
    if (n_args != 0)
    {
        RpcNdrWU32(w, n_args);
        for (unsigned i = 0; i < n_args; ++i)
            RpcNdrWU32(w, 0x00020010u + 4u * i);
        for (unsigned i = 0; i < n_args; ++i)
            DcomPutVariant(w, &args[i]);
    }
    if (n_named != 0)
    {
        RpcNdrWU32(w, n_named);
        for (unsigned i = 0; i < n_named; ++i)
            RpcNdrWU32(w, named[i]);
    }
    RpcNdrWU32(w, 0); /* cVarRef */
    RpcNdrWU32(w, 0); /* rgVarRefIdx conformance */
    RpcNdrWU32(w, 0); /* rgVarRef conformance */
}

typedef struct DcomExcepInfo
{
    unsigned code;
    unsigned help_context;
    unsigned scode;
    DcomBstr source;
    DcomBstr description;
    DcomBstr help_file;
} DcomExcepInfo;

typedef struct DcomInvokeResult
{
    DcomVariant result;
    DcomExcepInfo excep;
    unsigned arg_err;
    unsigned hr;
} DcomInvokeResult;

/* Response: ORPCTHAT; VARIANT (wire pointer + pointee); EXCEPINFO
 * {wCode, wReserved, 3 x wireBSTR, dwHelpContext, pvReserved,
 * pfnDeferredFillIn, scode} + its BSTR blobs; puArgErr; rgVarRef
 * (conformance must be 0: no by-ref args are sent); HRESULT. */
static inline unsigned DcomDecodeInvoke(const unsigned char* stub, unsigned n, DcomInvokeResult* out)
{
    RpcMemZero(out, (unsigned)sizeof(*out));
    RpcNdrReader r;
    RpcNdrRInit(&r, stub, n);
    DcomSkipOrpcThat(&r);
    unsigned st = RPC32_S_OK;
    if (RpcNdrRU32(&r) != 0)
        st = DcomGetVariant(&r, &out->result);
    if (st != RPC32_S_OK)
        return st;
    RpcNdrRAlign(&r, 4); /* EXCEPINFO is a 4-aligned struct even though it opens with a WORD */
    out->excep.code = RpcNdrRU16(&r);
    (void)RpcNdrRU16(&r);
    const unsigned src = RpcNdrRU32(&r);
    const unsigned desc = RpcNdrRU32(&r);
    const unsigned help = RpcNdrRU32(&r);
    out->excep.help_context = RpcNdrRU32(&r);
    (void)RpcNdrRU32(&r);
    (void)RpcNdrRU32(&r);
    out->excep.scode = RpcNdrRU32(&r);
    out->excep.source.is_null = 1;
    out->excep.description.is_null = 1;
    out->excep.help_file.is_null = 1;
    if (src != 0)
        DcomGetBstrBlob(&r, &out->excep.source);
    if (desc != 0)
        DcomGetBstrBlob(&r, &out->excep.description);
    if (help != 0)
        DcomGetBstrBlob(&r, &out->excep.help_file);
    out->arg_err = RpcNdrRU32(&r);
    if (RpcNdrRU32(&r) != 0)
        r.bad = 1;
    out->hr = RpcNdrRU32(&r);
    if (r.bad || RpcNdrRRemaining(&r) != 0)
    {
        RpcMemZero(out, (unsigned)sizeof(*out));
        return RPC32_X_BAD_STUB_DATA;
    }
    return RPC32_S_OK;
}

#endif /* DUETOS_OLE32_32_DCOM_H */
