/*
 * userland/libs/rpcrt4_32/rpcrt4_32_ndr.h
 *
 * Freestanding pure-logic core of the DuetOS MS-RPCE client: NDR20
 * (little-endian, ASCII, IEEE) octet-stream writer/reader, the
 * connection-oriented (ncacn_ip_tcp) PDU codecs (bind / alter_context
 * / bind_ack / bind_nak / request / response / fault), and the
 * endpoint-mapper tower + ept_map stub codecs.
 *
 * No syscalls, no globals, no allocation, no libc. Every decoder works
 * on a caller buffer with explicit bounds and treats the bytes as
 * hostile: each read is length-checked and a failed read makes the
 * reader sticky-bad, so a decoder can run to the end and check one
 * flag. Shared by rpcrt4_32 (the i386 rpcrt4.dll) and ole32_32 (DCOM),
 * and by the hosted unit tests, so it is plain C that also compiles as
 * C++ (no implicit void* conversions, explicit narrowing casts).
 *
 * Layout references: [C706] chapter 12 (CO PDUs), chapter 14 (NDR),
 * appendix L (protocol towers); [MS-RPCE] 2.2.2 / 2.2.4 (PDU structs,
 * MUST_RECV_FRAG_SIZE). Only the little-endian NDR20 transfer syntax
 * is spoken; a big-endian or non-IEEE peer is refused.
 */

#ifndef DUETOS_RPCRT4_32_NDR_H
#define DUETOS_RPCRT4_32_NDR_H

/* ------------------------------------------------------------------
 * Win32 RPC status codes (winerror.h values).
 * ------------------------------------------------------------------ */
#define RPC32_S_OK 0u
#define RPC32_S_ACCESS_DENIED 5u
#define RPC32_S_OUT_OF_MEMORY 14u
#define RPC32_S_INVALID_ARG 87u
#define RPC32_S_INVALID_STRING_BINDING 1700u
#define RPC32_S_WRONG_KIND_OF_BINDING 1701u
#define RPC32_S_INVALID_BINDING 1702u
#define RPC32_S_PROTSEQ_NOT_SUPPORTED 1703u
#define RPC32_S_INVALID_STRING_UUID 1705u
#define RPC32_S_INVALID_ENDPOINT_FORMAT 1706u
#define RPC32_S_INVALID_NET_ADDR 1707u
#define RPC32_S_NO_ENDPOINT_FOUND 1708u
#define RPC32_S_UNKNOWN_IF 1717u
#define RPC32_S_SERVER_UNAVAILABLE 1722u
#define RPC32_S_SERVER_TOO_BUSY 1723u
#define RPC32_S_CALL_FAILED 1726u
#define RPC32_S_CALL_FAILED_DNE 1727u
#define RPC32_S_PROTOCOL_ERROR 1728u
#define RPC32_S_UNSUPPORTED_TRANS_SYN 1730u
#define RPC32_S_UNSUPPORTED_TYPE 1732u
#define RPC32_S_PROCNUM_OUT_OF_RANGE 1745u
#define RPC32_S_UNKNOWN_AUTHN_SERVICE 1747u
#define EPT32_S_NOT_REGISTERED 1753u
#define RPC32_X_BAD_STUB_DATA 1783u
#define RPC32_S_UNSUPPORTED_AUTHN_LEVEL 1821u

/* NCA status codes a fault PDU may carry instead of a Win32 code. */
#define RPC32_NCA_OP_RNG_ERROR 0x1C010002u
#define RPC32_NCA_UNK_IF 0x1C010003u
#define RPC32_NCA_PROTO_ERROR 0x1C01000Bu

/* RPC_C_AUTHN_LEVEL_* and RPC_C_AUTHN_* (rpcdce.h). */
#define RPC32_C_AUTHN_LEVEL_DEFAULT 0u
#define RPC32_C_AUTHN_LEVEL_NONE 1u
#define RPC32_C_AUTHN_NONE 0u
#define RPC32_C_AUTHN_DEFAULT 0xFFFFFFFFu

/* ------------------------------------------------------------------
 * UUID / syntax identifiers
 * ------------------------------------------------------------------ */

typedef struct RpcUuid
{
    unsigned Data1;
    unsigned short Data2;
    unsigned short Data3;
    unsigned char Data4[8];
} RpcUuid;

/* p_syntax_id_t: if_uuid + if_version (major in the low 16 bits). */
typedef struct RpcSyntaxId
{
    RpcUuid uuid;
    unsigned short ver_major;
    unsigned short ver_minor;
} RpcSyntaxId;

/* 8a885d04-1ceb-11c9-9fe8-08002b104860 v2.0 - NDR20. */
#define RPC32_NDR20_SYNTAX_INIT                                                                                        \
    {                                                                                                                  \
        {0x8A885D04u, 0x1CEBu, 0x11C9u, {0x9Fu, 0xE8u, 0x08u, 0x00u, 0x2Bu, 0x10u, 0x48u, 0x60u}}, 2u, 0u              \
    }
/* e1af8308-5d1f-11c9-91a4-08002b14a0fa v3.0 - the endpoint mapper. */
#define RPC32_EPM_SYNTAX_INIT                                                                                          \
    {                                                                                                                  \
        {0xE1AF8308u, 0x5D1Fu, 0x11C9u, {0x91u, 0xA4u, 0x08u, 0x00u, 0x2Bu, 0x14u, 0xA0u, 0xFAu}}, 3u, 0u              \
    }

static inline void RpcMemZero(void* p, unsigned n)
{
    unsigned char* b = (unsigned char*)p;
    for (unsigned i = 0; i < n; ++i)
        b[i] = 0;
}

static inline void RpcMemCopy(void* d, const void* s, unsigned n)
{
    unsigned char* db = (unsigned char*)d;
    const unsigned char* sb = (const unsigned char*)s;
    for (unsigned i = 0; i < n; ++i)
        db[i] = sb[i];
}

static inline int RpcUuidEq(const RpcUuid* a, const RpcUuid* b)
{
    if (a->Data1 != b->Data1 || a->Data2 != b->Data2 || a->Data3 != b->Data3)
        return 0;
    for (unsigned i = 0; i < 8; ++i)
    {
        if (a->Data4[i] != b->Data4[i])
            return 0;
    }
    return 1;
}

static inline int RpcUuidIsNil(const RpcUuid* a)
{
    if (a->Data1 != 0 || a->Data2 != 0 || a->Data3 != 0)
        return 0;
    for (unsigned i = 0; i < 8; ++i)
    {
        if (a->Data4[i] != 0)
            return 0;
    }
    return 1;
}

static inline void RpcUuidCopy(RpcUuid* d, const RpcUuid* s)
{
    d->Data1 = s->Data1;
    d->Data2 = s->Data2;
    d->Data3 = s->Data3;
    for (unsigned i = 0; i < 8; ++i)
        d->Data4[i] = s->Data4[i];
}

static inline int RpcSyntaxEq(const RpcSyntaxId* a, const RpcSyntaxId* b)
{
    return RpcUuidEq(&a->uuid, &b->uuid) && a->ver_major == b->ver_major && a->ver_minor == b->ver_minor;
}

static inline unsigned RpcLe16(const unsigned char* p)
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8);
}

static inline unsigned RpcLe32(const unsigned char* p)
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8) | ((unsigned)p[2] << 16) | ((unsigned)p[3] << 24);
}

static inline void RpcPutLe16(unsigned char* p, unsigned v)
{
    p[0] = (unsigned char)(v & 0xFFu);
    p[1] = (unsigned char)((v >> 8) & 0xFFu);
}

static inline void RpcPutLe32(unsigned char* p, unsigned v)
{
    p[0] = (unsigned char)(v & 0xFFu);
    p[1] = (unsigned char)((v >> 8) & 0xFFu);
    p[2] = (unsigned char)((v >> 16) & 0xFFu);
    p[3] = (unsigned char)((v >> 24) & 0xFFu);
}

/* UUID in NDR / DCE little-endian byte order (16 bytes). */
static inline void RpcUuidToBytes(const RpcUuid* u, unsigned char* p)
{
    RpcPutLe32(p, u->Data1);
    RpcPutLe16(p + 4, u->Data2);
    RpcPutLe16(p + 6, u->Data3);
    for (unsigned i = 0; i < 8; ++i)
        p[8 + i] = u->Data4[i];
}

static inline void RpcUuidFromBytes(RpcUuid* u, const unsigned char* p)
{
    u->Data1 = RpcLe32(p);
    u->Data2 = (unsigned short)RpcLe16(p + 4);
    u->Data3 = (unsigned short)RpcLe16(p + 6);
    for (unsigned i = 0; i < 8; ++i)
        u->Data4[i] = p[8 + i];
}

/* ------------------------------------------------------------------
 * NDR octet-stream writer.
 *
 * A writer with buf == NULL is a sizing pass: every put advances
 * `len` without storing, so an encoder can be run once to size its
 * output and once to fill it. `overflow` is sticky.
 * ------------------------------------------------------------------ */

typedef struct RpcNdrWriter
{
    unsigned char* buf;
    unsigned cap;
    unsigned len;
    int overflow;
} RpcNdrWriter;

static inline void RpcNdrWInit(RpcNdrWriter* w, unsigned char* buf, unsigned cap)
{
    w->buf = buf;
    w->cap = (buf != 0) ? cap : 0xFFFFFFFFu;
    w->len = 0;
    w->overflow = 0;
}

/* Reserve n bytes. Returns the write position, or NULL on overflow
 * and in a sizing pass. */
static inline unsigned char* RpcNdrWSpace(RpcNdrWriter* w, unsigned n)
{
    if (w->overflow || n > w->cap - w->len)
    {
        w->overflow = 1;
        return 0;
    }
    unsigned char* p = (w->buf != 0) ? w->buf + w->len : 0;
    w->len += n;
    return p;
}

static inline void RpcNdrWAlign(RpcNdrWriter* w, unsigned a)
{
    const unsigned pad = (a - (w->len & (a - 1u))) & (a - 1u);
    unsigned char* p = RpcNdrWSpace(w, pad);
    if (p != 0)
        RpcMemZero(p, pad);
}

static inline void RpcNdrWU8(RpcNdrWriter* w, unsigned v)
{
    unsigned char* p = RpcNdrWSpace(w, 1);
    if (p != 0)
        p[0] = (unsigned char)(v & 0xFFu);
}

static inline void RpcNdrWU16(RpcNdrWriter* w, unsigned v)
{
    RpcNdrWAlign(w, 2);
    unsigned char* p = RpcNdrWSpace(w, 2);
    if (p != 0)
        RpcPutLe16(p, v);
}

static inline void RpcNdrWU32(RpcNdrWriter* w, unsigned v)
{
    RpcNdrWAlign(w, 4);
    unsigned char* p = RpcNdrWSpace(w, 4);
    if (p != 0)
        RpcPutLe32(p, v);
}

/* hyper as two 32-bit halves, 8-aligned. */
static inline void RpcNdrWU64(RpcNdrWriter* w, unsigned lo, unsigned hi)
{
    RpcNdrWAlign(w, 8);
    unsigned char* p = RpcNdrWSpace(w, 8);
    if (p != 0)
    {
        RpcPutLe32(p, lo);
        RpcPutLe32(p + 4, hi);
    }
}

static inline void RpcNdrWBytes(RpcNdrWriter* w, const void* src, unsigned n)
{
    unsigned char* p = RpcNdrWSpace(w, n);
    if (p != 0 && n != 0)
        RpcMemCopy(p, src, n);
}

/* GUID: 4-aligned struct {u32, u16, u16, u8[8]}. */
static inline void RpcNdrWUuid(RpcNdrWriter* w, const RpcUuid* u)
{
    RpcNdrWAlign(w, 4);
    unsigned char* p = RpcNdrWSpace(w, 16);
    if (p != 0)
        RpcUuidToBytes(u, p);
}

/* ------------------------------------------------------------------
 * NDR octet-stream reader. Invariant: off <= len. `bad` is sticky and
 * every read after it returns zeros.
 * ------------------------------------------------------------------ */

typedef struct RpcNdrReader
{
    const unsigned char* buf;
    unsigned len;
    unsigned off;
    int bad;
} RpcNdrReader;

static inline void RpcNdrRInit(RpcNdrReader* r, const unsigned char* buf, unsigned len)
{
    r->buf = buf;
    r->len = len;
    r->off = 0;
    r->bad = 0;
}

static inline const unsigned char* RpcNdrRTake(RpcNdrReader* r, unsigned n)
{
    if (r->bad || n > r->len - r->off)
    {
        r->bad = 1;
        return 0;
    }
    const unsigned char* p = r->buf + r->off;
    r->off += n;
    return p;
}

static inline unsigned RpcNdrRRemaining(const RpcNdrReader* r)
{
    return r->bad ? 0u : r->len - r->off;
}

static inline void RpcNdrRAlign(RpcNdrReader* r, unsigned a)
{
    const unsigned pad = (a - (r->off & (a - 1u))) & (a - 1u);
    (void)RpcNdrRTake(r, pad);
}

static inline unsigned RpcNdrRU8(RpcNdrReader* r)
{
    const unsigned char* p = RpcNdrRTake(r, 1);
    return (p != 0) ? (unsigned)p[0] : 0u;
}

static inline unsigned RpcNdrRU16(RpcNdrReader* r)
{
    RpcNdrRAlign(r, 2);
    const unsigned char* p = RpcNdrRTake(r, 2);
    return (p != 0) ? RpcLe16(p) : 0u;
}

static inline unsigned RpcNdrRU32(RpcNdrReader* r)
{
    RpcNdrRAlign(r, 4);
    const unsigned char* p = RpcNdrRTake(r, 4);
    return (p != 0) ? RpcLe32(p) : 0u;
}

static inline void RpcNdrRU64(RpcNdrReader* r, unsigned* lo, unsigned* hi)
{
    RpcNdrRAlign(r, 8);
    const unsigned char* p = RpcNdrRTake(r, 8);
    *lo = (p != 0) ? RpcLe32(p) : 0u;
    *hi = (p != 0) ? RpcLe32(p + 4) : 0u;
}

static inline void RpcNdrRUuid(RpcNdrReader* r, RpcUuid* u)
{
    RpcNdrRAlign(r, 4);
    const unsigned char* p = RpcNdrRTake(r, 16);
    if (p != 0)
        RpcUuidFromBytes(u, p);
    else
        RpcMemZero(u, (unsigned)sizeof(*u));
}

/* ------------------------------------------------------------------
 * Connection-oriented PDUs ([C706] 12.6, [MS-RPCE] 2.2.2.13)
 * ------------------------------------------------------------------ */

#define RPC32_CO_HDR_LEN 16u
#define RPC32_PT_REQUEST 0u
#define RPC32_PT_RESPONSE 2u
#define RPC32_PT_FAULT 3u
#define RPC32_PT_BIND 11u
#define RPC32_PT_BIND_ACK 12u
#define RPC32_PT_BIND_NAK 13u
#define RPC32_PT_ALTER_CONTEXT 14u
#define RPC32_PT_ALTER_CONTEXT_RESP 15u
#define RPC32_PT_SHUTDOWN 17u

#define RPC32_PFC_FIRST_FRAG 0x01u
#define RPC32_PFC_LAST_FRAG 0x02u
#define RPC32_PFC_DID_NOT_EXECUTE 0x20u
#define RPC32_PFC_OBJECT_UUID 0x80u

/* [MS-RPCE] 3.3.3.5.4: every implementation accepts fragments of at
 * least this size; a peer advertising less is broken. */
#define RPC32_CO_MUST_RECV_FRAG 1432u
/* What DuetOS advertises for both directions on ncacn_ip_tcp. */
#define RPC32_CO_FRAG_SIZE 5840u

typedef struct RpcCoHeader
{
    unsigned ptype;
    unsigned flags;
    unsigned frag_len;
    unsigned auth_len;
    unsigned call_id;
} RpcCoHeader;

/* Common 16-byte header. drep {0x10,0,0,0}: little-endian integers,
 * ASCII characters, IEEE floating point. */
static inline void RpcCoPutHeader(unsigned char* p, unsigned ptype, unsigned flags, unsigned frag_len, unsigned call_id)
{
    p[0] = 5;
    p[1] = 0;
    p[2] = (unsigned char)ptype;
    p[3] = (unsigned char)flags;
    p[4] = 0x10;
    p[5] = 0;
    p[6] = 0;
    p[7] = 0;
    RpcPutLe16(p + 8, frag_len);
    RpcPutLe16(p + 10, 0); /* auth_length: no authentication */
    RpcPutLe32(p + 12, call_id);
}

/* Validate a received common header. `n` is the number of bytes
 * available (at least the 16 header bytes). */
static inline unsigned RpcCoParseHeader(const unsigned char* p, unsigned n, RpcCoHeader* h)
{
    if (n < RPC32_CO_HDR_LEN)
        return RPC32_S_PROTOCOL_ERROR;
    if (p[0] != 5 || p[1] > 1)
        return RPC32_S_PROTOCOL_ERROR;
    /* Only little-endian / ASCII / IEEE peers. */
    if ((p[4] & 0xF0u) != 0x10u || (p[4] & 0x0Fu) != 0 || p[5] != 0)
        return RPC32_S_UNSUPPORTED_TYPE;
    h->ptype = p[2];
    h->flags = p[3];
    h->frag_len = RpcLe16(p + 8);
    h->auth_len = RpcLe16(p + 10);
    h->call_id = RpcLe32(p + 12);
    if (h->frag_len < RPC32_CO_HDR_LEN)
        return RPC32_S_PROTOCOL_ERROR;
    /* An auth trailer is 8 bytes of sec_trailer plus auth_len. */
    if (h->auth_len != 0 && h->auth_len + 8u > h->frag_len - RPC32_CO_HDR_LEN)
        return RPC32_S_PROTOCOL_ERROR;
    return RPC32_S_OK;
}

static inline void RpcNdrWSyntax(RpcNdrWriter* w, const RpcSyntaxId* s)
{
    RpcNdrWUuid(w, &s->uuid);
    RpcNdrWU16(w, s->ver_major);
    RpcNdrWU16(w, s->ver_minor);
}

static inline void RpcNdrRSyntax(RpcNdrReader* r, RpcSyntaxId* s)
{
    RpcNdrRUuid(r, &s->uuid);
    s->ver_major = (unsigned short)RpcNdrRU16(r);
    s->ver_minor = (unsigned short)RpcNdrRU16(r);
}

#define RPC32_CO_BIND_LEN 72u

/* bind (ptype 11) or alter_context (ptype 14) carrying one
 * presentation context: `abstract` over NDR20. Always 72 bytes:
 * header(16) + max_xmit/max_recv/assoc(8) + context list head(4) +
 * p_cont_elem_t {ctx_id u16, n_transfer_syn u8, reserved u8,
 * abstract_syntax(20), transfer_syntax(20)}. Returns the length, 0
 * when cap is short. */
static inline unsigned RpcCoEncodeBind(unsigned char* out, unsigned cap, unsigned ptype, unsigned call_id,
                                       unsigned max_xmit, unsigned max_recv, unsigned assoc_group, unsigned ctx_id,
                                       const RpcSyntaxId* abstract_syntax)
{
    const RpcSyntaxId ndr = RPC32_NDR20_SYNTAX_INIT;
    if (cap < RPC32_CO_BIND_LEN)
        return 0;
    RpcCoPutHeader(out, ptype, RPC32_PFC_FIRST_FRAG | RPC32_PFC_LAST_FRAG, RPC32_CO_BIND_LEN, call_id);
    RpcNdrWriter w;
    RpcNdrWInit(&w, out + RPC32_CO_HDR_LEN, cap - RPC32_CO_HDR_LEN);
    RpcNdrWU16(&w, max_xmit);
    RpcNdrWU16(&w, max_recv);
    RpcNdrWU32(&w, assoc_group);
    RpcNdrWU8(&w, 1); /* n_context_elem */
    RpcNdrWU8(&w, 0);
    RpcNdrWU16(&w, 0);
    RpcNdrWU16(&w, ctx_id);
    RpcNdrWU8(&w, 1); /* n_transfer_syn */
    RpcNdrWU8(&w, 0);
    RpcNdrWSyntax(&w, abstract_syntax);
    RpcNdrWSyntax(&w, &ndr);
    if (w.overflow || w.len + RPC32_CO_HDR_LEN != RPC32_CO_BIND_LEN)
        return 0;
    return RPC32_CO_BIND_LEN;
}

typedef struct RpcCoBindAck
{
    unsigned max_xmit;
    unsigned max_recv;
    unsigned assoc_group;
} RpcCoBindAck;

/* bind_ack (12) / alter_context_resp (15). `pdu` holds frag_len
 * bytes. Alignment of the result list is relative to the PDU start.
 * Returns RPC32_S_OK only when the first (only) presentation result
 * is an acceptance of NDR20. */
static inline unsigned RpcCoParseBindAck(const unsigned char* pdu, unsigned frag_len, RpcCoBindAck* out)
{
    const RpcSyntaxId ndr = RPC32_NDR20_SYNTAX_INIT;
    RpcNdrReader r;
    RpcNdrRInit(&r, pdu, frag_len);
    (void)RpcNdrRTake(&r, RPC32_CO_HDR_LEN);
    out->max_xmit = RpcNdrRU16(&r);
    out->max_recv = RpcNdrRU16(&r);
    out->assoc_group = RpcNdrRU32(&r);
    const unsigned sec_len = RpcNdrRU16(&r); /* port_any_t: length incl. NUL */
    (void)RpcNdrRTake(&r, sec_len);
    RpcNdrRAlign(&r, 4);
    const unsigned n_results = RpcNdrRU8(&r);
    (void)RpcNdrRU8(&r);
    (void)RpcNdrRU16(&r);
    if (r.bad || n_results == 0)
        return RPC32_S_PROTOCOL_ERROR;
    const unsigned result = RpcNdrRU16(&r);
    const unsigned reason = RpcNdrRU16(&r);
    RpcSyntaxId xfer;
    RpcNdrRSyntax(&r, &xfer);
    if (r.bad)
        return RPC32_S_PROTOCOL_ERROR;
    if (result != 0)
    {
        /* provider_rejection reasons ([C706] 12.6.3.1 p_provider_reason_t). */
        if (reason == 1u)
            return RPC32_S_UNKNOWN_IF;
        if (reason == 2u)
            return RPC32_S_UNSUPPORTED_TRANS_SYN;
        if (reason == 3u)
            return RPC32_S_SERVER_TOO_BUSY;
        return RPC32_S_CALL_FAILED_DNE;
    }
    if (!RpcSyntaxEq(&xfer, &ndr))
        return RPC32_S_UNSUPPORTED_TRANS_SYN;
    return RPC32_S_OK;
}

/* bind_nak (13): provider_reject_reason u16 at offset 16. */
static inline unsigned RpcCoParseBindNak(const unsigned char* pdu, unsigned frag_len)
{
    if (frag_len < RPC32_CO_HDR_LEN + 2u)
        return RPC32_S_PROTOCOL_ERROR;
    const unsigned reason = RpcLe16(pdu + RPC32_CO_HDR_LEN);
    if (reason == 1u || reason == 2u)
        return RPC32_S_SERVER_TOO_BUSY;
    if (reason == 4u)
        return RPC32_S_PROTOCOL_ERROR;
    if (reason == 8u)
        return RPC32_S_UNKNOWN_AUTHN_SERVICE;
    if (reason == 9u)
        return RPC32_S_ACCESS_DENIED;
    return RPC32_S_CALL_FAILED_DNE;
}

/* Request header: common(16) + alloc_hint u32 + p_cont_id u16 +
 * opnum u16 [+ object uuid 16]. Returns the header length (24 or 40);
 * stub data starts there, 8-aligned from the PDU start either way. */
static inline unsigned RpcCoPutRequestHeader(unsigned char* p, unsigned frag_len, unsigned flags, unsigned call_id,
                                             unsigned alloc_hint, unsigned ctx_id, unsigned opnum,
                                             const RpcUuid* object)
{
    RpcCoPutHeader(p, RPC32_PT_REQUEST, flags | (object != 0 ? RPC32_PFC_OBJECT_UUID : 0u), frag_len, call_id);
    RpcPutLe32(p + 16, alloc_hint);
    RpcPutLe16(p + 20, ctx_id);
    RpcPutLe16(p + 22, opnum);
    if (object == 0)
        return 24u;
    RpcUuidToBytes(object, p + 24);
    return 40u;
}

/* Stub bytes per request fragment for a negotiated fragment size: the
 * body is kept a multiple of 8 so NDR alignment survives the split. */
static inline unsigned RpcCoRequestChunk(unsigned frag_size, int has_object)
{
    const unsigned hdr = has_object ? 40u : 24u;
    if (frag_size <= hdr + 8u)
        return 0;
    return (frag_size - hdr) & ~7u;
}

/* Response (2): stub data at offset 24 up to the auth trailer. */
static inline unsigned RpcCoParseResponse(const unsigned char* pdu, const RpcCoHeader* h, unsigned* ctx_id,
                                          unsigned* stub_off, unsigned* stub_len)
{
    if (h->frag_len < 24u)
        return RPC32_S_PROTOCOL_ERROR;
    unsigned end = h->frag_len;
    if (h->auth_len != 0)
        end -= h->auth_len + 8u;
    if (end < 24u)
        return RPC32_S_PROTOCOL_ERROR;
    *ctx_id = RpcLe16(pdu + 20);
    *stub_off = 24u;
    *stub_len = end - 24u;
    return RPC32_S_OK;
}

/* Fault (3): status u32 at offset 24. Maps the NCA codes Windows
 * still emits to their Win32 equivalents; a zero status is reported
 * as a generic call failure so a fault never reads as success. */
static inline unsigned RpcCoParseFault(const unsigned char* pdu, const RpcCoHeader* h)
{
    if (h->frag_len < 28u)
        return RPC32_S_PROTOCOL_ERROR;
    const unsigned st = RpcLe32(pdu + 24);
    if (st == 0)
        return RPC32_S_CALL_FAILED;
    if (st == RPC32_NCA_OP_RNG_ERROR)
        return RPC32_S_PROCNUM_OUT_OF_RANGE;
    if (st == RPC32_NCA_UNK_IF)
        return RPC32_S_UNKNOWN_IF;
    if (st == RPC32_NCA_PROTO_ERROR)
        return RPC32_S_PROTOCOL_ERROR;
    return st;
}

/* ------------------------------------------------------------------
 * Protocol towers ([C706] appendix L) for ncacn_ip_tcp:
 *   floor_count u16, then per floor lhs_len u16, lhs, rhs_len u16, rhs
 *   1: 0x0D + if uuid + major u16      | minor u16
 *   2: 0x0D + NDR uuid + major u16     | minor u16
 *   3: 0x0B (RPC connection-oriented)  | minor version u16 (0)
 *   4: 0x07 (TCP)                      | port u16 BIG-endian
 *   5: 0x09 (IP)                       | IPv4 4 bytes network order
 * Everything except port / address is little-endian.
 * ------------------------------------------------------------------ */

#define RPC32_TOWER_TCP_LEN 75u

static inline void RpcTowerPutUuidFloor(RpcNdrWriter* w, const RpcSyntaxId* s)
{
    unsigned char* p = RpcNdrWSpace(w, 25);
    if (p == 0)
        return;
    RpcPutLe16(p, 19);
    p[2] = 0x0D;
    RpcUuidToBytes(&s->uuid, p + 3);
    RpcPutLe16(p + 19, s->ver_major);
    RpcPutLe16(p + 21, 2);
    RpcPutLe16(p + 23, s->ver_minor);
}

static inline unsigned RpcTowerEncodeTcp(unsigned char* out, unsigned cap, const RpcSyntaxId* iface, unsigned port,
                                         const unsigned char ip[4])
{
    const RpcSyntaxId ndr = RPC32_NDR20_SYNTAX_INIT;
    RpcNdrWriter w;
    RpcNdrWInit(&w, out, cap);
    unsigned char* p = RpcNdrWSpace(&w, 2);
    if (p != 0)
        RpcPutLe16(p, 5);
    RpcTowerPutUuidFloor(&w, iface);
    RpcTowerPutUuidFloor(&w, &ndr);
    static const unsigned char kF3[7] = {1, 0, 0x0B, 2, 0, 0, 0};
    RpcNdrWBytes(&w, kF3, 7);
    p = RpcNdrWSpace(&w, 7);
    if (p != 0)
    {
        p[0] = 1;
        p[1] = 0;
        p[2] = 0x07;
        p[3] = 2;
        p[4] = 0;
        p[5] = (unsigned char)((port >> 8) & 0xFFu);
        p[6] = (unsigned char)(port & 0xFFu);
    }
    p = RpcNdrWSpace(&w, 9);
    if (p != 0)
    {
        p[0] = 1;
        p[1] = 0;
        p[2] = 0x09;
        p[3] = 4;
        p[4] = 0;
        for (unsigned i = 0; i < 4; ++i)
            p[5 + i] = ip[i];
    }
    if (w.overflow)
        return 0;
    return w.len;
}

/* Decode an ncacn_ip_tcp tower. Fails (returns 0) on any malformed
 * floor or when the tower is not uuid/NDR/CO/TCP/IP. */
static inline int RpcTowerDecodeTcp(const unsigned char* t, unsigned n, RpcSyntaxId* iface, unsigned* port,
                                    unsigned char ip[4])
{
    const RpcSyntaxId ndr = RPC32_NDR20_SYNTAX_INIT;
    if (n < 2)
        return 0;
    const unsigned floors = RpcLe16(t);
    if (floors < 5)
        return 0;
    unsigned off = 2;
    int have_port = 0;
    int have_ip = 0;
    for (unsigned f = 0; f < floors; ++f)
    {
        if (n - off < 2)
            return 0;
        const unsigned lhs_len = RpcLe16(t + off);
        off += 2;
        if (lhs_len == 0 || lhs_len > n - off)
            return 0;
        const unsigned char* lhs = t + off;
        off += lhs_len;
        if (n - off < 2)
            return 0;
        const unsigned rhs_len = RpcLe16(t + off);
        off += 2;
        if (rhs_len > n - off)
            return 0;
        const unsigned char* rhs = t + off;
        off += rhs_len;
        if (f == 0 || f == 1)
        {
            if (lhs_len != 19 || lhs[0] != 0x0D || rhs_len != 2)
                return 0;
            RpcSyntaxId s;
            RpcUuidFromBytes(&s.uuid, lhs + 1);
            s.ver_major = (unsigned short)RpcLe16(lhs + 17);
            s.ver_minor = (unsigned short)RpcLe16(rhs);
            if (f == 0)
                *iface = s;
            else if (!RpcSyntaxEq(&s, &ndr))
                return 0;
        }
        else if (f == 2)
        {
            if (lhs_len != 1 || lhs[0] != 0x0B)
                return 0;
        }
        else if (lhs_len == 1 && lhs[0] == 0x07 && rhs_len == 2)
        {
            *port = ((unsigned)rhs[0] << 8) | (unsigned)rhs[1];
            have_port = 1;
        }
        else if (lhs_len == 1 && lhs[0] == 0x09 && rhs_len == 4)
        {
            for (unsigned i = 0; i < 4; ++i)
                ip[i] = rhs[i];
            have_ip = 1;
        }
    }
    return have_port && have_ip;
}

/* ------------------------------------------------------------------
 * ept_map (endpoint mapper opnum 3):
 *   [in, ptr] UUID* obj; [in, ptr] twr_p_t map_tower;
 *   [in, out] ept_lookup_handle_t* entry_handle; [in] u32 max_towers;
 *   [out] u32* num_towers; [out, size_is(max_towers),
 *   length_is(*num_towers)] twr_p_t ITowers[]; [out] error_status_t*
 * twr_t is a conformant struct {u32 tower_length; byte octets[]}.
 * ------------------------------------------------------------------ */

#define RPC32_EPT_MAP_OPNUM 3u
#define RPC32_EPT_MAX_TOWERS 4u

static inline unsigned RpcEptMapEncode(unsigned char* out, unsigned cap, const RpcSyntaxId* iface)
{
    static const unsigned char kAnyIp[4] = {0, 0, 0, 0};
    unsigned char tower[RPC32_TOWER_TCP_LEN];
    const unsigned tlen = RpcTowerEncodeTcp(tower, (unsigned)sizeof(tower), iface, 0, kAnyIp);
    if (tlen == 0)
        return 0;
    RpcNdrWriter w;
    RpcNdrWInit(&w, out, cap);
    RpcNdrWU32(&w, 0);    /* obj: NULL */
    RpcNdrWU32(&w, 1);    /* map_tower referent */
    RpcNdrWU32(&w, tlen); /* conformance (max_count) */
    RpcNdrWU32(&w, tlen); /* tower_length */
    RpcNdrWBytes(&w, tower, tlen);
    RpcNdrWAlign(&w, 4);
    unsigned char* h = RpcNdrWSpace(&w, 20); /* entry_handle: nil context handle */
    if (h != 0)
        RpcMemZero(h, 20);
    RpcNdrWU32(&w, RPC32_EPT_MAX_TOWERS);
    if (w.overflow)
        return 0;
    return w.len;
}

/* Decode the ept_map response and return the port of the first TCP
 * tower that names `iface`. The array conformance may not exceed the
 * RPC32_EPT_MAX_TOWERS the request asked for. */
static inline unsigned RpcEptMapDecode(const unsigned char* stub, unsigned n, const RpcSyntaxId* iface,
                                       unsigned* port_out)
{
    RpcNdrReader r;
    RpcNdrRInit(&r, stub, n);
    (void)RpcNdrRTake(&r, 20); /* entry_handle */
    const unsigned num_towers = RpcNdrRU32(&r);
    const unsigned max_count = RpcNdrRU32(&r);
    const unsigned offset = RpcNdrRU32(&r);
    const unsigned actual = RpcNdrRU32(&r);
    if (r.bad || max_count > RPC32_EPT_MAX_TOWERS || offset != 0 || actual > max_count || actual != num_towers)
        return RPC32_X_BAD_STUB_DATA;
    unsigned refs[RPC32_EPT_MAX_TOWERS];
    for (unsigned i = 0; i < actual; ++i)
        refs[i] = RpcNdrRU32(&r);
    int found = 0;
    unsigned found_port = 0;
    for (unsigned i = 0; i < actual && !r.bad; ++i)
    {
        if (refs[i] == 0)
            continue;
        int alias = 0; /* [ptr] full pointer seen before: no pointee follows */
        for (unsigned j = 0; j < i; ++j)
        {
            if (refs[j] == refs[i])
                alias = 1;
        }
        if (alias)
            continue;
        const unsigned conf = RpcNdrRU32(&r);
        const unsigned tlen = RpcNdrRU32(&r);
        if (r.bad || conf != tlen)
            return RPC32_X_BAD_STUB_DATA;
        const unsigned char* t = RpcNdrRTake(&r, tlen);
        if (t == 0)
            return RPC32_X_BAD_STUB_DATA;
        RpcNdrRAlign(&r, 4);
        RpcSyntaxId got;
        unsigned port = 0;
        unsigned char ip[4];
        if (!found && RpcTowerDecodeTcp(t, tlen, &got, &port, ip) && RpcSyntaxEq(&got, iface) && port != 0)
        {
            found = 1;
            found_port = port;
        }
    }
    const unsigned status = RpcNdrRU32(&r);
    if (r.bad)
        return RPC32_X_BAD_STUB_DATA;
    if (status != 0 || !found)
        return EPT32_S_NOT_REGISTERED;
    *port_out = found_port;
    return RPC32_S_OK;
}

#endif /* DUETOS_RPCRT4_32_NDR_H */
