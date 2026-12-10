/*
 * userland/libs/rpcrt4_32/rpcrt4_32_conn.h
 *
 * Connection-oriented MS-RPCE client state machine over an abstract
 * byte stream: presentation-context negotiation (bind, then
 * alter_context for every further interface on the association),
 * request fragmentation, response reassembly, fault mapping, and the
 * endpoint-mapper ept_map call. The byte stream and the allocator are
 * supplied by the caller through RpcCoIo, so the DLLs plug in the
 * SYS_SOCKET_OP socket and their heap, and the hosted tests plug in a
 * scripted peer. No syscalls, no globals.
 *
 * Authentication: none. RpcCoConnInit refuses every authentication
 * level above RPC_C_AUTHN_LEVEL_NONE with RPC_S_UNSUPPORTED_AUTHN_LEVEL
 * (DEFAULT resolves to NONE here), and a peer that answers with an
 * auth trailer is a protocol error, so an unauthenticated association
 * is never mistaken for an authenticated one.
 *
 * Ownership: an RpcCoConn owns its fragment buffer (RpcCoConnFini
 * releases it); response buffers returned by RpcCoCall belong to the
 * caller and are released with conn->io.release. Thread affinity:
 * none; one RpcCoConn must be driven by one thread at a time (the DLL
 * callers serialise with a per-connection lock). No function here
 * places more than ~200 bytes on the stack (the i386 DLLs link without
 * __chkstk).
 */

#ifndef DUETOS_RPCRT4_32_CONN_H
#define DUETOS_RPCRT4_32_CONN_H

#include "rpcrt4_32_ndr.h"

typedef struct RpcCoIo
{
    void* ctx;
    /* Write exactly n bytes. RPC32_S_OK or an RPC status. */
    unsigned (*send_all)(void* ctx, const unsigned char* p, unsigned n);
    /* Read exactly n bytes (n >= 1). RPC32_S_OK or an RPC status
     * (EOF, reset and timeout are all RPC32_S_CALL_FAILED). */
    unsigned (*recv_exact)(void* ctx, unsigned char* p, unsigned n);
    void* (*alloc)(void* ctx, unsigned n);
    void (*release)(void* ctx, void* p);
} RpcCoIo;

#define RPC32_CO_MAX_CONTEXTS 6u
/* Largest reassembled response stub accepted from a peer. */
#define RPC32_CO_MAX_STUB_OUT (1u << 20)
/* Initial reassembly buffer cap regardless of alloc_hint, so a hostile
 * alloc_hint cannot make a tiny response allocate a megabyte. */
#define RPC32_CO_INITIAL_STUB_CAP (64u * 1024u)

typedef struct RpcCoConn
{
    RpcCoIo io;
    unsigned xmit_frag; /* negotiated: largest fragment we may send */
    unsigned recv_frag; /* advertised: largest fragment we accept */
    unsigned assoc_group;
    unsigned next_call_id;
    unsigned n_ctx;
    RpcSyntaxId ctx_if[RPC32_CO_MAX_CONTEXTS]; /* ctx id == index */
    unsigned char* frag;                       /* recv_frag bytes */
} RpcCoConn;

static inline unsigned RpcCoConnInit(RpcCoConn* c, const RpcCoIo* io, unsigned authn_level)
{
    c->io = *io;
    c->frag = 0;
    c->n_ctx = 0;
    c->assoc_group = 0;
    c->next_call_id = 1;
    c->recv_frag = RPC32_CO_FRAG_SIZE;
    c->xmit_frag = RPC32_CO_FRAG_SIZE;
    if (authn_level != RPC32_C_AUTHN_LEVEL_DEFAULT && authn_level != RPC32_C_AUTHN_LEVEL_NONE)
        return RPC32_S_UNSUPPORTED_AUTHN_LEVEL;
    c->frag = (unsigned char*)c->io.alloc(c->io.ctx, RPC32_CO_FRAG_SIZE);
    if (c->frag == 0)
        return RPC32_S_OUT_OF_MEMORY;
    return RPC32_S_OK;
}

static inline void RpcCoConnFini(RpcCoConn* c)
{
    if (c->frag != 0)
        c->io.release(c->io.ctx, c->frag);
    c->frag = 0;
    c->n_ctx = 0;
}

/* Receive one whole PDU into c->frag. */
static inline unsigned RpcCoRecvPdu(RpcCoConn* c, RpcCoHeader* h)
{
    unsigned st = c->io.recv_exact(c->io.ctx, c->frag, RPC32_CO_HDR_LEN);
    if (st != RPC32_S_OK)
        return st;
    st = RpcCoParseHeader(c->frag, RPC32_CO_HDR_LEN, h);
    if (st != RPC32_S_OK)
        return st;
    if (h->frag_len > c->recv_frag)
        return RPC32_S_PROTOCOL_ERROR;
    /* No security context was negotiated, so no PDU may carry one. */
    if (h->auth_len != 0)
        return RPC32_S_PROTOCOL_ERROR;
    if (h->frag_len > RPC32_CO_HDR_LEN)
        st = c->io.recv_exact(c->io.ctx, c->frag + RPC32_CO_HDR_LEN, h->frag_len - RPC32_CO_HDR_LEN);
    return st;
}

/* Presentation context for `iface`, negotiating one if needed. */
static inline unsigned RpcCoEnsureContext(RpcCoConn* c, const RpcSyntaxId* iface, unsigned* ctx_id)
{
    for (unsigned i = 0; i < c->n_ctx; ++i)
    {
        if (RpcSyntaxEq(&c->ctx_if[i], iface))
        {
            *ctx_id = i;
            return RPC32_S_OK;
        }
    }
    if (c->n_ctx >= RPC32_CO_MAX_CONTEXTS)
        return RPC32_S_SERVER_TOO_BUSY;
    const int first = (c->n_ctx == 0);
    const unsigned call_id = c->next_call_id++;
    const unsigned len = RpcCoEncodeBind(c->frag, c->recv_frag, first ? RPC32_PT_BIND : RPC32_PT_ALTER_CONTEXT, call_id,
                                         c->xmit_frag, c->recv_frag, c->assoc_group, c->n_ctx, iface);
    if (len == 0)
        return RPC32_S_INVALID_ARG;
    unsigned st = c->io.send_all(c->io.ctx, c->frag, len);
    if (st != RPC32_S_OK)
        return first ? RPC32_S_SERVER_UNAVAILABLE : st;
    RpcCoHeader h;
    st = RpcCoRecvPdu(c, &h);
    if (st != RPC32_S_OK)
        return first ? RPC32_S_SERVER_UNAVAILABLE : st;
    if (h.call_id != call_id)
        return RPC32_S_PROTOCOL_ERROR;
    if (h.ptype == RPC32_PT_BIND_NAK)
        return RpcCoParseBindNak(c->frag, h.frag_len);
    if (h.ptype == RPC32_PT_FAULT)
        return RpcCoParseFault(c->frag, &h);
    if (h.ptype != (first ? RPC32_PT_BIND_ACK : RPC32_PT_ALTER_CONTEXT_RESP))
        return RPC32_S_PROTOCOL_ERROR;
    if ((h.flags & (RPC32_PFC_FIRST_FRAG | RPC32_PFC_LAST_FRAG)) != (RPC32_PFC_FIRST_FRAG | RPC32_PFC_LAST_FRAG))
        return RPC32_S_PROTOCOL_ERROR;
    RpcCoBindAck ack;
    st = RpcCoParseBindAck(c->frag, h.frag_len, &ack);
    if (st != RPC32_S_OK)
        return st;
    if (first)
    {
        if (ack.max_recv < RPC32_CO_MUST_RECV_FRAG || ack.max_xmit < RPC32_CO_MUST_RECV_FRAG)
            return RPC32_S_PROTOCOL_ERROR;
        if (ack.max_recv < c->xmit_frag)
            c->xmit_frag = ack.max_recv;
        c->assoc_group = ack.assoc_group;
    }
    RpcMemCopy(&c->ctx_if[c->n_ctx], iface, (unsigned)sizeof(*iface));
    *ctx_id = c->n_ctx;
    ++c->n_ctx;
    return RPC32_S_OK;
}

/* Issue one call and collect its reassembled response stub.
 *   object  : NULL, or the object UUID (DCOM: the target IPID)
 *   *out    : io.alloc'd stub bytes (>= 1 byte allocated) on success
 * Returns RPC32_S_OK, a transport / protocol status, or the fault
 * status the server sent. */
static inline unsigned RpcCoCall(RpcCoConn* c, const RpcSyntaxId* iface, unsigned opnum, const RpcUuid* object,
                                 const unsigned char* in, unsigned in_len, unsigned char** out, unsigned* out_len)
{
    *out = 0;
    *out_len = 0;
    if (opnum > 0xFFFFu)
        return RPC32_S_PROCNUM_OUT_OF_RANGE;
    unsigned ctx_id = 0;
    unsigned st = RpcCoEnsureContext(c, iface, &ctx_id);
    if (st != RPC32_S_OK)
        return st;
    const unsigned call_id = c->next_call_id++;
    const unsigned chunk = RpcCoRequestChunk(c->xmit_frag, object != 0);
    if (chunk == 0)
        return RPC32_S_PROTOCOL_ERROR;

    unsigned sent = 0;
    do
    {
        const unsigned remaining = in_len - sent;
        const unsigned body = remaining < chunk ? remaining : chunk;
        unsigned flags = 0;
        if (sent == 0)
            flags |= RPC32_PFC_FIRST_FRAG;
        if (sent + body == in_len)
            flags |= RPC32_PFC_LAST_FRAG;
        const unsigned hdr_len = (object != 0) ? 40u : 24u;
        const unsigned hl =
            RpcCoPutRequestHeader(c->frag, hdr_len + body, flags, call_id, remaining, ctx_id, opnum, object);
        if (body != 0)
            RpcMemCopy(c->frag + hl, in + sent, body);
        st = c->io.send_all(c->io.ctx, c->frag, hl + body);
        if (st != RPC32_S_OK)
            return st;
        sent += body;
    } while (sent < in_len);

    unsigned char* acc = 0;
    unsigned acc_len = 0;
    unsigned acc_cap = 0;
    int started = 0;
    for (;;)
    {
        RpcCoHeader h;
        st = RpcCoRecvPdu(c, &h);
        if (st != RPC32_S_OK)
            break;
        if (h.call_id != call_id)
        {
            st = RPC32_S_PROTOCOL_ERROR;
            break;
        }
        if (h.ptype == RPC32_PT_FAULT)
        {
            st = RpcCoParseFault(c->frag, &h);
            break;
        }
        if (h.ptype != RPC32_PT_RESPONSE)
        {
            st = (h.ptype == RPC32_PT_SHUTDOWN) ? RPC32_S_CALL_FAILED : RPC32_S_PROTOCOL_ERROR;
            break;
        }
        const int is_first = (h.flags & RPC32_PFC_FIRST_FRAG) != 0;
        if (is_first == started)
        {
            /* FIRST_FRAG must mark exactly the first response fragment. */
            st = RPC32_S_PROTOCOL_ERROR;
            break;
        }
        unsigned rctx = 0;
        unsigned soff = 0;
        unsigned slen = 0;
        st = RpcCoParseResponse(c->frag, &h, &rctx, &soff, &slen);
        if (st != RPC32_S_OK)
            break;
        if (rctx != ctx_id)
        {
            st = RPC32_S_PROTOCOL_ERROR;
            break;
        }
        if (slen > RPC32_CO_MAX_STUB_OUT - acc_len)
        {
            st = RPC32_S_PROTOCOL_ERROR;
            break;
        }
        if (acc_len + slen > acc_cap || acc == 0)
        {
            unsigned want = acc_cap;
            if (!started)
            {
                const unsigned hint = RpcLe32(c->frag + 16);
                want = hint < RPC32_CO_INITIAL_STUB_CAP ? hint : RPC32_CO_INITIAL_STUB_CAP;
            }
            if (want < 64u)
                want = 64u;
            while (want < acc_len + slen)
                want = (want > RPC32_CO_MAX_STUB_OUT / 2u) ? RPC32_CO_MAX_STUB_OUT : want * 2u;
            unsigned char* grown = (unsigned char*)c->io.alloc(c->io.ctx, want);
            if (grown == 0)
            {
                st = RPC32_S_OUT_OF_MEMORY;
                break;
            }
            if (acc != 0)
            {
                RpcMemCopy(grown, acc, acc_len);
                c->io.release(c->io.ctx, acc);
            }
            acc = grown;
            acc_cap = want;
        }
        RpcMemCopy(acc + acc_len, c->frag + soff, slen);
        acc_len += slen;
        started = 1;
        if ((h.flags & RPC32_PFC_LAST_FRAG) != 0)
        {
            *out = acc;
            *out_len = acc_len;
            return RPC32_S_OK;
        }
    }
    if (acc != 0)
        c->io.release(c->io.ctx, acc);
    return st;
}

/* ept_map against an association to the endpoint mapper (port 135):
 * the TCP port `iface` is registered on. */
static inline unsigned RpcCoEptMapTcp(RpcCoConn* c, const RpcSyntaxId* iface, unsigned* port_out)
{
    const RpcSyntaxId epm = RPC32_EPM_SYNTAX_INIT;
    unsigned char req[160];
    const unsigned req_len = RpcEptMapEncode(req, (unsigned)sizeof(req), iface);
    if (req_len == 0)
        return RPC32_S_INVALID_ARG;
    unsigned char* resp = 0;
    unsigned resp_len = 0;
    unsigned st = RpcCoCall(c, &epm, RPC32_EPT_MAP_OPNUM, 0, req, req_len, &resp, &resp_len);
    if (st != RPC32_S_OK)
        return st;
    st = RpcEptMapDecode(resp, resp_len, iface, port_out);
    c->io.release(c->io.ctx, resp);
    return st;
}

#endif /* DUETOS_RPCRT4_32_CONN_H */
