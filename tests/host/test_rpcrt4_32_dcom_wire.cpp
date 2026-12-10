// test_rpcrt4_32_dcom_wire.cpp - wire codecs and client state machine of
// the PE32 MS-RPCE / DCOM stack:
//   userland/libs/rpcrt4_32/rpcrt4_32_ndr.h      NDR20, CO PDUs, towers, ept_map
//   userland/libs/rpcrt4_32/rpcrt4_32_conn.h     bind / alter_context / call /
//                                                fragmentation / reassembly
//   userland/libs/rpcrt4_32/rpcrt4_32_strbind.h  UUID strings, string bindings
//   userland/libs/ole32_32/ole32_32_dcom.h       ORPC, OBJREF, RemoteActivation,
//                                                ResolveOxid2, IRemUnknown,
//                                                IDispatch + wireVARIANT
//
// Byte vectors are hand-constructed from the documented layouts
// ([C706] ch.12/14 + appendix L, [MS-RPCE] 2.2.2, [MS-DCOM] 2.2,
// [MS-OAUT] 2.2.29); each fixture spells its offsets out. Every decoder
// is also fed every truncated prefix of a valid input and a set of
// corrupted inputs: a hostile peer must never be read past the end of
// its buffer (ASan) or be accepted.

#include "host_test_helper.h"

#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "../../userland/libs/ole32_32/ole32_32_dcom.h"
#include "../../userland/libs/rpcrt4_32/rpcrt4_32_conn.h"
#include "../../userland/libs/rpcrt4_32/rpcrt4_32_strbind.h"

using Bytes = std::vector<unsigned char>;

namespace
{

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

void put16(Bytes& b, unsigned v)
{
    b.push_back(static_cast<unsigned char>(v & 0xFF));
    b.push_back(static_cast<unsigned char>((v >> 8) & 0xFF));
}

void put32(Bytes& b, unsigned v)
{
    put16(b, v & 0xFFFF);
    put16(b, (v >> 16) & 0xFFFF);
}

void pad_to(Bytes& b, size_t a)
{
    while (b.size() % a != 0)
        b.push_back(0);
}

void put_uuid(Bytes& b, const RpcUuid& u)
{
    unsigned char raw[16];
    RpcUuidToBytes(&u, raw);
    b.insert(b.end(), raw, raw + 16);
}

const RpcUuid kIfaceA = {0x11223344u, 0x5566u, 0x7788u, {0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0, 0x01}};
const RpcUuid kIfaceB = {0xA1A2A3A4u, 0xB1B2u, 0xC1C2u, {1, 2, 3, 4, 5, 6, 7, 8}};
const RpcUuid kIpid = {0x0000BEEFu, 0x1234u, 0x5678u, {9, 8, 7, 6, 5, 4, 3, 2}};
const RpcUuid kIpidRemUnk = {0x0000CAFEu, 0x4321u, 0x8765u, {1, 1, 2, 3, 5, 8, 13, 21}};

// Server PDUs ----------------------------------------------------------------

Bytes co_header(unsigned ptype, unsigned flags, unsigned call_id)
{
    Bytes b = {5, 0, static_cast<unsigned char>(ptype), static_cast<unsigned char>(flags), 0x10, 0, 0, 0};
    put16(b, 0); // frag_len, patched
    put16(b, 0); // auth_len
    put32(b, call_id);
    return b;
}

void finish_pdu(Bytes& b)
{
    b[8] = static_cast<unsigned char>(b.size() & 0xFF);
    b[9] = static_cast<unsigned char>((b.size() >> 8) & 0xFF);
}

// bind_ack: max_xmit, max_recv, assoc, sec_addr "135\0", pad to 4 (from
// the PDU start), one result.
Bytes bind_ack(unsigned call_id, unsigned max_recv, unsigned ptype = RPC32_PT_BIND_ACK, unsigned result = 0,
               unsigned reason = 0, bool ndr = true)
{
    Bytes b = co_header(ptype, 3, call_id);
    put16(b, 5840);
    put16(b, max_recv);
    put32(b, 0x00012345u);
    put16(b, 4);
    b.insert(b.end(), {'1', '3', '5', 0});
    pad_to(b, 4);
    b.insert(b.end(), {1, 0, 0, 0});
    put16(b, result);
    put16(b, reason);
    RpcSyntaxId x = RPC32_NDR20_SYNTAX_INIT;
    if (!ndr)
        x.ver_major = 1;
    put_uuid(b, x.uuid);
    put16(b, x.ver_major);
    put16(b, x.ver_minor);
    finish_pdu(b);
    return b;
}

Bytes response(unsigned call_id, unsigned flags, unsigned ctx, const unsigned char* stub, size_t n, unsigned hint)
{
    Bytes b = co_header(RPC32_PT_RESPONSE, flags, call_id);
    put32(b, hint);
    put16(b, ctx);
    b.push_back(0);
    b.push_back(0);
    b.insert(b.end(), stub, stub + n);
    finish_pdu(b);
    return b;
}

Bytes fault(unsigned call_id, unsigned status)
{
    Bytes b = co_header(RPC32_PT_FAULT, 3, call_id);
    put32(b, 0);
    put16(b, 0);
    b.push_back(0);
    b.push_back(0);
    put32(b, status);
    put32(b, 0);
    finish_pdu(b);
    return b;
}

// Mock byte-stream peer ------------------------------------------------------

struct MockPeer
{
    Bytes sent;
    Bytes inbox;
    size_t rpos = 0;
    int live_allocs = 0;
};

unsigned mock_send(void* ctx, const unsigned char* p, unsigned n)
{
    auto* m = static_cast<MockPeer*>(ctx);
    m->sent.insert(m->sent.end(), p, p + n);
    return RPC32_S_OK;
}

unsigned mock_recv(void* ctx, unsigned char* p, unsigned n)
{
    auto* m = static_cast<MockPeer*>(ctx);
    if (m->inbox.size() - m->rpos < n)
        return RPC32_S_CALL_FAILED;
    std::memcpy(p, m->inbox.data() + m->rpos, n);
    m->rpos += n;
    return RPC32_S_OK;
}

void* mock_alloc(void* ctx, unsigned n)
{
    ++static_cast<MockPeer*>(ctx)->live_allocs;
    return std::malloc(n);
}

void mock_free(void* ctx, void* p)
{
    --static_cast<MockPeer*>(ctx)->live_allocs;
    std::free(p);
}

RpcCoIo mock_io(MockPeer* m)
{
    RpcCoIo io;
    io.ctx = m;
    io.send_all = mock_send;
    io.recv_exact = mock_recv;
    io.alloc = mock_alloc;
    io.release = mock_free;
    return io;
}

void queue(MockPeer& m, const Bytes& pdu)
{
    m.inbox.insert(m.inbox.end(), pdu.begin(), pdu.end());
}

struct SentPdu
{
    RpcCoHeader h;
    Bytes raw;
};

std::vector<SentPdu> split_sent(const Bytes& s)
{
    std::vector<SentPdu> out;
    size_t off = 0;
    while (off + 16 <= s.size())
    {
        SentPdu p;
        if (RpcCoParseHeader(s.data() + off, 16, &p.h) != RPC32_S_OK || off + p.h.frag_len > s.size())
            break;
        p.raw.assign(s.begin() + static_cast<long>(off), s.begin() + static_cast<long>(off + p.h.frag_len));
        out.push_back(p);
        off += p.h.frag_len;
    }
    return out;
}

// ---------------------------------------------------------------------------
// NDR primitives
// ---------------------------------------------------------------------------

void test_ndr_primitives()
{
    unsigned char buf[32];
    std::memset(buf, 0xEE, sizeof(buf));
    RpcNdrWriter w;
    RpcNdrWInit(&w, buf, sizeof(buf));
    RpcNdrWU8(&w, 0x11);
    RpcNdrWU32(&w, 0xAABBCCDDu); // aligned to 4: three zero pad bytes
    RpcNdrWU16(&w, 0x1234);
    RpcNdrWU64(&w, 0x01020304u, 0x05060708u); // aligned to 8
    EXPECT_EQ(w.len, 24u);
    EXPECT_FALSE(w.overflow);
    const unsigned char want[24] = {0x11, 0, 0, 0, 0xDD, 0xCC, 0xBB, 0xAA, 0x34, 0x12, 0,    0,
                                    0,    0, 0, 0, 0x04, 0x03, 0x02, 0x01, 0x08, 0x07, 0x06, 0x05};
    EXPECT_EQ(std::memcmp(buf, want, sizeof(want)), 0);

    // Sizing pass matches the fill pass.
    RpcNdrWriter s;
    RpcNdrWInit(&s, nullptr, 0);
    RpcNdrWU8(&s, 1);
    RpcNdrWU32(&s, 2);
    RpcNdrWU16(&s, 3);
    RpcNdrWU64(&s, 4, 5);
    EXPECT_EQ(s.len, 24u);

    // Overflow is sticky.
    RpcNdrWriter o;
    RpcNdrWInit(&o, buf, 6);
    RpcNdrWU32(&o, 1);
    RpcNdrWU32(&o, 2);
    EXPECT_TRUE(o.overflow != 0);
    RpcNdrWU8(&o, 3);
    EXPECT_TRUE(o.overflow != 0);

    // Reader: alignment and sticky overrun.
    RpcNdrReader r;
    RpcNdrRInit(&r, want, sizeof(want));
    EXPECT_EQ(RpcNdrRU8(&r), 0x11u);
    EXPECT_EQ(RpcNdrRU32(&r), 0xAABBCCDDu);
    EXPECT_EQ(RpcNdrRU16(&r), 0x1234u);
    unsigned lo = 0, hi = 0;
    RpcNdrRU64(&r, &lo, &hi);
    EXPECT_EQ(lo, 0x01020304u);
    EXPECT_EQ(hi, 0x05060708u);
    EXPECT_EQ(RpcNdrRRemaining(&r), 0u);
    EXPECT_EQ(RpcNdrRU32(&r), 0u);
    EXPECT_TRUE(r.bad != 0);
    EXPECT_EQ(RpcNdrRU8(&r), 0u);

    EXPECT_EQ(DcomHresultFromRpc(0), 0u);
    EXPECT_EQ(DcomHresultFromRpc(RPC32_S_SERVER_UNAVAILABLE), 0x800706BAu);
    EXPECT_EQ(DcomHresultFromRpc(0x80070005u), 0x80070005u);
    EXPECT_EQ(DcomHresultFromRpc(0x1C010099u), 0x800706BEu);
}

// ---------------------------------------------------------------------------
// CO PDUs
// ---------------------------------------------------------------------------

void test_bind_pdu_vector()
{
    // The endpoint-mapper bind every Windows client opens port 135 with:
    // 72 bytes, NDR20 transfer syntax, max frag 5840 (0x16D0).
    const unsigned char want[72] = {
        0x05, 0x00, 0x0B, 0x03, 0x10, 0x00, 0x00, 0x00, 0x48, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // header
        0xD0, 0x16, 0xD0, 0x16, 0x00, 0x00, 0x00, 0x00,                                                 // frags+assoc
        0x01, 0x00, 0x00, 0x00,                                                                         // 1 context
        0x00, 0x00, 0x01, 0x00,                                                                         // id 0, 1 xfer
        0x08, 0x83, 0xAF, 0xE1, 0x1F, 0x5D, 0xC9, 0x11, 0x91, 0xA4, 0x08, 0x00, 0x2B, 0x14, 0xA0, 0xFA, // epm uuid
        0x03, 0x00, 0x00, 0x00,                                                                         // v3.0
        0x04, 0x5D, 0x88, 0x8A, 0xEB, 0x1C, 0xC9, 0x11, 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60, // NDR
        0x02, 0x00, 0x00, 0x00};                                                                        // v2.0
    const RpcSyntaxId epm = RPC32_EPM_SYNTAX_INIT;
    unsigned char out[80];
    EXPECT_EQ(RpcCoEncodeBind(out, sizeof(out), RPC32_PT_BIND, 1, 5840, 5840, 0, 0, &epm), 72u);
    EXPECT_EQ(std::memcmp(out, want, 72), 0);
    EXPECT_EQ(RpcCoEncodeBind(out, 71, RPC32_PT_BIND, 1, 5840, 5840, 0, 0, &epm), 0u);
}

void test_header_and_bind_ack()
{
    RpcCoHeader h;
    Bytes ack = bind_ack(7, 4280);
    EXPECT_EQ(RpcCoParseHeader(ack.data(), static_cast<unsigned>(ack.size()), &h), RPC32_S_OK);
    EXPECT_EQ(h.ptype, RPC32_PT_BIND_ACK);
    EXPECT_EQ(h.frag_len, static_cast<unsigned>(ack.size()));
    EXPECT_EQ(h.call_id, 7u);
    RpcCoBindAck a;
    EXPECT_EQ(RpcCoParseBindAck(ack.data(), h.frag_len, &a), RPC32_S_OK);
    EXPECT_EQ(a.max_recv, 4280u);
    EXPECT_EQ(a.assoc_group, 0x12345u);

    Bytes bad = ack;
    bad[0] = 4;
    EXPECT_EQ(RpcCoParseHeader(bad.data(), static_cast<unsigned>(bad.size()), &h), RPC32_S_PROTOCOL_ERROR);
    bad = ack;
    bad[4] = 0x00; // big-endian data representation
    EXPECT_EQ(RpcCoParseHeader(bad.data(), static_cast<unsigned>(bad.size()), &h), RPC32_S_UNSUPPORTED_TYPE);
    bad = ack;
    bad[8] = 10;
    bad[9] = 0; // frag_len < header
    EXPECT_EQ(RpcCoParseHeader(bad.data(), static_cast<unsigned>(bad.size()), &h), RPC32_S_PROTOCOL_ERROR);
    bad = ack;
    bad[10] = 0xFF; // auth_len past the fragment
    EXPECT_EQ(RpcCoParseHeader(bad.data(), static_cast<unsigned>(bad.size()), &h), RPC32_S_PROTOCOL_ERROR);
    EXPECT_EQ(RpcCoParseHeader(ack.data(), 15, &h), RPC32_S_PROTOCOL_ERROR);

    Bytes rej = bind_ack(1, 5840, RPC32_PT_BIND_ACK, 2, 1);
    EXPECT_EQ(RpcCoParseBindAck(rej.data(), static_cast<unsigned>(rej.size()), &a), RPC32_S_UNKNOWN_IF);
    rej = bind_ack(1, 5840, RPC32_PT_BIND_ACK, 2, 2);
    EXPECT_EQ(RpcCoParseBindAck(rej.data(), static_cast<unsigned>(rej.size()), &a), RPC32_S_UNSUPPORTED_TRANS_SYN);
    rej = bind_ack(1, 5840, RPC32_PT_BIND_ACK, 0, 0, false);
    EXPECT_EQ(RpcCoParseBindAck(rej.data(), static_cast<unsigned>(rej.size()), &a), RPC32_S_UNSUPPORTED_TRANS_SYN);
    for (size_t n = 0; n < ack.size(); ++n)
        EXPECT_TRUE(RpcCoParseBindAck(ack.data(), static_cast<unsigned>(n), &a) != RPC32_S_OK);
    // A sec_addr length running off the end.
    bad = ack;
    bad[24] = 0xF0;
    EXPECT_TRUE(RpcCoParseBindAck(bad.data(), static_cast<unsigned>(bad.size()), &a) != RPC32_S_OK);
    // n_results == 0.
    bad = ack;
    bad[32] = 0;
    EXPECT_EQ(RpcCoParseBindAck(bad.data(), static_cast<unsigned>(bad.size()), &a), RPC32_S_PROTOCOL_ERROR);

    Bytes nak = co_header(RPC32_PT_BIND_NAK, 3, 1);
    put16(nak, 8);
    finish_pdu(nak);
    EXPECT_EQ(RpcCoParseBindNak(nak.data(), static_cast<unsigned>(nak.size())), RPC32_S_UNKNOWN_AUTHN_SERVICE);

    Bytes f = fault(3, RPC32_NCA_OP_RNG_ERROR);
    EXPECT_EQ(RpcCoParseHeader(f.data(), static_cast<unsigned>(f.size()), &h), RPC32_S_OK);
    EXPECT_EQ(RpcCoParseFault(f.data(), &h), RPC32_S_PROCNUM_OUT_OF_RANGE);
    f = fault(3, 0);
    EXPECT_EQ(RpcCoParseHeader(f.data(), static_cast<unsigned>(f.size()), &h), RPC32_S_OK);
    EXPECT_EQ(RpcCoParseFault(f.data(), &h), RPC32_S_CALL_FAILED);
}

// ---------------------------------------------------------------------------
// Connection state machine against a scripted peer
// ---------------------------------------------------------------------------

void test_conn_single_call()
{
    MockPeer m;
    RpcCoIo io = mock_io(&m);
    RpcCoConn c;
    EXPECT_EQ(RpcCoConnInit(&c, &io, RPC32_C_AUTHN_LEVEL_NONE), RPC32_S_OK);
    const unsigned char stub_in[5] = {1, 2, 3, 4, 5};
    const unsigned char stub_out[6] = {0xA, 0xB, 0xC, 0xD, 0xE, 0xF};
    queue(m, bind_ack(1, 5840));
    queue(m, response(2, 3, 0, stub_out, sizeof(stub_out), sizeof(stub_out)));
    RpcSyntaxId ifa = {kIfaceA, 1, 0};
    unsigned char* out = nullptr;
    unsigned out_len = 0;
    EXPECT_EQ(RpcCoCall(&c, &ifa, 9, nullptr, stub_in, sizeof(stub_in), &out, &out_len), RPC32_S_OK);
    EXPECT_EQ(out_len, 6u);
    EXPECT_TRUE(out != nullptr && std::memcmp(out, stub_out, 6) == 0);
    c.io.release(c.io.ctx, out);

    auto pdus = split_sent(m.sent);
    EXPECT_EQ(pdus.size(), static_cast<size_t>(2));
    if (pdus.size() == 2)
    {
        EXPECT_EQ(pdus[0].h.ptype, RPC32_PT_BIND);
        EXPECT_EQ(pdus[1].h.ptype, RPC32_PT_REQUEST);
        EXPECT_EQ(pdus[1].h.flags, 3u);
        EXPECT_EQ(pdus[1].h.frag_len, 29u);
        EXPECT_EQ(RpcLe32(pdus[1].raw.data() + 16), 5u); // alloc_hint
        EXPECT_EQ(RpcLe16(pdus[1].raw.data() + 20), 0u); // ctx id
        EXPECT_EQ(RpcLe16(pdus[1].raw.data() + 22), 9u); // opnum
        EXPECT_EQ(std::memcmp(pdus[1].raw.data() + 24, stub_in, 5), 0);
    }
    RpcCoConnFini(&c);
    EXPECT_EQ(m.live_allocs, 0);

    // Stronger authentication levels are refused outright.
    MockPeer m2;
    RpcCoIo io2 = mock_io(&m2);
    EXPECT_EQ(RpcCoConnInit(&c, &io2, 2 /* CONNECT */), RPC32_S_UNSUPPORTED_AUTHN_LEVEL);
    EXPECT_EQ(RpcCoConnInit(&c, &io2, 6 /* PKT_PRIVACY */), RPC32_S_UNSUPPORTED_AUTHN_LEVEL);
    RpcCoConnFini(&c);
    EXPECT_EQ(m2.live_allocs, 0);
}

void test_conn_fragmentation()
{
    MockPeer m;
    RpcCoIo io = mock_io(&m);
    RpcCoConn c;
    EXPECT_EQ(RpcCoConnInit(&c, &io, RPC32_C_AUTHN_LEVEL_DEFAULT), RPC32_S_OK);
    Bytes big(12000);
    for (size_t i = 0; i < big.size(); ++i)
        big[i] = static_cast<unsigned char>(i * 7 + 3);
    // Server only receives 4280-byte fragments.
    queue(m, bind_ack(1, 4280));
    // Response in three fragments: FIRST, middle, LAST.
    Bytes resp(9000);
    for (size_t i = 0; i < resp.size(); ++i)
        resp[i] = static_cast<unsigned char>(i ^ 0x5A);
    queue(m, response(2, RPC32_PFC_FIRST_FRAG, 0, resp.data(), 4000, 9000));
    queue(m, response(2, 0, 0, resp.data() + 4000, 4000, 5000));
    queue(m, response(2, RPC32_PFC_LAST_FRAG, 0, resp.data() + 8000, 1000, 1000));
    RpcSyntaxId ifa = {kIfaceA, 1, 0};
    unsigned char* out = nullptr;
    unsigned out_len = 0;
    EXPECT_EQ(RpcCoCall(&c, &ifa, 1, &kIpid, big.data(), static_cast<unsigned>(big.size()), &out, &out_len),
              RPC32_S_OK);
    EXPECT_EQ(out_len, 9000u);
    EXPECT_TRUE(out != nullptr && std::memcmp(out, resp.data(), 9000) == 0);
    c.io.release(c.io.ctx, out);

    auto pdus = split_sent(m.sent);
    // bind + ceil(12000 / ((4280 - 40) & ~7 = 4240)) = 3 request fragments.
    EXPECT_EQ(pdus.size(), static_cast<size_t>(4));
    Bytes rebuilt;
    unsigned remaining = 12000;
    for (size_t i = 1; i < pdus.size(); ++i)
    {
        const SentPdu& p = pdus[i];
        EXPECT_EQ(p.h.ptype, RPC32_PT_REQUEST);
        EXPECT_TRUE(p.h.frag_len <= 4280u);
        EXPECT_TRUE((p.h.flags & RPC32_PFC_OBJECT_UUID) != 0);
        EXPECT_EQ((p.h.flags & RPC32_PFC_FIRST_FRAG) != 0, i == 1);
        EXPECT_EQ((p.h.flags & RPC32_PFC_LAST_FRAG) != 0, i == pdus.size() - 1);
        EXPECT_EQ(RpcLe32(p.raw.data() + 16), remaining);
        RpcUuid obj;
        RpcUuidFromBytes(&obj, p.raw.data() + 24);
        EXPECT_TRUE(RpcUuidEq(&obj, &kIpid));
        const size_t body = p.h.frag_len - 40;
        if (i != pdus.size() - 1)
            EXPECT_EQ(body % 8, static_cast<size_t>(0));
        rebuilt.insert(rebuilt.end(), p.raw.begin() + 40, p.raw.end());
        remaining -= static_cast<unsigned>(body);
    }
    EXPECT_TRUE(rebuilt == big);

    // A second interface on the association negotiates via alter_context.
    RpcSyntaxId ifb = {kIfaceB, 0, 0};
    const unsigned char one = 0x42;
    queue(m, bind_ack(3, 4280, RPC32_PT_ALTER_CONTEXT_RESP));
    queue(m, response(4, 3, 1, &one, 1, 1));
    const size_t before = m.sent.size();
    EXPECT_EQ(RpcCoCall(&c, &ifb, 0, nullptr, nullptr, 0, &out, &out_len), RPC32_S_OK);
    EXPECT_EQ(out_len, 1u);
    c.io.release(c.io.ctx, out);
    Bytes tail(m.sent.begin() + static_cast<long>(before), m.sent.end());
    auto more = split_sent(tail);
    EXPECT_EQ(more.size(), static_cast<size_t>(2));
    if (more.size() == 2)
    {
        EXPECT_EQ(more[0].h.ptype, RPC32_PT_ALTER_CONTEXT);
        EXPECT_EQ(RpcLe16(more[0].raw.data() + 28), 1u);       // p_cont_id 1
        EXPECT_EQ(RpcLe32(more[0].raw.data() + 20), 0x12345u); // assoc group echoed
        EXPECT_EQ(more[1].h.frag_len, 24u);                    // empty stub still sends one fragment
        EXPECT_EQ(RpcLe16(more[1].raw.data() + 20), 1u);
    }
    RpcCoConnFini(&c);
    EXPECT_EQ(m.live_allocs, 0);
}

// Run one call against a scripted peer that misbehaves after a good bind.
unsigned call_with(const std::vector<Bytes>& script, unsigned ack_recv = 5840)
{
    MockPeer m;
    RpcCoIo io = mock_io(&m);
    RpcCoConn c;
    RpcCoConnInit(&c, &io, RPC32_C_AUTHN_LEVEL_NONE);
    queue(m, bind_ack(1, ack_recv));
    for (const Bytes& b : script)
        queue(m, b);
    RpcSyntaxId ifa = {kIfaceA, 1, 0};
    unsigned char* out = nullptr;
    unsigned out_len = 0;
    const unsigned char in[8] = {};
    const unsigned st = RpcCoCall(&c, &ifa, 0, nullptr, in, sizeof(in), &out, &out_len);
    if (st == RPC32_S_OK)
        c.io.release(c.io.ctx, out);
    else
        EXPECT_TRUE(out == nullptr);
    RpcCoConnFini(&c);
    EXPECT_EQ(m.live_allocs, 0);
    return st;
}

void test_conn_hostile()
{
    const unsigned char s[4] = {1, 2, 3, 4};
    EXPECT_EQ(call_with({response(2, 3, 0, s, 4, 4)}), RPC32_S_OK);
    EXPECT_EQ(call_with({fault(2, 5)}), 5u);
    EXPECT_EQ(call_with({fault(2, RPC32_NCA_UNK_IF)}), RPC32_S_UNKNOWN_IF);
    EXPECT_EQ(call_with({response(9, 3, 0, s, 4, 4)}), RPC32_S_PROTOCOL_ERROR); // wrong call id
    EXPECT_EQ(call_with({response(2, 2, 0, s, 4, 4)}), RPC32_S_PROTOCOL_ERROR); // no FIRST_FRAG
    EXPECT_EQ(call_with({response(2, 1, 0, s, 4, 4), response(2, 3, 0, s, 4, 4)}),
              RPC32_S_PROTOCOL_ERROR);                                          // FIRST_FRAG twice
    EXPECT_EQ(call_with({response(2, 3, 5, s, 4, 4)}), RPC32_S_PROTOCOL_ERROR); // context id
    EXPECT_EQ(call_with({response(2, 1, 0, s, 4, 4)}), RPC32_S_CALL_FAILED);    // EOF mid-call
    EXPECT_EQ(call_with({}), RPC32_S_CALL_FAILED);
    EXPECT_EQ(call_with({bind_ack(2, 5840)}), RPC32_S_PROTOCOL_ERROR); // wrong PDU type
    Bytes withauth = response(2, 3, 0, s, 4, 4);
    withauth[10] = 1; // auth_len on an unauthenticated association
    EXPECT_EQ(call_with({withauth}), RPC32_S_PROTOCOL_ERROR);
    Bytes huge = response(2, 3, 0, s, 4, 4);
    huge[8] = 0xD1;
    huge[9] = 0x16; // frag_len 5841 > advertised 5840
    EXPECT_EQ(call_with({huge}), RPC32_S_PROTOCOL_ERROR);
    // Server advertises a receive fragment below MUST_RECV_FRAG_SIZE.
    EXPECT_EQ(call_with({response(2, 3, 0, s, 4, 4)}, 1000), RPC32_S_PROTOCOL_ERROR);
    // A hostile alloc_hint does not drive the allocation size; the stub is
    // still assembled exactly.
    EXPECT_EQ(call_with({response(2, 3, 0, s, 4, 0xFFFFFFF0u)}), RPC32_S_OK);
    // Response larger than the reassembly cap is cut off.
    {
        std::vector<Bytes> flood;
        Bytes chunk(5800, 0x33);
        const unsigned frags = (RPC32_CO_MAX_STUB_OUT / 5800u) + 2u;
        for (unsigned i = 0; i < frags; ++i)
            flood.push_back(response(2, i == 0 ? 1u : 0u, 0, chunk.data(), chunk.size(), 0));
        EXPECT_EQ(call_with(flood), RPC32_S_PROTOCOL_ERROR);
    }
    // bind_nak at bind time.
    {
        MockPeer m;
        RpcCoIo io = mock_io(&m);
        RpcCoConn c;
        RpcCoConnInit(&c, &io, RPC32_C_AUTHN_LEVEL_NONE);
        Bytes nak = co_header(RPC32_PT_BIND_NAK, 3, 1);
        put16(nak, 1);
        finish_pdu(nak);
        queue(m, nak);
        RpcSyntaxId ifa = {kIfaceA, 1, 0};
        unsigned ctx = 0;
        EXPECT_EQ(RpcCoEnsureContext(&c, &ifa, &ctx), RPC32_S_SERVER_TOO_BUSY);
        RpcCoConnFini(&c);
    }
}

// ---------------------------------------------------------------------------
// Towers and ept_map
// ---------------------------------------------------------------------------

void test_tower_and_ept_map()
{
    const RpcSyntaxId act = DCOM_IREMOTEACTIVATION_SYNTAX_INIT;
    const unsigned char ip[4] = {192, 168, 1, 5};
    unsigned char t[RPC32_TOWER_TCP_LEN];
    EXPECT_EQ(RpcTowerEncodeTcp(t, sizeof(t), &act, 135, ip), 75u);
    const unsigned char want[75] = {
        0x05, 0x00,                                                                               // 5 floors
        0x13, 0x00, 0x0D, 0xB8, 0x4A, 0x9F, 0x4D, 0x1C, 0x7D, 0xCF, 0x11, 0x86, 0x1E, 0x00, 0x20, // floor 1
        0xAF, 0x6E, 0x7C, 0x57, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,                               //  ...v0.0
        0x13, 0x00, 0x0D, 0x04, 0x5D, 0x88, 0x8A, 0xEB, 0x1C, 0xC9, 0x11, 0x9F, 0xE8, 0x08, 0x00, // floor 2
        0x2B, 0x10, 0x48, 0x60, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,                               //  NDR v2.0
        0x01, 0x00, 0x0B, 0x02, 0x00, 0x00, 0x00,                                                 // RPC CO
        0x01, 0x00, 0x07, 0x02, 0x00, 0x00, 0x87,                                                 // TCP 135 (BE)
        0x01, 0x00, 0x09, 0x04, 0x00, 0xC0, 0xA8, 0x01, 0x05};                                    // IP
    EXPECT_EQ(std::memcmp(t, want, 75), 0);
    RpcSyntaxId got;
    unsigned port = 0;
    unsigned char gip[4];
    EXPECT_TRUE(RpcTowerDecodeTcp(t, 75, &got, &port, gip) != 0);
    EXPECT_TRUE(RpcSyntaxEq(&got, &act));
    EXPECT_EQ(port, 135u);
    EXPECT_EQ(std::memcmp(gip, ip, 4), 0);
    for (unsigned n = 0; n < 75; ++n)
        EXPECT_EQ(RpcTowerDecodeTcp(t, n, &got, &port, gip), 0);
    unsigned char bad[75];
    std::memcpy(bad, t, 75);
    bad[0] = 4; // too few floors
    EXPECT_EQ(RpcTowerDecodeTcp(bad, 75, &got, &port, gip), 0);
    std::memcpy(bad, t, 75);
    bad[54] = 0x0A; // floor 3 is not connection-oriented RPC
    EXPECT_EQ(RpcTowerDecodeTcp(bad, 75, &got, &port, gip), 0);
    std::memcpy(bad, t, 75);
    bad[2] = 0xFF; // lhs length past the end
    EXPECT_EQ(RpcTowerDecodeTcp(bad, 75, &got, &port, gip), 0);

    // ept_map request: obj NULL @0, tower referent @4, conformance @8,
    // tower_length @12, tower @16..91, pad to 92, entry_handle @92..112,
    // max_towers @112.
    unsigned char req[160];
    const unsigned rl = RpcEptMapEncode(req, sizeof(req), &act);
    EXPECT_EQ(rl, 116u);
    EXPECT_EQ(RpcLe32(req), 0u);
    EXPECT_TRUE(RpcLe32(req + 4) != 0);
    EXPECT_EQ(RpcLe32(req + 8), 75u);
    EXPECT_EQ(RpcLe32(req + 12), 75u);
    EXPECT_EQ(RpcLe32(req + 112), RPC32_EPT_MAX_TOWERS);
    const unsigned char zero_ip[4] = {0, 0, 0, 0};
    EXPECT_TRUE(RpcTowerDecodeTcp(req + 16, 75, &got, &port, gip) != 0);
    EXPECT_EQ(port, 0u);
    EXPECT_EQ(std::memcmp(gip, zero_ip, 4), 0);

    // ept_map response: handle, num_towers 2, array {max 4, offset 0,
    // actual 2}, two referents, two twr_t pointees, status.
    RpcSyntaxId other = {kIfaceB, 1, 0};
    unsigned char t2[RPC32_TOWER_TCP_LEN];
    RpcTowerEncodeTcp(t2, sizeof(t2), &other, 1111, ip);
    RpcTowerEncodeTcp(t, sizeof(t), &act, 49667, ip);
    auto ept_resp = [&](unsigned status, unsigned max, unsigned actual)
    {
        Bytes b(20, 0);
        put32(b, actual);
        put32(b, max);
        put32(b, 0);
        put32(b, actual);
        put32(b, 3);
        put32(b, 4);
        for (const unsigned char* tw : {t2, t})
        {
            put32(b, 75);
            put32(b, 75);
            b.insert(b.end(), tw, tw + 75);
            pad_to(b, 4);
        }
        put32(b, status);
        return b;
    };
    Bytes r = ept_resp(0, 4, 2);
    EXPECT_EQ(RpcEptMapDecode(r.data(), static_cast<unsigned>(r.size()), &act, &port), RPC32_S_OK);
    EXPECT_EQ(port, 49667u);
    r = ept_resp(0x16C9A0D6u, 4, 2);
    EXPECT_EQ(RpcEptMapDecode(r.data(), static_cast<unsigned>(r.size()), &act, &port), EPT32_S_NOT_REGISTERED);
    r = ept_resp(0, 1, 2); // actual > max
    EXPECT_EQ(RpcEptMapDecode(r.data(), static_cast<unsigned>(r.size()), &act, &port), RPC32_X_BAD_STUB_DATA);
    r = ept_resp(0, 500, 2); // conformance beyond what was asked for
    EXPECT_EQ(RpcEptMapDecode(r.data(), static_cast<unsigned>(r.size()), &act, &port), RPC32_X_BAD_STUB_DATA);
    r = ept_resp(0, 4, 2);
    for (size_t n = 0; n < r.size(); ++n)
        EXPECT_TRUE(RpcEptMapDecode(r.data(), static_cast<unsigned>(n), &act, &port) != RPC32_S_OK);
    RpcSyntaxId missing = {kIpid, 0, 0};
    EXPECT_EQ(RpcEptMapDecode(r.data(), static_cast<unsigned>(r.size()), &missing, &port), EPT32_S_NOT_REGISTERED);

    // End to end over the scripted connection.
    MockPeer m;
    RpcCoIo io = mock_io(&m);
    RpcCoConn c;
    RpcCoConnInit(&c, &io, RPC32_C_AUTHN_LEVEL_NONE);
    queue(m, bind_ack(1, 5840));
    Bytes ok = ept_resp(0, 4, 2);
    queue(m, response(2, 3, 0, ok.data(), ok.size(), static_cast<unsigned>(ok.size())));
    port = 0;
    EXPECT_EQ(RpcCoEptMapTcp(&c, &act, &port), RPC32_S_OK);
    EXPECT_EQ(port, 49667u);
    auto pdus = split_sent(m.sent);
    EXPECT_EQ(pdus.size(), static_cast<size_t>(2));
    if (pdus.size() == 2)
        EXPECT_EQ(RpcLe16(pdus[1].raw.data() + 22), RPC32_EPT_MAP_OPNUM);
    RpcCoConnFini(&c);
    EXPECT_EQ(m.live_allocs, 0);
}

// ---------------------------------------------------------------------------
// DUALSTRINGARRAY / OBJREF
// ---------------------------------------------------------------------------

// u16 array: {7, "10.0.0.5[49667]", 0}, {0}, then security {10, 0xFFFF, 0}, {0}.
Bytes dsa_body(const char* addr)
{
    Bytes b;
    put16(b, DCOM_TOWERID_NCACN_IP_TCP);
    for (const char* p = addr; *p; ++p)
        put16(b, static_cast<unsigned>(*p));
    put16(b, 0);
    put16(b, 0); // end of string bindings
    return b;
}

Bytes with_security(Bytes strings, unsigned* secoff, unsigned* entries)
{
    *secoff = static_cast<unsigned>(strings.size() / 2);
    put16(strings, 10);     // RPC_C_AUTHN_WINNT
    put16(strings, 0xFFFF); // authz
    put16(strings, 0);      // empty principal
    put16(strings, 0);      // end of security bindings
    *entries = static_cast<unsigned>(strings.size() / 2);
    return strings;
}

void test_dualstringarray()
{
    unsigned secoff = 0, entries = 0, port = 0;
    Bytes a = with_security(dsa_body("10.0.0.5[49667]"), &secoff, &entries);
    EXPECT_EQ(DcomDsaTcpPort(a.data(), entries, secoff, &port), 1);
    EXPECT_EQ(port, 49667u);
    a = with_security(dsa_body("HOST"), &secoff, &entries);
    EXPECT_EQ(DcomDsaTcpPort(a.data(), entries, secoff, &port), 1);
    EXPECT_EQ(port, 135u);
    // Only a non-TCP tower: well-formed, no TCP binding.
    Bytes np;
    put16(np, 0x000F); // ncacn_np
    put16(np, 'X');
    put16(np, 0);
    put16(np, 0);
    a = with_security(np, &secoff, &entries);
    EXPECT_EQ(DcomDsaTcpPort(a.data(), entries, secoff, &port), 0);
    // Malformed.
    a = with_security(dsa_body("h[0]"), &secoff, &entries);
    EXPECT_EQ(DcomDsaTcpPort(a.data(), entries, secoff, &port), -1);
    a = with_security(dsa_body("h[70000]"), &secoff, &entries);
    EXPECT_EQ(DcomDsaTcpPort(a.data(), entries, secoff, &port), -1);
    a = with_security(dsa_body("h[123"), &secoff, &entries);
    EXPECT_EQ(DcomDsaTcpPort(a.data(), entries, secoff, &port), -1);
    a = with_security(dsa_body("h[1]"), &secoff, &entries);
    EXPECT_EQ(DcomDsaTcpPort(a.data(), entries, secoff + 1, &port), -1); // secoff past terminator
    EXPECT_EQ(DcomDsaTcpPort(a.data(), entries, entries + 1, &port), -1);
    EXPECT_EQ(DcomDsaTcpPort(a.data(), entries - 1, secoff, &port), -1); // security list unterminated
    Bytes unterminated;
    put16(unterminated, 7);
    put16(unterminated, 'a');
    EXPECT_EQ(DcomDsaTcpPort(unterminated.data(), 2, 2, &port), -1);
    EXPECT_EQ(DcomDsaTcpPort(unterminated.data(), 0, 0, &port), -1);
}

const DcomU64 kOxid = {0x11111111u, 0x22222222u};
const DcomU64 kOid = {0x33333333u, 0x44444444u};

Bytes make_objref(unsigned flags, const RpcUuid& iid, unsigned refs = 5)
{
    Bytes b;
    put32(b, DCOM_OBJREF_SIGNATURE);
    put32(b, flags);
    put_uuid(b, iid);
    put32(b, 0);    // std.flags
    put32(b, refs); // cPublicRefs
    put32(b, kOxid.lo);
    put32(b, kOxid.hi);
    put32(b, kOid.lo);
    put32(b, kOid.hi);
    put_uuid(b, kIpid);
    if (flags == DCOM_OBJREF_HANDLER)
        put_uuid(b, kIfaceB);
    if (flags == DCOM_OBJREF_EXTENDED)
        put32(b, DCOM_OBJREF_EXT_SIGNATURE);
    unsigned secoff = 0, entries = 0;
    Bytes dsa = with_security(dsa_body("10.0.0.5"), &secoff, &entries);
    put16(b, entries);
    put16(b, secoff);
    b.insert(b.end(), dsa.begin(), dsa.end());
    if (flags == DCOM_OBJREF_EXTENDED)
    {
        put32(b, 1);
        put32(b, DCOM_OBJREF_EXT_SIGNATURE);
    }
    return b;
}

void test_objref()
{
    const RpcUuid disp = DCOM_IID_IDISPATCH_INIT;
    DcomObjRef o;
    Bytes s = make_objref(DCOM_OBJREF_STANDARD, disp);
    EXPECT_EQ(DcomParseObjRef(s.data(), static_cast<unsigned>(s.size()), &o), RPC32_S_OK);
    EXPECT_TRUE(RpcUuidEq(&o.iid, &disp));
    EXPECT_EQ(o.std.public_refs, 5u);
    EXPECT_TRUE(DcomU64Eq(o.std.oxid, kOxid));
    EXPECT_TRUE(DcomU64Eq(o.std.oid, kOid));
    EXPECT_TRUE(RpcUuidEq(&o.std.ipid, &kIpid));
    EXPECT_EQ(o.resaddr_port, 135u);
    for (size_t n = 0; n < s.size(); ++n)
        EXPECT_EQ(DcomParseObjRef(s.data(), static_cast<unsigned>(n), &o), RPC32_X_BAD_STUB_DATA);

    Bytes h = make_objref(DCOM_OBJREF_HANDLER, disp);
    EXPECT_EQ(DcomParseObjRef(h.data(), static_cast<unsigned>(h.size()), &o), RPC32_S_OK);
    Bytes x = make_objref(DCOM_OBJREF_EXTENDED, disp);
    EXPECT_EQ(DcomParseObjRef(x.data(), static_cast<unsigned>(x.size()), &o), RPC32_S_OK);
    for (size_t n = 0; n < x.size(); ++n)
        EXPECT_EQ(DcomParseObjRef(x.data(), static_cast<unsigned>(n), &o), RPC32_X_BAD_STUB_DATA);

    Bytes bad = s;
    bad[0] ^= 1; // signature
    EXPECT_EQ(DcomParseObjRef(bad.data(), static_cast<unsigned>(bad.size()), &o), RPC32_X_BAD_STUB_DATA);
    bad = s;
    bad[4] = 3; // two kinds at once
    EXPECT_EQ(DcomParseObjRef(bad.data(), static_cast<unsigned>(bad.size()), &o), RPC32_X_BAD_STUB_DATA);
    bad = s;
    bad[4] = DCOM_OBJREF_CUSTOM;
    EXPECT_EQ(DcomParseObjRef(bad.data(), static_cast<unsigned>(bad.size()), &o), RPC32_S_UNSUPPORTED_TYPE);
    bad = s;
    bad[64] = 0xFF;
    bad[65] = 0x7F; // wNumEntries far past the blob
    EXPECT_EQ(DcomParseObjRef(bad.data(), static_cast<unsigned>(bad.size()), &o), RPC32_X_BAD_STUB_DATA);
    bad = s;
    bad[66] = 0xFF; // wSecurityOffset > wNumEntries
    EXPECT_EQ(DcomParseObjRef(bad.data(), static_cast<unsigned>(bad.size()), &o), RPC32_X_BAD_STUB_DATA);
    bad = s;
    std::memset(bad.data() + 48, 0, 16); // nil IPID
    EXPECT_EQ(DcomParseObjRef(bad.data(), static_cast<unsigned>(bad.size()), &o), RPC32_X_BAD_STUB_DATA);
    bad = x;
    bad[bad.size() - 8] = 2; // OBJREF_EXTENDED nElms != 1
    EXPECT_EQ(DcomParseObjRef(bad.data(), static_cast<unsigned>(bad.size()), &o), RPC32_X_BAD_STUB_DATA);
    EXPECT_EQ(DcomParseObjRef(nullptr, 100, &o), RPC32_X_BAD_STUB_DATA);
}

// ---------------------------------------------------------------------------
// ORPC methods
// ---------------------------------------------------------------------------

const RpcUuid kCid = {0xC1D2E3F4u, 0x0102u, 0x0304u, {5, 6, 7, 8, 9, 10, 11, 12}};

Bytes orpcthat(bool with_extension)
{
    Bytes b;
    put32(b, 0);
    put32(b, with_extension ? 0x00020000u : 0u);
    if (with_extension)
    {
        // ORPC_EXTENT_ARRAY {size 1, reserved}, extent array referent,
        // conformance 2 ((1+1)&~1), two pointers (one NULL), one
        // ORPC_EXTENT {conf 8, id, size 5, 8 data bytes}.
        put32(b, 1);
        put32(b, 0);
        put32(b, 0x00020004u);
        put32(b, 2);
        put32(b, 0x00020008u);
        put32(b, 0);
        put32(b, 8);
        put_uuid(b, kIfaceA);
        put32(b, 5);
        for (int i = 0; i < 8; ++i)
            b.push_back(static_cast<unsigned char>(i));
    }
    return b;
}

void put_ndr_dsa(Bytes& b, const char* addr)
{
    unsigned secoff = 0, entries = 0;
    Bytes dsa = with_security(dsa_body(addr), &secoff, &entries);
    put32(b, 0x00020010u); // referent
    put32(b, entries);     // conformance
    put16(b, entries);
    put16(b, secoff);
    b.insert(b.end(), dsa.begin(), dsa.end());
    pad_to(b, 4);
}

void test_remote_activation()
{
    const RpcUuid disp = DCOM_IID_IDISPATCH_INIT;
    const RpcUuid unk = DCOM_IID_IUNKNOWN_INIT;
    const RpcUuid iids[2] = {disp, unk};
    unsigned char req[256];
    RpcNdrWriter w;
    RpcNdrWInit(&w, req, sizeof(req));
    DcomEncodeRemoteActivation(&w, &kCid, &kIfaceA, 0, iids, 2);
    // ORPCTHIS(32) clsid(16) name(4) storage(4) imp(4) mode(4) n(4)
    // referent(4) conf(4) iids(32) cProtseq(2) pad(2) conf(4) seq(2) = 118
    EXPECT_EQ(w.len, 118u);
    EXPECT_EQ(RpcLe16(req), 5u);
    EXPECT_EQ(RpcLe16(req + 2), 7u);
    RpcUuid cid;
    RpcUuidFromBytes(&cid, req + 12);
    EXPECT_TRUE(RpcUuidEq(&cid, &kCid));
    EXPECT_EQ(RpcLe32(req + 28), 0u); // no extensions
    RpcUuid cls;
    RpcUuidFromBytes(&cls, req + 32);
    EXPECT_TRUE(RpcUuidEq(&cls, &kIfaceA));
    EXPECT_EQ(RpcLe32(req + 56), 2u); // RPC_C_IMP_LEVEL_IDENTIFY
    EXPECT_EQ(RpcLe32(req + 64), 2u); // Interfaces
    EXPECT_EQ(RpcLe32(req + 72), 2u); // conformance
    EXPECT_EQ(RpcLe16(req + 108), 1u);
    EXPECT_EQ(RpcLe32(req + 112), 1u);
    EXPECT_EQ(RpcLe16(req + 116), 7u);

    // Response: ORPCTHAT, OXID (8-aligned), DSA, IPID, hint, version,
    // phr, ppInterfaceData {conf, 2 refs, MInterfacePointer, NULL},
    // pResults {conf, 2 HRESULTs}, status.
    Bytes oref = make_objref(DCOM_OBJREF_STANDARD, disp);
    auto build = [&](bool ext, unsigned conf, unsigned status)
    {
        Bytes b = orpcthat(ext);
        pad_to(b, 8);
        put32(b, kOxid.lo);
        put32(b, kOxid.hi);
        put_ndr_dsa(b, "10.0.0.5[49900]");
        put_uuid(b, kIpidRemUnk);
        put32(b, 1); // authn hint
        put16(b, 5);
        put16(b, 7);
        put32(b, 0); // phr
        put32(b, conf);
        put32(b, 0x00020020u);
        put32(b, 0);
        put32(b, static_cast<unsigned>(oref.size()));
        put32(b, static_cast<unsigned>(oref.size()));
        b.insert(b.end(), oref.begin(), oref.end());
        pad_to(b, 4);
        put32(b, 2);
        put32(b, 0);
        put32(b, 0x80004002u);
        put32(b, status);
        return b;
    };
    DcomActivation a;
    for (bool ext : {false, true})
    {
        Bytes r = build(ext, 2, 0);
        EXPECT_EQ(DcomDecodeRemoteActivation(r.data(), static_cast<unsigned>(r.size()), 2, &a), RPC32_S_OK);
        EXPECT_EQ(a.status, 0u);
        EXPECT_EQ(a.n, 2u);
        EXPECT_TRUE(DcomU64Eq(a.oxid, kOxid));
        EXPECT_EQ(a.has_tcp, 1);
        EXPECT_EQ(a.oxid_port, 49900u);
        EXPECT_TRUE(RpcUuidEq(&a.ipid_remunk, &kIpidRemUnk));
        EXPECT_EQ(a.ver_major, 5u);
        EXPECT_EQ(a.ver_minor, 7u);
        EXPECT_EQ(a.results[0], 0u);
        EXPECT_EQ(a.results[1], 0x80004002u);
        EXPECT_TRUE(a.itf[1] == nullptr);
        EXPECT_EQ(a.itf_len[0], static_cast<unsigned>(oref.size()));
        DcomObjRef o;
        EXPECT_EQ(DcomParseObjRef(a.itf[0], a.itf_len[0], &o), RPC32_S_OK);
        EXPECT_TRUE(RpcUuidEq(&o.std.ipid, &kIpid));
    }
    Bytes r = build(false, 3, 0); // conformance disagrees with Interfaces
    EXPECT_EQ(DcomDecodeRemoteActivation(r.data(), static_cast<unsigned>(r.size()), 2, &a), RPC32_X_BAD_STUB_DATA);
    r = build(false, 2, 0);
    r.push_back(0); // trailing garbage
    EXPECT_EQ(DcomDecodeRemoteActivation(r.data(), static_cast<unsigned>(r.size()), 2, &a), RPC32_X_BAD_STUB_DATA);
    r = build(false, 2, 0);
    EXPECT_EQ(DcomDecodeRemoteActivation(r.data(), static_cast<unsigned>(r.size()), 0, &a), RPC32_S_INVALID_ARG);
    for (size_t n = 0; n < r.size(); ++n)
    {
        const unsigned st = DcomDecodeRemoteActivation(r.data(), static_cast<unsigned>(n), 2, &a);
        // A prefix is either rejected or (when its last word happens to be
        // non-zero) reported purely as a failed call with no out data.
        EXPECT_TRUE(st != RPC32_S_OK || (a.status != 0 && a.n == 0 && a.itf[0] == nullptr));
    }
    // A failing server's error status survives an unparseable body.
    Bytes failing(12, 0);
    put32(failing, 5);
    EXPECT_EQ(DcomDecodeRemoteActivation(failing.data(), static_cast<unsigned>(failing.size()), 1, &a), RPC32_S_OK);
    EXPECT_EQ(a.status, 5u);
    EXPECT_EQ(a.n, 0u);
}

void test_resolve_oxid2_and_remunknown()
{
    unsigned char req[32];
    RpcNdrWriter w;
    RpcNdrWInit(&w, req, sizeof(req));
    DcomEncodeResolveOxid2(&w, kOxid);
    // OXID @0, cRequestedProtseqs @8, conformance @12, protseq @16.
    EXPECT_EQ(w.len, 18u);
    EXPECT_EQ(RpcLe32(req), kOxid.lo);
    EXPECT_EQ(RpcLe32(req + 4), kOxid.hi);
    EXPECT_EQ(RpcLe16(req + 8), 1u);
    EXPECT_EQ(RpcLe32(req + 12), 1u);
    EXPECT_EQ(RpcLe16(req + 16), 7u);

    Bytes r;
    put_ndr_dsa(r, "1.2.3.4[50001]");
    put_uuid(r, kIpidRemUnk);
    put32(r, 1);
    put16(r, 5);
    put16(r, 7);
    put32(r, 0);
    DcomOxidInfo info;
    EXPECT_EQ(DcomDecodeResolveOxid2(r.data(), static_cast<unsigned>(r.size()), &info), RPC32_S_OK);
    EXPECT_EQ(info.port, 50001u);
    EXPECT_EQ(info.has_tcp, 1);
    EXPECT_TRUE(RpcUuidEq(&info.ipid_remunk, &kIpidRemUnk));
    for (size_t n = 0; n < r.size(); ++n)
    {
        const unsigned st = DcomDecodeResolveOxid2(r.data(), static_cast<unsigned>(n), &info);
        EXPECT_TRUE(st != RPC32_S_OK || (info.status != 0 && info.has_tcp == 0));
    }
    Bytes bad = r;
    bad[4] = 0x7F; // DSA conformance != wNumEntries
    EXPECT_EQ(DcomDecodeResolveOxid2(bad.data(), static_cast<unsigned>(bad.size()), &info), RPC32_X_BAD_STUB_DATA);

    // RemQueryInterface: ORPCTHIS(32) ipid(16) cRefs(4) cIids(2) pad(2)
    // conf(4) iid(16) = 76.
    const RpcUuid disp = DCOM_IID_IDISPATCH_INIT;
    unsigned char q[96];
    RpcNdrWInit(&w, q, sizeof(q));
    DcomEncodeRemQueryInterface(&w, &kCid, &kIpid, 1, &disp, 1);
    EXPECT_EQ(w.len, 76u);
    EXPECT_EQ(RpcLe32(q + 48), 1u);
    EXPECT_EQ(RpcLe16(q + 52), 1u);
    EXPECT_EQ(RpcLe32(q + 56), 1u);

    // Response: ORPCTHAT(8) referent(4) conf(4) | REMQIRESULT @16 (8-aligned):
    // hResult, pad, STDOBJREF{flags, refs, oxid @32, oid @40, ipid @48} | HRESULT @64.
    Bytes qr = orpcthat(false);
    put32(qr, 0x00020000u);
    put32(qr, 1);
    pad_to(qr, 8);
    put32(qr, 0);
    put32(qr, 0);
    put32(qr, 0);
    put32(qr, 1);
    put32(qr, kOxid.lo);
    put32(qr, kOxid.hi);
    put32(qr, kOid.lo);
    put32(qr, kOid.hi);
    put_uuid(qr, kIpid);
    put32(qr, 0);
    EXPECT_EQ(qr.size(), static_cast<size_t>(68));
    DcomQiResult res;
    unsigned hr = 1;
    EXPECT_EQ(DcomDecodeRemQueryInterface(qr.data(), static_cast<unsigned>(qr.size()), 1, &res, &hr), RPC32_S_OK);
    EXPECT_EQ(hr, 0u);
    EXPECT_EQ(res.std.public_refs, 1u);
    EXPECT_TRUE(DcomU64Eq(res.std.oxid, kOxid));
    EXPECT_TRUE(DcomU64Eq(res.std.oid, kOid));
    EXPECT_TRUE(RpcUuidEq(&res.std.ipid, &kIpid));
    for (size_t n = 0; n < qr.size(); ++n)
        EXPECT_EQ(DcomDecodeRemQueryInterface(qr.data(), static_cast<unsigned>(n), 1, &res, &hr),
                  RPC32_X_BAD_STUB_DATA);
    EXPECT_EQ(DcomDecodeRemQueryInterface(qr.data(), static_cast<unsigned>(qr.size()), 2, &res, &hr),
              RPC32_X_BAD_STUB_DATA);
    // NULL results are only legal with a failing HRESULT.
    Bytes qn = orpcthat(false);
    put32(qn, 0);
    put32(qn, 0x80004002u);
    EXPECT_EQ(DcomDecodeRemQueryInterface(qn.data(), static_cast<unsigned>(qn.size()), 1, &res, &hr), RPC32_S_OK);
    EXPECT_EQ(res.hr, 0x80004002u);
    Bytes qz = orpcthat(false);
    put32(qz, 0);
    put32(qz, 0);
    EXPECT_EQ(DcomDecodeRemQueryInterface(qz.data(), static_cast<unsigned>(qz.size()), 1, &res, &hr),
              RPC32_X_BAD_STUB_DATA);

    // RemRelease: ORPCTHIS(32) count(2) pad(2) conf(4) {ipid, pub, priv}.
    DcomRemRef refs[2] = {{kIpid, 5, 0}, {kIpidRemUnk, 1, 0}};
    unsigned char rr[128];
    RpcNdrWInit(&w, rr, sizeof(rr));
    DcomEncodeRemRefs(&w, &kCid, refs, 2);
    EXPECT_EQ(w.len, 88u);
    EXPECT_EQ(RpcLe16(rr + 32), 2u);
    EXPECT_EQ(RpcLe32(rr + 36), 2u);
    EXPECT_EQ(RpcLe32(rr + 56), 5u);
    EXPECT_EQ(RpcLe32(rr + 80), 1u);
    Bytes ho = orpcthat(true);
    put32(ho, 0x8001011Du);
    EXPECT_EQ(DcomDecodeHresultOnly(ho.data(), static_cast<unsigned>(ho.size()), &hr), RPC32_S_OK);
    EXPECT_EQ(hr, 0x8001011Du);
    for (size_t n = 0; n < ho.size(); ++n)
        EXPECT_EQ(DcomDecodeHresultOnly(ho.data(), static_cast<unsigned>(n), &hr), RPC32_X_BAD_STUB_DATA);
    Bytes evil = orpcthat(true);
    evil[8] = 0xFF; // extent array size far beyond the bound
    put32(evil, 0);
    EXPECT_EQ(DcomDecodeHresultOnly(evil.data(), static_cast<unsigned>(evil.size()), &hr), RPC32_X_BAD_STUB_DATA);

    // RemAddRef response: ORPCTHAT, conf, results, HRESULT.
    Bytes ar = orpcthat(false);
    put32(ar, 2);
    put32(ar, 0);
    put32(ar, 0x80070005u);
    put32(ar, 0);
    unsigned results[2] = {9, 9};
    EXPECT_EQ(DcomDecodeRemAddRef(ar.data(), static_cast<unsigned>(ar.size()), 2, results, &hr), RPC32_S_OK);
    EXPECT_EQ(results[1], 0x80070005u);
    EXPECT_EQ(DcomDecodeRemAddRef(ar.data(), static_cast<unsigned>(ar.size()), 3, results, &hr), RPC32_X_BAD_STUB_DATA);
}

// ---------------------------------------------------------------------------
// wireVARIANT / IDispatch
// ---------------------------------------------------------------------------

Bytes encode_variant(const DcomVariant& v)
{
    RpcNdrWriter w;
    RpcNdrWInit(&w, nullptr, 0);
    DcomPutVariant(&w, &v);
    Bytes b(w.len);
    RpcNdrWInit(&w, b.data(), static_cast<unsigned>(b.size()));
    DcomPutVariant(&w, &v);
    EXPECT_EQ(w.len, static_cast<unsigned>(b.size()));
    return b;
}

DcomVariant scalar(unsigned vt, unsigned lo, unsigned hi = 0)
{
    DcomVariant v;
    std::memset(&v, 0, sizeof(v));
    v.vt = vt;
    RpcPutLe32(v.raw, lo);
    RpcPutLe32(v.raw + 4, hi);
    return v;
}

void test_variants()
{
    // VT_I4: header 20 bytes, arm at 20 (4-aligned), 24 bytes -> clSize 3.
    Bytes b = encode_variant(scalar(DCOM_VT_I4, 0xDEADBEEFu));
    EXPECT_EQ(b.size(), static_cast<size_t>(24));
    EXPECT_EQ(RpcLe32(b.data()), 3u);
    EXPECT_EQ(RpcLe16(b.data() + 8), DCOM_VT_I4);
    EXPECT_EQ(RpcLe32(b.data() + 16), DCOM_VT_I4);
    EXPECT_EQ(RpcLe32(b.data() + 20), 0xDEADBEEFu);
    // VT_R8: arm 8-aligned at 24, 32 bytes -> clSize 4.
    b = encode_variant(scalar(DCOM_VT_R8, 0x00000000u, 0x3FF00000u)); // 1.0
    EXPECT_EQ(b.size(), static_cast<size_t>(32));
    EXPECT_EQ(RpcLe32(b.data()), 4u);
    EXPECT_EQ(RpcLe32(b.data() + 28), 0x3FF00000u);
    // VT_I2 / VT_BOOL: arm at 20, 22 bytes.
    b = encode_variant(scalar(DCOM_VT_BOOL, 0xFFFFu));
    EXPECT_EQ(b.size(), static_cast<size_t>(22));
    // VT_EMPTY: no arm.
    b = encode_variant(scalar(DCOM_VT_EMPTY, 0));
    EXPECT_EQ(b.size(), static_cast<size_t>(20));
    // VT_BSTR "Hi": referent @20, FLAGGED_WORD_BLOB {2, 4, 2, 'H', 'i'} @24.
    DcomVariant s;
    std::memset(&s, 0, sizeof(s));
    s.vt = DCOM_VT_BSTR;
    const unsigned char hi[4] = {'H', 0, 'i', 0};
    s.bstr.data = hi;
    s.bstr.bytes = 4;
    b = encode_variant(s);
    EXPECT_EQ(b.size(), static_cast<size_t>(40));
    EXPECT_EQ(RpcLe32(b.data()), 5u);
    EXPECT_TRUE(RpcLe32(b.data() + 20) != 0);
    EXPECT_EQ(RpcLe32(b.data() + 24), 2u);
    EXPECT_EQ(RpcLe32(b.data() + 28), 4u);
    EXPECT_EQ(RpcLe32(b.data() + 32), 2u);
    EXPECT_EQ(std::memcmp(b.data() + 36, hi, 4), 0);
    // Odd byte length (SysAllocStringByteLen) pads the last character.
    const unsigned char odd[3] = {'a', 'b', 'c'};
    s.bstr.data = odd;
    s.bstr.bytes = 3;
    Bytes ob = encode_variant(s);
    EXPECT_EQ(RpcLe32(ob.data() + 24), 2u);
    EXPECT_EQ(RpcLe32(ob.data() + 28), 3u);
    EXPECT_EQ(ob[39], 0u);
    // NULL BSTR.
    DcomVariant n;
    std::memset(&n, 0, sizeof(n));
    n.vt = DCOM_VT_BSTR;
    n.bstr.is_null = 1;
    Bytes nb = encode_variant(n);
    EXPECT_EQ(RpcLe32(nb.data() + 28), 0xFFFFFFFFu);

    // Round trips.
    struct
    {
        DcomVariant v;
    } cases[] = {{scalar(DCOM_VT_I4, 0x12345678u)}, {scalar(DCOM_VT_R8, 1, 0x40090000u)}, {scalar(DCOM_VT_UI1, 0xAB)},
                 {scalar(DCOM_VT_I2, 0x8001u)},     {scalar(DCOM_VT_I8, 7, 0x80000000u)}, {scalar(DCOM_VT_EMPTY, 0)},
                 {scalar(DCOM_VT_NULL, 0)},         {scalar(DCOM_VT_ERROR, 0x80020004u)}};
    for (auto& c : cases)
    {
        Bytes e = encode_variant(c.v);
        RpcNdrReader r;
        RpcNdrRInit(&r, e.data(), static_cast<unsigned>(e.size()));
        DcomVariant d;
        EXPECT_EQ(DcomGetVariant(&r, &d), RPC32_S_OK);
        EXPECT_EQ(d.vt, c.v.vt);
        const int sz = DcomVtScalarSize(c.v.vt);
        if (sz > 0)
            EXPECT_EQ(std::memcmp(d.raw, c.v.raw, static_cast<size_t>(sz)), 0);
        EXPECT_EQ(RpcNdrRRemaining(&r), 0u);
    }
    {
        RpcNdrReader r;
        RpcNdrRInit(&r, b.data(), static_cast<unsigned>(b.size()));
        DcomVariant d;
        EXPECT_EQ(DcomGetVariant(&r, &d), RPC32_S_OK);
        EXPECT_EQ(d.bstr.bytes, 4u);
        EXPECT_EQ(std::memcmp(d.bstr.data, hi, 4), 0);
        RpcNdrRInit(&r, ob.data(), static_cast<unsigned>(ob.size()));
        EXPECT_EQ(DcomGetVariant(&r, &d), RPC32_S_OK);
        EXPECT_EQ(d.bstr.bytes, 3u);
        RpcNdrRInit(&r, nb.data(), static_cast<unsigned>(nb.size()));
        EXPECT_EQ(DcomGetVariant(&r, &d), RPC32_S_OK);
        EXPECT_EQ(d.bstr.is_null, 1);
        for (size_t k = 0; k < b.size(); ++k)
        {
            RpcNdrRInit(&r, b.data(), static_cast<unsigned>(k));
            EXPECT_TRUE(DcomGetVariant(&r, &d) != RPC32_S_OK);
        }
    }
    // Hostile variants.
    Bytes bad = encode_variant(scalar(DCOM_VT_I4, 1));
    bad[16] = DCOM_VT_I2; // discriminant disagrees with vt
    RpcNdrReader r;
    DcomVariant d;
    RpcNdrRInit(&r, bad.data(), static_cast<unsigned>(bad.size()));
    EXPECT_EQ(DcomGetVariant(&r, &d), RPC32_X_BAD_STUB_DATA);
    bad = encode_variant(scalar(DCOM_VT_I4, 1));
    bad[8] = bad[16] = 14; // VT_DECIMAL is not supported
    RpcNdrRInit(&r, bad.data(), static_cast<unsigned>(bad.size()));
    EXPECT_EQ(DcomGetVariant(&r, &d), RPC32_S_UNSUPPORTED_TYPE);
    bad = b;
    bad[24] = 9; // BSTR conformance != clSize
    RpcNdrRInit(&r, bad.data(), static_cast<unsigned>(bad.size()));
    EXPECT_EQ(DcomGetVariant(&r, &d), RPC32_X_BAD_STUB_DATA);
    bad = b;
    bad[24] = bad[32] = 0xFF;
    bad[25] = bad[33] = 0xFF;
    bad[26] = bad[34] = 0xFF; // 16M characters claimed in 40 bytes
    RpcNdrRInit(&r, bad.data(), static_cast<unsigned>(bad.size()));
    EXPECT_EQ(DcomGetVariant(&r, &d), RPC32_X_BAD_STUB_DATA);
    // VT_DISPATCH carrying an MInterfacePointer.
    Bytes dv;
    put32(dv, 0);
    put32(dv, 0);
    put16(dv, DCOM_VT_DISPATCH);
    put16(dv, 0);
    put16(dv, 0);
    put16(dv, 0);
    put32(dv, DCOM_VT_DISPATCH);
    put32(dv, 0x00020000u);
    const RpcUuid disp = DCOM_IID_IDISPATCH_INIT;
    Bytes oref = make_objref(DCOM_OBJREF_STANDARD, disp);
    put32(dv, static_cast<unsigned>(oref.size()));
    put32(dv, static_cast<unsigned>(oref.size()));
    dv.insert(dv.end(), oref.begin(), oref.end());
    RpcNdrRInit(&r, dv.data(), static_cast<unsigned>(dv.size()));
    EXPECT_EQ(DcomGetVariant(&r, &d), RPC32_S_OK);
    EXPECT_EQ(d.itf_len, static_cast<unsigned>(oref.size()));
    DcomObjRef o;
    EXPECT_EQ(DcomParseObjRef(d.itf, d.itf_len, &o), RPC32_S_OK);
    dv[24] = 0xEE; // MInterfacePointer conformance mismatch
    RpcNdrRInit(&r, dv.data(), static_cast<unsigned>(dv.size()));
    EXPECT_EQ(DcomGetVariant(&r, &d), RPC32_X_BAD_STUB_DATA);
}

// The BSTR "Hi" wire variant (40 bytes), reused by the Invoke fixture.
Bytes hi_variant()
{
    DcomVariant s;
    std::memset(&s, 0, sizeof(s));
    s.vt = DCOM_VT_BSTR;
    static const unsigned char hi[4] = {'H', 0, 'i', 0};
    s.bstr.data = hi;
    s.bstr.bytes = 4;
    return encode_variant(s);
}

void test_dispatch_calls()
{
    // GetIDsOfNames(["Go", "x"]): ORPCTHIS(32) riid(16) conf(4)=2
    // refs(8) | "Go" @60: max 3, off 0, act 3, 'G' 'o' 0, pad | "x" @80:
    // max 2, off 0, act 2, 'x' 0 | cNames @96 | lcid @100.
    const unsigned char go[4] = {'G', 0, 'o', 0};
    const unsigned char x[2] = {'x', 0};
    const unsigned char* names[2] = {go, x};
    const unsigned chars[2] = {2, 1};
    RpcNdrWriter w;
    RpcNdrWInit(&w, nullptr, 0);
    DcomEncodeGetIDsOfNames(&w, &kCid, names, chars, 2, 0x409);
    Bytes g(w.len);
    RpcNdrWInit(&w, g.data(), static_cast<unsigned>(g.size()));
    DcomEncodeGetIDsOfNames(&w, &kCid, names, chars, 2, 0x409);
    EXPECT_EQ(g.size(), static_cast<size_t>(104));
    EXPECT_EQ(RpcLe32(g.data() + 48), 2u);
    EXPECT_EQ(RpcLe32(g.data() + 60), 3u);
    EXPECT_EQ(RpcLe32(g.data() + 64), 0u);
    EXPECT_EQ(RpcLe32(g.data() + 68), 3u);
    EXPECT_EQ(RpcLe16(g.data() + 72), 'G');
    EXPECT_EQ(RpcLe16(g.data() + 76), 0u);
    EXPECT_EQ(RpcLe32(g.data() + 80), 2u); // second string, 4-aligned
    EXPECT_EQ(RpcLe32(g.data() + 96), 2u); // cNames
    EXPECT_EQ(RpcLe32(g.data() + 100), 0x409u);
    Bytes gr = orpcthat(false);
    put32(gr, 2);
    put32(gr, 7);
    put32(gr, 0xFFFFFFFFu);
    put32(gr, 0x80020006u);
    unsigned ids[2];
    unsigned hr = 0;
    EXPECT_EQ(DcomDecodeGetIDsOfNames(gr.data(), static_cast<unsigned>(gr.size()), 2, ids, &hr), RPC32_S_OK);
    EXPECT_EQ(ids[0], 7u);
    EXPECT_EQ(hr, 0x80020006u);
    EXPECT_EQ(DcomDecodeGetIDsOfNames(gr.data(), static_cast<unsigned>(gr.size()), 3, ids, &hr), RPC32_X_BAD_STUB_DATA);

    // Invoke(dispid 5, [I2 3, BSTR "Hi"], named [-3]).
    DcomVariant args[2];
    args[0] = scalar(DCOM_VT_I2, 3);
    std::memset(&args[1], 0, sizeof(args[1]));
    args[1].vt = DCOM_VT_BSTR;
    const unsigned char hi[4] = {'H', 0, 'i', 0};
    args[1].bstr.data = hi;
    args[1].bstr.bytes = 4;
    const unsigned named[1] = {0xFFFFFFFDu};
    RpcNdrWInit(&w, nullptr, 0);
    DcomEncodeInvoke(&w, &kCid, 5, 0x409, 1 | DCOM_DISPATCH_ZERO_EXCEPINFO, args, 2, named, 1);
    Bytes iv(w.len);
    RpcNdrWInit(&w, iv.data(), static_cast<unsigned>(iv.size()));
    DcomEncodeInvoke(&w, &kCid, 5, 0x409, 1 | DCOM_DISPATCH_ZERO_EXCEPINFO, args, 2, named, 1);
    // ORPCTHIS(32) dispid@32 riid@36 lcid@52 flags@56 | DISPPARAMS
    // rgvarg@60 named@64 cArgs@68 cNamed@72 | conf@76 refs@80,84 |
    // variant 0 @88 (8-aligned, 22 bytes) | variant 1 @112 (40 bytes) |
    // named conf@152 id@156 | cVarRef@160 idxconf@164 refconf@168.
    EXPECT_EQ(iv.size(), static_cast<size_t>(172));
    EXPECT_EQ(RpcLe32(iv.data() + 32), 5u);
    EXPECT_EQ(RpcLe32(iv.data() + 56), 0x00040001u);
    EXPECT_EQ(RpcLe32(iv.data() + 68), 2u);
    EXPECT_EQ(RpcLe32(iv.data() + 72), 1u);
    EXPECT_EQ(RpcLe32(iv.data() + 76), 2u);
    EXPECT_EQ(RpcLe16(iv.data() + 96), DCOM_VT_I2);
    EXPECT_EQ(RpcLe16(iv.data() + 108), 3u);
    EXPECT_EQ(RpcLe16(iv.data() + 120), DCOM_VT_BSTR);
    EXPECT_EQ(RpcLe32(iv.data() + 152), 1u);
    EXPECT_EQ(RpcLe32(iv.data() + 156), 0xFFFFFFFDu);
    EXPECT_EQ(RpcLe32(iv.data() + 160), 0u);

    // Response: ORPCTHAT(8) | VARIANT ref @8, wire @16 (BSTR "Hi", 40) |
    // EXCEPINFO @56 {wCode, res, src NULL, desc ref, help NULL, ctx,
    // 2 reserved, scode} + desc blob | argerr | rgVarRef conf 0 | HRESULT.
    Bytes ir = orpcthat(false);
    put32(ir, 0x00020000u);
    pad_to(ir, 8);
    const Bytes hv = hi_variant();
    ir.insert(ir.end(), hv.begin(), hv.end());
    put16(ir, 1001);
    put16(ir, 0);
    put32(ir, 0);
    put32(ir, 0x00020004u);
    put32(ir, 0);
    put32(ir, 42);
    put32(ir, 0);
    put32(ir, 0);
    put32(ir, 0x80004005u);
    put32(ir, 3);
    put32(ir, 6);
    put32(ir, 3);
    for (char c : {'B', 'a', 'd'})
        put16(ir, static_cast<unsigned>(c));
    pad_to(ir, 4);
    put32(ir, 1);
    put32(ir, 0);
    put32(ir, 0x80020009u);
    DcomInvokeResult res;
    EXPECT_EQ(DcomDecodeInvoke(ir.data(), static_cast<unsigned>(ir.size()), &res), RPC32_S_OK);
    EXPECT_EQ(res.hr, 0x80020009u);
    EXPECT_EQ(res.result.vt, DCOM_VT_BSTR);
    EXPECT_EQ(res.result.bstr.bytes, 4u);
    EXPECT_EQ(res.excep.code, 1001u);
    EXPECT_EQ(res.excep.help_context, 42u);
    EXPECT_EQ(res.excep.scode, 0x80004005u);
    EXPECT_EQ(res.excep.source.is_null, 1);
    EXPECT_EQ(res.excep.description.bytes, 6u);
    EXPECT_EQ(res.excep.help_file.is_null, 1);
    EXPECT_EQ(res.arg_err, 1u);
    for (size_t k = 0; k < ir.size(); ++k)
        EXPECT_TRUE(DcomDecodeInvoke(ir.data(), static_cast<unsigned>(k), &res) != RPC32_S_OK);
    Bytes bad = ir;
    bad[bad.size() - 8] = 1; // rgVarRef conformance != 0
    EXPECT_EQ(DcomDecodeInvoke(bad.data(), static_cast<unsigned>(bad.size()), &res), RPC32_X_BAD_STUB_DATA);

    // GetTypeInfoCount.
    Bytes tc = orpcthat(false);
    put32(tc, 1);
    put32(tc, 0);
    unsigned count = 0;
    EXPECT_EQ(DcomDecodeGetTypeInfoCount(tc.data(), static_cast<unsigned>(tc.size()), &count, &hr), RPC32_S_OK);
    EXPECT_EQ(count, 1u);

    // IClassFactory::RemoteCreateInstance response.
    const RpcUuid disp = DCOM_IID_IDISPATCH_INIT;
    Bytes oref = make_objref(DCOM_OBJREF_STANDARD, disp);
    Bytes cr = orpcthat(false);
    put32(cr, 0x00020000u);
    put32(cr, static_cast<unsigned>(oref.size()));
    put32(cr, static_cast<unsigned>(oref.size()));
    cr.insert(cr.end(), oref.begin(), oref.end());
    pad_to(cr, 4);
    put32(cr, 0);
    const unsigned char* itf = nullptr;
    unsigned itf_len = 0;
    EXPECT_EQ(DcomDecodeIfPtrResult(cr.data(), static_cast<unsigned>(cr.size()), &itf, &itf_len, &hr), RPC32_S_OK);
    EXPECT_EQ(itf_len, static_cast<unsigned>(oref.size()));
    for (size_t k = 0; k < cr.size(); ++k)
    {
        EXPECT_EQ(DcomDecodeIfPtrResult(cr.data(), static_cast<unsigned>(k), &itf, &itf_len, &hr),
                  RPC32_X_BAD_STUB_DATA);
        EXPECT_TRUE(itf == nullptr);
    }
}

// ---------------------------------------------------------------------------
// String bindings
// ---------------------------------------------------------------------------

void test_string_bindings()
{
    RpcUuid u;
    EXPECT_EQ(RpcUuidParseA("4d9f4ab8-7d1c-11cf-861e-0020af6e7c57", &u), 1);
    const RpcSyntaxId act = DCOM_IREMOTEACTIVATION_SYNTAX_INIT;
    EXPECT_TRUE(RpcUuidEq(&u, &act.uuid));
    char s[37];
    RpcUuidFormatA(&u, s);
    EXPECT_EQ(std::strcmp(s, "4d9f4ab8-7d1c-11cf-861e-0020af6e7c57"), 0);
    EXPECT_EQ(RpcUuidParseA("4D9F4AB8-7D1C-11CF-861E-0020AF6E7C57", &u), 1);
    EXPECT_EQ(RpcUuidParseA("4d9f4ab8-7d1c-11cf-861e-0020af6e7c5", &u), 0);
    EXPECT_EQ(RpcUuidParseA("4d9f4ab8-7d1c-11cf-861e-0020af6e7c577", &u), 0);
    EXPECT_EQ(RpcUuidParseA("4d9f4ab8+7d1c-11cf-861e-0020af6e7c57", &u), 0);
    EXPECT_EQ(RpcUuidParseA("4d9f4ab8-7d1c-11cf-861e-0020af6e7cg7", &u), 0);
    EXPECT_EQ(RpcUuidParseA("", &u), 0);

    RpcStrBinding b;
    EXPECT_EQ(RpcParseStringBinding("ncacn_ip_tcp:10.1.2.3[135]", &b), RPC32_S_OK);
    EXPECT_EQ(std::strcmp(b.addr, "10.1.2.3"), 0);
    EXPECT_EQ(std::strcmp(b.endpoint, "135"), 0);
    EXPECT_EQ(b.has_obj, 0);
    EXPECT_EQ(RpcParseStringBinding("11223344-5566-7788-99aa-bbccddeef001@ncacn_ip_tcp:host", &b), RPC32_S_OK);
    EXPECT_EQ(b.has_obj, 1);
    EXPECT_TRUE(RpcUuidEq(&b.obj, &kIfaceA));
    EXPECT_EQ(b.endpoint[0], '\0');
    EXPECT_EQ(RpcParseStringBinding("ncacn_ip_tcp:h[endpoint=49152,Security=x]", &b), RPC32_S_OK);
    EXPECT_EQ(std::strcmp(b.endpoint, "49152"), 0);
    EXPECT_EQ(RpcParseStringBinding("ncacn_np:h[\\\\pipe\\\\x]", &b), RPC32_S_INVALID_STRING_BINDING);
    EXPECT_EQ(RpcParseStringBinding("ncacn_np:h[x]", &b), RPC32_S_PROTSEQ_NOT_SUPPORTED);
    EXPECT_EQ(RpcParseStringBinding("ncacn_ip_tcp:h[0]", &b), RPC32_S_INVALID_ENDPOINT_FORMAT);
    EXPECT_EQ(RpcParseStringBinding("ncacn_ip_tcp:h[65536]", &b), RPC32_S_INVALID_ENDPOINT_FORMAT);
    EXPECT_EQ(RpcParseStringBinding("ncacn_ip_tcp:h[12", &b), RPC32_S_INVALID_STRING_BINDING);
    EXPECT_EQ(RpcParseStringBinding("bad-uuid@ncacn_ip_tcp:h", &b), RPC32_S_INVALID_STRING_UUID);
    EXPECT_EQ(RpcParseStringBinding("no_colon", &b), RPC32_S_INVALID_STRING_BINDING);
    EXPECT_EQ(RpcParseStringBinding(nullptr, &b), RPC32_S_INVALID_STRING_BINDING);
    std::string longaddr = "ncacn_ip_tcp:" + std::string(200, 'a');
    EXPECT_EQ(RpcParseStringBinding(longaddr.c_str(), &b), RPC32_S_INVALID_STRING_BINDING);

    char out[96];
    const unsigned n = RpcComposeStringBinding("11223344-5566-7788-99aa-bbccddeef001", "ncacn_ip_tcp", "host", "135",
                                               "opt", nullptr, 0);
    EXPECT_EQ(RpcComposeStringBinding("11223344-5566-7788-99aa-bbccddeef001", "ncacn_ip_tcp", "host", "135", "opt", out,
                                      sizeof(out)),
              n);
    EXPECT_EQ(std::strcmp(out, "11223344-5566-7788-99aa-bbccddeef001@ncacn_ip_tcp:host[135,opt]"), 0);
    EXPECT_EQ(RpcComposeStringBinding(nullptr, "ncacn_ip_tcp", "h", nullptr, nullptr, out, sizeof(out)), 14u);
    EXPECT_EQ(std::strcmp(out, "ncacn_ip_tcp:h"), 0);
    EXPECT_EQ(RpcComposeStringBinding(nullptr, "ncacn_ip_tcp", "h", nullptr, nullptr, out, 14), 0u);
}

} // namespace

int main()
{
    test_ndr_primitives();
    test_bind_pdu_vector();
    test_header_and_bind_ack();
    test_conn_single_call();
    test_conn_fragmentation();
    test_conn_hostile();
    test_tower_and_ept_map();
    test_dualstringarray();
    test_objref();
    test_remote_activation();
    test_resolve_oxid2_and_remunknown();
    test_variants();
    test_dispatch_calls();
    test_string_bindings();
    return duetos_host_test::finish_main("rpcrt4_32_dcom_wire");
}
