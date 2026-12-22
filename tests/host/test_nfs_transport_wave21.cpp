// tests/host/test_nfs_transport_wave21.cpp
//
// Wave 21 Track 1 host regression test suite covering:
//   1. ONC-RPC Portmapper v2 (RFC 1833) PMAPPROC_GETPORT encode/decode & malformed rejections
//   2. RFC 5531 TCP Record Marking stream framer (`NfsTcpFramer`): multi-fragment,
//      1-byte split headers, pipelined records, malformed/zero/oversized rejections
//   3. XID mismatch rejection, EAGAIN short reads, and bounded retransmit recovery (TCP & UDP)
//   4. Timeout bounds, wrong-XID flood termination, and frozen-clock iteration cap
//   5. Full loopback NFSv3 + MOUNT v3 + Portmapper v2 integration via `NfsConnectSession`
//      and `NfsMountWithSession` (stat/read/create/write/readdir/remove + read-only gating)
//   6. `NfsTransportSelfTest()` PASS line in `g_crypto_serial` & mount-table cleanup

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "net/nfs_transport.h"

#include <chrono>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::net;
using namespace duetos::net::nfs;

u32 ReadBe32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24u) | (static_cast<u32>(p[1]) << 16u) | (static_cast<u32>(p[2]) << 8u) |
           static_cast<u32>(p[3]);
}

std::vector<u8> MakeAcceptedReply(u32 xid, u32 accept_stat, const std::vector<u8>& body = {})
{
    std::vector<u8> out(64u + body.size(), 0u);
    XdrWriter w{};
    XdrWriterInit(&w, out.data(), out.size());
    EXPECT_TRUE(XdrEncodeU32(&w, xid));
    EXPECT_TRUE(XdrEncodeU32(&w, kRpcMsgReply));
    EXPECT_TRUE(XdrEncodeU32(&w, kRpcReplyAccepted));
    EXPECT_TRUE(RpcEncodeOpaqueAuth(&w, kAuthFlavorNone, nullptr, 0u));
    EXPECT_TRUE(XdrEncodeU32(&w, accept_stat));
    if (!body.empty())
    {
        EXPECT_TRUE(w.pos + body.size() <= out.size());
        std::memcpy(out.data() + w.pos, body.data(), body.size());
        w.pos += body.size();
    }
    out.resize(w.pos);
    return out;
}

std::vector<u8> MakePortmapReply(u32 xid, u32 port)
{
    std::vector<u8> body(4u, 0u);
    XdrWriter w{};
    XdrWriterInit(&w, body.data(), body.size());
    EXPECT_TRUE(XdrEncodeU32(&w, port));
    return MakeAcceptedReply(xid, kRpcAcceptSuccess, body);
}

std::vector<u8> WrapRmFragment(const u8* data, usize len, bool last_frag)
{
    std::vector<u8> out(kRpcRecordMarkBytes + len, 0u);
    EXPECT_TRUE(RpcEncodeRecordMark(static_cast<u32>(len), last_frag, out.data()));
    if (len > 0u && data != nullptr)
    {
        std::memcpy(out.data() + kRpcRecordMarkBytes, data, len);
    }
    return out;
}

std::vector<u8> WrapRmMultiFrag(const std::vector<u8>& msg, usize split_at)
{
    std::vector<u8> out;
    if (split_at == 0u || split_at >= msg.size())
    {
        return WrapRmFragment(msg.data(), msg.size(), true);
    }
    auto f1 = WrapRmFragment(msg.data(), split_at, false);
    auto f2 = WrapRmFragment(msg.data() + split_at, msg.size() - split_at, true);
    out.insert(out.end(), f1.begin(), f1.end());
    out.insert(out.end(), f2.begin(), f2.end());
    return out;
}

// ---------------------------------------------------------------------------
// Synthetic Scriptable Socket Backend for Deterministic Unit & Fault Tests
// ---------------------------------------------------------------------------

struct ScriptedNetBackend
{
    struct SockSlot
    {
        bool open = false;
        bool use_tcp = true;
        u16 peer_port = 0u;
        std::vector<u8> tcp_rx;
        usize tcp_rx_pos = 0u;
        std::deque<std::vector<u8>> udp_rx;
    };

    std::vector<SockSlot> socks;
    u64 ticks = 1u;
    bool freeze_clock = false;
    u32 max_tcp_chunk = 0u;  // 0 => unlimited
    u32 eagain_every_n = 0u; // if > 0, return -11 every Nth recv call
    u32 recv_counter = 0u;
    u32 send_counter = 0u;
    u32 connect_counter = 0u;         // connects the server accepted
    u32 refused_counter = 0u;         // connects it refused
    u64 refuse_until = 0u;            // refuse every connect before this tick
    u64 silent_until = 0u;            // no answer to a connect before this tick: it waits, then fails
    std::function<void()> on_refused; // runs inside a refused connect
    bool killed = false;              // the calling task has a pending kill
    u32 eof_recvs = 0u;               // answer this many TCP receives with EOF
    u32 drop_first_n_sends = 0u;
    u32 fail_sends = 0u;   // this many sends fail (dead stream)
    u32 slow_accepts = 0u; // accept this many connects, silent or not, after accept_delay ticks
    u64 accept_delay = 0u;
    bool silent_mode = false;
    bool flood_wrong_xid = false;
    bool inject_corrupt_tcp_first = false;
    std::vector<std::vector<u8>> prepend_stale_replies; // raw RPC replies to prepend before real reply
    bool split_real_reply_tcp = false;

    // Optional loopback server + portmap routing.
    NfsLoopbackServer* loopback_srv = nullptr;
    u16 portmap_nfs_port = kNfsDefaultPort;
    u16 portmap_mount_port = 20048u;

    static i32 OpenFn(void* ctx, bool use_tcp)
    {
        auto* self = static_cast<ScriptedNetBackend*>(ctx);
        for (usize i = 0u; i < self->socks.size(); ++i)
        {
            if (!self->socks[i].open)
            {
                self->socks[i] = SockSlot{};
                self->socks[i].open = true;
                self->socks[i].use_tcp = use_tcp;
                return static_cast<i32>(i);
            }
        }
        SockSlot slot{};
        slot.open = true;
        slot.use_tcp = use_tcp;
        self->socks.push_back(slot);
        return static_cast<i32>(self->socks.size() - 1u);
    }

    static bool ConnectFn(void* ctx, i32 handle, Ipv4Address, u16 peer_port, u64 timeout_ticks)
    {
        auto* self = static_cast<ScriptedNetBackend*>(ctx);
        if (handle < 0 || static_cast<usize>(handle) >= self->socks.size())
        {
            return false;
        }
        auto& s = self->socks[static_cast<std::size_t>(handle)];
        if (!s.open)
        {
            return false;
        }
        if (self->slow_accepts > 0u)
        {
            --self->slow_accepts;
            self->ticks += self->accept_delay;
            s.peer_port = peer_port;
            ++self->connect_counter;
            return true;
        }
        if (self->ticks < self->silent_until)
        {
            // Powered off or unreachable: the connect waits for its whole timeout.
            ++self->refused_counter;
            self->ticks += timeout_ticks;
            return false;
        }
        if (self->ticks < self->refuse_until)
        {
            ++self->refused_counter;
            if (self->on_refused)
            {
                self->on_refused();
            }
            return false;
        }
        s.peer_port = peer_port;
        ++self->connect_counter;
        return true;
    }

    static void EnqueueReply(SockSlot& s, const std::vector<u8>& raw_reply, bool split_tcp)
    {
        if (s.use_tcp)
        {
            std::vector<u8> framed = split_tcp ? WrapRmMultiFrag(raw_reply, raw_reply.size() / 2u)
                                               : WrapRmFragment(raw_reply.data(), raw_reply.size(), true);
            s.tcp_rx.insert(s.tcp_rx.end(), framed.begin(), framed.end());
        }
        else
        {
            s.udp_rx.push_back(raw_reply);
        }
    }

    static bool HandlePortmap(ScriptedNetBackend* self, SockSlot& s, const u8* raw, usize raw_len)
    {
        XdrReader r{};
        XdrReaderInit(&r, raw, raw_len);
        u32 xid = 0u, mtype = 0u, rpcv = 0u, prog = 0u, vers = 0u, proc = 0u;
        RpcOpaqueAuthView cred{}, verf{};
        u32 mprog = 0u, mvers = 0u, mprot = 0u, mport = 0u;
        if (!XdrDecodeU32(&r, &xid) || !XdrDecodeU32(&r, &mtype) || !XdrDecodeU32(&r, &rpcv) ||
            !XdrDecodeU32(&r, &prog) || !XdrDecodeU32(&r, &vers) || !XdrDecodeU32(&r, &proc) ||
            !RpcDecodeOpaqueAuth(&r, &cred) || !RpcDecodeOpaqueAuth(&r, &verf) || !XdrDecodeU32(&r, &mprog) ||
            !XdrDecodeU32(&r, &mvers) || !XdrDecodeU32(&r, &mprot) || !XdrDecodeU32(&r, &mport))
        {
            return false;
        }
        u32 resolved = 0u;
        if (mprog == kNfsProgram && mvers == kNfsVersion3)
        {
            resolved = self->portmap_nfs_port;
        }
        else if (mprog == kMountProgram && mvers == kMountVersion3)
        {
            resolved = self->portmap_mount_port;
        }
        EnqueueReply(s, MakePortmapReply(xid, resolved), self->split_real_reply_tcp);
        return true;
    }

    static i64 SendFn(void* ctx, i32 handle, const u8* buf, u32 len)
    {
        auto* self = static_cast<ScriptedNetBackend*>(ctx);
        if (handle < 0 || static_cast<usize>(handle) >= self->socks.size() || buf == nullptr || len == 0u)
        {
            return -1;
        }
        auto& s = self->socks[static_cast<std::size_t>(handle)];
        if (!s.open)
        {
            return -1;
        }
        ++self->send_counter;
        if (self->fail_sends > 0u)
        {
            --self->fail_sends;
            return -1;
        }

        if (self->silent_mode)
        {
            return static_cast<i64>(len);
        }

        if (self->drop_first_n_sends > 0u)
        {
            --self->drop_first_n_sends;
            return static_cast<i64>(len);
        }

        if (self->inject_corrupt_tcp_first && s.use_tcp)
        {
            self->inject_corrupt_tcp_first = false;
            // Push malformed zero-length non-last fragment header (0x00000000).
            const u8 bad_hdr[4] = {0u, 0u, 0u, 0u};
            s.tcp_rx.insert(s.tcp_rx.end(), bad_hdr, bad_hdr + 4u);
            return static_cast<i64>(len);
        }

        if (self->flood_wrong_xid)
        {
            for (u32 k = 0u; k < 4u; ++k)
            {
                EnqueueReply(s, MakePortmapReply(0xBAD00000u + k, 2049u), false);
            }
            return static_cast<i64>(len);
        }

        // Prepend any scripted stale wrong-XID replies ahead of the real reply.
        for (const auto& stale : self->prepend_stale_replies)
        {
            EnqueueReply(s, stale, false);
        }
        self->prepend_stale_replies.clear();

        if (s.peer_port == kPortmapDefaultPort)
        {
            const u8* raw = buf;
            usize raw_len = static_cast<usize>(len);
            if (s.use_tcp)
            {
                if (len < kRpcRecordMarkBytes)
                {
                    return -1;
                }
                raw += kRpcRecordMarkBytes;
                raw_len -= kRpcRecordMarkBytes;
            }
            if (!HandlePortmap(self, s, raw, raw_len))
            {
                return -1;
            }
            return static_cast<i64>(len);
        }

        if (self->loopback_srv != nullptr)
        {
            const NfsTransport lb = NfsLoopbackTransport(self->loopback_srv);
            if (lb.write(lb.ctx, buf, len) != static_cast<i64>(len))
            {
                return -1;
            }
            std::vector<u8> tmp(kNfsLoopbackBufBytes, 0u);
            const i64 got = lb.read(lb.ctx, tmp.data(), static_cast<u32>(tmp.size()));
            if (got <= 0)
            {
                return -1;
            }
            tmp.resize(static_cast<usize>(got));
            if (s.use_tcp)
            {
                s.tcp_rx.insert(s.tcp_rx.end(), tmp.begin(), tmp.end());
            }
            else
            {
                s.udp_rx.push_back(tmp);
            }
            return static_cast<i64>(len);
        }

        // Default echo-style RPC reply matching the call's XID.
        const u8* raw = s.use_tcp ? (buf + kRpcRecordMarkBytes) : buf;
        const usize raw_len = s.use_tcp ? (static_cast<usize>(len) - kRpcRecordMarkBytes) : static_cast<usize>(len);
        if (raw_len < 4u)
        {
            return -1;
        }
        const u32 xid = ReadBe32(raw);
        EnqueueReply(s, MakePortmapReply(xid, 2049u), self->split_real_reply_tcp);
        return static_cast<i64>(len);
    }

    static i64 RecvFn(void* ctx, i32 handle, u8* buf, u32 cap)
    {
        auto* self = static_cast<ScriptedNetBackend*>(ctx);
        if (handle < 0 || static_cast<usize>(handle) >= self->socks.size() || buf == nullptr || cap == 0u)
        {
            return -1;
        }
        auto& s = self->socks[static_cast<std::size_t>(handle)];
        if (!s.open)
        {
            return -1;
        }
        ++self->recv_counter;
        if (self->eagain_every_n > 0u && (self->recv_counter % self->eagain_every_n) == 1u)
        {
            return kNfsNetWouldBlock;
        }

        if (s.use_tcp)
        {
            if (self->eof_recvs > 0u)
            {
                --self->eof_recvs;
                return 0;
            }
            if (s.tcp_rx_pos >= s.tcp_rx.size())
            {
                if (self->flood_wrong_xid)
                {
                    EnqueueReply(s, MakePortmapReply(0xBAD99999u, 2049u), false);
                }
                else
                {
                    return kNfsNetWouldBlock;
                }
            }
            const usize avail = s.tcp_rx.size() - s.tcp_rx_pos;
            usize take = (static_cast<usize>(cap) < avail) ? static_cast<usize>(cap) : avail;
            if (self->max_tcp_chunk > 0u && take > static_cast<usize>(self->max_tcp_chunk))
            {
                take = static_cast<usize>(self->max_tcp_chunk);
            }
            std::memcpy(buf, s.tcp_rx.data() + s.tcp_rx_pos, take);
            s.tcp_rx_pos += take;
            if (s.tcp_rx_pos >= s.tcp_rx.size())
            {
                s.tcp_rx.clear();
                s.tcp_rx_pos = 0u;
            }
            return static_cast<i64>(take);
        }

        if (s.udp_rx.empty())
        {
            if (self->flood_wrong_xid)
            {
                s.udp_rx.push_back(MakePortmapReply(0xBAD99999u, 2049u));
            }
            else
            {
                return kNfsNetWouldBlock;
            }
        }
        const std::vector<u8> dgram = s.udp_rx.front();
        s.udp_rx.pop_front();
        const usize take = (static_cast<usize>(cap) < dgram.size()) ? static_cast<usize>(cap) : dgram.size();
        if (take > 0u)
        {
            std::memcpy(buf, dgram.data(), take);
        }
        return static_cast<i64>(take);
    }

    static bool PollFn(void* ctx, i32 handle, u64 wait_ticks)
    {
        auto* self = static_cast<ScriptedNetBackend*>(ctx);
        if (!self->freeze_clock)
        {
            self->ticks += (wait_ticks > 0u) ? wait_ticks : 1u;
        }
        if (handle < 0 || static_cast<usize>(handle) >= self->socks.size())
        {
            return false;
        }
        const auto& s = self->socks[static_cast<std::size_t>(handle)];
        if (!s.open)
        {
            return false;
        }
        return s.use_tcp ? (s.tcp_rx_pos < s.tcp_rx.size()) : !s.udp_rx.empty();
    }

    static void CloseFn(void* ctx, i32 handle)
    {
        auto* self = static_cast<ScriptedNetBackend*>(ctx);
        if (handle >= 0 && static_cast<usize>(handle) < self->socks.size())
        {
            self->socks[static_cast<std::size_t>(handle)].open = false;
            self->socks[static_cast<std::size_t>(handle)].tcp_rx.clear();
            self->socks[static_cast<std::size_t>(handle)].udp_rx.clear();
        }
    }

    static bool KillPendingFn(void* ctx) { return static_cast<const ScriptedNetBackend*>(ctx)->killed; }

    static u64 TicksFn(void* ctx) { return static_cast<const ScriptedNetBackend*>(ctx)->ticks; }

    NfsNetOps MakeOps()
    {
        NfsNetOps ops{};
        ops.socket_open = &OpenFn;
        ops.connect = &ConnectFn;
        ops.send = &SendFn;
        ops.recv = &RecvFn;
        ops.poll_readable = &PollFn;
        ops.close = &CloseFn;
        ops.monotonic_ticks = &TicksFn;
        ops.kill_pending = &KillPendingFn;
        ops.ctx = this;
        return ops;
    }
};

// ===========================================================================
// 1. ONC-RPC Portmapper v2 Encode / Decode & Malformed Rejections
// ===========================================================================

void TestPortmapperCodecAndLiveQuery()
{
    u8 buf[128] = {};
    usize len = 0u;

    // 1a. Valid TCP GETPORT for NFSv3
    EXPECT_TRUE(
        NfsPortmapEncodeGetPort(0x10203040u, kNfsProgram, kNfsVersion3, kPortmapProtoTcp, buf, sizeof(buf), &len));
    EXPECT_EQ(len, kPortmapGetPortCallBytes);
    EXPECT_EQ(ReadBe32(buf + 0u), 0x10203040u);  // xid
    EXPECT_EQ(ReadBe32(buf + 4u), kRpcMsgCall);  // CALL
    EXPECT_EQ(ReadBe32(buf + 8u), kRpcVersion2); // RPC v2
    EXPECT_EQ(ReadBe32(buf + 12u), kPortmapProgram);
    EXPECT_EQ(ReadBe32(buf + 16u), kPortmapVersion2);
    EXPECT_EQ(ReadBe32(buf + 20u), kPortmapProcGetPort);
    EXPECT_EQ(ReadBe32(buf + 40u), kNfsProgram);
    EXPECT_EQ(ReadBe32(buf + 44u), kNfsVersion3);
    EXPECT_EQ(ReadBe32(buf + 48u), kPortmapProtoTcp);
    EXPECT_EQ(ReadBe32(buf + 52u), 0u); // port = 0 in query

    // 1b. Valid UDP GETPORT for MOUNTv3
    EXPECT_TRUE(
        NfsPortmapEncodeGetPort(0xAABBCCDDu, kMountProgram, kMountVersion3, kPortmapProtoUdp, buf, sizeof(buf), &len));
    EXPECT_EQ(len, kPortmapGetPortCallBytes);
    EXPECT_EQ(ReadBe32(buf + 48u), kPortmapProtoUdp);

    // 1c. Encoder argument rejections
    EXPECT_FALSE(NfsPortmapEncodeGetPort(1u, kNfsProgram, kNfsVersion3, kPortmapProtoTcp, nullptr, sizeof(buf), &len));
    EXPECT_FALSE(NfsPortmapEncodeGetPort(1u, kNfsProgram, kNfsVersion3, kPortmapProtoTcp, buf, sizeof(buf), nullptr));
    EXPECT_FALSE(NfsPortmapEncodeGetPort(1u, kNfsProgram, kNfsVersion3, kPortmapProtoTcp, buf, 55u, &len));
    EXPECT_FALSE(NfsPortmapEncodeGetPort(1u, 0u, kNfsVersion3, kPortmapProtoTcp, buf, sizeof(buf), &len));
    EXPECT_FALSE(NfsPortmapEncodeGetPort(1u, kNfsProgram, kNfsVersion3, 1u, buf, sizeof(buf), &len));

    // 1d. Valid reply decode (boundary ports 1, 2049, 65535)
    u16 port = 0u;
    RpcReplyHeader hdr{};
    for (u32 test_port : {1u, 2049u, 20048u, 65535u})
    {
        auto rep = MakePortmapReply(0x4242u, test_port);
        port = 0u;
        EXPECT_TRUE(NfsPortmapDecodeGetPortReply(rep.data(), rep.size(), 0x4242u, &port, &hdr));
        EXPECT_EQ(port, static_cast<u16>(test_port));
        EXPECT_EQ(hdr.xid, 0x4242u);
        EXPECT_EQ(hdr.reply_stat, kRpcReplyAccepted);
        EXPECT_EQ(hdr.accept_stat, kRpcAcceptSuccess);
    }

    // 1e. Malformed reply rejections
    auto good = MakePortmapReply(0x5555u, 2049u);
    EXPECT_FALSE(NfsPortmapDecodeGetPortReply(nullptr, good.size(), 0x5555u, &port));
    EXPECT_FALSE(NfsPortmapDecodeGetPortReply(good.data(), 0u, 0x5555u, &port));
    EXPECT_FALSE(NfsPortmapDecodeGetPortReply(good.data(), good.size(), 0x5555u, nullptr));
    EXPECT_FALSE(NfsPortmapDecodeGetPortReply(good.data(), good.size() - 4u, 0x5555u, &port)); // truncated
    EXPECT_FALSE(NfsPortmapDecodeGetPortReply(good.data(), good.size(), 0x6666u, &port));      // XID mismatch

    // Trailing garbage bytes rejected
    auto trailing = good;
    trailing.push_back(0u);
    trailing.push_back(0u);
    trailing.push_back(0u);
    trailing.push_back(0u);
    EXPECT_FALSE(NfsPortmapDecodeGetPortReply(trailing.data(), trailing.size(), 0x5555u, &port));

    // Port == 0 (unregistered) & Port > 65535 rejected
    auto p0 = MakePortmapReply(0x5555u, 0u);
    auto p65536 = MakePortmapReply(0x5555u, 65536u);
    auto pmax = MakePortmapReply(0x5555u, 0xFFFFFFFFu);
    EXPECT_FALSE(NfsPortmapDecodeGetPortReply(p0.data(), p0.size(), 0x5555u, &port));
    EXPECT_FALSE(NfsPortmapDecodeGetPortReply(p65536.data(), p65536.size(), 0x5555u, &port));
    EXPECT_FALSE(NfsPortmapDecodeGetPortReply(pmax.data(), pmax.size(), 0x5555u, &port));

    // Non-SUCCESS accept_stat rejected
    auto unavail = MakeAcceptedReply(0x5555u, kRpcAcceptProgUnavail);
    EXPECT_FALSE(NfsPortmapDecodeGetPortReply(unavail.data(), unavail.size(), 0x5555u, &port));

    // DENIED reply rejected
    std::vector<u8> denied(32u, 0u);
    XdrWriter dw{};
    XdrWriterInit(&dw, denied.data(), denied.size());
    EXPECT_TRUE(XdrEncodeU32(&dw, 0x5555u));
    EXPECT_TRUE(XdrEncodeU32(&dw, kRpcMsgReply));
    EXPECT_TRUE(XdrEncodeU32(&dw, kRpcReplyDenied));
    EXPECT_TRUE(XdrEncodeU32(&dw, kRpcRejectAuthError));
    EXPECT_TRUE(XdrEncodeU32(&dw, kRpcAuthBadCred));
    EXPECT_FALSE(NfsPortmapDecodeGetPortReply(denied.data(), dw.pos, 0x5555u, &port));

    // 1f. Live NfsPortmapGetPort over synthetic NfsNetOps (TCP & UDP)
    ScriptedNetBackend net{};
    net.portmap_nfs_port = 2049u;
    net.portmap_mount_port = 32777u;
    const Ipv4Address ip{{10u, 0u, 2u, 2u}};

    NfsTransportConfig cfg{};
    cfg.use_tcp = true;
    cfg.portmap_port = kPortmapDefaultPort;
    u16 resolved = 0u;
    EXPECT_TRUE(NfsPortmapGetPort(net.MakeOps(), ip, cfg, kNfsProgram, kNfsVersion3, true, &resolved));
    EXPECT_EQ(resolved, 2049u);

    cfg.use_tcp = false;
    resolved = 0u;
    EXPECT_TRUE(NfsPortmapGetPort(net.MakeOps(), ip, cfg, kMountProgram, kMountVersion3, false, &resolved));
    EXPECT_EQ(resolved, 32777u);
}

// ===========================================================================
// 2. RFC 5531 TCP Record Marking Stream Framer (`NfsTcpFramer`)
// ===========================================================================

void TestTcpFramerMultiFragSplitAndMalformed()
{
    std::vector<u8> rec_buf(256u, 0u);
    NfsTcpFramer f{};
    NfsTcpFramerInit(&f, rec_buf.data(), rec_buf.size());

    // 2a. Multi-fragment record (3 fragments) + 1-byte split headers & payloads
    const std::string p1 = "FRAG_ONE_";
    const std::string p2 = "FRAG_TWO_";
    const std::string p3 = "END!";
    const std::string expected = p1 + p2 + p3;

    auto w1 = WrapRmFragment(reinterpret_cast<const u8*>(p1.data()), p1.size(), false);
    auto w2 = WrapRmFragment(reinterpret_cast<const u8*>(p2.data()), p2.size(), false);
    auto w3 = WrapRmFragment(reinterpret_cast<const u8*>(p3.data()), p3.size(), true);
    std::vector<u8> stream;
    stream.insert(stream.end(), w1.begin(), w1.end());
    stream.insert(stream.end(), w2.begin(), w2.end());
    stream.insert(stream.end(), w3.begin(), w3.end());

    NfsTcpFramerStatus st = NfsTcpFramerStatus::NeedMore;
    for (usize i = 0u; i < stream.size(); ++i)
    {
        usize consumed = 0u;
        st = NfsTcpFramerFeed(&f, &stream[i], 1u, &consumed);
        EXPECT_EQ(consumed, 1u);
        if (i + 1u < stream.size())
        {
            EXPECT_EQ(st, NfsTcpFramerStatus::NeedMore);
        }
    }
    EXPECT_EQ(st, NfsTcpFramerStatus::RecordReady);
    EXPECT_EQ(f.record_len, expected.size());
    EXPECT_EQ(std::memcmp(f.record_buf, expected.data(), expected.size()), 0);
    NfsTcpFramerConsumeRecord(&f);

    // 2b. Pipelined back-to-back records in one feed buffer
    const std::string r1 = "FIRST_RPC_RECORD";
    const std::string r2 = "SECOND_RPC_RECORD";
    auto f_r1 = WrapRmFragment(reinterpret_cast<const u8*>(r1.data()), r1.size(), true);
    auto f_r2 = WrapRmFragment(reinterpret_cast<const u8*>(r2.data()), r2.size(), true);
    std::vector<u8> pipelined = f_r1;
    pipelined.insert(pipelined.end(), f_r2.begin(), f_r2.end());

    usize consumed = 0u;
    EXPECT_EQ(NfsTcpFramerFeed(&f, pipelined.data(), pipelined.size(), &consumed), NfsTcpFramerStatus::RecordReady);
    EXPECT_EQ(consumed, f_r1.size());
    EXPECT_EQ(f.record_len, r1.size());
    EXPECT_EQ(std::memcmp(f.record_buf, r1.data(), r1.size()), 0);
    NfsTcpFramerConsumeRecord(&f);

    usize consumed2 = 0u;
    EXPECT_EQ(NfsTcpFramerFeed(&f, pipelined.data() + consumed, pipelined.size() - consumed, &consumed2),
              NfsTcpFramerStatus::RecordReady);
    EXPECT_EQ(consumed2, f_r2.size());
    EXPECT_EQ(f.record_len, r2.size());
    EXPECT_EQ(std::memcmp(f.record_buf, r2.data(), r2.size()), 0);
    NfsTcpFramerConsumeRecord(&f);

    // 2c. Non-empty fragment followed by 0-byte terminal fragment (valid RFC 5531)
    auto f_data = WrapRmFragment(reinterpret_cast<const u8*>(p3.data()), p3.size(), false);
    auto f_term = WrapRmFragment(nullptr, 0u, true);
    std::vector<u8> term_stream = f_data;
    term_stream.insert(term_stream.end(), f_term.begin(), f_term.end());
    EXPECT_EQ(NfsTcpFramerFeed(&f, term_stream.data(), term_stream.size(), &consumed), NfsTcpFramerStatus::RecordReady);
    EXPECT_EQ(f.record_len, p3.size());
    NfsTcpFramerConsumeRecord(&f);

    // 2d. Malformed: zero-length non-last fragment
    const u8 zero_non_last[4] = {0x00u, 0x00u, 0x00u, 0x00u};
    EXPECT_EQ(NfsTcpFramerFeed(&f, zero_non_last, 4u, &consumed), NfsTcpFramerStatus::Malformed);
    // Sticky failed state until Reset
    EXPECT_EQ(NfsTcpFramerFeed(&f, f_r1.data(), f_r1.size(), &consumed), NfsTcpFramerStatus::Malformed);
    NfsTcpFramerReset(&f);

    // 2e. Malformed: zero-length sole terminal fragment (empty record)
    const u8 zero_last[4] = {0x80u, 0x00u, 0x00u, 0x00u};
    EXPECT_EQ(NfsTcpFramerFeed(&f, zero_last, 4u, &consumed), NfsTcpFramerStatus::Malformed);
    NfsTcpFramerReset(&f);

    // 2f. Malformed: oversized fragment (> record_cap)
    u8 big_hdr[4] = {};
    EXPECT_TRUE(RpcEncodeRecordMark(512u, true, big_hdr));
    EXPECT_EQ(NfsTcpFramerFeed(&f, big_hdr, 4u, &consumed), NfsTcpFramerStatus::Malformed);
    NfsTcpFramerReset(&f);

    // 2g. Malformed: cumulative multi-fragment overflow (200 + 100 > 256)
    std::vector<u8> chunk200(200u, 0x41u);
    auto ov1 = WrapRmFragment(chunk200.data(), chunk200.size(), false);
    u8 ov2_hdr[4] = {};
    EXPECT_TRUE(RpcEncodeRecordMark(100u, true, ov2_hdr));
    EXPECT_EQ(NfsTcpFramerFeed(&f, ov1.data(), ov1.size(), &consumed), NfsTcpFramerStatus::NeedMore);
    EXPECT_EQ(NfsTcpFramerFeed(&f, ov2_hdr, 4u, &consumed), NfsTcpFramerStatus::Malformed);
    NfsTcpFramerReset(&f);

    // 2h. Malformed: > kRpcMaxFragments (65 1-byte fragments)
    const u8 one_byte = 0x5Au;
    auto tiny_frag = WrapRmFragment(&one_byte, 1u, false);
    for (u32 k = 0u; k < kRpcMaxFragments; ++k)
    {
        EXPECT_EQ(NfsTcpFramerFeed(&f, tiny_frag.data(), tiny_frag.size(), &consumed), NfsTcpFramerStatus::NeedMore);
    }
    EXPECT_EQ(NfsTcpFramerFeed(&f, tiny_frag.data(), tiny_frag.size(), &consumed), NfsTcpFramerStatus::Malformed);
    NfsTcpFramerReset(&f);

    // Recovery after reset still decodes clean records
    EXPECT_EQ(NfsTcpFramerFeed(&f, f_r1.data(), f_r1.size(), &consumed), NfsTcpFramerStatus::RecordReady);
    EXPECT_EQ(f.record_len, r1.size());
}

// ===========================================================================
// 3. XID Mismatch Rejection, EAGAIN Short Reads & Retransmit Recovery
// ===========================================================================

void TestXidMismatchEagainAndRetransmitRecovery()
{
    const Ipv4Address server_ip{{127u, 0u, 0u, 1u}};
    u8 req[64] = {};
    usize req_len = 0u;
    EXPECT_TRUE(
        NfsPortmapEncodeGetPort(0x13572468u, kNfsProgram, kNfsVersion3, kPortmapProtoUdp, req, sizeof(req), &req_len));

    // 3a. UDP XID mismatch rejection (2 stale datagrams discarded before matching reply)
    {
        ScriptedNetBackend net{};
        net.prepend_stale_replies.push_back(MakePortmapReply(0x00000001u, 9999u));
        net.prepend_stale_replies.push_back(MakePortmapReply(0xDEADBEEFu, 8888u));

        NfsTransportConfig cfg{};
        cfg.use_tcp = false;
        cfg.timeout_ticks = 10u;
        cfg.max_retransmits = 2u;

        NfsSocketSession sess{};
        NfsSocketSessionInit(&sess, net.MakeOps(), cfg);
        EXPECT_TRUE(NfsSocketSessionOpen(&sess, server_ip, kPortmapDefaultPort));

        u8 resp[128] = {};
        usize resp_len = 0u;
        EXPECT_TRUE(NfsSocketSessionTransact(&sess, req, req_len, resp, sizeof(resp), &resp_len));
        u16 port = 0u;
        EXPECT_TRUE(NfsPortmapDecodeGetPortReply(resp, resp_len, 0x13572468u, &port));
        EXPECT_EQ(port, 2049u);
        EXPECT_EQ(sess.xid_mismatch_count, 2u);
        EXPECT_EQ(sess.retransmit_count, 0u);
        NfsSocketSessionClose(&sess);
    }

    // 3b. TCP pipelined wrong-XID + multi-fragment real reply + 1-byte EAGAIN trickle
    {
        ScriptedNetBackend net{};
        net.prepend_stale_replies.push_back(MakePortmapReply(0xCAFEBABEu, 7777u));
        net.split_real_reply_tcp = true;
        net.max_tcp_chunk = 3u;
        net.eagain_every_n = 3u;

        NfsTransportConfig cfg{};
        cfg.use_tcp = true;
        cfg.timeout_ticks = 128u;
        cfg.max_retransmits = 1u;

        NfsSocketSession sess{};
        NfsSocketSessionInit(&sess, net.MakeOps(), cfg);
        EXPECT_TRUE(NfsSocketSessionOpen(&sess, server_ip, kPortmapDefaultPort));

        u8 resp[128] = {};
        usize resp_len = 0u;
        EXPECT_TRUE(NfsSocketSessionTransact(&sess, req, req_len, resp, sizeof(resp), &resp_len));
        u16 port = 0u;
        EXPECT_TRUE(NfsPortmapDecodeGetPortReply(resp, resp_len, 0x13572468u, &port));
        EXPECT_EQ(port, 2049u);
        EXPECT_EQ(sess.xid_mismatch_count, 1u);
        EXPECT_EQ(sess.retransmit_count, 0u);
        NfsSocketSessionClose(&sess);
    }

    // 3c. UDP bounded retransmit recovery (first 2 sends dropped, 3rd succeeds)
    {
        ScriptedNetBackend net{};
        net.drop_first_n_sends = 2u;

        NfsTransportConfig cfg{};
        cfg.use_tcp = false;
        cfg.timeout_ticks = 5u;
        cfg.max_retransmits = 3u;

        NfsSocketSession sess{};
        NfsSocketSessionInit(&sess, net.MakeOps(), cfg);
        EXPECT_TRUE(NfsSocketSessionOpen(&sess, server_ip, kPortmapDefaultPort));

        u8 resp[128] = {};
        usize resp_len = 0u;
        EXPECT_TRUE(NfsSocketSessionTransact(&sess, req, req_len, resp, sizeof(resp), &resp_len));
        EXPECT_EQ(sess.retransmit_count, 2u);
        EXPECT_EQ(sess.timeout_count, 2u);
        EXPECT_EQ(sess.tx_calls, 3u);
        EXPECT_EQ(net.send_counter, 3u);
        NfsSocketSessionClose(&sess);
    }

    // 3d. TCP malformed frame triggers reconnect + retransmit recovery
    {
        ScriptedNetBackend net{};
        net.inject_corrupt_tcp_first = true;

        NfsTransportConfig cfg{};
        cfg.use_tcp = true;
        cfg.timeout_ticks = 10u;
        cfg.max_retransmits = 2u;

        NfsSocketSession sess{};
        NfsSocketSessionInit(&sess, net.MakeOps(), cfg);
        EXPECT_TRUE(NfsSocketSessionOpen(&sess, server_ip, kPortmapDefaultPort));
        EXPECT_EQ(net.connect_counter, 1u);

        u8 resp[128] = {};
        usize resp_len = 0u;
        EXPECT_TRUE(NfsSocketSessionTransact(&sess, req, req_len, resp, sizeof(resp), &resp_len));
        EXPECT_EQ(sess.malformed_frame_count, 1u);
        EXPECT_EQ(sess.retransmit_count, 1u);
        EXPECT_EQ(net.connect_counter, 2u); // Reconnected after corrupt TCP stream!
        NfsSocketSessionClose(&sess);
    }
}

// ===========================================================================
// 4. Timeout Bounds, Wrong-XID Flood & Frozen-Clock Termination
// ===========================================================================

void TestTimeoutBoundsAndExhaustion()
{
    const Ipv4Address server_ip{{127u, 0u, 0u, 1u}};
    u8 req[64] = {};
    usize req_len = 0u;
    EXPECT_TRUE(
        NfsPortmapEncodeGetPort(0x22446688u, kNfsProgram, kNfsVersion3, kPortmapProtoUdp, req, sizeof(req), &req_len));

    // 4a. Silent server exhausts timeout_ticks * (1 + max_retransmits) and fails closed
    {
        ScriptedNetBackend net{};
        net.silent_mode = true;

        NfsTransportConfig cfg{};
        cfg.use_tcp = false;
        cfg.timeout_ticks = 4u;
        cfg.max_retransmits = 2u;

        NfsSocketSession sess{};
        NfsSocketSessionInit(&sess, net.MakeOps(), cfg);
        EXPECT_TRUE(NfsSocketSessionOpen(&sess, server_ip, kPortmapDefaultPort));

        const u64 t_before = net.ticks;
        u8 resp[128] = {};
        usize resp_len = 0u;
        EXPECT_FALSE(NfsSocketSessionTransact(&sess, req, req_len, resp, sizeof(resp), &resp_len));
        EXPECT_EQ(sess.tx_calls, 3u);
        EXPECT_EQ(sess.retransmit_count, 2u);
        EXPECT_EQ(sess.timeout_count, 3u);
        EXPECT_EQ(net.ticks - t_before, 12u); // 3 attempts * 4 ticks
        NfsSocketSessionClose(&sess);
    }

    // 4b. max_retransmits == 0 performs exactly one attempt
    {
        ScriptedNetBackend net{};
        net.silent_mode = true;

        NfsTransportConfig cfg{};
        cfg.use_tcp = true;
        cfg.timeout_ticks = 3u;
        cfg.max_retransmits = 0u;

        NfsSocketSession sess{};
        NfsSocketSessionInit(&sess, net.MakeOps(), cfg);
        EXPECT_TRUE(NfsSocketSessionOpen(&sess, server_ip, kPortmapDefaultPort));

        u8 resp[128] = {};
        usize resp_len = 0u;
        EXPECT_FALSE(NfsSocketSessionTransact(&sess, req, req_len, resp, sizeof(resp), &resp_len));
        EXPECT_EQ(sess.tx_calls, 1u);
        EXPECT_EQ(sess.retransmit_count, 0u);
        EXPECT_EQ(sess.timeout_count, 1u);
        NfsSocketSessionClose(&sess);
    }

    // 4c. Perpetual wrong-XID flood terminates cleanly at timeout/retransmit bound
    {
        ScriptedNetBackend net{};
        net.flood_wrong_xid = true;

        NfsTransportConfig cfg{};
        cfg.use_tcp = false;
        cfg.timeout_ticks = 3u;
        cfg.max_retransmits = 1u;

        NfsSocketSession sess{};
        NfsSocketSessionInit(&sess, net.MakeOps(), cfg);
        EXPECT_TRUE(NfsSocketSessionOpen(&sess, server_ip, kPortmapDefaultPort));

        u8 resp[128] = {};
        usize resp_len = 0u;
        EXPECT_FALSE(NfsSocketSessionTransact(&sess, req, req_len, resp, sizeof(resp), &resp_len));
        EXPECT_TRUE(sess.xid_mismatch_count >= 2u);
        EXPECT_EQ(sess.retransmit_count, 1u);
        NfsSocketSessionClose(&sess);
    }

    // 4d. Frozen monotonic clock + perpetual EAGAIN terminates via iteration ceiling
    {
        ScriptedNetBackend net{};
        net.silent_mode = true;
        net.freeze_clock = true;

        NfsTransportConfig cfg{};
        cfg.use_tcp = false;
        cfg.timeout_ticks = 50u;
        cfg.max_retransmits = 0u;

        NfsSocketSession sess{};
        NfsSocketSessionInit(&sess, net.MakeOps(), cfg);
        EXPECT_TRUE(NfsSocketSessionOpen(&sess, server_ip, kPortmapDefaultPort));

        u8 resp[128] = {};
        usize resp_len = 0u;
        EXPECT_FALSE(NfsSocketSessionTransact(&sess, req, req_len, resp, sizeof(resp), &resp_len));
        EXPECT_EQ(sess.timeout_count, 1u);
        NfsSocketSessionClose(&sess);
    }
}

// ===========================================================================
// 5. Loopback Mount / Read / Write / Readdir Integration (TCP & UDP)
// ===========================================================================

void RunLoopbackIntegrationCase(bool use_tcp)
{
    auto srv = std::make_unique<NfsLoopbackServer>();
    NfsLoopbackInit(srv.get(), "/export/wave21", use_tcp);
    srv->require_auth_sys = true;
    srv->force_multi_fragment_reply = use_tcp;

    const std::string seed_text = "Wave21-NFS-Transport-Payload";
    EXPECT_TRUE(NfsLoopbackAddDir(srv.get(), "sub"));
    EXPECT_TRUE(NfsLoopbackAddFile(srv.get(), "seed.txt", reinterpret_cast<const u8*>(seed_text.data()),
                                   static_cast<u32>(seed_text.size())));

    ScriptedNetBackend net{};
    net.loopback_srv = srv.get();
    net.portmap_nfs_port = 2049u;
    net.portmap_mount_port = 20048u;
    if (use_tcp)
    {
        net.max_tcp_chunk = 23u;
        net.eagain_every_n = 4u;
    }

    NfsTransportConfig cfg{};
    cfg.timeout_ticks = 128u;
    cfg.max_retransmits = 2u;
    cfg.use_tcp = use_tcp;
    cfg.server_port = 0u; // Discover NFS port via Portmapper v2
    cfg.mount_port = 0u;  // Discover MOUNT port via Portmapper v2
    cfg.portmap_port = kPortmapDefaultPort;
    static constexpr char kMachine[] = "duetos-w21";
    std::memcpy(cfg.machine_name, kMachine, sizeof(kMachine));
    cfg.uid = 1000u;
    cfg.gid = 1000u;

    NfsSocketSession sess{};
    NfsMountResult mres{};
    const Ipv4Address ip{{127u, 0u, 0u, 1u}};
    const u32 mh = NfsMountWithSession(&sess, net.MakeOps(), ip, "127.0.0.1", use_tcp ? "w21-tcp" : "w21-udp",
                                       "/mnt/w21", "/export/wave21", cfg, /*read_only=*/false, nullptr, &mres);
    EXPECT_NE(mh, kNfsInvalidHandle);
    EXPECT_EQ(mres.status, kMnt3Ok);
    EXPECT_EQ(sess.active_port, 2049u);

    // Stat existing file
    NfsDirEntry st{};
    EXPECT_TRUE(NfsStatPath(mh, "/seed.txt", &st));
    EXPECT_FALSE(st.is_dir);
    EXPECT_EQ(st.size_bytes, static_cast<u64>(seed_text.size()));

    // Read existing file
    u8 rbuf[64] = {};
    const i64 nr = NfsReadFile(mh, "/seed.txt", 0u, rbuf, sizeof(rbuf));
    EXPECT_EQ(nr, static_cast<i64>(seed_text.size()));
    EXPECT_EQ(std::memcmp(rbuf, seed_text.data(), seed_text.size()), 0);

    // Create + Write + Read-back new file inside subdirectory
    const std::string new_text = "Created via live NfsSocketSession!";
    EXPECT_TRUE(NfsCreateFile(mh, "/sub/created.txt", 0644u));
    const i64 nw =
        NfsWriteFile(mh, "/sub/created.txt", 0u, reinterpret_cast<const u8*>(new_text.data()), new_text.size(), false);
    EXPECT_EQ(nw, static_cast<i64>(new_text.size()));

    std::memset(rbuf, 0, sizeof(rbuf));
    const i64 nr2 = NfsReadFile(mh, "/sub/created.txt", 0u, rbuf, sizeof(rbuf));
    EXPECT_EQ(nr2, static_cast<i64>(new_text.size()));
    EXPECT_EQ(std::memcmp(rbuf, new_text.data(), new_text.size()), 0);

    // Readdir on root
    std::vector<std::string> names;
    auto cb = [](const NfsDirEntry& e, void* cookie) -> bool
    {
        auto* list = static_cast<std::vector<std::string>*>(cookie);
        list->emplace_back(e.name);
        return true;
    };
    const i32 listed = NfsListDirStream(mh, "/", cb, &names);
    EXPECT_EQ(listed, 2);
    EXPECT_EQ(names.size(), 2u);

    // Remove created file
    EXPECT_TRUE(NfsRemoveFile(mh, "/sub/created.txt"));
    EXPECT_FALSE(NfsStatPath(mh, "/sub/created.txt", &st));

    EXPECT_TRUE(NfsUnregisterMount(mh));
    NfsSocketSessionClose(&sess);

    // Also verify read-only mount enforcement & default NfsClientInit(..., true) compatibility
    NfsSocketSession ro_sess{};
    const u32 ro_mh = NfsMountWithSession(&ro_sess, net.MakeOps(), ip, "127.0.0.1", "w21-ro", "/mnt/ro",
                                          "/export/wave21", cfg, /*read_only=*/true);
    EXPECT_NE(ro_mh, kNfsInvalidHandle);
    EXPECT_EQ(NfsWriteFile(ro_mh, "/seed.txt", 0u, reinterpret_cast<const u8*>("nope"), 4u, false), -1);
    EXPECT_FALSE(NfsCreateFile(ro_mh, "/blocked.txt"));
    EXPECT_FALSE(NfsRemoveFile(ro_mh, "/seed.txt"));
    EXPECT_EQ(NfsReadFile(ro_mh, "/seed.txt", 0u, rbuf, sizeof(rbuf)), static_cast<i64>(seed_text.size()));
    EXPECT_TRUE(NfsUnregisterMount(ro_mh));
    NfsSocketSessionClose(&ro_sess);

    // Verify NfsClientInit with default use_record_marking = true also works over MakeNfsSocketTransport
    NfsSocketSession compat_sess{};
    NfsSocketSessionInit(&compat_sess, net.MakeOps(), cfg);
    EXPECT_TRUE(NfsSocketSessionOpen(&compat_sess, ip, 2049u));
    NfsClient compat_cli{};
    NfsClientInit(&compat_cli, MakeNfsSocketTransport(&compat_sess), /*use_record_marking=*/true);
    RpcAuthSys auth{};
    auth.stamp = 7u;
    static constexpr char kCompatMachine[] = "compat";
    std::memcpy(auth.machine_name, kCompatMachine, sizeof(kCompatMachine));
    EXPECT_TRUE(NfsClientSetAuthSys(&compat_cli, auth));
    EXPECT_TRUE(NfsNull(&compat_cli));
    NfsSocketSessionClose(&compat_sess);
}

void TestLoopbackIntegrationMountReadWriteReaddir()
{
    NfsResetMounts();
    RunLoopbackIntegrationCase(/*use_tcp=*/true);
    RunLoopbackIntegrationCase(/*use_tcp=*/false);
    EXPECT_EQ(NfsMountCount(), 0u);

    // Verify static scratch pool slots are never leaked across > kNfsSessionPoolSlots cycles
    ScriptedNetBackend net{};
    NfsTransportConfig cfg{};
    cfg.use_tcp = true;
    const Ipv4Address ip{{127u, 0u, 0u, 1u}};
    for (u32 cycle = 0u; cycle < kNfsSessionPoolSlots + 4u; ++cycle)
    {
        NfsSocketSession s{};
        NfsSocketSessionInit(&s, net.MakeOps(), cfg);
        EXPECT_TRUE(NfsSocketSessionOpen(&s, ip, kPortmapDefaultPort));
        NfsSocketSessionClose(&s);
    }
}

// ===========================================================================
// 6. Boot Self-Test `NfsTransportSelfTest()` Verification
// ===========================================================================

// ===========================================================================
// 6. A TCP mount survives a server restart (lane d-rofs)
// ===========================================================================

// One call through the adapter `NfsClient` uses. True when a reply came back.
bool AdapterCall(NfsSocketSession* sess, const u8* req, usize req_len)
{
    const NfsTransport tr = MakeNfsSocketTransport(sess);
    if (tr.write(tr.ctx, req, static_cast<u32>(req_len)) != static_cast<i64>(req_len))
    {
        return false;
    }
    u8 resp[128] = {};
    return tr.read(tr.ctx, resp, sizeof(resp)) > 0 && ReadBe32(resp) == ReadBe32(req);
}

void TestTcpSessionSurvivesServerRestart()
{
    const Ipv4Address server_ip{{127u, 0u, 0u, 1u}};
    u8 req[64] = {};
    usize req_len = 0u;
    EXPECT_TRUE(
        NfsPortmapEncodeGetPort(0x31415926u, kNfsProgram, kNfsVersion3, kPortmapProtoTcp, req, sizeof(req), &req_len));
    NfsTransportConfig cfg{};
    cfg.use_tcp = true;
    cfg.timeout_ticks = 200u;
    cfg.max_retransmits = 3u;

    // 6a. Down for longer than one call: that call fails, a later one works.
    {
        ScriptedNetBackend net{};
        NfsSocketSession sess{};
        NfsSocketSessionInit(&sess, net.MakeOps(), cfg);
        EXPECT_FALSE(AdapterCall(&sess, req, req_len)); // never opened: nothing to connect to
        EXPECT_EQ(net.connect_counter, 0u);
        EXPECT_TRUE(NfsSocketSessionOpen(&sess, server_ip, kPortmapDefaultPort));
        EXPECT_TRUE(AdapterCall(&sess, req, req_len));
        EXPECT_EQ(net.connect_counter, 1u);

        net.eof_recvs = 1u;
        net.refuse_until = net.ticks + 100000u;
        EXPECT_FALSE(AdapterCall(&sess, req, req_len));
        EXPECT_FALSE(sess.connected);

        // Right after a refused connect the next call fails at once.
        const u32 refused = net.refused_counter;
        const u64 before = net.ticks;
        EXPECT_FALSE(AdapterCall(&sess, req, req_len));
        EXPECT_EQ(net.refused_counter, refused);
        EXPECT_EQ(net.ticks, before);

        // Later calls try again, once each while the server is still down.
        net.ticks += 1000u;
        EXPECT_FALSE(AdapterCall(&sess, req, req_len));
        EXPECT_EQ(net.refused_counter, refused + 1u);

        net.ticks = net.refuse_until + 1u;
        EXPECT_TRUE(AdapterCall(&sess, req, req_len));
        EXPECT_EQ(net.connect_counter, 2u);

        // The owner closed it: no call may open a new connection.
        NfsSocketSessionClose(&sess);
        net.ticks += 1000u;
        EXPECT_FALSE(AdapterCall(&sess, req, req_len));
        EXPECT_EQ(net.connect_counter, 2u);
    }

    // 6b. Back within the timeout window: the same call gets its reply.
    {
        ScriptedNetBackend net{};
        NfsSocketSessionScratch scratch{};
        NfsSocketSession sess{};
        NfsSocketSessionInit(&sess, net.MakeOps(), cfg, &scratch);
        EXPECT_TRUE(NfsSocketSessionOpen(&sess, server_ip, kPortmapDefaultPort));
        net.eof_recvs = 1u;
        net.refuse_until = net.ticks + 120u;
        const u64 before = net.ticks;
        EXPECT_TRUE(AdapterCall(&sess, req, req_len));
        EXPECT_EQ(net.connect_counter, 2u);
        EXPECT_TRUE(net.ticks - before <= cfg.timeout_ticks + 4u);
        // Caller-owned scratch outlives the close: still no reconnect after it.
        NfsSocketSessionClose(&sess);
        EXPECT_FALSE(AdapterCall(&sess, req, req_len));
        EXPECT_EQ(net.connect_counter, 2u);
    }

    // 6c. A clock that never advances still ends the wait.
    {
        ScriptedNetBackend net{};
        NfsSocketSession sess{};
        NfsSocketSessionInit(&sess, net.MakeOps(), cfg);
        EXPECT_TRUE(NfsSocketSessionOpen(&sess, server_ip, kPortmapDefaultPort));
        net.freeze_clock = true;
        net.eof_recvs = 1u;
        net.refuse_until = net.ticks + 1u;
        EXPECT_FALSE(AdapterCall(&sess, req, req_len));
        NfsSocketSessionClose(&sess);
    }
}

// 6d. A powered-off or unreachable server does not refuse a connect, it says
// nothing. One call may cost one timeout window, and callers that keep using the
// mount must not spend their time inside connects.
void TestTcpSessionWithASilentServer()
{
    const Ipv4Address server_ip{{127u, 0u, 0u, 1u}};
    u8 req[64] = {};
    usize req_len = 0u;
    EXPECT_TRUE(
        NfsPortmapEncodeGetPort(0x27182818u, kNfsProgram, kNfsVersion3, kPortmapProtoTcp, req, sizeof(req), &req_len));
    NfsTransportConfig cfg{};
    cfg.use_tcp = true;
    cfg.timeout_ticks = 200u;
    cfg.max_retransmits = 3u;

    ScriptedNetBackend net{};
    NfsSocketSession sess{};
    NfsSocketSessionInit(&sess, net.MakeOps(), cfg);
    EXPECT_TRUE(NfsSocketSessionOpen(&sess, server_ip, kPortmapDefaultPort));
    EXPECT_TRUE(AdapterCall(&sess, req, req_len));

    net.eof_recvs = 1u;
    net.silent_until = net.ticks + 1000000u;
    u64 before = net.ticks;
    EXPECT_FALSE(AdapterCall(&sess, req, req_len));
    EXPECT_TRUE(net.ticks - before <= cfg.timeout_ticks + 4u);

    // Calls every 0.1 s for a minute of idle time: each is over within one window,
    // and together they block for less than a quarter of the time.
    u64 blocked = 0u;
    u64 longest = 0u;
    const u64 start = net.ticks;
    for (u32 i = 0u; i < 600u; ++i)
    {
        net.ticks += 10u;
        before = net.ticks;
        EXPECT_FALSE(AdapterCall(&sess, req, req_len));
        const u64 took = net.ticks - before;
        blocked += took;
        longest = (took > longest) ? took : longest;
    }
    EXPECT_TRUE(longest <= cfg.timeout_ticks);
    EXPECT_TRUE(blocked * 4u <= net.ticks - start);
    EXPECT_TRUE(blocked > 0u); // it did look for the server

    // Back again: the mount recovers within a few seconds.
    net.silent_until = 0u;
    net.ticks += 1000u;
    EXPECT_TRUE(AdapterCall(&sess, req, req_len));
    NfsSocketSessionClose(&sess);
}

// 6d2. The window is the call's, not one per place that connects: a server that
// accepts late and then drops the connection costs no second window, whether the
// drop shows in the send or in the wait for the reply.
void TestTcpSessionWithAServerThatAcceptsAndDrops()
{
    const Ipv4Address server_ip{{127u, 0u, 0u, 1u}};
    u8 req[64] = {};
    usize req_len = 0u;
    EXPECT_TRUE(
        NfsPortmapEncodeGetPort(0x14142135u, kNfsProgram, kNfsVersion3, kPortmapProtoTcp, req, sizeof(req), &req_len));
    NfsTransportConfig cfg{};
    cfg.use_tcp = true;
    cfg.timeout_ticks = 200u;
    cfg.max_retransmits = 3u;
    for (const bool drop_in_send : {false, true})
    {
        ScriptedNetBackend net{};
        NfsSocketSession sess{};
        NfsSocketSessionInit(&sess, net.MakeOps(), cfg);
        EXPECT_TRUE(NfsSocketSessionOpen(&sess, server_ip, kPortmapDefaultPort));
        net.eof_recvs = 1u;
        net.refuse_until = net.ticks + 500u;
        EXPECT_FALSE(AdapterCall(&sess, req, req_len)); // the connection is lost
        net.ticks += 1000u;                             // past the hold-off

        net.slow_accepts = 1u;
        net.accept_delay = 150u;
        net.eof_recvs = drop_in_send ? 0u : 1u;
        net.fail_sends = drop_in_send ? 1u : 0u;
        net.silent_until = net.ticks + 1000000u;
        const u64 before = net.ticks;
        EXPECT_FALSE(AdapterCall(&sess, req, req_len));
        EXPECT_EQ(net.connect_counter, 2u);
        EXPECT_TRUE(net.ticks - before <= cfg.timeout_ticks + 4u);

        // Dropped again, but back at once: the same call gets its reply.
        net.silent_until = 0u;
        net.ticks += 1000u;
        net.slow_accepts = 1u;
        net.eof_recvs = drop_in_send ? 0u : 1u;
        net.fail_sends = drop_in_send ? 1u : 0u;
        EXPECT_TRUE(AdapterCall(&sess, req, req_len));
        EXPECT_EQ(net.connect_counter, 4u);
        // A later call has a window of its own.
        net.ticks += 1000u;
        net.eof_recvs = 1u;
        EXPECT_TRUE(AdapterCall(&sess, req, req_len));
        NfsSocketSessionClose(&sess);
    }
}

// 6e. `mount -u` during an outage: the call in flight stops at the connect it is
// in instead of using up its retries.
void TestUnregisterEndsTheReconnects()
{
    NfsResetMounts();
    auto srv = std::make_unique<NfsLoopbackServer>();
    NfsLoopbackInit(srv.get(), "/export", /*use_record_marking=*/true);
    ScriptedNetBackend net{};
    net.loopback_srv = srv.get();
    NfsTransportConfig cfg{};
    cfg.server_port = 2049u;
    cfg.mount_port = 20048u;
    NfsSocketSession sess{};
    const u32 mh = NfsMountWithSession(&sess, net.MakeOps(), Ipv4Address{{127u, 0u, 0u, 1u}}, "127.0.0.1", "gone",
                                       "/mnt/gone", "/export", cfg);
    EXPECT_NE(mh, kNfsInvalidHandle);
    NfsDirEntry st{};
    EXPECT_TRUE(NfsStatPath(mh, "/", &st));

    bool unregistered = false;
    std::thread detacher;
    net.eof_recvs = 1u;
    net.refuse_until = net.ticks + 100000u;
    net.on_refused = [&]
    {
        if (!detacher.joinable())
        {
            detacher = std::thread([&] { unregistered = NfsUnregisterMount(mh); });
            for (u32 i = 0u; i < 5000u && !NetfsFlagGet(sess.retries_stopped); ++i)
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        }
    };
    EXPECT_FALSE(NfsStatPath(mh, "/", &st));
    EXPECT_TRUE(detacher.joinable());
    if (detacher.joinable())
    {
        detacher.join();
    }
    EXPECT_TRUE(unregistered);
    EXPECT_EQ(net.refused_counter, 1u);
    NfsSocketSessionClose(&sess);
}

// 6f. The same for a caller that is being killed: no further connect, and no
// new one for its later calls. Other callers still recover the mount.
void TestPendingKillEndsTheReconnects()
{
    u8 req[64] = {};
    usize req_len = 0u;
    EXPECT_TRUE(
        NfsPortmapEncodeGetPort(0x16180339u, kNfsProgram, kNfsVersion3, kPortmapProtoTcp, req, sizeof(req), &req_len));
    ScriptedNetBackend net{};
    NfsSocketSession sess{};
    NfsSocketSessionInit(&sess, net.MakeOps(), NfsTransportConfig{});
    EXPECT_TRUE(NfsSocketSessionOpen(&sess, Ipv4Address{{127u, 0u, 0u, 1u}}, kPortmapDefaultPort));
    net.eof_recvs = 1u;
    net.refuse_until = net.ticks + 100000u;
    net.on_refused = [&net] { net.killed = true; };
    EXPECT_FALSE(AdapterCall(&sess, req, req_len));
    EXPECT_EQ(net.refused_counter, 1u);
    net.ticks = net.refuse_until + 1u;
    EXPECT_FALSE(AdapterCall(&sess, req, req_len));
    EXPECT_EQ(net.connect_counter, 1u);
    net.killed = false;
    EXPECT_TRUE(AdapterCall(&sess, req, req_len));
    EXPECT_EQ(net.connect_counter, 2u);
    NfsSocketSessionClose(&sess);
}

void TestNfsTransportSelfTest()
{
    g_crypto_serial.clear();
    const u32 before = NfsMountCount();
    NfsTransportSelfTest();
    EXPECT_EQ(NfsMountCount(), before);
    EXPECT_TRUE(g_crypto_serial.find("[nfs-transport-selftest] PASS (") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
}

} // namespace

int main()
{
    TestPortmapperCodecAndLiveQuery();
    TestTcpFramerMultiFragSplitAndMalformed();
    TestXidMismatchEagainAndRetransmitRecovery();
    TestTimeoutBoundsAndExhaustion();
    TestLoopbackIntegrationMountReadWriteReaddir();
    TestTcpSessionSurvivesServerRestart();
    TestTcpSessionWithASilentServer();
    TestTcpSessionWithAServerThatAcceptsAndDrops();
    TestUnregisterEndsTheReconnects();
    TestPendingKillEndsTheReconnects();
    TestNfsTransportSelfTest();
    return duetos_host_test::finish_main("nfs_transport_wave21");
}
