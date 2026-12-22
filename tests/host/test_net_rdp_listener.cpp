// tests/host/test_net_rdp_listener.cpp
//
// The RDP TCP listener (kernel/net/rdp_listener.cpp + rdp_listener_service.cpp) end to end on a
// host: real socket layer (loopback TCP through socket.cpp), real RdpServerSession, real session
// manager, real HMAC. Fakes: the loopback pipes (a byte ring), the framebuffer, the input queues.
//
//   - off by default: nothing listens until ListenerStart, and again after ListenerStop;
//   - the worker task is a precondition of start; no platform, bad port and double start refuse;
//   - nothing reaches the session before the access-key MAC verifies; a wrong MAC, and a client
//     that never authenticates, are dropped and counted; five in a row lock the listener;
//   - a full client session over TCP: X.224, MCS, joins, automatic activation, keyboard and
//     pointer input reaching the injectors, framebuffer tiles reassembling to the same image;
//   - PDUs split across TCP reads reassemble; garbage closes the connection;
//   - TLS requests are refused with RDP_NEG_FAILURE (the transport has no TLS);
//   - a client cannot activate while no verified login session is bound;
//   - stop drops the connected client and leaves the session out of Active.
//   - loopback-only mode binds 127.0.0.1: a wire SYN gets no SYN-ACK and the port stays claimed;
//   - --external serves a wire peer; the accept-time peer check refuses one when the policy is
//     loopback-only (refused_external), and a loopback-bound listener's port is exclusive.

#include "wg_host_rig.h"

#include "ipc/pipe_pool.h"
#include "net/rdp_listener.h"
#include "net/rdp_proto.h"
#include "net/rdp_server.h"
#include "security/session_switch.h"

#include <cstdlib>
#include <string>

using namespace duetos;

// ---- loopback pipes: a byte ring per pipe (net_stubs.cpp is built with EXTERNAL_PIPES) ----------

namespace
{
struct FakePipe
{
    bool live = false;
    bool read_open = false;
    bool write_open = false;
    std::string ring;
};
constexpr u32 kFakePipes = 32;
constexpr size_t kRingCap = 512 * 1024;
FakePipe g_pipes[kFakePipes];

FakePipe* PipeAt(u32 idx)
{
    return (idx < kFakePipes && g_pipes[idx].live) ? &g_pipes[idx] : nullptr;
}
} // namespace

namespace duetos::ipc
{
i32 PipeAlloc()
{
    for (u32 i = 0; i < kFakePipes; ++i)
    {
        if (!g_pipes[i].live)
        {
            g_pipes[i] = FakePipe{};
            g_pipes[i].live = g_pipes[i].read_open = g_pipes[i].write_open = true;
            return static_cast<i32>(i);
        }
    }
    return -1;
}
i64 PipeRead(u32, u64, u64)
{
    return -1;
}
i64 PipeWrite(u32, u64, u64)
{
    return -1;
}
i64 PipeTryReadKernel(u32 idx, u8* dst, u64 len)
{
    FakePipe* p = PipeAt(idx);
    if (p == nullptr || dst == nullptr || len == 0)
        return 0;
    if (p->ring.empty())
        return p->write_open ? kPipeErrWouldBlock : 0;
    const u64 n = (len < p->ring.size()) ? len : p->ring.size();
    std::memcpy(dst, p->ring.data(), static_cast<size_t>(n));
    p->ring.erase(0, static_cast<size_t>(n));
    return static_cast<i64>(n);
}
i64 PipeTryPeekKernel(u32, u64, u8*, u64)
{
    std::abort(); // nothing here uses MSG_PEEK
}
i64 PipeTryWriteKernel(u32 idx, const u8* src, u64 len)
{
    FakePipe* p = PipeAt(idx);
    if (p == nullptr || src == nullptr || !p->read_open)
        return -1;
    if (p->ring.size() >= kRingCap)
        return kPipeErrWouldBlock;
    const u64 room = kRingCap - p->ring.size();
    const u64 n = (len < room) ? len : room;
    p->ring.append(reinterpret_cast<const char*>(src), static_cast<size_t>(n));
    return static_cast<i64>(n);
}
i64 PipeReadKernel(u32 idx, u8* dst, u64 len)
{
    const i64 n = PipeTryReadKernel(idx, dst, len);
    return (n == kPipeErrWouldBlock) ? kPipeErrInterrupted : n;
}
i64 PipeWriteKernel(u32 idx, const u8* src, u64 len)
{
    const i64 n = PipeTryWriteKernel(idx, src, len);
    return (n == kPipeErrWouldBlock) ? kPipeErrInterrupted : n;
}
void PipeReleaseRead(u32 idx)
{
    if (idx < kFakePipes)
    {
        g_pipes[idx].read_open = false;
        if (!g_pipes[idx].write_open)
            g_pipes[idx].live = false;
    }
}
void PipeReleaseWrite(u32 idx)
{
    if (idx < kFakePipes)
    {
        g_pipes[idx].write_open = false;
        if (!g_pipes[idx].read_open)
            g_pipes[idx].live = false;
    }
}
bool PipeReadReady(u32 idx)
{
    const FakePipe* p = PipeAt(idx);
    return p != nullptr && (!p->ring.empty() || !p->write_open);
}
bool PipeWriteReady(u32 idx)
{
    const FakePipe* p = PipeAt(idx);
    return p != nullptr && p->ring.size() < kRingCap;
}
void PipePollTokens(u32, u64* readable, u64* writable)
{
    *readable = 0;
    *writable = 0;
}
bool PipeWritersGone(u32)
{
    return true;
}
} // namespace duetos::ipc

namespace
{

using namespace wg_rig;
using namespace duetos::net::rdp;
using namespace duetos::net::rdp::listener;
namespace sess = duetos::security::session;

constexpr u16 kPort = 3390;
constexpr u16 kFbW = 64;
constexpr u16 kFbH = 64;
constexpr Ipv4Address kLoopback{{127, 0, 0, 1}};

// ---- platform: a local session, a fake framebuffer, captured input ----------------------------

RdpServerSession g_srv;
sess::SessionManager g_mgr;
u32 g_sid = 0;
std::vector<u8> g_fb(static_cast<size_t>(kFbW) * kFbH * 4, 0);

struct Key
{
    u16 code;
    u8 mods;
    bool release;
};
struct Mouse
{
    i32 dx, dy, dz;
    u8 buttons;
};
std::vector<Key> g_keys;
std::vector<Mouse> g_mice;

void PBegin(void*)
{
    g_srv.SetPlainTransportOnly(true);
    g_srv.ResetTransport();
}
RdpServerStatus PProcess(void*, const u8* in, usize in_len, u8* out, usize out_cap, usize* out_len)
{
    return g_srv.ProcessClientPdu(in, in_len, out, out_cap, out_len);
}
RdpServerStatus PActivate(void*)
{
    return g_srv.Activate();
}
RdpServerState PState(void*)
{
    return g_srv.State();
}
void PSetSink(RdpInputSink sink, void* ctx)
{
    g_srv.SetInputSink(sink, ctx);
}
RdpServerStatus PScan(u8* prev, const u8* curr, u16 w, u16 h, u32 stride, RdpTileSink sink, void* ctx)
{
    return g_srv.ScanAndEncodeDirtyTiles(prev, curr, w, h, stride, kRdpDefaultTileDim, true, sink, ctx);
}
bool PFramebuffer(FramebufferView* out)
{
    *out = FramebufferView{g_fb.data(), kFbW, kFbH, static_cast<u32>(kFbW) * 4u, 32};
    return true;
}
void PKey(u16 code, u8 mods, bool release)
{
    g_keys.push_back(Key{code, mods, release});
}
void PMouse(i32 dx, i32 dy, i32 dz, u8 buttons)
{
    g_mice.push_back(Mouse{dx, dy, dz, buttons});
}

constexpr ListenerPlatform kPlatform = {
    .session = {PBegin, PProcess, PActivate, PState, nullptr},
    .set_input_sink = PSetSink,
    .scan_tiles = PScan,
    .framebuffer = PFramebuffer,
    .inject_key = PKey,
    .inject_mouse = PMouse,
};

// Fresh, initialised session; `bound` = an unlocked, verified login session is attached.
void ResetSession(bool bound)
{
    g_srv = RdpServerSession{};
    EXPECT_TRUE(g_srv.Init(kFbW, kFbH, RdpPixelFormat::Bgra32) == RdpServerStatus::Ok);
    if (bound)
        EXPECT_TRUE(g_srv.BindSession(&g_mgr, g_sid, true) == RdpServerStatus::Ok);
}

// ---- client ------------------------------------------------------------------------------------

u8 g_access_key[kAccessKeyBytes];

void Pass(u32 n = 4)
{
    for (u32 i = 0; i < n; ++i)
        ListenerHostTestWorkerPass();
}

i32 Connect()
{
    const i32 c = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    EXPECT_TRUE(c >= 0);
    if (c >= 0 && !SocketConnect(static_cast<u32>(c), kLoopback, kPort))
    {
        SocketRelease(static_cast<u32>(c));
        return -1;
    }
    return c;
}

void Send(i32 c, const u8* data, size_t len)
{
    size_t off = 0;
    while (off < len)
    {
        const i64 n = SocketSendStreamNonblocking(static_cast<u32>(c), data + off, static_cast<u32>(len - off));
        EXPECT_TRUE(n > 0);
        if (n <= 0)
            return;
        off += static_cast<size_t>(n);
    }
}

// Everything the server has sent so far. `*closed` is set once the server side is gone.
std::vector<u8> Recv(i32 c, bool* closed = nullptr)
{
    std::vector<u8> out;
    u8 buf[4096];
    for (;;)
    {
        const i64 n = SocketRecvStreamNonblocking(static_cast<u32>(c), buf, sizeof(buf));
        if (n > 0)
        {
            out.insert(out.end(), buf, buf + n);
            continue;
        }
        if (closed != nullptr)
            *closed = (n != -11);
        return out;
    }
}

// Read the hello and answer it with the MAC for `key`. Returns the server's one-byte verdict.
int Authenticate(i32 c, const u8* key)
{
    Pass();
    const std::vector<u8> hello = Recv(c);
    EXPECT_EQ(hello.size(), static_cast<size_t>(kHelloBytes));
    if (hello.size() != kHelloBytes)
        return -1;
    EXPECT_EQ(std::memcmp(hello.data(), "DRDP", 4), 0);
    EXPECT_EQ(hello[4], kHelloVersion);
    u8 mac[kAuthMacBytes];
    ComputeAuthMac(key, hello.data() + 5, mac);
    Send(c, mac, sizeof(mac));
    Pass();
    const std::vector<u8> verdict = Recv(c);
    return verdict.empty() ? -1 : verdict[0];
}

std::vector<u8> ConnReq(u32 protocols)
{
    X224ConnectionPdu cr{};
    cr.tpdu_type = kX224TpduConnReq;
    cr.src_ref = 0x2222u;
    cr.has_rdp_neg = true;
    cr.neg_type = kRdpNegReqType;
    cr.protocols = protocols;
    u8 buf[256];
    usize n = 0;
    EXPECT_TRUE(EncodeX224ConnectionPdu(cr, buf, sizeof(buf), &n));
    return std::vector<u8>(buf, buf + n);
}

std::vector<u8> McsConnect()
{
    McsConnectPdu mc{};
    mc.is_response = false;
    mc.desktop_width = kFbW;
    mc.desktop_height = kFbH;
    mc.color_depth_bpp = 32;
    mc.max_channels = 8;
    mc.max_users = 2;
    mc.max_pdu_size = 32768;
    mc.channel_count = 2;
    mc.channel_ids[0] = 1003;
    mc.channel_ids[1] = 1004;
    u8 buf[256];
    usize n = 0;
    EXPECT_TRUE(EncodeMcsConnectPdu(mc, buf, sizeof(buf), &n));
    return std::vector<u8>(buf, buf + n);
}

std::vector<u8> McsChannel(McsChannelOp op, u16 initiator, u16 channel)
{
    McsChannelPdu p{};
    p.op = op;
    p.initiator_id = initiator;
    p.channel_id = channel;
    u8 buf[64];
    usize n = 0;
    EXPECT_TRUE(EncodeMcsChannelPdu(p, buf, sizeof(buf), &n));
    return std::vector<u8>(buf, buf + n);
}

// Send one PDU and return the server's reply bytes.
std::vector<u8> Exchange(i32 c, const std::vector<u8>& pdu, bool* closed = nullptr)
{
    Send(c, pdu.data(), pdu.size());
    Pass();
    return Recv(c, closed);
}

// Server bytes that arrived behind the final join confirm (tile envelopes).
std::vector<u8> g_spill;

// Drive X.224 + MCS + attach + both joins. Returns false as soon as the server stops answering.
bool Handshake(i32 c, bool byte_at_a_time = false)
{
    std::vector<u8> rsp;
    if (byte_at_a_time)
    {
        const std::vector<u8> cr = ConnReq(kRdpProtoRdp);
        for (size_t i = 0; i < cr.size(); ++i)
        {
            Send(c, &cr[i], 1);
            Pass(1);
            if (i + 1 < cr.size())
                EXPECT_EQ(Recv(c).size(), 0u); // no answer to a partial PDU
        }
        Pass();
        rsp = Recv(c);
    }
    else
    {
        rsp = Exchange(c, ConnReq(kRdpProtoRdp));
    }
    X224ConnectionPdu cc{};
    if (!DecodeX224ConnectionPdu(rsp.data(), rsp.size(), &cc) || cc.tpdu_type != kX224TpduConnCfm)
        return false;
    EXPECT_EQ(cc.neg_type, kRdpNegRspType);
    EXPECT_EQ(cc.protocols, kRdpProtoRdp);
    rsp = Exchange(c, McsConnect());
    McsConnectPdu mcr{};
    if (!DecodeMcsConnectPdu(rsp.data(), rsp.size(), &mcr))
        return false;
    // Attach and first join sent back to back in one TCP write: two PDUs, two answers.
    std::vector<u8> two = McsChannel(McsChannelOp::AttachUserReq, 0, 0);
    const std::vector<u8> j1 = McsChannel(McsChannelOp::ChannelJoinReq, kRdpDefaultUserId, 1003);
    two.insert(two.end(), j1.begin(), j1.end());
    rsp = Exchange(c, two);
    McsChannelPdu au{};
    const i32 first = PduLength(rsp.data(), rsp.size());
    if (first <= 0 || static_cast<size_t>(first) >= rsp.size() ||
        !DecodeMcsChannelPdu(rsp.data(), static_cast<usize>(first), &au) || au.op != McsChannelOp::AttachUserCfm)
        return false;
    McsChannelPdu c1{};
    if (!DecodeMcsChannelPdu(rsp.data() + first, rsp.size() - static_cast<size_t>(first), &c1) ||
        c1.op != McsChannelOp::ChannelJoinCfm)
        return false;
    rsp = Exchange(c, McsChannel(McsChannelOp::ChannelJoinReq, au.initiator_id, 1004));
    McsChannelPdu c2{};
    // The last join activates the session, so tile envelopes may already follow the confirm.
    const i32 confirm = PduLength(rsp.data(), rsp.size());
    if (confirm <= 0 || static_cast<size_t>(confirm) > rsp.size())
        return false;
    g_spill.assign(rsp.begin() + confirm, rsp.end());
    return DecodeMcsChannelPdu(rsp.data(), static_cast<usize>(confirm), &c2) && c2.op == McsChannelOp::ChannelJoinCfm;
}

// ---- tests -------------------------------------------------------------------------------------

void TestPureHelpers()
{
    const u8 tpkt_short[] = {0x03, 0x00, 0x00};
    EXPECT_EQ(PduLength(tpkt_short, 3), 0);
    const u8 tpkt[] = {0x03, 0x00, 0x00, 0x0B};
    EXPECT_EQ(PduLength(tpkt, 4), 11);
    const u8 tpkt_tiny[] = {0x03, 0x00, 0x00, 0x06};
    EXPECT_EQ(PduLength(tpkt_tiny, 4), -1);
    const u8 tpkt_huge[] = {0x03, 0x00, 0x40, 0x01};
    EXPECT_EQ(PduLength(tpkt_huge, 4), -1);
    const u8 fp1[] = {0x04, 0x09};
    EXPECT_EQ(PduLength(fp1, 2), 9);
    const u8 fp2[] = {0x04, 0x81, 0x00};
    EXPECT_EQ(PduLength(fp2, 2), 0);
    EXPECT_EQ(PduLength(fp2, 3), 256);
    const u8 fp_bad[] = {0x04, 0x02};
    EXPECT_EQ(PduLength(fp_bad, 2), -1);
    const u8 junk[] = {0xFF, 0x00, 0x00, 0x10};
    EXPECT_EQ(PduLength(junk, 4), -1);
    EXPECT_EQ(PduLength(junk, 0), 0);

    InputState st{};
    KeyOut k = MapKey(&st, 0x1E, 0);
    EXPECT_TRUE(k.valid);
    EXPECT_EQ(k.code, static_cast<u16>('a'));
    EXPECT_FALSE(k.release);
    k = MapKey(&st, 0x2A, 0); // shift down: state only
    EXPECT_FALSE(k.valid);
    k = MapKey(&st, 0x1E, 0);
    EXPECT_EQ(k.code, static_cast<u16>('A'));
    EXPECT_EQ(k.modifiers, 1u);
    k = MapKey(&st, 0x02, kRdpKeyRelease);
    EXPECT_EQ(k.code, static_cast<u16>('!'));
    EXPECT_TRUE(k.release);
    (void)MapKey(&st, 0x2A, kRdpKeyRelease);
    k = MapKey(&st, 0x4D, kRdpKeyExtended);
    EXPECT_EQ(k.code, 0x103u); // right arrow
    k = MapKey(&st, 0x3B, 0);
    EXPECT_EQ(k.code, 0x10Au); // F1
    k = MapKey(&st, 0x58, 0);
    EXPECT_EQ(k.code, 0x115u); // F12
    k = MapKey(&st, 0x7F, 0);
    EXPECT_FALSE(k.valid);

    InputState ms{};
    MouseOut m = MapPointer(&ms, kRdpPtrMove, 100, 50, 0);
    EXPECT_FALSE(m.valid); // first position is only a baseline
    m = MapPointer(&ms, kRdpPtrMove, 110, 45, 0);
    EXPECT_TRUE(m.valid);
    EXPECT_EQ(m.dx, 10);
    EXPECT_EQ(m.dy, -5);
    m = MapPointer(&ms, kRdpPtrLeft | kRdpPtrDown, 110, 45, 0);
    EXPECT_TRUE(m.valid);
    EXPECT_EQ(m.buttons, 1u);
    m = MapPointer(&ms, kRdpPtrLeft, 110, 45, 0);
    EXPECT_EQ(m.buttons, 0u);
    m = MapPointer(&ms, kRdpPtrWheel, 110, 45, -120);
    EXPECT_EQ(m.dz, -1);
}

void TestOffByDefaultAndStartPreconditions()
{
    EXPECT_FALSE(ListenerStatusRead().listening);
    EXPECT_FALSE(ListenerStatusRead().available);
    EXPECT_EQ(Connect(), -1);

    u8 key[kAccessKeyBytes] = {};
    EXPECT_TRUE(ListenerStart(kPort, false, key) == StartResult::NoPlatform);
    ListenerSetPlatform(&kPlatform);
    EXPECT_TRUE(ListenerStatusRead().available);
    EXPECT_TRUE(ListenerStart(0, false, key) == StartResult::BadPort);

    // The worker task is a precondition: without it nothing is bound.
    g_rig.sched_create_ok = false;
    EXPECT_TRUE(ListenerStart(kPort, false, key) == StartResult::NoWorker);
    g_rig.sched_create_ok = true;
    EXPECT_FALSE(ListenerStatusRead().listening);
    EXPECT_EQ(Connect(), -1);

    // A port another socket holds is refused.
    const i32 holder = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    EXPECT_TRUE(SocketBind(static_cast<u32>(holder), Ipv4Address{}, kPort));
    EXPECT_TRUE(SocketListen(static_cast<u32>(holder), 1));
    EXPECT_TRUE(ListenerStart(kPort, false, key) == StartResult::BindFailed);
    SocketRelease(static_cast<u32>(holder));

    EXPECT_TRUE(ListenerStart(kPort, false, g_access_key) == StartResult::Ok);
    bool nonzero = false;
    for (u8 b : g_access_key)
        nonzero = nonzero || b != 0;
    EXPECT_TRUE(nonzero);
    const ListenerStatus st = ListenerStatusRead();
    EXPECT_TRUE(st.listening);
    EXPECT_FALSE(st.allow_external);
    EXPECT_EQ(st.port, kPort);
    EXPECT_TRUE(ListenerStart(kPort, false, key) == StartResult::AlreadyListening);
}

void TestAuthGate()
{
    ResetSession(true);
    const u64 pdus_before = g_srv.PdusProcessed();
    const ListenerStatus before = ListenerStatusRead();

    // Wrong key: verdict 0x00, connection closed, the session saw nothing.
    i32 c = Connect();
    EXPECT_TRUE(c >= 0);
    u8 wrong[kAccessKeyBytes];
    std::memcpy(wrong, g_access_key, sizeof(wrong));
    wrong[0] ^= 0x01;
    EXPECT_EQ(Authenticate(c, wrong), static_cast<int>(kAuthRejected));
    // Whatever the client sends next is never processed.
    const std::vector<u8> cr = ConnReq(kRdpProtoRdp);
    (void)SocketSendStreamNonblocking(static_cast<u32>(c), cr.data(), static_cast<u32>(cr.size()));
    Pass();
    bool closed = false;
    EXPECT_EQ(Recv(c, &closed).size(), 0u);
    EXPECT_TRUE(closed);
    SocketRelease(static_cast<u32>(c));
    EXPECT_EQ(g_srv.PdusProcessed(), pdus_before);
    EXPECT_TRUE(g_srv.State() == RdpServerState::Disconnected);
    EXPECT_EQ(ListenerStatusRead().auth_failures, before.auth_failures + 1);
    EXPECT_EQ(ListenerStatusRead().sessions_served, before.sessions_served);
    EXPECT_FALSE(ListenerStatusRead().client_connected);

    // RDP bytes with no MAC at all: held, never processed, dropped at the deadline.
    c = Connect();
    EXPECT_TRUE(c >= 0);
    Pass();
    EXPECT_EQ(Recv(c).size(), static_cast<size_t>(kHelloBytes));
    EXPECT_TRUE(cr.size() < kAuthMacBytes);
    Send(c, cr.data(), cr.size());
    Pass();
    EXPECT_EQ(Recv(c).size(), 0u);
    EXPECT_EQ(g_srv.PdusProcessed(), pdus_before);
    EXPECT_TRUE(ListenerStatusRead().client_connected);
    g_rig.now += kAuthDeadlineTicks;
    Pass();
    EXPECT_FALSE(ListenerStatusRead().client_connected);
    EXPECT_EQ(ListenerStatusRead().auth_failures, before.auth_failures + 2);
    SocketRelease(static_cast<u32>(c));

    // A hello nonce is single-use: the MAC for one connection's nonce fails on the next.
    c = Connect();
    Pass();
    const std::vector<u8> hello1 = Recv(c);
    EXPECT_EQ(hello1.size(), static_cast<size_t>(kHelloBytes));
    u8 mac1[kAuthMacBytes] = {};
    if (hello1.size() == kHelloBytes)
        ComputeAuthMac(g_access_key, hello1.data() + 5, mac1);
    SocketRelease(static_cast<u32>(c));
    Pass();
    c = Connect();
    Pass();
    const std::vector<u8> hello2 = Recv(c);
    EXPECT_EQ(hello2.size(), static_cast<size_t>(kHelloBytes));
    if (hello1.size() == kHelloBytes && hello2.size() == kHelloBytes)
        EXPECT_TRUE(std::memcmp(hello1.data() + 5, hello2.data() + 5, kAuthNonceBytes) != 0);
    Send(c, mac1, sizeof(mac1));
    Pass();
    const std::vector<u8> verdict = Recv(c);
    EXPECT_EQ(verdict.size(), 1u);
    if (!verdict.empty())
        EXPECT_EQ(verdict[0], kAuthRejected);
    SocketRelease(static_cast<u32>(c));
    Pass();
    EXPECT_EQ(ListenerStatusRead().auth_failures, before.auth_failures + 3);
}

void TestLockout()
{
    // TestAuthGate left three failures in a row; two more reach the limit.
    u8 wrong[kAccessKeyBytes] = {};
    for (u32 i = 0; i < 2; ++i)
    {
        const i32 c = Connect();
        EXPECT_EQ(Authenticate(c, wrong), static_cast<int>(kAuthRejected));
        SocketRelease(static_cast<u32>(c));
        Pass();
    }
    EXPECT_TRUE(ListenerStatusRead().locked_out);

    // Locked: even the right key gets no hello; the connection is dropped at accept.
    const ListenerStatus before = ListenerStatusRead();
    i32 c = Connect();
    EXPECT_TRUE(c >= 0);
    Pass();
    bool closed = false;
    EXPECT_EQ(Recv(c, &closed).size(), 0u);
    EXPECT_TRUE(closed);
    SocketRelease(static_cast<u32>(c));
    EXPECT_EQ(ListenerStatusRead().refused_lockout, before.refused_lockout + 1);
    EXPECT_EQ(ListenerStatusRead().sessions_served, before.sessions_served);

    g_rig.now += kLockoutTicks;
    EXPECT_FALSE(ListenerStatusRead().locked_out);
    c = Connect();
    EXPECT_EQ(Authenticate(c, g_access_key), static_cast<int>(kAuthAccepted));
    EXPECT_EQ(ListenerStatusRead().sessions_served, before.sessions_served + 1);
    SocketRelease(static_cast<u32>(c));
    Pass();
    EXPECT_FALSE(ListenerStatusRead().client_connected);
}

void TestFullSession()
{
    ResetSession(true);
    g_keys.clear();
    g_mice.clear();
    for (size_t i = 0; i < g_fb.size(); ++i)
        g_fb[i] = static_cast<u8>((i * 7u + (i >> 8)) & 0xFF);

    const i32 c = Connect();
    EXPECT_TRUE(c >= 0);
    EXPECT_EQ(Authenticate(c, g_access_key), static_cast<int>(kAuthAccepted));
    EXPECT_TRUE(Handshake(c, /*byte_at_a_time=*/true));
    // The listener activated the session by itself once the channels were joined.
    EXPECT_TRUE(g_srv.State() == RdpServerState::Active);
    EXPECT_TRUE(ListenerStatusRead().client_active);

    // Input: 'a', shift+'a', a pointer move and a click.
    RdpFastPathInputPdu fp{};
    fp.event_count = 6;
    fp.events[0].kind = RdpInputKind::KeyboardScancode;
    fp.events[0].scancode = 0x1E;
    fp.events[1].kind = RdpInputKind::KeyboardScancode;
    fp.events[1].scancode = 0x2A;
    fp.events[2].kind = RdpInputKind::KeyboardScancode;
    fp.events[2].scancode = 0x1E;
    fp.events[3].kind = RdpInputKind::Pointer;
    fp.events[3].ptr_flags = kRdpPtrMove;
    fp.events[3].x = 10;
    fp.events[3].y = 10;
    fp.events[4].kind = RdpInputKind::Pointer;
    fp.events[4].ptr_flags = kRdpPtrMove;
    fp.events[4].x = 14;
    fp.events[4].y = 7;
    fp.events[5].kind = RdpInputKind::Pointer;
    fp.events[5].ptr_flags = kRdpPtrLeft | kRdpPtrDown;
    fp.events[5].x = 14;
    fp.events[5].y = 7;
    u8 wire[128];
    usize wire_len = 0;
    EXPECT_TRUE(EncodeFastPathInputPdu(fp, wire, sizeof(wire), &wire_len));
    const u64 input_before = ListenerStatusRead().input_events;
    Send(c, wire, wire_len);
    ListenerHostTestWorkerPass();
    EXPECT_EQ(g_keys.size(), 2u);
    if (g_keys.size() == 2)
    {
        EXPECT_EQ(g_keys[0].code, static_cast<u16>('a'));
        EXPECT_EQ(g_keys[1].code, static_cast<u16>('A'));
        EXPECT_EQ(g_keys[1].mods, 1u);
    }
    EXPECT_EQ(g_mice.size(), 2u);
    if (g_mice.size() == 2)
    {
        EXPECT_EQ(g_mice[0].dx, 4);
        EXPECT_EQ(g_mice[0].dy, -3);
        EXPECT_EQ(g_mice[1].buttons, 1u);
    }
    EXPECT_EQ(ListenerStatusRead().input_events, input_before + 6);

    // Tiles: after enough passes the client's framebuffer equals the server's.
    std::vector<u8> client_fb(g_fb.size(), 0);
    std::vector<u8> stream = g_spill;
    u32 tiles = 0;
    for (u32 round = 0; round < 16; ++round)
    {
        g_rig.now += kTileIntervalTicks;
        ListenerHostTestWorkerPass();
        const std::vector<u8> got = Recv(c);
        stream.insert(stream.end(), got.begin(), got.end());
    }
    size_t off = 0;
    while (off + kTileEnvelopeBytes <= stream.size())
    {
        EXPECT_EQ(stream[off], kTileEnvelope);
        if (stream[off] != kTileEnvelope)
            break;
        const size_t len = (static_cast<size_t>(stream[off + 1]) << 16) | (static_cast<size_t>(stream[off + 2]) << 8) |
                           stream[off + 3];
        if (off + kTileEnvelopeBytes + len > stream.size())
            break;
        RdpTileHeader hdr{};
        u8 px[32 * 32 * 4];
        usize px_len = 0;
        EXPECT_TRUE(DecodeRdpTile(stream.data() + off + kTileEnvelopeBytes, len, &hdr, px, sizeof(px), &px_len));
        EXPECT_TRUE(ApplyRdpTileToFramebuffer(hdr, px, px_len, client_fb.data(), kFbW, kFbH, kFbW * 4u));
        ++tiles;
        off += kTileEnvelopeBytes + len;
    }
    EXPECT_EQ(off, stream.size());
    EXPECT_TRUE(tiles >= 4u); // 64x64 covered by 32x32 tiles (the encoder may split a tile further)
    EXPECT_TRUE(client_fb == g_fb);
    EXPECT_TRUE(ListenerStatusRead().tile_bytes >= stream.size());
    // Nothing changed: no further tiles.
    g_rig.now += kTileIntervalTicks;
    ListenerHostTestWorkerPass();
    EXPECT_EQ(Recv(c).size(), 0u);
    // One pixel changes: tile data follows again, and the client image converges again.
    g_fb[(40u * kFbW + 40u) * 4u] ^= 0xFF;
    g_rig.now += kTileIntervalTicks;
    ListenerHostTestWorkerPass();
    const std::vector<u8> one = Recv(c);
    EXPECT_TRUE(one.size() > kTileEnvelopeBytes);
    if (one.size() > kTileEnvelopeBytes)
        EXPECT_EQ(one[0], kTileEnvelope);

    // Garbage in the PDU stream closes the connection and takes the session out of Active.
    const u8 junk[] = {0xFF, 0xFF, 0xFF, 0xFF};
    Send(c, junk, sizeof(junk));
    Pass();
    bool closed = false;
    (void)Recv(c, &closed);
    EXPECT_TRUE(closed);
    EXPECT_FALSE(ListenerStatusRead().client_connected);
    EXPECT_TRUE(g_srv.State() == RdpServerState::Disconnected);
    SocketRelease(static_cast<u32>(c));

    // The next client gets a clean handshake on the same bound session.
    const i32 c2 = Connect();
    EXPECT_EQ(Authenticate(c2, g_access_key), static_cast<int>(kAuthAccepted));
    EXPECT_TRUE(Handshake(c2));
    EXPECT_TRUE(g_srv.State() == RdpServerState::Active);
    SocketRelease(static_cast<u32>(c2));
    Pass();
    EXPECT_TRUE(g_srv.State() == RdpServerState::Disconnected);
}

void TestTlsRefusedAndUnboundRefused()
{
    // A client that asks for TLS/CredSSP is told this server does not offer it, then dropped.
    ResetSession(true);
    i32 c = Connect();
    EXPECT_EQ(Authenticate(c, g_access_key), static_cast<int>(kAuthAccepted));
    bool closed = false;
    const std::vector<u8> rsp = Exchange(c, ConnReq(kRdpProtoSsl | kRdpProtoHybrid), &closed);
    X224ConnectionPdu cc{};
    EXPECT_TRUE(DecodeX224ConnectionPdu(rsp.data(), rsp.size(), &cc));
    EXPECT_EQ(cc.neg_type, kRdpNegFailType);
    EXPECT_EQ(cc.protocols, 2u); // SSL_NOT_ALLOWED_BY_SERVER
    Pass();
    (void)Recv(c, &closed);
    EXPECT_TRUE(closed);
    EXPECT_TRUE(g_srv.State() == RdpServerState::Disconnected);
    SocketRelease(static_cast<u32>(c));

    // The access key alone is not enough: with no verified login session bound, the client
    // completes the joins and is then refused at activation.
    ResetSession(false);
    c = Connect();
    EXPECT_EQ(Authenticate(c, g_access_key), static_cast<int>(kAuthAccepted));
    (void)Handshake(c);
    Pass();
    closed = false;
    (void)Recv(c, &closed);
    EXPECT_TRUE(closed);
    EXPECT_TRUE(g_srv.State() != RdpServerState::Active);
    EXPECT_FALSE(ListenerStatusRead().client_active);
    EXPECT_FALSE(ListenerStatusRead().client_connected);
    SocketRelease(static_cast<u32>(c));
}

void TestStop()
{
    ResetSession(true);
    const i32 c = Connect();
    EXPECT_EQ(Authenticate(c, g_access_key), static_cast<int>(kAuthAccepted));
    EXPECT_TRUE(Handshake(c));
    EXPECT_TRUE(g_srv.State() == RdpServerState::Active);

    ListenerStop();
    EXPECT_FALSE(ListenerStatusRead().listening);
    EXPECT_EQ(ListenerStatusRead().port, 0u);
    EXPECT_EQ(Connect(), -1); // the listening socket is gone at once
    Pass();
    bool closed = false;
    (void)Recv(c, &closed);
    EXPECT_TRUE(closed);
    EXPECT_FALSE(ListenerStatusRead().client_connected);
    EXPECT_TRUE(g_srv.State() == RdpServerState::Disconnected);
    SocketRelease(static_cast<u32>(c));
    ListenerStop(); // idempotent

    // A restart mints a new key; the old one no longer opens the door.
    u8 old_key[kAccessKeyBytes];
    std::memcpy(old_key, g_access_key, sizeof(old_key));
    EXPECT_TRUE(ListenerStart(kPort, true, g_access_key) == StartResult::Ok);
    EXPECT_TRUE(std::memcmp(old_key, g_access_key, sizeof(old_key)) != 0);
    EXPECT_TRUE(ListenerStatusRead().allow_external);
    i32 c2 = Connect();
    EXPECT_EQ(Authenticate(c2, old_key), static_cast<int>(kAuthRejected));
    SocketRelease(static_cast<u32>(c2));
    Pass();
    c2 = Connect();
    EXPECT_EQ(Authenticate(c2, g_access_key), static_cast<int>(kAuthAccepted));
    SocketRelease(static_cast<u32>(c2));
    Pass();
    ListenerStop();
    Pass();
    EXPECT_EQ(Connect(), -1);
}

// ---- wire peers ----------------------------------------------------------------------------------

// One TCP segment (no options, no payload) from the on-link host kPlainIp to the node, as an
// Ethernet frame from the wire.
void WireTcp(u16 sport, u16 dport, u32 seq, u32 ack, u8 flags)
{
    std::vector<u8> f(14 + 20 + 20, 0);
    std::memcpy(f.data(), kOurMac.octets, 6);
    std::memcpy(f.data() + 6, kPlainMac.octets, 6);
    f[12] = 0x08;
    PutIpv4(f.data() + 14, kPlainIp, kOurIp, 6, 40);
    u8* t = f.data() + 34;
    t[0] = static_cast<u8>(sport >> 8);
    t[1] = static_cast<u8>(sport & 0xFF);
    t[2] = static_cast<u8>(dport >> 8);
    t[3] = static_cast<u8>(dport & 0xFF);
    for (u32 i = 0; i < 4; ++i)
    {
        t[4 + i] = static_cast<u8>(seq >> (24 - 8 * i));
        t[8 + i] = static_cast<u8>(ack >> (24 - 8 * i));
    }
    t[12] = 0x50;
    t[13] = flags;
    t[14] = 0xFF;
    t[15] = 0xFF;
    const u16 ck = Csum(t, 20, PseudoSeed(kPlainIp, kOurIp, 6, 20));
    t[16] = static_cast<u8>(ck >> 8);
    t[17] = static_cast<u8>(ck & 0xFF);
    NetStackInjectRx(g_rig.binding, f.data(), f.size());
}

struct WireSeg
{
    u8 flags;
    u32 seq;
    size_t payload;
};

// Every TCP segment the node sent from kPort to kPlainIp:`peer_port` since the last ClearWire().
std::vector<WireSeg> SegmentsTo(u16 peer_port)
{
    std::vector<WireSeg> out;
    for (const Packet& f : g_rig.frames)
    {
        const u8* b = f.bytes.data();
        if (f.bytes.size() < 54 || b[12] != 0x08 || b[13] != 0x00 || b[14 + 9] != 6)
            continue;
        const u8* ip = b + 14;
        const size_t ihl = static_cast<size_t>(ip[0] & 0x0F) * 4;
        const u8* t = ip + ihl;
        if (std::memcmp(ip + 16, kPlainIp.octets, 4) != 0 || Be16(t) != kPort || Be16(t + 2) != peer_port)
            continue;
        const size_t hdr = static_cast<size_t>(t[12] >> 4) * 4;
        const u32 seq = (u32(t[4]) << 24) | (u32(t[5]) << 16) | (u32(t[6]) << 8) | u32(t[7]);
        out.push_back(WireSeg{t[13], seq, static_cast<size_t>(Be16(ip + 2)) - ihl - hdr});
    }
    return out;
}

constexpr u32 kWireIsn = 0x11223344u;

// SYN from the wire peer. Returns true and the server's initial sequence number when the node
// answered with a SYN-ACK.
bool WireSyn(u16 sport, u32* server_isn)
{
    ClearWire();
    WireTcp(sport, kPort, kWireIsn, 0, 0x02);
    for (const WireSeg& s : SegmentsTo(sport))
    {
        if ((s.flags & 0x12) == 0x12)
        {
            *server_isn = s.seq;
            return true;
        }
    }
    return false;
}

// Full three-way handshake from the wire peer.
bool WireConnect(u16 sport)
{
    u32 server_isn = 0;
    if (!WireSyn(sport, &server_isn))
        return false;
    WireTcp(sport, kPort, kWireIsn + 1, server_isn + 1, 0x10);
    return true;
}

bool SentPayloadTo(u16 peer_port)
{
    for (const WireSeg& s : SegmentsTo(peer_port))
        if (s.payload != 0)
            return true;
    return false;
}

// Loopback-only mode binds 127.0.0.1: there is no wire listener, so a LAN host gets no SYN-ACK
// and never reaches accept. Loopback clients are served as before.
void TestLoopbackOnlyBindsLoopback()
{
    Pass();
    ResetSession(true);
    EXPECT_TRUE(ListenerStart(kPort, false, g_access_key) == StartResult::Ok);
    EXPECT_FALSE(ListenerStatusRead().allow_external);
    const ListenerStatus before = ListenerStatusRead();

    u32 server_isn = 0;
    EXPECT_FALSE(WireSyn(41001, &server_isn));
    Pass();
    EXPECT_EQ(ListenerStatusRead().accepted, before.accepted);
    EXPECT_FALSE(ListenerStatusRead().client_connected);

    // The port is still claimed: a wildcard listener cannot take it over (and with it the
    // loopback connections meant for this listener).
    const i32 squatter = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    EXPECT_TRUE(SocketBind(static_cast<u32>(squatter), Ipv4Address{}, kPort));
    EXPECT_FALSE(SocketListen(static_cast<u32>(squatter), 1));
    SocketRelease(static_cast<u32>(squatter));
    EXPECT_FALSE(WireSyn(41002, &server_isn)); // the refused listen left no wire listener behind

    const i32 c = Connect();
    EXPECT_TRUE(c >= 0);
    EXPECT_EQ(Authenticate(c, g_access_key), static_cast<int>(kAuthAccepted));
    SocketRelease(static_cast<u32>(c));
    Pass();
    ListenerStop();
    Pass();
}

// --external binds the wildcard address and serves a wire peer. The accept-time peer check is a
// second gate behind the bind: with the policy back at loopback-only on that same wildcard socket,
// the wire peer completes TCP but is dropped at accept, counted, and sent nothing.
void TestExternalAndPeerCheck()
{
    ResetSession(true);
    EXPECT_TRUE(ListenerStart(kPort, true, g_access_key) == StartResult::Ok);
    ListenerStatus before = ListenerStatusRead();
    EXPECT_TRUE(WireConnect(41011));
    Pass();
    EXPECT_EQ(ListenerStatusRead().accepted, before.accepted + 1);
    EXPECT_EQ(ListenerStatusRead().refused_external, before.refused_external);
    EXPECT_TRUE(ListenerStatusRead().client_connected);
    EXPECT_TRUE(SentPayloadTo(41011)); // the hello went out to the wire peer
    ListenerStop();
    Pass();
    EXPECT_FALSE(ListenerStatusRead().client_connected);

    EXPECT_TRUE(ListenerStart(kPort, true, g_access_key) == StartResult::Ok);
    ListenerHostTestSetAllowExternal(false);
    before = ListenerStatusRead();
    EXPECT_TRUE(WireConnect(41012));
    Pass();
    EXPECT_EQ(ListenerStatusRead().accepted, before.accepted + 1);
    EXPECT_EQ(ListenerStatusRead().refused_external, before.refused_external + 1);
    EXPECT_FALSE(ListenerStatusRead().client_connected);
    EXPECT_FALSE(SentPayloadTo(41012)); // no hello, no nonce
    EXPECT_EQ(ListenerStatusRead().sessions_served, before.sessions_served);

    // A loopback client passes the same check.
    const i32 c = Connect();
    EXPECT_TRUE(c >= 0);
    EXPECT_EQ(Authenticate(c, g_access_key), static_cast<int>(kAuthAccepted));
    EXPECT_EQ(ListenerStatusRead().refused_external, before.refused_external + 1);
    SocketRelease(static_cast<u32>(c));
    Pass();
    ListenerStop();
    Pass();
}

// Socket layer: a loopback-bound listener has no wire TCB, so the port claim has to come from the
// socket layer itself. Either order of a 127.0.0.1 listener and a wildcard listener is refused.
void TestLoopbackListenerPortIsExclusive()
{
    constexpr u16 kOther = 3391;
    const i32 lo = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    const i32 any = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    EXPECT_TRUE(SocketBind(static_cast<u32>(lo), kLoopback, kOther));
    EXPECT_TRUE(SocketBind(static_cast<u32>(any), Ipv4Address{}, kOther));
    EXPECT_TRUE(SocketListen(static_cast<u32>(lo), 1));
    EXPECT_FALSE(SocketListen(static_cast<u32>(any), 1));
    SocketRelease(static_cast<u32>(any));
    SocketRelease(static_cast<u32>(lo));

    const i32 any2 = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    const i32 lo2 = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    EXPECT_TRUE(SocketBind(static_cast<u32>(any2), Ipv4Address{}, kOther));
    EXPECT_TRUE(SocketBind(static_cast<u32>(lo2), kLoopback, kOther));
    EXPECT_TRUE(SocketListen(static_cast<u32>(any2), 1));
    EXPECT_FALSE(SocketListen(static_cast<u32>(lo2), 1));
    SocketRelease(static_cast<u32>(lo2));
    // The loser left nothing behind: the port is free again once the winner goes.
    SocketRelease(static_cast<u32>(any2));
    const i32 lo3 = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    EXPECT_TRUE(SocketBind(static_cast<u32>(lo3), kLoopback, kOther));
    EXPECT_TRUE(SocketListen(static_cast<u32>(lo3), 1));
    SocketRelease(static_cast<u32>(lo3));
}

} // namespace

int main()
{
    SetupStack();
    sess::InitSessionManager(g_mgr);
    EXPECT_TRUE(sess::CreateSession(g_mgr, 1001u, 1001u, "remote", sess::kCapNet | sess::kCapRemoteDesktop,
                                    sess::kCapNet | sess::kCapRemoteDesktop, 1u, &g_sid) == sess::SessionStatus::Ok);
    EXPECT_TRUE(sess::SwitchToSession(g_mgr, g_sid, true) == sess::SessionStatus::Ok);

    TestPureHelpers();
    TestOffByDefaultAndStartPreconditions();
    TestAuthGate();
    TestLockout();
    TestFullSession();
    TestTlsRefusedAndUnboundRefused();
    TestStop();
    TestLoopbackOnlyBindsLoopback();
    TestExternalAndPeerCheck();
    TestLoopbackListenerPortIsExclusive();
    return ::duetos_host_test::finish_main("net_rdp_listener");
}
