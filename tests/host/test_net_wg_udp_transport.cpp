// tests/host/test_net_wg_udp_transport.cpp
//
// Runs the real WireGuard UDP transport (kernel/net/wireguard_udp.cpp) inside the real stack against
// a scripted peer (wg_host_rig.h). Nothing here is a fake tunnel: the node's packets are claimed by
// the stack egress hook, encrypted by the engine, sent as outer datagrams through NetUdpSendOuter,
// and the peer's answers come back through NetUdpBindRx, the RX ring and the worker pass.
//
// Covers:
//   - bind ownership: a port a socket or another kernel service holds is refused and left alone;
//     stopping never unbinds a port this module does not own;
//   - the worker task is a precondition: no bind and no hook when it cannot be created;
//   - start/stop state: one transport at a time, selective stop, restart;
//   - every IPv4 egress claim site: UDP (NetUdpSend), ICMP echo request (NetIcmpSendEcho), ICMP
//     echo reply (Ipv4HandleIncoming), TCP (tcp_segment.cpp), each proved by the peer decrypting
//     the inner packet and by no cleartext frame to the tunnel range on the wire;
//   - inbound inner packets reach the stack (NetStackInjectIpv4) with the SYN MSS clamped;
//   - generation release: destroying the served interface releases the port on the next pass;
//   - fail-closed hold: after stop or release the served destinations are dropped, not sent in
//     cleartext, until WgUdpClearHold; the same while the transport is still active but the
//     live route lookup already fails (interface destroyed or peer removed, worker not caught up).

#include "wg_host_rig.h"

namespace
{

using namespace wg_rig;

void NoopRx(u32, Ipv4Address, u16, u16, const void*, u64) {}

const Packet* FindInner(u8 proto)
{
    for (const Packet& p : g_rig.peer_inner)
        if (p.bytes.size() >= 20 && p.bytes[9] == proto)
            return &p;
    return nullptr;
}

i32 MakeUdpSocket()
{
    const i32 s = SocketAlloc(kSocketDomainInet, kSocketTypeDgram);
    EXPECT_TRUE(s >= 0);
    return s;
}

void SendUdpTo(i32 s, Ipv4Address dst, u16 port)
{
    const u8 payload[4] = {1, 2, 3, 4};
    (void)SocketSendDgram(static_cast<u32>(s), dst, port, payload, sizeof(payload));
}

void TestBindOwnership()
{
    SetupEngine();

    // A datagram socket already holds the listen port: Start must refuse and leave it alone.
    const i32 s = MakeUdpSocket();
    EXPECT_TRUE(SocketBind(static_cast<u32>(s), Ipv4Address{}, kLocalPort));
    EXPECT_FALSE(wg_udp::WgUdpStart(0, kLocalWg));
    EXPECT_FALSE(wg_udp::WgUdpActive());
    EXPECT_TRUE(SocketUdpPortHeld(kLocalPort));
    EXPECT_FALSE(NetUdpPortBoundByKernel(kLocalPort));
    SocketRelease(static_cast<u32>(s));
    EXPECT_FALSE(SocketUdpPortHeld(kLocalPort));

    // Another kernel service holds the port: refused, and neither Stop variant may unbind it.
    EXPECT_TRUE(NetUdpBindRx(kLocalPort, NoopRx));
    EXPECT_FALSE(wg_udp::WgUdpStart(0, kLocalWg));
    EXPECT_FALSE(wg_udp::WgUdpActive());
    wg_udp::WgUdpStop();
    EXPECT_FALSE(wg_udp::WgUdpStopIface(kLocalWg));
    EXPECT_TRUE(NetUdpPortBoundByKernel(kLocalPort));
    EXPECT_TRUE(NetUdpBindRx(kLocalPort, nullptr));
    EXPECT_FALSE(NetUdpPortBoundByKernel(kLocalPort));

    // Unusable arguments.
    EXPECT_FALSE(wg_udp::WgUdpStart(kInvalidNetInterfaceIndex, kLocalWg));
    EXPECT_FALSE(wg_udp::WgUdpStart(0, 3)); // no such WireGuard interface
    EXPECT_FALSE(NetUdpPortBoundByKernel(kLocalPort));
}

void TestWorkerIsPrecondition()
{
    SetupEngine();
    ClearWire();
    g_rig.sched_create_ok = false;
    const u32 before = g_rig.workers_created;
    EXPECT_FALSE(wg_udp::WgUdpStart(0, kLocalWg));
    EXPECT_FALSE(wg_udp::WgUdpActive());
    EXPECT_FALSE(NetUdpPortBoundByKernel(kLocalPort)); // nothing bound without a worker
    // And no egress hook: a packet to the tunnel range leaves normally.
    const i32 s = MakeUdpSocket();
    SendUdpTo(s, kOwnedIp, 7);
    EXPECT_EQ(g_rig.clear_to_owned, 1u);
    SocketRelease(static_cast<u32>(s));
    g_rig.sched_create_ok = true;
    EXPECT_EQ(g_rig.workers_created, before);
}

void TestStartStopState()
{
    SetupEngine();
    const u32 before = g_rig.workers_created;
    EXPECT_TRUE(wg_udp::WgUdpStart(0, kLocalWg));
    EXPECT_TRUE(wg_udp::WgUdpActive());
    EXPECT_TRUE(NetUdpPortBoundByKernel(kLocalPort));
    EXPECT_EQ(g_rig.workers_created, before + 1u); // spawned exactly once, on the first start

    // One transport at a time.
    EXPECT_FALSE(wg_udp::WgUdpStart(0, kLocalWg));
    EXPECT_FALSE(wg_udp::WgUdpStart(0, kRemoteWg));
    EXPECT_TRUE(wg_udp::WgUdpActive());
    EXPECT_FALSE(NetUdpPortBoundByKernel(kRemotePort));

    // Selective stop: another interface's id changes nothing.
    EXPECT_FALSE(wg_udp::WgUdpStopIface(kRemoteWg));
    EXPECT_TRUE(wg_udp::WgUdpActive());
    EXPECT_TRUE(NetUdpPortBoundByKernel(kLocalPort));

    EXPECT_TRUE(wg_udp::WgUdpStopIface(kLocalWg));
    EXPECT_FALSE(wg_udp::WgUdpActive());
    EXPECT_FALSE(NetUdpPortBoundByKernel(kLocalPort));
    wg_udp::WgUdpStop(); // idempotent
    EXPECT_FALSE(wg_udp::WgUdpActive());

    // Restart reuses the existing worker.
    EXPECT_TRUE(wg_udp::WgUdpStart(0, kLocalWg));
    EXPECT_EQ(g_rig.workers_created, before + 1u);
    wg_udp::WgUdpStop();
    (void)wg_udp::WgUdpClearHold();
}

// Establish the session by sending one datagram (dropped while the handshake runs) and pumping.
void BringUp()
{
    SetupEngine();
    (void)wg_udp::WgUdpClearHold();
    ClearWire();
    EXPECT_TRUE(wg_udp::WgUdpStart(0, kLocalWg));
    const i32 s = MakeUdpSocket();
    SendUdpTo(s, kOwnedIp, 7);
    Pump();
    SocketRelease(static_cast<u32>(s));
    EXPECT_TRUE(wireguard::PeerHasActiveSession(kLocalWg, 0));
    EXPECT_TRUE(wireguard::PeerHasActiveSession(kRemoteWg, 0));
    EXPECT_EQ(g_rig.clear_to_owned, 0u);
    g_rig.peer_inner.clear();
}

void TestUdpEgressThroughTunnel()
{
    BringUp();
    const wg_udp::Stats before = wg_udp::WgUdpStatsRead();
    const i32 s = MakeUdpSocket();
    SendUdpTo(s, kOwnedIp, 4242);
    Pump();
    const Packet* inner = FindInner(17);
    EXPECT_TRUE(inner != nullptr);
    if (inner != nullptr)
    {
        EXPECT_TRUE(std::memcmp(inner->bytes.data() + 12, kOurIp.octets, 4) == 0);
        EXPECT_TRUE(std::memcmp(inner->bytes.data() + 16, kOwnedIp.octets, 4) == 0);
        EXPECT_EQ(Be16(inner->bytes.data() + 22), 4242u);
    }
    EXPECT_EQ(g_rig.clear_to_owned, 0u);
    EXPECT_TRUE(g_rig.outer_frames >= 1u);
    const wg_udp::Stats after = wg_udp::WgUdpStatsRead();
    EXPECT_EQ(after.egress_queued, before.egress_queued + 1u);
    EXPECT_TRUE(after.tx_sent > before.tx_sent);

    // A destination no peer owns is untouched by the hook.
    SendUdpTo(s, kPlainIp, 4242);
    EXPECT_EQ(g_rig.clear_to_plain, 1u);
    SocketRelease(static_cast<u32>(s));
    wg_udp::WgUdpStop();
    (void)wg_udp::WgUdpClearHold();
}

void TestIcmpEchoRequestThroughTunnel()
{
    BringUp();
    EXPECT_TRUE(NetIcmpSendEcho(0, kOwnedIp, 0x4242, 7));
    Pump();
    const Packet* inner = FindInner(1);
    EXPECT_TRUE(inner != nullptr);
    if (inner != nullptr)
    {
        EXPECT_EQ(inner->bytes[20], 8u); // echo request
        EXPECT_EQ(Be16(inner->bytes.data() + 24), 0x4242u);
        EXPECT_TRUE(std::memcmp(inner->bytes.data() + 16, kOwnedIp.octets, 4) == 0);
    }
    EXPECT_EQ(g_rig.clear_to_owned, 0u);
    wg_udp::WgUdpStop();
    (void)wg_udp::WgUdpClearHold();
}

void TestIcmpEchoReplyThroughTunnel()
{
    BringUp();
    const wg_udp::Stats before = wg_udp::WgUdpStatsRead();
    // The peer pings the node through the tunnel: decapsulated, injected, answered, re-encapsulated.
    EXPECT_EQ(PeerSend(InnerEcho(kOwnedIp, kOurIp, 0x1111, 3)), wireguard::WgStatus::Ok);
    Pump();
    const wg_udp::Stats after = wg_udp::WgUdpStatsRead();
    EXPECT_EQ(after.inner_delivered, before.inner_delivered + 1u);
    const Packet* inner = FindInner(1);
    EXPECT_TRUE(inner != nullptr);
    if (inner != nullptr)
    {
        EXPECT_EQ(inner->bytes[20], 0u); // echo reply
        EXPECT_EQ(Be16(inner->bytes.data() + 24), 0x1111u);
        EXPECT_EQ(Be16(inner->bytes.data() + 26), 3u);
        EXPECT_TRUE(std::memcmp(inner->bytes.data() + 12, kOurIp.octets, 4) == 0);
        EXPECT_TRUE(std::memcmp(inner->bytes.data() + 16, kOwnedIp.octets, 4) == 0);
    }
    EXPECT_EQ(g_rig.clear_to_owned, 0u); // the reply never went out in cleartext
    wg_udp::WgUdpStop();
    (void)wg_udp::WgUdpClearHold();
}

void TestTcpThroughTunnel()
{
    BringUp();
    // Outbound connect: the SYN is claimed, and its MSS is clamped to one transport message.
    const tcp::TcbId c = tcp::Connect(0, kOwnedIp, 80, 40001);
    Pump();
    const Packet* syn = FindInner(6);
    EXPECT_TRUE(syn != nullptr);
    if (syn != nullptr && syn->bytes.size() >= 44)
    {
        const u8* t = syn->bytes.data() + 20;
        EXPECT_EQ(Be16(t + 2), 80u);
        EXPECT_EQ(t[13] & 0x12, 0x02); // SYN, no ACK
        bool saw_mss = false;
        const u32 opt_end = static_cast<u32>((t[12] >> 4) * 4);
        for (u32 o = 20; o + 3 < opt_end && o + 3 < syn->bytes.size() - 20;)
        {
            if (t[o] == 0)
                break;
            if (t[o] == 1)
            {
                ++o;
                continue;
            }
            if (t[o] == 2 && t[o + 1] == 4)
            {
                saw_mss = true;
                EXPECT_TRUE(Be16(t + o + 2) <= wireguard::kWgTunnelMss);
            }
            if (t[o + 1] < 2)
                break;
            o += t[o + 1];
        }
        EXPECT_TRUE(saw_mss);
    }
    EXPECT_EQ(g_rig.clear_to_owned, 0u);
    tcp::Abort(c);
    Pump();
    EXPECT_EQ(g_rig.clear_to_owned, 0u); // the RST of the abort is claimed too

    // Inbound connect through the tunnel: the listener's SYN-ACK goes back through the tunnel.
    g_rig.peer_inner.clear();
    const tcp::TcbId l = tcp::Listen(0, kOurIp, 8080, 4);
    EXPECT_EQ(PeerSend(InnerSyn(kOwnedIp, kOurIp, 5555, 8080, 1460)), wireguard::WgStatus::Ok);
    Pump();
    const Packet* synack = FindInner(6);
    EXPECT_TRUE(synack != nullptr);
    if (synack != nullptr && synack->bytes.size() >= 40)
    {
        const u8* t = synack->bytes.data() + 20;
        EXPECT_EQ(Be16(t + 0), 8080u);
        EXPECT_EQ(Be16(t + 2), 5555u);
        EXPECT_EQ(t[13] & 0x12, 0x12); // SYN|ACK
    }
    EXPECT_EQ(g_rig.clear_to_owned, 0u);
    tcp::Abort(l);
    wg_udp::WgUdpStop();
    (void)wg_udp::WgUdpClearHold();
}

void TestStopHoldsRoutes()
{
    BringUp();
    wg_udp::WgUdpStop();
    EXPECT_FALSE(wg_udp::WgUdpActive());
    EXPECT_TRUE(wg_udp::WgUdpHoldActive());
    EXPECT_FALSE(NetUdpPortBoundByKernel(kLocalPort));

    ClearWire();
    const wg_udp::Stats before = wg_udp::WgUdpStatsRead();
    const i32 s = MakeUdpSocket();
    SendUdpTo(s, kOwnedIp, 4242);
    EXPECT_TRUE(NetIcmpSendEcho(0, kOwnedIp, 1, 1));
    const tcp::TcbId c = tcp::Connect(0, kOwnedIp, 80, 40002);
    Pump();
    EXPECT_EQ(g_rig.clear_to_owned, 0u); // dropped, not sent in cleartext to the carrier
    EXPECT_EQ(g_rig.outer_frames, 0u);
    const wg_udp::Stats after = wg_udp::WgUdpStatsRead();
    EXPECT_TRUE(after.egress_blocked >= before.egress_blocked + 3u);
    // Other destinations are not affected by the hold.
    SendUdpTo(s, kPlainIp, 4242);
    EXPECT_EQ(g_rig.clear_to_plain, 1u);
    tcp::Abort(c);

    // The operator clears the hold: the range uses the carrier again.
    EXPECT_TRUE(wg_udp::WgUdpClearHold());
    EXPECT_FALSE(wg_udp::WgUdpHoldActive());
    EXPECT_FALSE(wg_udp::WgUdpClearHold());
    ClearWire();
    SendUdpTo(s, kOwnedIp, 4242);
    EXPECT_EQ(g_rig.clear_to_owned, 1u);
    SocketRelease(static_cast<u32>(s));
}

void TestGenerationRelease()
{
    BringUp();
    EXPECT_TRUE(NetUdpPortBoundByKernel(kLocalPort));
    // The served interface is destroyed without a stop: the next worker pass must release the port.
    EXPECT_TRUE(wireguard::DestroyInterface(kLocalWg));
    EXPECT_TRUE(wg_udp::WgUdpActive());
    wg_udp::WgUdpHostTestWorkerPass();
    EXPECT_FALSE(wg_udp::WgUdpActive());
    EXPECT_FALSE(NetUdpPortBoundByKernel(kLocalPort));
    // Its routes stay held: nothing to the old range leaves in cleartext.
    EXPECT_TRUE(wg_udp::WgUdpHoldActive());
    ClearWire();
    const i32 s = MakeUdpSocket();
    SendUdpTo(s, kOwnedIp, 4242);
    EXPECT_EQ(g_rig.clear_to_owned, 0u);
    SocketRelease(static_cast<u32>(s));

    // A re-created interface in the same slot is a new generation and can be served again; the
    // stale release must not have left the port or the transition flag behind.
    u8 priv[wireguard::kWgKeyBytes];
    for (u32 i = 0; i < wireguard::kWgKeyBytes; ++i)
        priv[i] = static_cast<u8>(0x51u + i);
    EXPECT_EQ(wireguard::CreateInterface(priv, kLocalPort), static_cast<i32>(kLocalWg));
    EXPECT_TRUE(wg_udp::WgUdpStart(0, kLocalWg));
    EXPECT_TRUE(wg_udp::WgUdpActive());
    EXPECT_FALSE(wg_udp::WgUdpHoldActive());
    wg_udp::WgUdpStop();
    (void)wg_udp::WgUdpClearHold();
}

// The window between the engine losing a route and the worker noticing: the transport still
// counts as active, the live AllowedIPs lookup fails, and the packet must not fall through to
// the carrier in cleartext. The worker's last copy of the routes keeps the destination owned.
void TestNoCleartextWhileWorkerCatchesUp()
{
    // `wg del` (interface destroyed) with no worker pass yet.
    BringUp();
    EXPECT_TRUE(wireguard::DestroyInterface(kLocalWg));
    EXPECT_TRUE(wg_udp::WgUdpActive());
    ClearWire();
    const i32 s = MakeUdpSocket();
    SendUdpTo(s, kOwnedIp, 4242);
    EXPECT_TRUE(NetIcmpSendEcho(0, kOwnedIp, 2, 1));
    EXPECT_EQ(g_rig.clear_to_owned, 0u);
    // Unowned destinations still use the carrier.
    SendUdpTo(s, kPlainIp, 4242);
    EXPECT_EQ(g_rig.clear_to_plain, 1u);
    wg_udp::WgUdpHostTestWorkerPass(); // the worker catches up: release into the hold
    EXPECT_FALSE(wg_udp::WgUdpActive());
    EXPECT_TRUE(wg_udp::WgUdpHoldActive());
    SendUdpTo(s, kOwnedIp, 4242);
    EXPECT_EQ(g_rig.clear_to_owned, 0u);
    EXPECT_EQ(g_rig.outer_frames, 0u); // nothing queued before the release was sent afterwards
    (void)wg_udp::WgUdpClearHold();

    // A peer removed under a running transport: same window, until the next route refresh.
    BringUp();
    EXPECT_TRUE(wireguard::RemovePeer(kLocalWg, 0));
    ClearWire();
    const wg_udp::Stats before = wg_udp::WgUdpStatsRead();
    SendUdpTo(s, kOwnedIp, 4242);
    EXPECT_EQ(g_rig.clear_to_owned, 0u);
    wg_udp::WgUdpHostTestWorkerPass();
    EXPECT_EQ(g_rig.clear_to_owned, 0u);
    EXPECT_EQ(g_rig.outer_frames, 0u);
    EXPECT_EQ(wg_udp::WgUdpStatsRead().egress_failed, before.egress_failed + 1); // claimed, then no route
    SocketRelease(static_cast<u32>(s));
    wg_udp::WgUdpStop();
    (void)wg_udp::WgUdpClearHold();
}

size_t FramesTo(Ipv4Address dst)
{
    size_t n = 0;
    for (const Packet& f : g_rig.frames)
        if (f.bytes.size() >= 34 && f.bytes[12] == 0x08 && f.bytes[13] == 0x00 &&
            std::memcmp(f.bytes.data() + 14 + 16, dst.octets, 4) == 0)
            ++n;
    return n;
}

// More AllowedIPs than the transport's 64-entry copy: the copy overflows into "hold everything".
// While the served interface is alive that flag must not claim destinations no peer owns (it
// would black-hole the carrier link). Once the interface is destroyed and the worker has not
// caught up, every non-exempt destination is dropped, including a route past the copied 64.
void TestOverflowedCopyDoesNotBlackholeCarrier()
{
    BringUp();
    for (u32 p = 1; p <= 4; ++p)
    {
        u8 key[wireguard::kWgKeyBytes];
        for (u32 i = 0; i < wireguard::kWgKeyBytes; ++i)
            key[i] = static_cast<u8>(0x40u + 16u * p + i);
        EXPECT_EQ(wireguard::AddPeer(kLocalWg, key, nullptr, kPeerIp, kRemotePort), static_cast<i32>(p));
        for (u32 a = 0; a < wireguard::kWgMaxAllowedIpsPerPeer; ++a)
        {
            const Ipv4Address prefix{{172, 16, static_cast<u8>(p), static_cast<u8>(a + 1)}};
            EXPECT_TRUE(wireguard::AddAllowedIp4(kLocalWg, p, prefix, 32));
        }
    }
    const Ipv4Address past_copy{{172, 16, 4, 16}}; // prefix 65 of 65: not in the copied 64
    g_rig.now += 200;
    wg_udp::WgUdpHostTestWorkerPass(); // a service pass refreshes the copy: it overflows

    ClearWire();
    const i32 s = MakeUdpSocket();
    SendUdpTo(s, kPlainIp, 4242);
    EXPECT_EQ(g_rig.clear_to_plain, 1u); // no peer owns it: it uses the carrier
    SendUdpTo(s, kOwnedIp, 4242);
    EXPECT_EQ(g_rig.clear_to_owned, 0u);

    // `wg del` with no worker pass yet.
    EXPECT_TRUE(wireguard::DestroyInterface(kLocalWg));
    EXPECT_TRUE(wg_udp::WgUdpActive());
    ClearWire();
    SendUdpTo(s, past_copy, 4242);
    EXPECT_EQ(FramesTo(past_copy), 0u);
    SendUdpTo(s, kOwnedIp, 4242);
    SendUdpTo(s, kPlainIp, 4242);
    EXPECT_EQ(g_rig.clear_to_owned, 0u);
    EXPECT_EQ(g_rig.clear_to_plain, 0u);
    wg_udp::WgUdpHostTestWorkerPass(); // the worker catches up: release into the hold
    EXPECT_FALSE(wg_udp::WgUdpActive());
    EXPECT_TRUE(wg_udp::WgUdpHoldActive());
    SendUdpTo(s, past_copy, 4242);
    EXPECT_EQ(FramesTo(past_copy), 0u);
    EXPECT_EQ(g_rig.outer_frames, 0u);
    SocketRelease(static_cast<u32>(s));
    EXPECT_TRUE(wg_udp::WgUdpClearHold());
}

// An AllowedIPs entry added after `wg up` is held too once the worker has refreshed its copy.
void TestHoldTracksLaterRoutes()
{
    BringUp();
    EXPECT_TRUE(wireguard::AddAllowedIp4(kLocalWg, 0, Ipv4Address{{10, 0, 0, 9}}, 32));
    wg_udp::WgUdpStop(); // Stop refreshes the copy before releasing
    EXPECT_TRUE(wg_udp::WgUdpHoldActive());
    ClearWire();
    const i32 s = MakeUdpSocket();
    SendUdpTo(s, kPlainIp, 4242);
    EXPECT_EQ(g_rig.clear_to_plain, 0u);
    EXPECT_TRUE(wg_udp::WgUdpClearHold());
    SendUdpTo(s, kPlainIp, 4242);
    EXPECT_EQ(g_rig.clear_to_plain, 1u);
    SocketRelease(static_cast<u32>(s));
}

} // namespace

int main()
{
    SetupStack();
    TestWorkerIsPrecondition(); // must run first: it needs the worker to not exist yet
    TestStartStopState();
    TestBindOwnership();
    TestUdpEgressThroughTunnel();
    TestIcmpEchoRequestThroughTunnel();
    TestIcmpEchoReplyThroughTunnel();
    TestTcpThroughTunnel();
    TestStopHoldsRoutes();
    TestGenerationRelease();
    TestNoCleartextWhileWorkerCatchesUp();
    TestOverflowedCopyDoesNotBlackholeCarrier();
    TestHoldTracksLaterRoutes();
    return ::duetos_host_test::finish_main("net_wg_udp_transport");
}
