// Tunnel egress hooks in the real network stack (lane L13a, fix cycle 2).
//
// Links stack.cpp, firewall.cpp, socket.cpp, tcp*.cpp and ipv6.cpp (as test_net_stack_restart does) and
// installs a fake tunnel (an owned destination range plus a counting claim) through the same
// NetStackSetIpv4EgressHook the WireGuard transport uses. It proves:
//   - the egress firewall is evaluated on a claimed inner packet (Deny rule, default-deny policy);
//   - the tunnel's own outer datagram (NetUdpSendOuter) is never claimed and reaches the wire;
//   - a fragmented UDP datagram to a tunnel-owned destination is dropped, never sent in cleartext;
//   - a packet injected from the tunnel never writes the carrier ARP cache (a normal frame does);
//   - kernel-bound UDP ports are never handed out as ephemeral ports, and a kernel service cannot take
//     a port a datagram socket already holds.
// Each block was run against the pre-fix stack first (see the lane STATUS for the RED run).

#include "host_test_helper.h"

#include "net/ip_fragment.h"
#include "net/firewall.h"
#include "net/socket.h"
#include "net/stack.h"

#include <cstdint>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::net;

constexpr Ipv4Address kOurIp{{10, 0, 0, 1}};
constexpr Ipv4Address kGatewayIp{{10, 0, 0, 254}};
constexpr Ipv4Address kPlainIp{{10, 0, 0, 9}}; // not tunnel-owned
constexpr Ipv4Address kOwnedIp{{10, 9, 0, 5}}; // tunnel-owned

struct Wire
{
    u32 frames_to_owned = 0;
    u32 frames_to_plain = 0;
};
Wire g_wire;

bool Tx(void*, u32, const void* frame, u64 frame_len)
{
    const auto* b = static_cast<const u8*>(frame);
    if (frame_len >= 34 && b[12] == 0x08 && b[13] == 0x00)
    {
        if (b[30] == kOwnedIp.octets[0] && b[31] == kOwnedIp.octets[1] && b[32] == kOwnedIp.octets[2] &&
            b[33] == kOwnedIp.octets[3])
            ++g_wire.frames_to_owned;
        else
            ++g_wire.frames_to_plain;
    }
    return true;
}

u32 g_claims = 0;

bool Owns(const u8* ip, u64 len)
{
    return len >= 20 && ip[16] == 10 && ip[17] == 9 && ip[18] == 0;
}

bool Claim(const u8*, u64)
{
    ++g_claims;
    return true;
}

constexpr Ipv4EgressHooks kHooks = {Owns, Claim};

void NoopRx(u32, Ipv4Address, u16, u16, const void*, u64) {}

void BuildUdpIp(u8* ip, Ipv4Address src, Ipv4Address dst, u16 dst_port)
{
    const u16 total = 20 + 8;
    ip[0] = 0x45;
    ip[1] = 0;
    ip[2] = u8(total >> 8);
    ip[3] = u8(total & 0xFF);
    ip[4] = 0;
    ip[5] = 7;
    ip[6] = 0;
    ip[7] = 0;
    ip[8] = 64;
    ip[9] = 17;
    ip[10] = 0;
    ip[11] = 0;
    for (u32 i = 0; i < 4; ++i)
    {
        ip[12 + i] = src.octets[i];
        ip[16 + i] = dst.octets[i];
    }
    const u16 ck = Ipv4HeaderChecksum(ip, 20);
    ip[10] = u8(ck >> 8);
    ip[11] = u8(ck & 0xFF);
    u8* udp = ip + 20;
    udp[0] = 0x30;
    udp[1] = 0x39;
    udp[2] = u8(dst_port >> 8);
    udp[3] = u8(dst_port & 0xFF);
    udp[4] = 0;
    udp[5] = 8;
    udp[6] = 0;
    udp[7] = 0;
}

bool MacIs(const ArpEntry& e, const MacAddress& m)
{
    for (u32 i = 0; i < 6; ++i)
        if (e.mac.octets[i] != m.octets[i])
            return false;
    return true;
}

void TestEphemeralSkipsKernelPorts()
{
    // First ephemeral allocation of this process would be 49152. A kernel service holding it must be skipped.
    EXPECT_TRUE(NetUdpBindRx(49152, NoopRx));
    const i32 s = SocketAlloc(kSocketDomainInet, kSocketTypeDgram);
    EXPECT_TRUE(s >= 0);
    EXPECT_TRUE(SocketBind(static_cast<u32>(s), Ipv4Address{}, 0));
    Ipv4Address ip{};
    u16 port = 0;
    SocketGetLocal(static_cast<u32>(s), &ip, &port);
    EXPECT_TRUE(port != 0);
    EXPECT_TRUE(port != 49152);
    EXPECT_FALSE(NetUdpPortBoundByKernel(port));
    (void)NetUdpBindRx(49152, nullptr);
}

void TestKernelBindRefusesSocketPort()
{
    const i32 s = SocketAlloc(kSocketDomainInet, kSocketTypeDgram);
    EXPECT_TRUE(s >= 0);
    EXPECT_TRUE(SocketBind(static_cast<u32>(s), Ipv4Address{}, 45000));
    // A socket already holds 45000: the kernel service must not take it.
    EXPECT_FALSE(NetUdpBindRx(45000, NoopRx));
    EXPECT_FALSE(NetUdpPortBoundByKernel(45000));
    // The reverse order was already refused at socket bind time.
    EXPECT_TRUE(NetUdpBindRx(45001, NoopRx));
    const i32 s2 = SocketAlloc(kSocketDomainInet, kSocketTypeDgram);
    EXPECT_TRUE(s2 >= 0);
    EXPECT_FALSE(SocketBind(static_cast<u32>(s2), Ipv4Address{}, 45001));
    (void)NetUdpBindRx(45001, nullptr);
    SocketRelease(static_cast<u32>(s));
    EXPECT_TRUE(NetUdpBindRx(45000, NoopRx)); // free again once the socket is gone
    (void)NetUdpBindRx(45000, nullptr);
}

void TestEgressFirewallOnClaimedPacket()
{
    const MacAddress dst_mac{{0x52, 0x54, 0, 0, 0, 9}};
    const u8 payload[4] = {1, 2, 3, 4};
    NetStackSetIpv4EgressHook(&kHooks);

    // Plain destination: transmitted, never claimed.
    g_claims = 0;
    g_wire = Wire{};
    EXPECT_TRUE(NetUdpSend(0, dst_mac, kPlainIp, 5000, kOurIp, 4000, payload, sizeof(payload)));
    EXPECT_EQ(g_wire.frames_to_plain, 1u);
    EXPECT_EQ(g_claims, 0u);

    // Owned destination, firewall allows: claimed by the tunnel, nothing on the wire.
    g_wire = Wire{};
    EXPECT_TRUE(NetUdpSend(0, dst_mac, kOwnedIp, 5000, kOurIp, 4000, payload, sizeof(payload)));
    EXPECT_EQ(g_claims, 1u);
    EXPECT_EQ(g_wire.frames_to_owned, 0u);

    // Egress Deny rule on the tunnel destination: the packet is dropped before the tunnel sees it.
    firewall::Rule deny{};
    deny.active = true;
    deny.dir = firewall::Direction::Egress;
    deny.proto = firewall::Proto::Udp;
    deny.dst = firewall::Ipv4Prefix{kOwnedIp, 32};
    deny.src_port = firewall::PortRange{0, 0xFFFF};
    deny.dst_port = firewall::PortRange{0, 0xFFFF};
    deny.action = firewall::Action::Deny;
    const u32 rule = firewall::FwAdd(deny);
    EXPECT_TRUE(rule != firewall::kFwMaxRules);
    g_claims = 0;
    g_wire = Wire{};
    (void)NetUdpSend(0, dst_mac, kOwnedIp, 5000, kOurIp, 4000, payload, sizeof(payload));
    EXPECT_EQ(g_claims, 0u);
    EXPECT_EQ(g_wire.frames_to_owned, 0u);
    // The same rule still denies a plain-interface frame to that destination if the hook is gone.
    firewall::FwRemove(rule);

    // Default-deny egress policy: the owned destination is dropped too (it used to skip the policy).
    firewall::FwSetDefaultPolicy(firewall::Direction::Egress, firewall::Action::Deny);
    g_claims = 0;
    g_wire = Wire{};
    (void)NetUdpSend(0, dst_mac, kOwnedIp, 5000, kOurIp, 4000, payload, sizeof(payload));
    EXPECT_EQ(g_claims, 0u);
    EXPECT_EQ(g_wire.frames_to_owned, 0u);
    firewall::FwSetDefaultPolicy(firewall::Direction::Egress, firewall::Action::Allow);

    // Back to allow: claimed again.
    g_claims = 0;
    (void)NetUdpSend(0, dst_mac, kOwnedIp, 5000, kOurIp, 4000, payload, sizeof(payload));
    EXPECT_EQ(g_claims, 1u);

    // The tunnel's own outer datagram skips the hooks entirely and reaches the wire, even to an
    // owned destination (full-tunnel AllowedIPs) and from any source port.
    g_claims = 0;
    g_wire = Wire{};
    EXPECT_TRUE(NetUdpSendOuter(0, dst_mac, kOwnedIp, 51820, kOurIp, 51820, payload, sizeof(payload)));
    EXPECT_EQ(g_claims, 0u);
    EXPECT_EQ(g_wire.frames_to_owned, 1u);

    // A user datagram from the transport's port is not exempt: it is claimed like any other.
    g_claims = 0;
    g_wire = Wire{};
    EXPECT_TRUE(NetUdpSend(0, dst_mac, kOwnedIp, 51820, kOurIp, 51820, payload, sizeof(payload)));
    EXPECT_EQ(g_claims, 1u);
    EXPECT_EQ(g_wire.frames_to_owned, 0u);

    NetStackSetIpv4EgressHook(nullptr);
}

void TestFragmentedUdpFailsClosed()
{
    const MacAddress dst_mac{{0x52, 0x54, 0, 0, 0, 9}};
    std::vector<u8> big(3000, 0xAB);
    UdpFragmentTx tx{};
    tx.src_mac = MacAddress{{0x02, 0, 0, 0, 0, 1}};
    tx.dst_mac = dst_mac;
    tx.is_ipv6 = false;
    tx.src4 = kOurIp;
    tx.dst4 = kOwnedIp;
    tx.src_port = 4000;
    tx.dst_port = 5000;
    tx.ttl = 64;
    tx.payload = big.data();
    tx.payload_len = static_cast<u32>(big.size());

    // Control (no hook installed): the fragments go out, which is exactly the leak when a tunnel is up.
    g_wire = Wire{};
    EXPECT_TRUE(IpSendUdpFragments(0, tx));
    EXPECT_TRUE(g_wire.frames_to_owned >= 2u);

    NetStackSetIpv4EgressHook(&kHooks);
    g_claims = 0;
    g_wire = Wire{};
    EXPECT_FALSE(IpSendUdpFragments(0, tx));
    EXPECT_EQ(g_wire.frames_to_owned, 0u);

    // A non-owned destination still fragments normally.
    tx.dst4 = kPlainIp;
    g_wire = Wire{};
    EXPECT_TRUE(IpSendUdpFragments(0, tx));
    EXPECT_TRUE(g_wire.frames_to_plain >= 2u);
    NetStackSetIpv4EgressHook(nullptr);
}

void TestInjectDoesNotWriteArp(NetInterfaceBinding binding)
{
    const MacAddress gateway_mac{{0x52, 0x54, 0, 0xAA, 0xBB, 0xCC}};
    ArpInsert(0, kGatewayIp, gateway_mac);
    ArpEntry e{};
    EXPECT_TRUE(ArpLookup(0, kGatewayIp, &e));
    EXPECT_TRUE(MacIs(e, gateway_mac));

    // A tunnel peer sends an inner packet claiming the gateway's address as source.
    u8 ip[28];
    BuildUdpIp(ip, kGatewayIp, kOurIp, 9);
    EXPECT_TRUE(NetStackInjectIpv4(0, ip, sizeof(ip)));
    EXPECT_TRUE(ArpLookup(0, kGatewayIp, &e));
    EXPECT_TRUE(MacIs(e, gateway_mac)); // not overwritten by the synthetic injection MAC

    // Many distinct injected sources must not evict or fill the cache either.
    for (u32 i = 0; i < 40; ++i)
    {
        BuildUdpIp(ip, Ipv4Address{{10, 0, 0, static_cast<u8>(100 + i)}}, kOurIp, 9);
        (void)NetStackInjectIpv4(0, ip, sizeof(ip));
        ArpEntry probe{};
        EXPECT_FALSE(ArpLookup(0, Ipv4Address{{10, 0, 0, static_cast<u8>(100 + i)}}, &probe));
    }
    EXPECT_TRUE(ArpLookup(0, kGatewayIp, &e));
    EXPECT_TRUE(MacIs(e, gateway_mac));

    // Control: the same kind of packet arriving on the wire does auto-learn.
    const MacAddress wire_mac{{0x52, 0x54, 0, 0x11, 0x22, 0x33}};
    u8 frame[14 + 28];
    for (u32 i = 0; i < 6; ++i)
    {
        frame[i] = 0x02;
        frame[6 + i] = wire_mac.octets[i];
    }
    frame[5] = 0x01;
    frame[12] = 0x08;
    frame[13] = 0x00;
    BuildUdpIp(frame + 14, Ipv4Address{{10, 0, 0, 77}}, kOurIp, 9);
    NetStackInjectRx(binding, frame, sizeof(frame));
    ArpEntry learned{};
    EXPECT_TRUE(ArpLookup(0, Ipv4Address{{10, 0, 0, 77}}, &learned));
    EXPECT_TRUE(MacIs(learned, wire_mac));
}

u32 g_rx_count = 0;
void CountRx(u32, Ipv4Address, u16, u16, const void*, u64)
{
    ++g_rx_count;
}

// A tunnel peer must not be able to play DHCP server (or feed the DHCP client) from inside the
// tunnel: an injected datagram from port 67 or to port 68 is dropped before UDP dispatch. The
// same datagram arriving on the wire is delivered.
void TestInjectedDhcpDropped(NetInterfaceBinding binding)
{
    constexpr u16 kProbePort = 4242;
    EXPECT_TRUE(NetUdpBindRx(68, CountRx));
    EXPECT_TRUE(NetUdpBindRx(kProbePort, CountRx));
    g_rx_count = 0;

    u8 ip[28];
    // To the DHCP client port.
    BuildUdpIp(ip, kPlainIp, kOurIp, 68);
    EXPECT_TRUE(NetStackInjectIpv4(0, ip, sizeof(ip)));
    EXPECT_EQ(g_rx_count, 0u);
    // From the DHCP server port, to an unrelated listener.
    BuildUdpIp(ip, kPlainIp, kOurIp, kProbePort);
    ip[20] = 0;
    ip[21] = 67;
    EXPECT_TRUE(NetStackInjectIpv4(0, ip, sizeof(ip)));
    EXPECT_EQ(g_rx_count, 0u);
    // Control: an ordinary injected datagram to that listener is delivered.
    BuildUdpIp(ip, kPlainIp, kOurIp, kProbePort);
    EXPECT_TRUE(NetStackInjectIpv4(0, ip, sizeof(ip)));
    EXPECT_EQ(g_rx_count, 1u);

    // Control: both DHCP shapes are delivered when they arrive on the wire.
    u8 frame[14 + 28];
    for (u32 i = 0; i < 6; ++i)
    {
        frame[i] = 0x02;
        frame[6 + i] = static_cast<u8>(0x60 + i);
    }
    frame[5] = 0x01;
    frame[6] = 0x52;
    frame[12] = 0x08;
    frame[13] = 0x00;
    BuildUdpIp(frame + 14, kPlainIp, kOurIp, 68);
    NetStackInjectRx(binding, frame, sizeof(frame));
    EXPECT_EQ(g_rx_count, 2u);
    BuildUdpIp(frame + 14, kPlainIp, kOurIp, kProbePort);
    frame[14 + 20] = 0;
    frame[14 + 21] = 67;
    NetStackInjectRx(binding, frame, sizeof(frame));
    EXPECT_EQ(g_rx_count, 3u);

    EXPECT_TRUE(NetUdpBindRx(68, nullptr));
    EXPECT_TRUE(NetUdpBindRx(kProbePort, nullptr));
}

} // namespace

int main()
{
    NetStackInit("quiet");
    const MacAddress mac{{0x02, 0, 0, 0, 0, 1}};
    NetInterfaceBinding binding = kInvalidNetInterfaceBinding;
    EXPECT_TRUE(NetStackBindInterfaceOwned(0, mac, kOurIp, &Tx, nullptr, &binding));

    TestEphemeralSkipsKernelPorts(); // must run first: it relies on the initial ephemeral cursor
    TestKernelBindRefusesSocketPort();
    TestEgressFirewallOnClaimedPacket();
    TestFragmentedUdpFailsClosed();
    TestInjectDoesNotWriteArp(binding);
    TestInjectedDhcpDropped(binding);

    return ::duetos_host_test::finish_main("net_stack_hooks");
}
