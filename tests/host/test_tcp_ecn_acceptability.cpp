// Covers: kernel/net/tcp_segment.cpp (RFC 793 §3.9 / RFC 9293 §3.10.7.4
// sequence acceptability + RFC 3168 ECN reaction ordering).

#include "host_test_helper.h"
#include "net/socket.h"
#include "net/stack.h"
#include "net/tcp.h"
#include "net/tcp_internal.h"

#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <thread>

namespace
{

using namespace duetos;
using namespace duetos::net;

struct TxCapture
{
    std::atomic<u32> count{0};
    std::atomic<u32> entered{0};
    std::atomic<u16> last_src_port{0};
    std::atomic<u32> last_seq{0};
    std::atomic<u32> last_ack{0};
    std::atomic<u8> last_flags{0};
    std::atomic<u8> last_ip_tos{0};
};

bool CaptureTx(void* raw, u32, const void* frame, u64 frame_len)
{
    auto* cap = static_cast<TxCapture*>(raw);
    const auto* bytes = static_cast<const u8*>(frame);
    if (bytes != nullptr && frame_len >= 54 && bytes[12] == 0x08 && bytes[13] == 0x00 && bytes[23] == 6)
    {
        const u64 ihl = static_cast<u64>(bytes[14] & 0x0F) * 4;
        const u64 tcp_off = 14 + ihl;
        if (ihl >= 20 && frame_len >= tcp_off + 20)
        {
            cap->last_ip_tos.store(bytes[15], std::memory_order_relaxed);
            cap->last_src_port.store(u16((u16(bytes[tcp_off]) << 8) | bytes[tcp_off + 1]), std::memory_order_relaxed);
            cap->last_seq.store((u32(bytes[tcp_off + 4]) << 24) | (u32(bytes[tcp_off + 5]) << 16) |
                                    (u32(bytes[tcp_off + 6]) << 8) | u32(bytes[tcp_off + 7]),
                                std::memory_order_relaxed);
            cap->last_ack.store((u32(bytes[tcp_off + 8]) << 24) | (u32(bytes[tcp_off + 9]) << 16) |
                                    (u32(bytes[tcp_off + 10]) << 8) | u32(bytes[tcp_off + 11]),
                                std::memory_order_relaxed);
            cap->last_flags.store(bytes[tcp_off + 13], std::memory_order_relaxed);
        }
    }
    cap->count.fetch_add(1, std::memory_order_relaxed);
    cap->entered.fetch_add(1, std::memory_order_release);
    return true;
}

bool WaitForTx(const TxCapture& cap, u32 before)
{
    for (u32 i = 0; i < 10'000'000; ++i)
    {
        if (cap.entered.load(std::memory_order_acquire) != before)
            return true;
        std::this_thread::yield();
    }
    return false;
}

u16 ComputeTcpChecksum(Ipv4Address src_ip, Ipv4Address dst_ip, const u8* tcp, u32 tcp_len)
{
    u32 sum = 0;
    sum += (u32(src_ip.octets[0]) << 8) | src_ip.octets[1];
    sum += (u32(src_ip.octets[2]) << 8) | src_ip.octets[3];
    sum += (u32(dst_ip.octets[0]) << 8) | dst_ip.octets[1];
    sum += (u32(dst_ip.octets[2]) << 8) | dst_ip.octets[3];
    sum += 6u;
    sum += tcp_len;
    for (u32 i = 0; i + 1 < tcp_len; i += 2)
        sum += (u32(tcp[i]) << 8) | tcp[i + 1];
    if ((tcp_len & 1u) != 0)
        sum += u32(tcp[tcp_len - 1]) << 8;
    while ((sum >> 16) != 0)
        sum = (sum & 0xFFFFu) + (sum >> 16);
    return u16(~sum & 0xFFFFu);
}

u64 BuildTcpIpv4Frame(u8* frame, u64 cap, MacAddress dst_mac, MacAddress src_mac, Ipv4Address src_ip,
                      Ipv4Address dst_ip, u8 ip_tos, u16 src_port, u16 dst_port, u32 seq, u32 ack, u8 flags,
                      const u8* payload, u16 payload_len)
{
    const u64 total_len = 14 + 20 + 20 + payload_len;
    assert(cap >= total_len);
    std::memset(frame, 0, total_len);

    for (u32 i = 0; i < 6; ++i)
    {
        frame[i] = dst_mac.octets[i];
        frame[6 + i] = src_mac.octets[i];
    }
    frame[12] = 0x08;
    frame[13] = 0x00;

    u8* ip = frame + 14;
    ip[0] = 0x45;
    ip[1] = ip_tos;
    const u16 ip_len = u16(20 + 20 + payload_len);
    ip[2] = u8(ip_len >> 8);
    ip[3] = u8(ip_len & 0xFF);
    ip[8] = 64;
    ip[9] = 6;
    for (u32 i = 0; i < 4; ++i)
    {
        ip[12 + i] = src_ip.octets[i];
        ip[16 + i] = dst_ip.octets[i];
    }
    const u16 ip_ck = Ipv4HeaderChecksum(ip, 20);
    ip[10] = u8(ip_ck >> 8);
    ip[11] = u8(ip_ck & 0xFF);

    u8* tcp = ip + 20;
    tcp[0] = u8(src_port >> 8);
    tcp[1] = u8(src_port & 0xFF);
    tcp[2] = u8(dst_port >> 8);
    tcp[3] = u8(dst_port & 0xFF);
    tcp[4] = u8(seq >> 24);
    tcp[5] = u8(seq >> 16);
    tcp[6] = u8(seq >> 8);
    tcp[7] = u8(seq);
    tcp[8] = u8(ack >> 24);
    tcp[9] = u8(ack >> 16);
    tcp[10] = u8(ack >> 8);
    tcp[11] = u8(ack);
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp[14] = 0xFF;
    tcp[15] = 0xFF;
    if (payload != nullptr && payload_len > 0)
        std::memcpy(tcp + 20, payload, payload_len);
    const u16 tcp_ck = ComputeTcpChecksum(src_ip, dst_ip, tcp, 20u + payload_len);
    tcp[16] = u8(tcp_ck >> 8);
    tcp[17] = u8(tcp_ck & 0xFF);
    return total_len;
}

void BuildRawTcpHeader(u8 (&tcp)[20], u16 src_port, u16 dst_port, u32 seq, u32 ack, u8 flags)
{
    std::memset(tcp, 0, sizeof(tcp));
    tcp[0] = u8(src_port >> 8);
    tcp[1] = u8(src_port & 0xFF);
    tcp[2] = u8(dst_port >> 8);
    tcp[3] = u8(dst_port & 0xFF);
    tcp[4] = u8(seq >> 24);
    tcp[5] = u8(seq >> 16);
    tcp[6] = u8(seq >> 8);
    tcp[7] = u8(seq);
    tcp[8] = u8(ack >> 24);
    tcp[9] = u8(ack >> 16);
    tcp[10] = u8(ack >> 8);
    tcp[11] = u8(ack);
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp[14] = 0xFF;
    tcp[15] = 0xFF;
}

int TestDirectDeliverAcceptability()
{
    using namespace tcp::internal;

    Tcb& t = g_tcbs[0];
    ResetTcbStorage(t);
    ASSERT_TRUE(AllocTcbBuffers(t));
    t.in_use = true;
    t.state = tcp::State::Established;
    t.ecn_ok = true;
    t.mss_send = 1000;
    t.cwnd = 16000;
    t.ssthresh = 0x7FFFFFFFu;
    t.snd_una = 5000;
    t.snd_nxt = 9000;
    t.ecn_react_seq = 5000;
    t.rcv_nxt = 0xFFFFFFF0u;
    t.rcv_wnd = 4096;
    t.cubic.enabled = false;

    // Wraparound boundary checks on SegmentSeqAcceptable.
    EXPECT_TRUE(SegmentSeqAcceptable(t, 0xFFFFFFF0u, 0, kFlagAck));
    EXPECT_TRUE(SegmentSeqAcceptable(t, 0x00000004u, 0, kFlagAck));
    EXPECT_FALSE(SegmentSeqAcceptable(t, 0xFFFFFFEFu, 0, kFlagAck));
    EXPECT_FALSE(SegmentSeqAcceptable(t, 0xFFFFFFF0u + 4096u, 0, kFlagAck));
    EXPECT_TRUE(SegmentSeqAcceptable(t, 0xFFFFFFE8u, 16, kFlagAck)); // overlaps rcv_nxt

    const MacAddress peer_mac{{0x52, 0x54, 0, 0, 0, 9}};
    const Ipv4Address peer_ip{{10, 0, 0, 2}};
    u8 seg[20]{};

    // (a1) Out-of-window sequence number (below rcv_nxt) with valid ACK and ECE+CE
    // must NOT halve cwnd or set peer_ce_pending.
    BuildRawTcpHeader(seg, 80, 40000, 0xFFFFFFEFu, 5000, u8(kFlagAck | kFlagEce));
    DeliverSegment(0, peer_mac, peer_ip, seg, sizeof(seg), /*ip_ce=*/true);
    EXPECT_EQ(t.cwnd, 16000u);
    EXPECT_FALSE(t.peer_ce_pending);
    EXPECT_FALSE(t.sent_cwr);

    // (a2) Out-of-window sequence number (past right edge) with valid ACK and ECE+CE
    // must NOT halve cwnd or set peer_ce_pending.
    BuildRawTcpHeader(seg, 80, 40000, 0xFFFFFFF0u + 4096u, 5000, u8(kFlagAck | kFlagEce));
    DeliverSegment(0, peer_mac, peer_ip, seg, sizeof(seg), /*ip_ce=*/true);
    EXPECT_EQ(t.cwnd, 16000u);
    EXPECT_FALSE(t.peer_ce_pending);
    EXPECT_FALSE(t.sent_cwr);

    // (a3) In-window sequence number with unacceptable ACK (below snd_una and past
    // snd_nxt) must NOT halve cwnd or set peer_ce_pending.
    BuildRawTcpHeader(seg, 80, 40000, 0xFFFFFFF0u, 4999, u8(kFlagAck | kFlagEce));
    DeliverSegment(0, peer_mac, peer_ip, seg, sizeof(seg), /*ip_ce=*/true);
    EXPECT_EQ(t.cwnd, 16000u);
    EXPECT_FALSE(t.peer_ce_pending);

    BuildRawTcpHeader(seg, 80, 40000, 0xFFFFFFF0u, 9001, u8(kFlagAck | kFlagEce));
    DeliverSegment(0, peer_mac, peer_ip, seg, sizeof(seg), /*ip_ce=*/true);
    EXPECT_EQ(t.cwnd, 16000u);
    EXPECT_FALSE(t.peer_ce_pending);

    // (a4) In-window sequence number without ACK flag must NOT trigger ECN.
    BuildRawTcpHeader(seg, 80, 40000, 0xFFFFFFF0u, 5000, kFlagEce);
    DeliverSegment(0, peer_mac, peer_ip, seg, sizeof(seg), /*ip_ce=*/true);
    EXPECT_EQ(t.cwnd, 16000u);
    EXPECT_FALSE(t.peer_ce_pending);

    // (b) Acceptable in-window sequence number + acceptable ACK DOES trigger CE and ECE.
    BuildRawTcpHeader(seg, 80, 40000, 0xFFFFFFF0u, 5000, u8(kFlagAck | kFlagEce));
    DeliverSegment(0, peer_mac, peer_ip, seg, sizeof(seg), /*ip_ce=*/true);
    EXPECT_EQ(t.cwnd, 8000u);
    EXPECT_TRUE(t.peer_ce_pending);
    EXPECT_TRUE(t.sent_cwr);
    EXPECT_EQ(t.ecn_react_seq, 9000u);

    // Peer's CWR on an acceptable segment retires peer_ce_pending; out-of-window CWR does not.
    BuildRawTcpHeader(seg, 80, 40000, 0xFFFFFFEFu, 5000, u8(kFlagAck | kFlagCwr));
    DeliverSegment(0, peer_mac, peer_ip, seg, sizeof(seg), /*ip_ce=*/false);
    EXPECT_TRUE(t.peer_ce_pending);

    BuildRawTcpHeader(seg, 80, 40000, 0xFFFFFFF0u, 5000, u8(kFlagAck | kFlagCwr));
    DeliverSegment(0, peer_mac, peer_ip, seg, sizeof(seg), /*ip_ce=*/false);
    EXPECT_FALSE(t.peer_ce_pending);

    FreeTcbBuffers(t);
    ResetTcbStorage(t);
    return 0;
}

int TestWireRxEcnAcceptability()
{
    NetStackInit();
    const MacAddress local_mac{{0x02, 0x00, 0x00, 0x00, 0x00, 0x11}};
    const Ipv4Address local_ip{{10, 0, 0, 10}};
    const MacAddress peer_mac{{0x52, 0x54, 0x00, 0x12, 0x34, 0x56}};
    const Ipv4Address peer_ip{{10, 0, 0, 20}};

    TxCapture cap{};
    NetInterfaceBinding binding = kInvalidNetInterfaceBinding;
    ASSERT_TRUE(NetStackBindInterfaceOwned(0, local_mac, local_ip, &CaptureTx, &cap, &binding));
    ArpInsert(0, peer_ip, peer_mac);

    const u32 syn_tx_before = cap.entered.load(std::memory_order_acquire);
    std::atomic<tcp::TcbId> conn_id{tcp::kInvalidTcbId};
    std::thread connector([&] { conn_id.store(tcp::Connect(0, peer_ip, 8080, 41000), std::memory_order_release); });
    ASSERT_TRUE(WaitForTx(cap, syn_tx_before));

    const u16 local_port = cap.last_src_port.load(std::memory_order_relaxed);
    const u32 local_iss = cap.last_seq.load(std::memory_order_relaxed);
    EXPECT_EQ(local_port, 41000u);
    // Outbound SYN must advertise ECN-setup (ECE + CWR).
    EXPECT_TRUE((cap.last_flags.load(std::memory_order_relaxed) &
                 (tcp::internal::kFlagSyn | tcp::internal::kFlagEce | tcp::internal::kFlagCwr)) ==
                (tcp::internal::kFlagSyn | tcp::internal::kFlagEce | tcp::internal::kFlagCwr));

    // Complete 3WHS with SYN|ACK|ECE (CWR=0) so ecn_ok is negotiated.
    constexpr u32 peer_isn = 0x20000000u;
    u8 frame[1600]{};
    u64 flen = BuildTcpIpv4Frame(
        frame, sizeof(frame), local_mac, peer_mac, peer_ip, local_ip, 0x00, 8080, local_port, peer_isn, local_iss + 1u,
        u8(tcp::internal::kFlagSyn | tcp::internal::kFlagAck | tcp::internal::kFlagEce), nullptr, 0);
    NetStackInjectRx(binding, frame, flen);
    connector.join();

    const tcp::TcbId id = conn_id.load(std::memory_order_acquire);
    EXPECT_NE(id, tcp::kInvalidTcbId);
    ASSERT_TRUE(tcp::Alive(id));

    // Locate the established TCB to inspect cwnd / peer_ce_pending directly alongside
    // wire-emitted flags.
    u32 tcb_idx = 0;
    ASSERT_TRUE(tcp::internal::DecodeId(id, &tcb_idx));
    tcp::internal::Tcb& t = tcp::internal::g_tcbs[tcb_idx];
    ASSERT_TRUE(t.ecn_ok);
    t.cubic.enabled = false;
    t.cwnd = 8u * tcp::kDefaultMss;
    const u32 initial_cwnd = t.cwnd;
    const u32 peer_rcv_nxt = t.rcv_nxt;
    const u32 valid_ack = t.snd_una;

    // 1. Spoofed out-of-window ACK|ECE with IP TOS CE (0x03) on the exact 4-tuple.
    const u32 tx_before_bad_seq = cap.count.load(std::memory_order_relaxed);
    flen = BuildTcpIpv4Frame(frame, sizeof(frame), local_mac, peer_mac, peer_ip, local_ip, 0x03, 8080, local_port,
                             peer_rcv_nxt + t.rcv_wnd + 512u, valid_ack,
                             u8(tcp::internal::kFlagAck | tcp::internal::kFlagEce), nullptr, 0);
    NetStackInjectRx(binding, frame, flen);
    EXPECT_EQ(t.cwnd, initial_cwnd);
    EXPECT_FALSE(t.peer_ce_pending);
    // Reject path sends a corrective ACK, and it must NOT carry ECE.
    EXPECT_EQ(cap.count.load(std::memory_order_relaxed), tx_before_bad_seq + 1u);
    EXPECT_EQ((cap.last_flags.load(std::memory_order_relaxed) & tcp::internal::kFlagEce), 0);

    // 2. Spoofed in-window seq with out-of-window ack and IP CE + ECE.
    flen = BuildTcpIpv4Frame(frame, sizeof(frame), local_mac, peer_mac, peer_ip, local_ip, 0x03, 8080, local_port,
                             peer_rcv_nxt, valid_ack + 5000u, u8(tcp::internal::kFlagAck | tcp::internal::kFlagEce),
                             nullptr, 0);
    NetStackInjectRx(binding, frame, flen);
    EXPECT_EQ(t.cwnd, initial_cwnd);
    EXPECT_FALSE(t.peer_ce_pending);

    // 3. Valid in-window segment carrying IP CE (0x03) + ACK + ECE + payload triggers
    // both peer_ce_pending (echoed as ECE on the immediate ACK) and cwnd halving.
    const u8 payload[1460]{};
    static_assert(sizeof(payload) >= tcp::kDefaultMss);
    const u32 tx_before_valid = cap.count.load(std::memory_order_relaxed);
    flen = BuildTcpIpv4Frame(frame, sizeof(frame), local_mac, peer_mac, peer_ip, local_ip, 0x03, 8080, local_port,
                             peer_rcv_nxt, valid_ack, u8(tcp::internal::kFlagAck | tcp::internal::kFlagEce), payload,
                             u16(t.mss_send));
    NetStackInjectRx(binding, frame, flen);
    EXPECT_EQ(t.cwnd, initial_cwnd / 2u);
    EXPECT_TRUE(t.peer_ce_pending);
    EXPECT_TRUE(t.sent_cwr);
    EXPECT_EQ(cap.count.load(std::memory_order_relaxed), tx_before_valid + 1u);
    EXPECT_NE((cap.last_flags.load(std::memory_order_relaxed) & tcp::internal::kFlagEce), 0);

    // Sending data emits ECT(0) (0x02) + CWR on the first segment.
    const u8 out_data[4]{'p', 'i', 'n', 'g'};
    EXPECT_EQ(tcp::Send(id, out_data, sizeof(out_data)), static_cast<i64>(sizeof(out_data)));
    EXPECT_EQ((cap.last_ip_tos.load(std::memory_order_relaxed) & 0x03u), 0x02u);
    EXPECT_NE((cap.last_flags.load(std::memory_order_relaxed) & tcp::internal::kFlagCwr), 0);
    EXPECT_FALSE(t.sent_cwr);

    EXPECT_EQ(NetStackUnbindInterface(binding, 0), NetInterfaceUnbindResult::Unbound);
    return 0;
}

} // namespace

int main()
{
    if (TestDirectDeliverAcceptability() != 0)
        return 1;
    if (TestWireRxEcnAcceptability() != 0)
        return 1;
    return ::duetos_host_test::finish_main("tcp_ecn_acceptability");
}
