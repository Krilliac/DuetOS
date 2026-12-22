// Phase 3 Track 2 regression suite (ASan+UBSan):
//   - kernel/net/parsers_rust/src/lib.rs: duetos_parsers_dns_decode_name
//     compression-loop / forward-pointer / header-pointer / OOB rejection
//   - kernel/net/stack.cpp: DNS QNAME/QTYPE/QCLASS/CNAME/A validation &
//     EncodeDnsName hygiene, DHCP martian/option validation, NTP KoD/LI/VN
//     rejection, ICMPv4 code/martian/reflection hardening
//   - kernel/net/ipv6.cpp: ICMPv6 multicast-MAC & short/nonzero-code rejection
//   - kernel/net/http.cpp: TE+CL smuggling, duplicate/malformed CL, hidden
//     overflow framing headers, premature fixed-body EOF rejection
//   - kernel/drivers/net/rtl8125_contract.h: 16B-aligned buffer stride,
//     usable MAC filter, 0xFF gone-link rejection
//   - kernel/drivers/net/iwlwifi_rings.cpp: BAR MMIO bounds, TX ring-full
//     rejection, out-of-window chip_rdptr rejection, re-init leak freedom
//   - kernel/net/bluetooth/hid.cpp: ACL reassembly boundary injection,
//     broadcast/reserved PB rejection, handle-0 indication confirmation
//   - kernel/net/wireless/eapol.cpp: truncated body_length, null key_data
//     build rejection, non-key MIC verify rejection

#include "drivers/input/ps2kbd.h"
#include "drivers/net/iwlwifi_rings.h"
#include "drivers/net/rtl8125_contract.h"
#include "host_test_helper.h"
#include "mm/dma.h"
#include "net/bluetooth/hid.h"
#include "net/firewall.h"
#include "net/http.h"
#include "net/stack.h"
#include "net/wireless/eapol.h"
#include "parsers_rust.h"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace duetos::net
{
void NetUdpDispatch(u32 iface_index, Ipv4Address src_ip, u16 src_port, u16 dst_port, const void* payload, u64 len);
} // namespace duetos::net

// -----------------------------------------------------------------
// Hosted stubs for BT HID keyboard sink & iwlwifi DMA allocator
// -----------------------------------------------------------------
namespace
{
duetos::u32 g_kbd_events_injected = 0;
duetos::drivers::input::KeyEvent g_last_kbd_event{};
const char kLowerMap[256] = {};
const char kUpperMap[256] = {};
duetos::u32 g_dma_live_allocs = 0;
duetos::u64 g_dma_next_phys = 0x00100000ull; // inside Dma32 (<4 GiB)
} // namespace

namespace duetos::drivers::input
{
const char* Ps2KeyboardActiveLowerMap()
{
    return kLowerMap;
}
const char* Ps2KeyboardActiveUpperMap()
{
    return kUpperMap;
}
const Keymap& Ps2KeyboardActiveKeymap()
{
    static const Keymap map{KeyboardLayout::US, Ps2KeyboardActiveLowerMap(), Ps2KeyboardActiveUpperMap(), nullptr};
    return map;
}
void KeyboardInjectEvent(const KeyEvent& ev)
{
    g_last_kbd_event = ev;
    ++g_kbd_events_injected;
}
} // namespace duetos::drivers::input

namespace duetos::mm
{
::duetos::core::Result<DmaBuffer> AllocDmaCoherent(u64 bytes, Zone zone)
{
    if (bytes == 0)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const u64 rounded = (bytes + 4095ull) & ~4095ull;
    void* mem = std::calloc(1, static_cast<std::size_t>(rounded));
    if (mem == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    const u64 phys = g_dma_next_phys;
    g_dma_next_phys += rounded + 4096ull;
    ++g_dma_live_allocs;
    return DmaBuffer{phys, mem, rounded, zone};
}

void FreeDmaCoherent(const DmaBuffer& buf)
{
    if (buf.virt != nullptr)
    {
        std::free(buf.virt);
        if (g_dma_live_allocs > 0)
            --g_dma_live_allocs;
    }
}

void DmaSyncForDevice(const DmaBuffer&, u64, u64) {}
void DmaSyncForCpu(const DmaBuffer&, u64, u64) {}
} // namespace duetos::mm

namespace
{

using namespace duetos;
using namespace duetos::net;

const MacAddress kHostMac{{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}};
const MacAddress kPeerMac{{0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE}};
const Ipv4Address kHostIp{{10, 0, 2, 15}};
const Ipv4Address kDnsServerIp{{10, 0, 2, 3}};
const Ipv4Address kNtpServerIp{{10, 0, 2, 4}};
const Ipv4Address kGatewayIp{{10, 0, 2, 2}};

u16 InetChecksum(const u8* data, u64 len)
{
    u32 sum = 0;
    for (u64 i = 0; i + 1 < len; i += 2)
        sum += (u32(data[i]) << 8) | u32(data[i + 1]);
    if ((len & 1u) != 0)
        sum += u32(data[len - 1]) << 8;
    while (sum >> 16)
        sum = (sum & 0xFFFFu) + (sum >> 16);
    return static_cast<u16>(~sum & 0xFFFFu);
}

void WriteBe16(std::vector<u8>& out, u16 v)
{
    out.push_back(static_cast<u8>(v >> 8));
    out.push_back(static_cast<u8>(v & 0xFFu));
}

void WriteBe32(std::vector<u8>& out, u32 v)
{
    out.push_back(static_cast<u8>((v >> 24) & 0xFFu));
    out.push_back(static_cast<u8>((v >> 16) & 0xFFu));
    out.push_back(static_cast<u8>((v >> 8) & 0xFFu));
    out.push_back(static_cast<u8>(v & 0xFFu));
}

std::vector<u8> EncodeLabels(const char* name)
{
    std::vector<u8> out;
    const char* p = name;
    while (*p != '\0')
    {
        const char* dot = p;
        while (*dot != '\0' && *dot != '.')
            ++dot;
        const u8 len = static_cast<u8>(dot - p);
        out.push_back(len);
        for (u8 i = 0; i < len; ++i)
            out.push_back(static_cast<u8>(p[i]));
        p = (*dot == '.') ? (dot + 1) : dot;
    }
    out.push_back(0);
    return out;
}

using TxHookFn = void (*)(u32 iface_index, const u8* frame, u64 len, void* user);

struct HarnessTx
{
    u32 tx_count = 0;
    u32 icmp_tx_count = 0;
    u32 ipv6_tx_count = 0;
    u32 last_dhcp_xid = 0;
    u32 dhcp_tx_count = 0;
    TxHookFn hook = nullptr;
    void* hook_user = nullptr;
};

HarnessTx g_tx{};
NetInterfaceBinding g_binding = kInvalidNetInterfaceBinding;
bool g_stack_inited = false;

bool MockTx(void* ctx, u32 iface_index, const void* frame, u64 len)
{
    auto* t = static_cast<HarnessTx*>(ctx);
    ++t->tx_count;
    const auto* b = static_cast<const u8*>(frame);
    if (b != nullptr && len >= 14)
    {
        const u16 eth = static_cast<u16>((u16(b[12]) << 8) | b[13]);
        if (eth == 0x86DD)
        {
            ++t->ipv6_tx_count;
        }
        else if (eth == 0x0800 && len >= 34)
        {
            const u8 ihl = static_cast<u8>((b[14] & 0x0Fu) * 4u);
            const u8 proto = b[23];
            if (proto == 1)
                ++t->icmp_tx_count;
            if (proto == 17 && len >= 14u + ihl + 8u)
            {
                const u64 udp_off = 14u + ihl;
                const u16 src_port = static_cast<u16>((u16(b[udp_off]) << 8) | b[udp_off + 1]);
                const u16 dst_port = static_cast<u16>((u16(b[udp_off + 2]) << 8) | b[udp_off + 3]);
                if (src_port == 68 && dst_port == 67 && len >= udp_off + 8u + 8u)
                {
                    const u64 dp = udp_off + 8u;
                    t->last_dhcp_xid =
                        (u32(b[dp + 4]) << 24) | (u32(b[dp + 5]) << 16) | (u32(b[dp + 6]) << 8) | u32(b[dp + 7]);
                    ++t->dhcp_tx_count;
                }
            }
        }
        if (t->hook != nullptr)
            t->hook(iface_index, b, len, t->hook_user);
    }
    return true;
}

void ResetStack(Ipv4Address ip = kHostIp)
{
    if (g_binding.generation != 0)
    {
        (void)NetStackUnbindInterface(g_binding, 100);
        g_binding = kInvalidNetInterfaceBinding;
    }
    if (!g_stack_inited)
    {
        NetStackInit();
        g_stack_inited = true;
    }
    g_tx = {};
    EXPECT_TRUE(NetStackBindInterfaceOwned(0, kHostMac, ip, MockTx, &g_tx, &g_binding));
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Allow);
    firewall::FwSetDefaultPolicy(firewall::Direction::Egress, firewall::Action::Allow);
    ArpInsert(0, kDnsServerIp, kPeerMac);
    ArpInsert(0, kNtpServerIp, kPeerMac);
    ArpInsert(0, kGatewayIp, kPeerMac);
}

// =================================================================
// 1. Rust DNS compression decoder (duetos_parsers_dns_decode_name)
// =================================================================
void TestRustDnsDecodeName()
{
    using namespace duetos::net::parsers;

    u8 out[255] = {};
    usize written = 0;
    usize next_off = 0;

    // 1. Valid 2-hop backward compression chain:
    //    [12] 3 "com" 0
    //    [17] 7 "example" 0xC0 0x0C (-> 12)
    //    [27] 3 "www" 0xC0 0x11 (-> 17)
    {
        std::vector<u8> pkt(12, 0);
        const u8 com[] = {3, 'c', 'o', 'm', 0};
        const u8 ex[] = {7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0xC0, 12};
        const u8 www[] = {3, 'w', 'w', 'w', 0xC0, 17};
        pkt.insert(pkt.end(), com, com + sizeof(com));
        pkt.insert(pkt.end(), ex, ex + sizeof(ex));
        pkt.insert(pkt.end(), www, www + sizeof(www));

        EXPECT_TRUE(duetos_parsers_dns_decode_name(pkt.data(), 27, pkt.size(), out, sizeof(out), &written, &next_off));
        const auto expected = EncodeLabels("www.example.com");
        EXPECT_EQ(written, expected.size());
        EXPECT_EQ(std::memcmp(out, expected.data(), expected.size()), 0);
        EXPECT_EQ(next_off, 27u + sizeof(www));
    }

    // 2. Direct self-loop: 0xC0 0x0C at offset 12.
    {
        std::vector<u8> pkt(12, 0);
        pkt.push_back(0xC0);
        pkt.push_back(0x0C);
        EXPECT_FALSE(duetos_parsers_dns_decode_name(pkt.data(), 12, pkt.size(), out, sizeof(out), &written, &next_off));
    }

    // 3. Two-node pointer cycle (12 -> 14, 14 -> 12).
    {
        std::vector<u8> pkt(12, 0);
        pkt.push_back(0xC0);
        pkt.push_back(14);
        pkt.push_back(0xC0);
        pkt.push_back(12);
        EXPECT_FALSE(duetos_parsers_dns_decode_name(pkt.data(), 12, pkt.size(), out, sizeof(out), &written, &next_off));
    }

    // 4. Forward pointer (12 -> 14 where valid name lives at 14).
    {
        std::vector<u8> pkt(12, 0);
        pkt.push_back(0xC0);
        pkt.push_back(14);
        pkt.push_back(1);
        pkt.push_back('a');
        pkt.push_back(0);
        EXPECT_FALSE(duetos_parsers_dns_decode_name(pkt.data(), 12, pkt.size(), out, sizeof(out), &written, &next_off));
    }

    // 5. Header pointer (<12) must be rejected.
    {
        std::vector<u8> pkt(12, 0);
        pkt[4] = 1;
        pkt[5] = 'a';
        pkt[6] = 0;
        pkt.push_back(0xC0);
        pkt.push_back(4);
        EXPECT_FALSE(duetos_parsers_dns_decode_name(pkt.data(), 12, pkt.size(), out, sizeof(out), &written, &next_off));
    }

    // 6. Label-into-self amplification bomb: at 12: 1 'a' 0xC0 0x0C.
    {
        std::vector<u8> pkt(12, 0);
        pkt.push_back(1);
        pkt.push_back('a');
        pkt.push_back(0xC0);
        pkt.push_back(12);
        EXPECT_FALSE(duetos_parsers_dns_decode_name(pkt.data(), 12, pkt.size(), out, sizeof(out), &written, &next_off));
    }

    // 7. Reserved label top bits (0x40, 0x80) and truncated pointer.
    {
        std::vector<u8> pkt(12, 0);
        pkt.push_back(0x41);
        pkt.push_back('a');
        pkt.push_back(0);
        EXPECT_FALSE(duetos_parsers_dns_decode_name(pkt.data(), 12, pkt.size(), out, sizeof(out), &written, &next_off));

        pkt[12] = 0xC0;
        EXPECT_FALSE(duetos_parsers_dns_decode_name(pkt.data(), 12, 13, out, sizeof(out), &written, &next_off));
    }
}

// =================================================================
// 2. DNS client & resolver hardening (EncodeDnsName + DnsOnUdp)
// =================================================================
struct DnsResponderState
{
    std::vector<u8> (*builder)(u16 tx_id, const u8* qsec, u32 qsec_len) = nullptr;
    u32 queries_seen = 0;
    u64 unix_secs = 1800000000ull; // reply time; must be at or after the release floor
};

void DnsTxResponderHook(u32 iface_index, const u8* frame, u64 len, void* user)
{
    auto* st = static_cast<DnsResponderState*>(user);
    if (len < 14 + 20 + 8 + 12)
        return;
    const u8 proto = frame[23];
    if (proto != 17)
        return;
    const u64 udp_off = 14 + 20;
    const u16 src_port = static_cast<u16>((u16(frame[udp_off]) << 8) | frame[udp_off + 1]);
    const u16 dst_port = static_cast<u16>((u16(frame[udp_off + 2]) << 8) | frame[udp_off + 3]);
    if (dst_port != 53)
        return;
    const u8* dns = frame + udp_off + 8;
    const u32 dns_len = static_cast<u32>(len - (udp_off + 8));
    if (dns_len < 17)
        return;
    const u16 tx_id = static_cast<u16>((u16(dns[0]) << 8) | dns[1]);
    ++st->queries_seen;
    if (st->builder != nullptr)
    {
        const std::vector<u8> reply = st->builder(tx_id, dns + 12, dns_len - 12);
        NetUdpDispatch(iface_index, kDnsServerIp, 53, src_port, reply.data(), reply.size());
    }
}

void TestDnsHardening()
{
    ResetStack();
    Ipv4Address out{};

    DnsQueryReceipt bad_receipt = kInvalidDnsQueryReceipt;
    // 1. EncodeDnsName rejects empty, leading dot, double dot, control/space, >63B label.
    EXPECT_FALSE(NetDnsQueryA(0, kDnsServerIp, "", &bad_receipt));
    EXPECT_FALSE(NetDnsQueryA(0, kDnsServerIp, ".", &bad_receipt));
    EXPECT_FALSE(NetDnsQueryA(0, kDnsServerIp, ".example.com", &bad_receipt));
    EXPECT_FALSE(NetDnsQueryA(0, kDnsServerIp, "a..b.com", &bad_receipt));
    EXPECT_FALSE(NetDnsQueryA(0, kDnsServerIp, "bad host.com", &bad_receipt));
    EXPECT_FALSE(NetDnsQueryA(0, kDnsServerIp, "bad\nhost.com", &bad_receipt));
    const std::string long_label = std::string(64, 'a') + ".com";
    EXPECT_FALSE(NetDnsQueryA(0, kDnsServerIp, long_label.c_str(), &bad_receipt));
    EXPECT_EQ(g_tx.tx_count, 0u);

    auto run_case = [&](const char* hostname, std::vector<u8> (*builder)(u16, const u8*, u32), Ipv4Address* res_out)
    {
        NetDnsCacheFlush(); // each case is about one reply, not about what an earlier case left behind
        DnsResponderState st{builder, 0};
        g_tx.hook = DnsTxResponderHook;
        g_tx.hook_user = &st;
        DnsQueryReceipt receipt = kInvalidDnsQueryReceipt;
        const bool sent = NetDnsQueryA(0, kDnsServerIp, hostname, &receipt);
        g_tx.hook = nullptr;
        g_tx.hook_user = nullptr;
        EXPECT_TRUE(sent);
        EXPECT_TRUE(DnsQueryReceiptIsValid(receipt));
        EXPECT_TRUE(st.queries_seen >= 1u);
        const DnsResult dr = NetDnsResultRead(receipt);
        if (dr.resolved && res_out != nullptr)
            *res_out = dr.ip;
        return dr.resolved;
    };

    // 2. Reject TC=1 (truncated) reply.
    EXPECT_FALSE(run_case(
        "example.com",
        [](u16 id, const u8* qsec, u32 qlen)
        {
            std::vector<u8> r;
            WriteBe16(r, id);
            WriteBe16(r, 0x8380); // QR=1, TC=1
            WriteBe16(r, 1);
            WriteBe16(r, 1);
            WriteBe16(r, 0);
            WriteBe16(r, 0);
            r.insert(r.end(), qsec, qsec + qlen);
            r.push_back(0xC0);
            r.push_back(0x0C);
            WriteBe16(r, 1);
            WriteBe16(r, 1);
            WriteBe32(r, 60);
            WriteBe16(r, 4);
            r.insert(r.end(), {93, 184, 216, 34});
            return r;
        },
        &out));

    // 3. Reject non-zero OPCODE.
    EXPECT_FALSE(run_case(
        "example.com",
        [](u16 id, const u8* qsec, u32 qlen)
        {
            std::vector<u8> r;
            WriteBe16(r, id);
            WriteBe16(r, 0x8980); // QR=1, OPCODE=1
            WriteBe16(r, 1);
            WriteBe16(r, 1);
            WriteBe16(r, 0);
            WriteBe16(r, 0);
            r.insert(r.end(), qsec, qsec + qlen);
            r.push_back(0xC0);
            r.push_back(0x0C);
            WriteBe16(r, 1);
            WriteBe16(r, 1);
            WriteBe32(r, 60);
            WriteBe16(r, 4);
            r.insert(r.end(), {93, 184, 216, 34});
            return r;
        },
        &out));

    // 4. Reject QDCOUNT == 0 with 0xC0 0x0C self-loop Answer.
    EXPECT_FALSE(run_case(
        "example.com",
        [](u16 id, const u8*, u32)
        {
            std::vector<u8> r;
            WriteBe16(r, id);
            WriteBe16(r, 0x8180);
            WriteBe16(r, 0); // QDCOUNT=0!
            WriteBe16(r, 1);
            WriteBe16(r, 0);
            WriteBe16(r, 0);
            r.push_back(0xC0);
            r.push_back(0x0C);
            WriteBe16(r, 1);
            WriteBe16(r, 1);
            WriteBe32(r, 60);
            WriteBe16(r, 4);
            r.insert(r.end(), {93, 184, 216, 34});
            return r;
        },
        &out));

    // 5. Reject mismatched QNAME (cache-poisoning spoof).
    EXPECT_FALSE(run_case(
        "example.com",
        [](u16 id, const u8*, u32)
        {
            std::vector<u8> r;
            WriteBe16(r, id);
            WriteBe16(r, 0x8180);
            WriteBe16(r, 1);
            WriteBe16(r, 1);
            WriteBe16(r, 0);
            WriteBe16(r, 0);
            const auto evil = EncodeLabels("evil.com");
            r.insert(r.end(), evil.begin(), evil.end());
            WriteBe16(r, 1);
            WriteBe16(r, 1);
            r.push_back(0xC0);
            r.push_back(0x0C);
            WriteBe16(r, 1);
            WriteBe16(r, 1);
            WriteBe32(r, 60);
            WriteBe16(r, 4);
            r.insert(r.end(), {1, 2, 3, 4});
            return r;
        },
        &out));

    // 6. Reject unrelated Answer owner (question matches, answer is for attacker.com).
    EXPECT_FALSE(run_case(
        "example.com",
        [](u16 id, const u8* qsec, u32 qlen)
        {
            std::vector<u8> r;
            WriteBe16(r, id);
            WriteBe16(r, 0x8180);
            WriteBe16(r, 1);
            WriteBe16(r, 1);
            WriteBe16(r, 0);
            WriteBe16(r, 0);
            r.insert(r.end(), qsec, qsec + qlen);
            const auto other = EncodeLabels("attacker.com");
            r.insert(r.end(), other.begin(), other.end());
            WriteBe16(r, 1);
            WriteBe16(r, 1);
            WriteBe32(r, 60);
            WriteBe16(r, 4);
            r.insert(r.end(), {1, 2, 3, 4});
            return r;
        },
        &out));

    // 7. Reject non-IN class (CH=3) and martian A records (0.0.0.0, 224.0.0.1).
    EXPECT_FALSE(run_case(
        "example.com",
        [](u16 id, const u8* qsec, u32 qlen)
        {
            std::vector<u8> r;
            WriteBe16(r, id);
            WriteBe16(r, 0x8180);
            WriteBe16(r, 1);
            WriteBe16(r, 1);
            WriteBe16(r, 0);
            WriteBe16(r, 0);
            r.insert(r.end(), qsec, qsec + qlen);
            r.push_back(0xC0);
            r.push_back(0x0C);
            WriteBe16(r, 1);
            WriteBe16(r, 3); // CLASS=CH (not IN)
            WriteBe32(r, 60);
            WriteBe16(r, 4);
            r.insert(r.end(), {93, 184, 216, 34});
            return r;
        },
        &out));

    EXPECT_FALSE(run_case(
        "example.com",
        [](u16 id, const u8* qsec, u32 qlen)
        {
            std::vector<u8> r;
            WriteBe16(r, id);
            WriteBe16(r, 0x8180);
            WriteBe16(r, 1);
            WriteBe16(r, 1);
            WriteBe16(r, 0);
            WriteBe16(r, 0);
            r.insert(r.end(), qsec, qsec + qlen);
            r.push_back(0xC0);
            r.push_back(0x0C);
            WriteBe16(r, 1);
            WriteBe16(r, 1);
            WriteBe32(r, 60);
            WriteBe16(r, 4);
            r.insert(r.end(), {224, 0, 0, 1}); // multicast A record rejected
            return r;
        },
        &out));

    // 8. Accept valid case-insensitive QNAME + CNAME -> A chain + trailing dot FQDN!
    out = {};
    EXPECT_TRUE(run_case(
        "Example.COM.",
        [](u16 id, const u8*, u32)
        {
            std::vector<u8> r;
            WriteBe16(r, id);
            WriteBe16(r, 0x8180);
            WriteBe16(r, 1); // QDCOUNT=1
            WriteBe16(r, 2); // ANCOUNT=2 (CNAME + A)
            WriteBe16(r, 0);
            WriteBe16(r, 0);
            // Echo lowercase QNAME to prove case-insensitive RFC 1035 matching.
            const auto qname = EncodeLabels("example.com");
            r.insert(r.end(), qname.begin(), qname.end());
            WriteBe16(r, 1); // QTYPE=A
            WriteBe16(r, 1); // QCLASS=IN
            // RR1: CNAME example.com -> target.example.com (using pointer to offset 12)
            r.push_back(0xC0);
            r.push_back(0x0C);
            WriteBe16(r, 5); // CNAME
            WriteBe16(r, 1); // IN
            WriteBe32(r, 60);
            const u8 cname_rdata[] = {6, 't', 'a', 'r', 'g', 'e', 't', 0xC0, 0x0C};
            WriteBe16(r, sizeof(cname_rdata));
            const u16 target_off = static_cast<u16>(r.size());
            r.insert(r.end(), cname_rdata, cname_rdata + sizeof(cname_rdata));
            // RR2: A for target.example.com (compressed pointer to target_off)
            r.push_back(static_cast<u8>(0xC0u | ((target_off >> 8) & 0x3Fu)));
            r.push_back(static_cast<u8>(target_off & 0xFFu));
            WriteBe16(r, 1); // A
            WriteBe16(r, 1); // IN
            WriteBe32(r, 60);
            WriteBe16(r, 4);
            r.insert(r.end(), {93, 184, 216, 34});
            return r;
        },
        &out));
    EXPECT_EQ(out.octets[0], 93u);
    EXPECT_EQ(out.octets[1], 184u);
    EXPECT_EQ(out.octets[2], 216u);
    EXPECT_EQ(out.octets[3], 34u);
}

// =================================================================
// 3. DHCP martian IP & option-validation hardening
// =================================================================
void TestDhcpValidationHardening()
{
    auto build_dhcp = [](u8 msg_type, u32 xid, Ipv4Address yiaddr, Ipv4Address server_id, const u8 mask[4],
                         const u8 router[4], const u8 dns[4], u32 lease_s)
    {
        std::vector<u8> d(240, 0);
        d[0] = 2; // BOOTREPLY
        d[1] = 1; // Ethernet
        d[2] = 6; // MAC len
        d[4] = static_cast<u8>(xid >> 24);
        d[5] = static_cast<u8>(xid >> 16);
        d[6] = static_cast<u8>(xid >> 8);
        d[7] = static_cast<u8>(xid & 0xFFu);
        std::memcpy(d.data() + 16, yiaddr.octets, 4);
        std::memcpy(d.data() + 28, kHostMac.octets, 6);
        d[236] = 0x63;
        d[237] = 0x82;
        d[238] = 0x53;
        d[239] = 0x63;
        auto opt = [&](u8 code, const u8* val, u8 len)
        {
            d.push_back(code);
            d.push_back(len);
            d.insert(d.end(), val, val + len);
        };
        opt(53, &msg_type, 1);
        opt(54, server_id.octets, 4);
        if (mask != nullptr)
            opt(1, mask, 4);
        if (router != nullptr)
            opt(3, router, 4);
        if (dns != nullptr)
            opt(6, dns, 4);
        const u8 lbytes[4] = {static_cast<u8>(lease_s >> 24), static_cast<u8>(lease_s >> 16),
                              static_cast<u8>(lease_s >> 8), static_cast<u8>(lease_s & 0xFFu)};
        opt(51, lbytes, 4);
        d.push_back(255);
        if (d.size() < 304)
            d.resize(304, 0);
        return d;
    };

    const u8 good_mask[4] = {255, 255, 255, 0};
    const u8 noncontig_mask[4] = {255, 0, 255, 0};
    const u8 zero_mask[4] = {0, 0, 0, 0};
    const u8 good_gw[4] = {10, 0, 2, 2};
    const u8 martian_gw[4] = {127, 0, 0, 1};
    const u8 good_dns[4] = {10, 0, 2, 3};
    const u8 mcast_dns[4] = {224, 0, 0, 53};

    // 1. Reject loopback yiaddr and multicast server_id on OFFER.
    ResetStack(Ipv4Address{{0, 0, 0, 0}});
    EXPECT_TRUE(DhcpStart(0));
    const u32 xid = g_tx.last_dhcp_xid;
    const u32 tx_after_discover = g_tx.dhcp_tx_count;

    auto bad_yiaddr = build_dhcp(2, xid, Ipv4Address{{127, 0, 0, 2}}, kGatewayIp, good_mask, good_gw, good_dns, 3600);
    NetUdpDispatch(0, kGatewayIp, 67, 68, bad_yiaddr.data(), bad_yiaddr.size());
    EXPECT_EQ(g_tx.dhcp_tx_count, tx_after_discover); // OFFER rejected -> no REQUEST sent

    auto bad_srv = build_dhcp(2, xid, Ipv4Address{{10, 0, 2, 50}}, Ipv4Address{{224, 0, 0, 1}}, good_mask, good_gw,
                              good_dns, 3600);
    NetUdpDispatch(0, kGatewayIp, 67, 68, bad_srv.data(), bad_srv.size());
    EXPECT_EQ(g_tx.dhcp_tx_count, tx_after_discover);

    // 2. Valid OFFER transitions to Requesting; hostile ACKs (non-contiguous mask,
    //    zero mask, martian router, multicast DNS, zero lease) MUST be rejected!
    auto ok_offer = build_dhcp(2, xid, Ipv4Address{{10, 0, 2, 50}}, kGatewayIp, good_mask, good_gw, good_dns, 3600);
    NetUdpDispatch(0, kGatewayIp, 67, 68, ok_offer.data(), ok_offer.size());
    EXPECT_EQ(g_tx.dhcp_tx_count, tx_after_discover + 1u);

    auto ack_bad_mask =
        build_dhcp(5, xid, Ipv4Address{{10, 0, 2, 50}}, kGatewayIp, noncontig_mask, good_gw, good_dns, 3600);
    NetUdpDispatch(0, kGatewayIp, 67, 68, ack_bad_mask.data(), ack_bad_mask.size());
    EXPECT_FALSE(DhcpLeaseRead(0).valid);

    auto ack_zero_mask =
        build_dhcp(5, xid, Ipv4Address{{10, 0, 2, 50}}, kGatewayIp, zero_mask, good_gw, good_dns, 3600);
    NetUdpDispatch(0, kGatewayIp, 67, 68, ack_zero_mask.data(), ack_zero_mask.size());
    EXPECT_FALSE(DhcpLeaseRead(0).valid);

    // A lease wider than any network a host sits in (/1, /7) would claim a
    // large part of the internet as neighbours.
    for (const u8 first : {u8(128), u8(254)})
    {
        const u8 wide_mask[4] = {first, 0, 0, 0};
        auto ack_wide = build_dhcp(5, xid, Ipv4Address{{10, 0, 2, 50}}, kGatewayIp, wide_mask, good_gw, good_dns, 3600);
        NetUdpDispatch(0, kGatewayIp, 67, 68, ack_wide.data(), ack_wide.size());
        EXPECT_FALSE(DhcpLeaseRead(0).valid);
    }

    auto ack_bad_gw =
        build_dhcp(5, xid, Ipv4Address{{10, 0, 2, 50}}, kGatewayIp, good_mask, martian_gw, good_dns, 3600);
    NetUdpDispatch(0, kGatewayIp, 67, 68, ack_bad_gw.data(), ack_bad_gw.size());
    EXPECT_FALSE(DhcpLeaseRead(0).valid);

    auto ack_bad_dns = build_dhcp(5, xid, Ipv4Address{{10, 0, 2, 50}}, kGatewayIp, good_mask, good_gw, mcast_dns, 3600);
    NetUdpDispatch(0, kGatewayIp, 67, 68, ack_bad_dns.data(), ack_bad_dns.size());
    EXPECT_FALSE(DhcpLeaseRead(0).valid);

    auto ack_zero_lease = build_dhcp(5, xid, Ipv4Address{{10, 0, 2, 50}}, kGatewayIp, good_mask, good_gw, good_dns, 0);
    NetUdpDispatch(0, kGatewayIp, 67, 68, ack_zero_lease.data(), ack_zero_lease.size());
    EXPECT_FALSE(DhcpLeaseRead(0).valid);

    // 3. Valid ACK commits the lease.
    auto ok_ack = build_dhcp(5, xid, Ipv4Address{{10, 0, 2, 50}}, kGatewayIp, good_mask, good_gw, good_dns, 3600);
    NetUdpDispatch(0, kGatewayIp, 67, 68, ok_ack.data(), ok_ack.size());
    const DhcpLease lease = DhcpLeaseRead(0);
    EXPECT_TRUE(lease.valid);
    EXPECT_EQ(lease.ip.octets[3], 50u);
    EXPECT_EQ(lease.lease_secs, 3600u);

    // 4. /8 is the widest accepted.
    ResetStack(Ipv4Address{{0, 0, 0, 0}});
    EXPECT_TRUE(DhcpStart(0));
    const u8 class_a_mask[4] = {255, 0, 0, 0};
    for (const u8 type : {u8(2), u8(5)})
    {
        auto reply = build_dhcp(type, g_tx.last_dhcp_xid, Ipv4Address{{10, 0, 2, 50}}, kGatewayIp, class_a_mask,
                                good_gw, good_dns, 3600);
        NetUdpDispatch(0, kGatewayIp, 67, 68, reply.data(), reply.size());
    }
    EXPECT_TRUE(DhcpLeaseRead(0).valid);
    EXPECT_EQ(DhcpLeaseRead(0).prefix_length, 8u);
}

// =================================================================
// 4. NTP Kiss-o'-Death / LI=3 / invalid-version hardening
// =================================================================
struct NtpResponderState
{
    u8 li_vn_mode = 0x24; // LI=0, VN=4, Mode=4
    u8 stratum = 2;
    u32 queries_seen = 0;
    u64 unix_secs = 1800000000ull; // reply time; must be at or after the release floor
};

void NtpTxResponderHook(u32 iface_index, const u8* frame, u64 len, void* user)
{
    auto* st = static_cast<NtpResponderState*>(user);
    if (len < 14 + 20 + 8 + 48 || frame[23] != 17)
        return;
    const u64 udp_off = 14 + 20;
    const u16 src_port = static_cast<u16>((u16(frame[udp_off]) << 8) | frame[udp_off + 1]);
    const u16 dst_port = static_cast<u16>((u16(frame[udp_off + 2]) << 8) | frame[udp_off + 3]);
    if (dst_port != 123)
        return;
    const u8* req = frame + udp_off + 8;
    u8 rep[48] = {};
    rep[0] = st->li_vn_mode;
    rep[1] = st->stratum;
    std::memcpy(rep + 24, req + 40, 8); // echo client tx timestamp as originate
    const u32 kSecs = static_cast<u32>(2208988800ull + st->unix_secs);
    rep[40] = static_cast<u8>(kSecs >> 24);
    rep[41] = static_cast<u8>(kSecs >> 16);
    rep[42] = static_cast<u8>(kSecs >> 8);
    rep[43] = static_cast<u8>(kSecs & 0xFFu);
    ++st->queries_seen;
    NetUdpDispatch(iface_index, kNtpServerIp, 123, src_port, rep, sizeof(rep));
}

void TestNtpHardening()
{
    ResetStack();
    auto run_ntp = [&](u8 li, u8 vn, u8 mode, u8 stratum, u64* unix_out, u64 reply_unix = 1800000000ull)
    {
        NtpResponderState st{static_cast<u8>((li << 6) | (vn << 3) | mode), stratum, 0, reply_unix};
        g_tx.hook = NtpTxResponderHook;
        g_tx.hook_user = &st;
        NtpQueryReceipt receipt = kInvalidNtpQueryReceipt;
        const bool sent = NetNtpQuery(0, kNtpServerIp, &receipt);
        g_tx.hook = nullptr;
        g_tx.hook_user = nullptr;
        EXPECT_TRUE(sent);
        EXPECT_TRUE(NtpQueryReceiptIsValid(receipt));
        EXPECT_TRUE(st.queries_seen >= 1u);
        const NtpResult nr = NetNtpResultRead(receipt);
        if (nr.synced && unix_out != nullptr)
            *unix_out = nr.unix_secs;
        return nr.synced;
    };

    u64 ts = 0;
    EXPECT_FALSE(run_ntp(3, 4, 4, 2, &ts));  // LI == 3 (unsynchronized alarm)
    EXPECT_FALSE(run_ntp(0, 2, 4, 2, &ts));  // VN == 2 (unsupported)
    EXPECT_FALSE(run_ntp(0, 5, 4, 2, &ts));  // VN == 5 (unsupported)
    EXPECT_FALSE(run_ntp(0, 4, 4, 0, &ts));  // Stratum 0 (Kiss-o'-Death)
    EXPECT_FALSE(run_ntp(0, 4, 4, 16, &ts)); // Stratum 16 (unsynchronized)
    EXPECT_TRUE(run_ntp(0, 4, 4, 2, &ts));   // Valid NTPv4 server reply
    EXPECT_EQ(ts, 1800000000ull);
    // A reply claiming a time before the release floor is era-pivoted to a
    // far-future value (never surfaced as a rollback); Settings refuses it.
    EXPECT_TRUE(run_ntp(0, 4, 4, 2, &ts, 1700000000ull));
    EXPECT_EQ(ts, 1700000000ull + (1ull << 32));
}

// =================================================================
// 5. ICMPv4 & ICMPv6 reflection / code / length hardening
// =================================================================
void TestIcmpAndIcmpv6Hardening()
{
    ResetStack();

    auto send_icmpv4_echo = [&](MacAddress src_mac, Ipv4Address src_ip, u8 code)
    {
        std::vector<u8> f(14 + 20 + 12, 0);
        std::memcpy(f.data(), kHostMac.octets, 6);
        std::memcpy(f.data() + 6, src_mac.octets, 6);
        f[12] = 0x08;
        f[13] = 0x00;
        u8* ip = f.data() + 14;
        ip[0] = 0x45;
        ip[2] = 0;
        ip[3] = 32;
        ip[8] = 64;
        ip[9] = 1; // ICMP
        std::memcpy(ip + 12, src_ip.octets, 4);
        std::memcpy(ip + 16, kHostIp.octets, 4);
        const u16 ip_ck = InetChecksum(ip, 20);
        ip[10] = static_cast<u8>(ip_ck >> 8);
        ip[11] = static_cast<u8>(ip_ck & 0xFFu);
        u8* icmp = ip + 20;
        icmp[0] = 8; // Echo Request
        icmp[1] = code;
        icmp[4] = 0;
        icmp[5] = 1;
        icmp[6] = 0;
        icmp[7] = 1;
        const u16 ic_ck = InetChecksum(icmp, 12);
        icmp[2] = static_cast<u8>(ic_ck >> 8);
        icmp[3] = static_cast<u8>(ic_ck & 0xFFu);
        NetStackInjectRx(0, f.data(), f.size());
    };

    const MacAddress mcast_mac{{0x01, 0x00, 0x5E, 0x00, 0x00, 0x01}};
    const u32 before = g_tx.icmp_tx_count;
    send_icmpv4_echo(kPeerMac, kGatewayIp, /*code=*/1);                  // non-zero ICMP code rejected
    send_icmpv4_echo(kPeerMac, Ipv4Address{{127, 0, 0, 1}}, /*code=*/0); // loopback src rejected
    send_icmpv4_echo(mcast_mac, kGatewayIp, /*code=*/0);                 // multicast src MAC rejected
    EXPECT_EQ(g_tx.icmp_tx_count, before);

    send_icmpv4_echo(kPeerMac, kGatewayIp, /*code=*/0); // valid Echo Request replies
    EXPECT_EQ(g_tx.icmp_tx_count, before + 1u);

    // ICMPv6: derive our iface 0 link-local IPv6 from kHostMac (02:11:22:33:44:55 -> EUI-64 00:11:22:ff:fe:33:44:55).
    const Ipv6Address dst6{{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x00, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55}};
    const Ipv6Address src6{{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x00, 0xAA, 0xBB, 0xFF, 0xFE, 0xCC, 0xDD, 0xEE}};

    auto send_icmpv6_echo = [&](MacAddress src_mac, u8 code, u32 icmp_len)
    {
        std::vector<u8> icmp(icmp_len, 0);
        icmp[0] = 128; // Echo Request
        icmp[1] = code;
        const u16 ck = Ipv6PseudoChecksum(src6, dst6, 58, icmp.data(), icmp.size());
        icmp[2] = static_cast<u8>(ck >> 8);
        icmp[3] = static_cast<u8>(ck & 0xFFu);
        std::vector<u8> f(14 + 40 + icmp_len, 0);
        std::memcpy(f.data(), kHostMac.octets, 6);
        std::memcpy(f.data() + 6, src_mac.octets, 6);
        f[12] = 0x86;
        f[13] = 0xDD;
        const u64 hlen = Ipv6HeaderBuild(f.data() + 14, src6, dst6, 58, icmp.size(), 64);
        std::memcpy(f.data() + 14 + hlen, icmp.data(), icmp.size());
        NetStackInjectRx(0, f.data(), 14 + hlen + icmp.size());
    };

    const u32 v6_before = g_tx.ipv6_tx_count;
    send_icmpv6_echo(mcast_mac, 0, 8); // multicast src MAC rejected
    send_icmpv6_echo(kPeerMac, 1, 8);  // non-zero ICMPv6 code rejected
    send_icmpv6_echo(kPeerMac, 0, 4);  // truncated (<8B) Echo Request rejected
    EXPECT_EQ(g_tx.ipv6_tx_count, v6_before);

    send_icmpv6_echo(kPeerMac, 0, 8); // valid ICMPv6 Echo Request replies
    EXPECT_EQ(g_tx.ipv6_tx_count, v6_before + 1u);
}

// =================================================================
// 6. HTTP/1.1 request/response smuggling & truncation hardening
// =================================================================
struct CannedPeer
{
    const char* resp = nullptr;
    u32 off = 0;
};

i64 PeerRead(void* ctx, u8* buf, u32 len)
{
    auto* p = static_cast<CannedPeer*>(ctx);
    const u32 total = static_cast<u32>(std::strlen(p->resp));
    if (p->off >= total)
        return 0;
    const u32 avail = total - p->off;
    const u32 take = (len < avail) ? len : avail;
    std::memcpy(buf, p->resp + p->off, take);
    p->off += take;
    return static_cast<i64>(take);
}

i64 PeerWrite(void*, const u8*, u32 len)
{
    return static_cast<i64>(len);
}

void TestHttpSmugglingHardening()
{
    auto run_http = [](const char* raw_resp, http::HttpResult* res_out, u8* body_buf, u32 body_cap)
    {
        CannedPeer peer{raw_resp, 0};
        http::HttpTransport tr{PeerRead, PeerWrite, &peer};
        http::HttpRequestSpec spec{};
        std::strcpy(spec.url, "http://example.com/test");
        spec.body_buf = body_buf;
        spec.body_cap = body_cap;
        return http::HttpRequest(spec, &tr, res_out);
    };

    u8 body[64] = {};
    http::HttpResult res{};

    // 1. Transfer-Encoding + Content-Length smuggling rejected.
    EXPECT_FALSE(run_http("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n", &res,
                          body, sizeof(body)));
    EXPECT_EQ(res.error, http::HttpError::BadChunk);

    // 2. Conflicting duplicate Content-Length rejected.
    EXPECT_FALSE(
        run_http("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\nOK!!", &res, body, sizeof(body)));
    EXPECT_EQ(res.error, http::HttpError::HeadersTooLarge);

    // 3. Malformed Content-Length ("10abc" and overflow) rejected.
    EXPECT_FALSE(run_http("HTTP/1.1 200 OK\r\nContent-Length: 10abc\r\n\r\n0123456789", &res, body, sizeof(body)));
    EXPECT_EQ(res.error, http::HttpError::HeadersTooLarge);
    EXPECT_FALSE(
        run_http("HTTP/1.1 200 OK\r\nContent-Length: 999999999999999999999\r\n\r\n", &res, body, sizeof(body)));
    EXPECT_EQ(res.error, http::HttpError::HeadersTooLarge);

    // 4. Unsupported Transfer-Encoding ("gzip") rejected.
    EXPECT_FALSE(run_http("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nabcd", &res, body, sizeof(body)));
    EXPECT_EQ(res.error, http::HttpError::BadChunk);

    // 5. Framing header hidden past kMaxHeaders (32 dummy headers + Content-Length) rejected.
    std::string flood = "HTTP/1.1 200 OK\r\n";
    for (u32 i = 0; i < http::kMaxHeaders; ++i)
        flood += "X-Pad-" + std::to_string(i) + ": 1\r\n";
    flood += "Content-Length: 2\r\n\r\nOK";
    EXPECT_FALSE(run_http(flood.c_str(), &res, body, sizeof(body)));
    EXPECT_EQ(res.error, http::HttpError::HeadersTooLarge);

    // 6. Truncated fixed-length body (EOF before Content-Length satisfied) fails with TransportRead.
    EXPECT_FALSE(run_http("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nSHORT", &res, body, sizeof(body)));
    EXPECT_EQ(res.error, http::HttpError::TransportRead);

    // 7. Identical duplicate Content-Length + valid chunked responses succeed.
    EXPECT_TRUE(
        run_http("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nOK", &res, body, sizeof(body)));
    EXPECT_EQ(res.body_len, 2u);
    EXPECT_EQ(std::memcmp(body, "OK", 2), 0);

    EXPECT_TRUE(run_http("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nHELLO\r\n0\r\n\r\n", &res, body,
                         sizeof(body)));
    EXPECT_EQ(res.body_len, 5u);
    EXPECT_EQ(std::memcmp(body, "HELLO", 5), 0);
}

// =================================================================
// 7. RTL8125 contract (aligned buffer stride + usable MAC + 0xFF link)
// =================================================================
void TestRtl8125ContractHardening()
{
    namespace c = duetos::drivers::net::rtl8125::contract;

    EXPECT_EQ(c::kBufferStrideBytes, 16u * 1024u);
    EXPECT_EQ(c::kBufferStrideBytes & 0xFu, 0u);
    EXPECT_TRUE(c::kBufferBytes < c::kBufferStrideBytes);

    // Every slot 0..255 with kBufferStrideBytes is 16-byte aligned and valid;
    // the old unaligned stride (kBufferBytes = 16383) broke slot 1 immediately!
    constexpr u64 kBase = 0x10000000ull;
    EXPECT_FALSE(c::DescriptorAddressValid(kBase + c::kBufferBytes, c::kBufferBytes));
    for (u32 slot = 0; slot < 256; ++slot)
        EXPECT_TRUE(c::DescriptorAddressValid(kBase + static_cast<u64>(slot) * c::kBufferStrideBytes, c::kBufferBytes));

    // MacIsUsable rejects all-zero, multicast, and surprise-removal FF:FF:FF:FF:FF:FF.
    const u8 mac_zero[6] = {0, 0, 0, 0, 0, 0};
    const u8 mac_ff[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    const u8 mac_mcast[6] = {0x01, 0x00, 0x5E, 0x00, 0x00, 0x01};
    const u8 mac_ok[6] = {0x02, 0x12, 0x34, 0x56, 0x78, 0x9A};
    EXPECT_FALSE(c::MacIsUsable(nullptr));
    EXPECT_FALSE(c::MacIsUsable(mac_zero));
    EXPECT_FALSE(c::MacIsUsable(mac_ff));
    EXPECT_FALSE(c::MacIsUsable(mac_mcast));
    EXPECT_TRUE(c::MacIsUsable(mac_ok));

    EXPECT_FALSE(c::PhyStatusLinkUp(0xFFu));
    EXPECT_TRUE(c::PhyStatusLinkUp(0x02u));
}

// =================================================================
// 8. iwlwifi TX/RX rings: BAR bounds, ring-full, bad chip_rdptr, re-init
// =================================================================
void TestIwlwifiRingsHardening()
{
    using namespace duetos::drivers::net;

    alignas(4) u8 fake_bar[0x2000] = {};
    NicInfo nic{};
    nic.mmio_virt = fake_bar;
    nic.mmio_size = sizeof(fake_bar);

    IwlRingState state{};
    const u32 allocs_before = g_dma_live_allocs;
    EXPECT_TRUE(IwlRingsInit(nic, &state).has_value());
    const u32 allocs_after_first = g_dma_live_allocs;
    EXPECT_TRUE(allocs_after_first > allocs_before);

    // Calling IwlRingsInit a second time without Teardown must free prior rings (zero leak).
    EXPECT_TRUE(IwlRingsInit(nic, &state).has_value());
    EXPECT_EQ(g_dma_live_allocs, allocs_after_first);

    // PollTxCompletions tries to read kScdQueueRdptr0 (0xA02C68) which is far past
    // fake_bar (0x2000). With BAR bounds checking, it must NOT touch OOB memory and returns 0.
    EXPECT_EQ(IwlRingsPollTxCompletions(nic, &state, 0), 0u);

    // Fill TX ring to capacity (kIwlTxRingSize - 1 = 255 slots), then verify slot 256 returns Busy.
    const u8 payload[16] = {1, 2, 3, 4, 5, 6, 7, 8};
    for (u32 i = 0; i < kIwlTxRingSize - 1u; ++i)
        EXPECT_TRUE(IwlRingsSubmitTx(nic, &state, 0, payload, sizeof(payload)).has_value());
    EXPECT_EQ(state.tx_queues[0].head, kIwlTxRingSize - 1u);
    auto full_res = IwlRingsSubmitTx(nic, &state, 0, payload, sizeof(payload));
    EXPECT_FALSE(full_res.has_value());
    EXPECT_EQ(full_res.error(), core::ErrorCode::Busy);
    EXPECT_EQ(state.tx_queues[0].head, kIwlTxRingSize - 1u);

    // Reclaim 250 slots cleanly (tail: 0 -> 250; outstanding = 5: slots 250..254).
    EXPECT_EQ(IwlRingsApplyTxCompletions(&state, 0, 250), 250u);
    EXPECT_EQ(state.tx_queues[0].tail, 250u);

    // Out-of-window chip_rdptr (200 is behind tail=250, ahead of head=255 mod 256):
    // must be rejected with 0 reclaims instead of falsely reclaiming all 5 slots!
    EXPECT_EQ(IwlRingsApplyTxCompletions(&state, 0, 200), 0u);
    EXPECT_EQ(state.tx_queues[0].tail, 250u);
    EXPECT_EQ(state.tx_queues[0].stuck_polls, 1u);

    // Valid completion to head (255) reclaims remaining 5 slots and resets stuck_polls.
    EXPECT_EQ(IwlRingsApplyTxCompletions(&state, 0, 255), 5u);
    EXPECT_EQ(state.tx_queues[0].tail, 255u);
    EXPECT_EQ(state.tx_queues[0].stuck_polls, 0u);

    EXPECT_TRUE(IwlRingsTeardown(nic, &state).has_value());
    EXPECT_EQ(g_dma_live_allocs, allocs_before);
}

// =================================================================
// 9. Bluetooth HID ACL reassembly & handle-0 confirmation hardening
// =================================================================
u32 g_bt_confirm_count = 0;
u16 g_bt_confirm_handle = 0xFFFFu;

void CaptureBtConfirm(const u8* pkt, u32 len)
{
    if (len >= 9 && pkt[8] == duetos::net::bluetooth::kAttHandleValueConfirmation)
    {
        ++g_bt_confirm_count;
        g_bt_confirm_handle = static_cast<u16>((u16(pkt[0]) | (u16(pkt[1]) << 8)) & 0x0FFFu);
    }
}

void TestBluetoothHidHardening()
{
    using namespace duetos::net::bluetooth;

    BtHidInit();
    g_kbd_events_injected = 0;
    g_bt_confirm_count = 0;
    g_bt_confirm_handle = 0xFFFFu;

    // Register handle 0x0000 (valid 12-bit BT handle!) to prove confirmation works for handle 0.
    EXPECT_TRUE(BtHidRegisterLeKeyboard(0x0000, 0x002A).has_value());
    BtHidSetAclSink(CaptureBtConfirm);

    auto make_acl = [](u16 handle, u8 pb, u8 bc, const std::vector<u8>& payload)
    {
        std::vector<u8> pkt(4 + payload.size(), 0);
        const u16 hf = static_cast<u16>((handle & 0x0FFFu) | (u16(pb & 3u) << 12) | (u16(bc & 3u) << 14));
        pkt[0] = static_cast<u8>(hf & 0xFFu);
        pkt[1] = static_cast<u8>(hf >> 8);
        pkt[2] = static_cast<u8>(payload.size() & 0xFFu);
        pkt[3] = static_cast<u8>(payload.size() >> 8);
        std::memcpy(pkt.data() + 4, payload.data(), payload.size());
        return pkt;
    };

    // Valid L2CAP+ATT boot keyboard report for pressing 'a' (usage 0x04).
    const std::vector<u8> valid_l2cap_press_a = {
        11,
        0, // L2CAP len = 11
        0x04,
        0x00,                        // L2CAP CID = ATT (0x0004)
        kAttHandleValueNotification, // ATT Notification
        0x2A,
        0x00, // attr handle 0x002A
        0,
        0,
        0x04,
        0,
        0,
        0,
        0,
        0, // boot report: press 'a'
    };

    // 1. Orphaned continuation fragment (pb=1 with no active START) must NOT inject keystroke!
    {
        auto orphan = make_acl(0x0000, kAclPbContinuation, 0, valid_l2cap_press_a);
        BtHidDeliverAcl(orphan.data(), static_cast<u32>(orphan.size()));
        EXPECT_EQ(g_kbd_events_injected, 0u);
    }

    // 2. Broadcast ACL (bc=1) and reserved PB (pb=3) must be dropped.
    {
        auto bcast = make_acl(0x0000, 2, 1, valid_l2cap_press_a);
        BtHidDeliverAcl(bcast.data(), static_cast<u32>(bcast.size()));
        auto rsvd = make_acl(0x0000, 3, 0, valid_l2cap_press_a);
        BtHidDeliverAcl(rsvd.data(), static_cast<u32>(rsvd.size()));
        EXPECT_EQ(g_kbd_events_injected, 0u);
    }

    // 3. Oversized L2CAP START (declared want=100 > kBtHidReasmMax=64) followed by a
    //    malicious continuation carrying a forged L2CAP header must NOT inject keystroke!
    {
        std::vector<u8> big_start(40, 0);
        big_start[0] = 100; // declared L2CAP payload len = 100 (want = 104 > 64)
        big_start[1] = 0;
        big_start[2] = 0x04;
        big_start[3] = 0x00;
        auto f1 = make_acl(0x0000, 2, 0, big_start);
        auto f2 = make_acl(0x0000, kAclPbContinuation, 0, valid_l2cap_press_a);
        BtHidDeliverAcl(f1.data(), static_cast<u32>(f1.size()));
        BtHidDeliverAcl(f2.data(), static_cast<u32>(f2.size()));
        EXPECT_EQ(g_kbd_events_injected, 0u);
    }

    // 4. Multi-fragment overflow (>64B total) followed by a forged continuation must NOT inject!
    {
        std::vector<u8> start_40(40, 0);
        start_40[0] = 60; // want = 64 (within cap initially)
        start_40[2] = 0x04;
        std::vector<u8> overflow_30(30, 0xAA); // 40 + 30 = 70 > 64 -> overflow resets reasm_active=false
        auto f1 = make_acl(0x0000, 2, 0, start_40);
        auto f2 = make_acl(0x0000, kAclPbContinuation, 0, overflow_30);
        auto f3 = make_acl(0x0000, kAclPbContinuation, 0, valid_l2cap_press_a);
        BtHidDeliverAcl(f1.data(), static_cast<u32>(f1.size()));
        BtHidDeliverAcl(f2.data(), static_cast<u32>(f2.size()));
        BtHidDeliverAcl(f3.data(), static_cast<u32>(f3.size()));
        EXPECT_EQ(g_kbd_events_injected, 0u);
    }

    // 5. Valid fragmented ATT Indication on handle 0x0000 decodes report AND sends Confirmation!
    {
        std::vector<u8> ind = valid_l2cap_press_a;
        ind[4] = kAttHandleValueIndication;
        const std::vector<u8> part1(ind.begin(), ind.begin() + 6);
        const std::vector<u8> part2(ind.begin() + 6, ind.end());
        auto f1 = make_acl(0x0000, 2, 0, part1);
        auto f2 = make_acl(0x0000, kAclPbContinuation, 0, part2);
        BtHidDeliverAcl(f1.data(), static_cast<u32>(f1.size()));
        EXPECT_EQ(g_kbd_events_injected, 0u);
        BtHidDeliverAcl(f2.data(), static_cast<u32>(f2.size()));
        EXPECT_EQ(g_kbd_events_injected, 1u);
        EXPECT_EQ(g_bt_confirm_count, 1u);
        EXPECT_EQ(g_bt_confirm_handle, 0x0000u);
    }

    BtHidSetAclSink(nullptr);
    BtHidUnregister(0x0000);
}

// =================================================================
// 10. EAPOL parser/builder/MIC hardening
// =================================================================
void TestEapolHardening()
{
    using namespace duetos::net::wireless;

    // 1. EapolKeyParse rejects body_length < kEapolKeyFixedBytes and leaves `out` zeroed.
    {
        u8 bad[kEapolHdrBytes + kEapolKeyFixedBytes] = {};
        bad[0] = 2;
        bad[1] = kEapolPacketTypeKey;
        bad[2] = 0;
        bad[3] = 10; // body_length=10 < 95!
        bad[4] = kEapolKeyDescriptorRsn;
        EapolKeyFrame parsed{};
        parsed.descriptor_type = 0xAA;
        EXPECT_FALSE(EapolKeyParse(bad, sizeof(bad), &parsed).has_value());
        EXPECT_EQ(parsed.descriptor_type, 0u);
        EXPECT_EQ(parsed.body_length, 0u);
    }

    // 2. EapolKeyBuild rejects key_data_len > 0 with null key_data (prevents uninit memory leak).
    {
        EapolKeyFrame f{};
        f.version = 2;
        f.packet_type = kEapolPacketTypeKey;
        f.descriptor_type = kEapolKeyDescriptorRsn;
        f.key_data_len = 16;
        f.key_data = nullptr;
        u8 buf[256] = {};
        u32 out_len = 0;
        EXPECT_FALSE(EapolKeyBuild(f, buf, sizeof(buf), &out_len).has_value());
    }

    // 3. EapolMicVerify rejects non-key packet_type even with valid body_length.
    {
        EapolKeyFrame f{};
        f.version = 2;
        f.packet_type = kEapolPacketTypeKey;
        f.descriptor_type = kEapolKeyDescriptorRsn;
        f.key_info = kKiKeyType | kKiMic | kKdvHmacSha1;
        f.key_length = 16;
        u8 frame[128] = {};
        u32 frame_len = 0;
        EXPECT_TRUE(EapolKeyBuild(f, frame, sizeof(frame), &frame_len).has_value());
        const u8 kck[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
        EXPECT_TRUE(EapolMicPatch(frame, frame_len, kck, sizeof(kck), kKdvHmacSha1).has_value());
        EXPECT_TRUE(EapolMicVerify(frame, frame_len, kck, sizeof(kck), kKdvHmacSha1).has_value());
        frame[1] = 0; // EAPOL-Packet (not EAPOL-Key)
        EXPECT_FALSE(EapolMicVerify(frame, frame_len, kck, sizeof(kck), kKdvHmacSha1).has_value());
    }
}

} // namespace

int main()
{
    TestRustDnsDecodeName();
    TestDnsHardening();
    TestDhcpValidationHardening();
    TestNtpHardening();
    TestIcmpAndIcmpv6Hardening();
    TestHttpSmugglingHardening();
    TestRtl8125ContractHardening();
    TestIwlwifiRingsHardening();
    TestBluetoothHidHardening();
    TestEapolHardening();
    if (g_binding.generation != 0)
        (void)NetStackUnbindInterface(g_binding, 100);
    return duetos_host_test::finish_main("net_dns_nic_hardening");
}
