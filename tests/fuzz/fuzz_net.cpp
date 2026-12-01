// DuetOS — network L2/L3/L4 ingest + Rust packet-parser fuzz harness.
//
// NetStackInjectRx is the single chokepoint every NIC driver
// (e1000 / virtio-net / pcnet / rtl8125 / cdc-ecm / rndis) funnels
// received frames through. It parses an attacker-controlled Ethernet
// frame and dispatches to ArpHandleIncoming / Ipv4HandleIncoming /
// Ipv6HandleIncoming, which reach ICMP(v6) / UDP / TCP / DHCP / DNS /
// NTP. Those bytes come straight off the wire — a rogue host or
// hostile NIC's DMA — so this is the network stack's primary
// untrusted-input attack surface.
//
// Interface 0 MUST be bound before injection (since restart-safe
// binding guards NetStackInjectRx via InterfaceOperationGuard) with
// the exact MAC/IPv4/IPv6-EUI64 identity that gen_net_seeds.py targets
// (`10.0.2.15`, `00:AA:BB:CC:DD:EE` -> `fe80::2aa:bbff:fecc:ddee`),
// plus an active TCP listener on :80 so SYN/options/SACK state
// transitions are reachable. We also directly exercise the Rust FFI
// packet walkers (`duetos_parsers_*`) on the fuzz buffer so DNS
// compression loops, DHCP option chains, and TCP options are fuzzed
// without any L2/L3 checksum barrier.

#include "net/stack.h"
#include "net/tcp.h"
#include "parsers_rust.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>

namespace
{

duetos::net::NetInterfaceBinding g_iface0_binding = duetos::net::kInvalidNetInterfaceBinding;
duetos::net::tcp::TcbId g_tcp_listener = duetos::net::tcp::kInvalidTcbId;

bool FuzzNoopTx(void*, duetos::u32, const void*, duetos::u64)
{
    return true;
}

} // namespace

// Mirror boot: initialise the stack once, bind interface 0 with the
// seed corpus's MAC/IP identity, and open a TCP listener on port 80
// so the fuzzer drives live ARP / IPv4 / IPv6 / ICMP(v6) / UDP / TCP
// paths rather than bouncing off an unbound interface guard.
extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    duetos::net::NetStackInit();
    // MAC 00:AA:BB:CC:DD:EE yields link-local IPv6 fe80::2aa:bbff:fecc:ddee
    // (EUI-64 flips bit 1 of byte 0), matching gen_net_seeds.py DST_IP6.
    const duetos::net::MacAddress mac{{0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE}};
    const duetos::net::Ipv4Address ip{{10, 0, 2, 15}};
    if (!duetos::net::NetStackBindInterfaceOwned(0, mac, ip, FuzzNoopTx, nullptr, &g_iface0_binding))
        std::abort();
    g_tcp_listener = duetos::net::tcp::Listen(0, ip, 80, 4);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // NetStackInjectRx ignores < 14 bytes and clamps to the
    // 1514-byte bus max; stay a little above so truncated-frame
    // paths are still reachable.
    if (size > 2048)
        return 0;

    duetos::net::NetStackInjectRx(/*iface_index=*/0, data, static_cast<duetos::u64>(size));

    // Reap any completed TCP handshake child so the listener backlog and
    // TCB table do not saturate across long libFuzzer runs.
    if (g_tcp_listener != duetos::net::tcp::kInvalidTcbId)
    {
        duetos::net::Ipv4Address peer_ip{};
        duetos::u16 peer_port = 0;
        const duetos::net::tcp::TcbId child = duetos::net::tcp::AcceptNonblocking(g_tcp_listener, &peer_ip, &peer_port);
        if (child != duetos::net::tcp::kInvalidTcbId)
        {
            duetos::net::tcp::Close(child);
            duetos::net::tcp::Release(child);
        }
    }

    // Directly fuzz the Rust FFI packet parsers with no checksum gate.
    if (size >= 2)
    {
        const auto* bytes = reinterpret_cast<const duetos::u8*>(data);
        const duetos::usize len = static_cast<duetos::usize>(size);
        const duetos::usize start_off = static_cast<duetos::usize>(bytes[0]) % len;

        duetos::u8 decoded[255] = {};
        duetos::usize written = 0;
        duetos::usize next_off = 0;
        if (duetos::net::parsers::duetos_parsers_dns_decode_name(bytes, start_off, len, decoded, sizeof(decoded),
                                                                 &written, &next_off))
        {
            if (written == 0 || written > sizeof(decoded) || next_off > len || decoded[written - 1] != 0)
                std::abort();
        }
        if (len > 12)
        {
            if (duetos::net::parsers::duetos_parsers_dns_decode_name(bytes, 12, len, decoded, sizeof(decoded), &written,
                                                                     &next_off))
            {
                if (written == 0 || written > sizeof(decoded) || next_off > len || decoded[written - 1] != 0)
                    std::abort();
            }
        }

        const duetos::u8* opt_data = nullptr;
        duetos::u8 opt_len = 0;
        if (duetos::net::parsers::duetos_parsers_dhcp_find_option(bytes + 1, len - 1, bytes[0], &opt_data, &opt_len))
        {
            if (opt_data < bytes + 1 || opt_data + opt_len > bytes + len)
                std::abort();
        }

        duetos::net::parsers::DuetosTcpParsedOptions tcp_opts{};
        (void)duetos::net::parsers::duetos_parsers_tcp_parse_options(bytes, len, &tcp_opts);
        (void)duetos::net::parsers::duetos_parsers_ipv4_header_valid(bytes, len);
    }
    return 0;
}
