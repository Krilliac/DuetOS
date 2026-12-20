/*
 * DuetOS — kernel shell: network commands (slice 1).
 *
 * Sibling TU of shell.cpp. Houses the simpler networking
 * commands plus the small set of TU-private helpers they share:
 *
 *   ParseIpv4    dotted-quad → Ipv4Address
 *   WriteIpv4    Ipv4Address → "a.b.c.d" on the console
 *   WriteMac     MAC bytes → "aa:bb:..."
 *   Ipv4IsZero   shorthand for "all-zeros address"
 *
 * Commands moved here:
 *
 *   ping     ICMP echo with poll-for-reply
 *   http     HTTP/1.0 GET via TCP
 *   ntp      UDP/123 query → unix_secs
 *   nslookup DNS A-record lookup
 *   nic      driver-only inventory (PCI NIC list)
 *   ifconfig stack-aware iface dump (IP + lease)
 *   arp      ARP cache stats
 *   ipv4     IPv4 RX counters
 *
 * Heavier commands (dhcp / route / netscan / wifi / fwpolicy /
 * fwtrace / crtrace / net / usbnet) stay in shell.cpp pending
 * a follow-up slice. They share the same helpers via this file's
 * `using namespace shell::internal;` glue.
 */

#include "shell/shell_internal.h"

#include "arch/x86_64/serial.h"
#include "diag/fix_journal.h"
#include "drivers/net/net.h"
#include "drivers/usb/btusb.h"
#include "drivers/usb/cdc_ecm.h"
#include "drivers/usb/rndis.h"
#include "drivers/video/console.h"
#include "net/bluetooth/bt_host.h"
#include "net/bluetooth/diag.h"
#include "net/bluetooth/hid.h"
#include "net/firewall.h"
#include "net/ipv4_parse.h"
#include "net/ipv6_wire.h"
#include "net/nfs.h"
#include "net/nfs_transport.h"
#include "net/print_spooler.h"
#include "net/socket.h"
#include "net/stack.h"
#include "net/wifi.h"
#include "net/wireguard.h"
#include "net/wireguard_udp.h"
#include "net/wireless/inventory.h"
#include "net/wireless/wifi_diag.h"
#include "sched/sched.h"
#include "diag/cleanroom_trace.h"
#include "loader/firmware_loader.h"

namespace duetos::core::shell::internal
{

namespace
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

#if defined(_MSC_VER) && !defined(__clang__)
#define SHELL_NET_NOINLINE __declspec(noinline)
#else
#define SHELL_NET_NOINLINE __attribute__((noinline))
#endif

void WriteIpv6(const duetos::net::Ipv6Address& ip)
{
    for (u32 g = 0u; g < 8u; ++g)
    {
        if (g != 0u)
            ConsoleWriteChar(':');
        const u16 word =
            static_cast<u16>((static_cast<u16>(ip.octets[g * 2u]) << 8u) | static_cast<u16>(ip.octets[g * 2u + 1u]));
        WriteU64Hex(word, 0u);
    }
}

const char* NdpStateLabel(duetos::net::ipv6::NdpState st)
{
    switch (st)
    {
    case duetos::net::ipv6::NdpState::Incomplete:
        return "INCOMPLETE";
    case duetos::net::ipv6::NdpState::Reachable:
        return "REACHABLE";
    case duetos::net::ipv6::NdpState::Stale:
        return "STALE";
    case duetos::net::ipv6::NdpState::Free:
        break;
    }
    return "FREE";
}

const char* SpoolJobStateLabel(duetos::net::spooler::JobState st)
{
    switch (st)
    {
    case duetos::net::spooler::JobState::Pending:
        return "pending";
    case duetos::net::spooler::JobState::PendingHeld:
        return "pending-held";
    case duetos::net::spooler::JobState::Processing:
        return "processing";
    case duetos::net::spooler::JobState::ProcessingStopped:
        return "stopped";
    case duetos::net::spooler::JobState::Canceled:
        return "canceled";
    case duetos::net::spooler::JobState::Aborted:
        return "aborted";
    case duetos::net::spooler::JobState::Completed:
        return "completed";
    }
    return "unknown";
}

const char* NextArgToken(const char* p, char* out, u32 out_cap)
{
    if (out != nullptr && out_cap > 0u)
        out[0] = '\0';
    if (p == nullptr)
        return nullptr;
    while (*p == ' ' || *p == '\t')
        ++p;
    if (*p == '\0')
        return nullptr;
    u32 n = 0u;
    while (*p != '\0' && *p != ' ' && *p != '\t')
    {
        if (out != nullptr && n + 1u < out_cap)
            out[n++] = *p;
        ++p;
    }
    if (out != nullptr && out_cap > 0u)
        out[n] = '\0';
    while (*p == ' ' || *p == '\t')
        ++p;
    return p;
}

void JoinArgvTail(u32 argc, char** argv, u32 start_idx, char* out, u32 out_cap)
{
    if (out == nullptr || out_cap == 0u)
        return;
    u32 pos = 0u;
    for (u32 i = start_idx; i < argc && pos + 1u < out_cap; ++i)
    {
        if (argv[i] == nullptr)
            continue;
        if (pos > 0u && pos + 1u < out_cap)
            out[pos++] = ' ';
        const char* s = argv[i];
        while (*s != '\0' && pos + 1u < out_cap)
            out[pos++] = *s++;
    }
    out[pos] = '\0';
}

SHELL_NET_NOINLINE void PrintIpv6NdpEntries()
{
    duetos::net::ipv6::NdpEntry entries[duetos::net::ipv6::kMaxNdpEntries] = {};
    const u32 count = duetos::net::ipv6::GlobalNdpSnapshot(entries, duetos::net::ipv6::kMaxNdpEntries);
    if (count == 0u)
    {
        ConsoleWriteln("  (IPv6 neighbor cache empty)");
        return;
    }
    for (u32 i = 0u; i < count; ++i)
    {
        const auto& e = entries[i];
        ConsoleWrite("  net");
        WriteU64Dec(e.iface_index);
        ConsoleWrite("  ");
        WriteIpv6(e.ip);
        ConsoleWrite("  ->  ");
        if (e.state == duetos::net::ipv6::NdpState::Incomplete)
        {
            ConsoleWrite("(incomplete)");
        }
        else
        {
            WriteMac(e.mac.octets);
        }
        ConsoleWrite("  [");
        ConsoleWrite(NdpStateLabel(e.state));
        if (e.is_router)
            ConsoleWrite(",ROUTER");
        ConsoleWriteln("]");
    }
}

} // namespace

void CmdNetIpv6(const char* args);
void CmdIpv6(u32 argc, char** argv);
void CmdNetNfs(const char* args);
void CmdNetNfs(u32 argc, char** argv);
void CmdNetPrint(const char* args);
void CmdNetPrint(u32 argc, char** argv);

// Parse dotted-quad `a.b.c.d`. Returns true on exact 4-octet match.
bool ParseIpv4(const char* s, duetos::net::Ipv4Address* out)
{
    return duetos::net::ParseIpv4Exact(s, out);
}

// Print "a.b.c.d" — used by every networking command that wants to
// surface IPs without each one re-implementing the dotted-quad
// formatter. Zero-tolerance for tabs (kernel console is fixed-width).
void WriteIpv4(duetos::net::Ipv4Address ip)
{
    for (u64 i = 0; i < 4; ++i)
    {
        if (i != 0)
            ConsoleWriteChar('.');
        WriteU64Dec(ip.octets[i]);
    }
}

void WriteMac(const duetos::u8 mac[6])
{
    for (u64 i = 0; i < 6; ++i)
    {
        if (i != 0)
            ConsoleWriteChar(':');
        WriteU64Hex(mac[i], 2);
    }
}

bool Ipv4IsZero(duetos::net::Ipv4Address ip)
{
    for (u64 i = 0; i < 4; ++i)
        if (ip.octets[i] != 0)
            return false;
    return true;
}

void CmdPing(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("PING: usage: ping <ipv4>");
        return;
    }
    duetos::net::Ipv4Address dst = {};
    if (!ParseIpv4(argv[1], &dst))
    {
        ConsoleWriteln("PING: malformed IPv4 (expected dotted-quad)");
        return;
    }
    // Pick a deterministic id/seq so repeats are diagnosable from
    // a pcap — id changes per ping cycle, seq stays 1.
    static u16 next_id = 0x0100;
    const u16 id = next_id++;
    const u16 seq = 1;
    u32 iface_index = duetos::net::kInvalidNetInterfaceIndex;
    duetos::net::Ipv4InterfaceConfig config{};
    if (!duetos::net::Ipv4ConfigForTargetRead(dst, &iface_index, &config))
    {
        ConsoleWriteln("PING: no configured interface can route the target");
        return;
    }
    duetos::net::NetPingArm(id, seq);
    if (!duetos::net::NetIcmpSendEcho(iface_index, dst, id, seq))
    {
        ConsoleWriteln("PING: send failed (ARP cache miss? try reaching a peer first)");
        return;
    }
    // Wait up to ~1 second (100 ticks at 100 Hz) for a reply.
    // The ICMP RX path runs from the e1000 RX polling task, so
    // we just yield + poll.
    for (u32 i = 0; i < 100; ++i)
    {
        duetos::sched::SchedSleepTicks(1);
        const auto r = duetos::net::NetPingRead();
        if (r.replied)
        {
            ConsoleWrite("PING: reply from ");
            for (u64 j = 0; j < 4; ++j)
            {
                if (j != 0)
                    ConsoleWriteChar('.');
                WriteU64Dec(r.from.octets[j]);
            }
            ConsoleWrite("  rtt~=");
            WriteU64Dec(r.rtt_ticks * 10); // 100 Hz tick = 10 ms
            ConsoleWriteln("ms");
            return;
        }
    }
    ConsoleWriteln("PING: no reply within 1s");
}

void CmdHttp(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("HTTP: usage: http <ipv4> [port [path]]");
        return;
    }
    duetos::net::Ipv4Address dst = {};
    if (!ParseIpv4(argv[1], &dst))
    {
        ConsoleWriteln("HTTP: malformed IPv4");
        return;
    }
    u16 port = 80;
    if (argc >= 3)
    {
        u16 p = 0;
        if (!ParseU16Decimal(argv[2], &p))
        {
            ConsoleWriteln("HTTP: malformed port");
            return;
        }
        port = p;
    }
    const char* path = "/";
    if (argc >= 4)
        path = argv[3];

    // Build GET request. Host header uses the dotted-quad string
    // the caller passed in since we don't (yet) track reverse
    // DNS. Minimal HTTP/1.0 so we don't need keep-alive handling.
    char req[512];
    u32 ri = 0;
    auto put = [&](const char* s)
    {
        while (*s && ri + 1 < sizeof(req))
            req[ri++] = *s++;
    };
    put("GET ");
    put(path);
    put(" HTTP/1.0\r\nHost: ");
    put(argv[1]);
    put("\r\nConnection: close\r\n\r\n");

    const i32 sock = duetos::net::SocketAlloc(duetos::net::kSocketDomainInet, duetos::net::kSocketTypeStream);
    if (sock < 0)
    {
        ConsoleWriteln("HTTP: socket pool exhausted");
        return;
    }
    // Small request/response flights: Nagle would park each tail behind the peer's delayed ACK (RFC 9293 3.7.4).
    duetos::net::SocketSetTcpNodelay(static_cast<u32>(sock), true);
    if (!duetos::net::SocketConnect(static_cast<u32>(sock), dst, port))
    {
        duetos::net::SocketRelease(static_cast<u32>(sock));
        ConsoleWriteln("HTTP: connect failed");
        return;
    }
    ConsoleWrite("HTTP: connecting to ");
    ConsoleWrite(argv[1]);
    ConsoleWriteln(" ...");
    // Send the request.
    {
        u32 sent = 0;
        while (sent < ri)
        {
            const i64 n = duetos::net::SocketSendStream(static_cast<u32>(sock), reinterpret_cast<const u8*>(req) + sent,
                                                        ri - sent);
            if (n <= 0)
                break;
            sent += static_cast<u32>(n);
        }
    }
    duetos::net::SocketShutdown(static_cast<u32>(sock), /*how=*/1); // SHUT_WR -> FIN

    u8 buf[2048];
    u32 total = 0;
    for (u32 round = 0; round < 400 && total < sizeof(buf); ++round)
    {
        const i64 n = duetos::net::SocketRecvStream(static_cast<u32>(sock), buf + total, sizeof(buf) - total);
        if (n == 0)
            break; // peer FIN
        if (n < 0)
            break;
        total += static_cast<u32>(n);
    }
    duetos::net::SocketRelease(static_cast<u32>(sock));
    ConsoleWrite("HTTP: ");
    WriteU64Dec(total);
    ConsoleWriteln(" bytes received");
    u32 lines = 0;
    for (u32 j = 0; j < total && lines < 16; ++j)
    {
        const char c = static_cast<char>(buf[j]);
        if (c == '\n')
            ++lines;
        if (c == '\r')
            continue;
        if (c == '\n' || (c >= 0x20 && c <= 0x7E))
            ConsoleWriteChar(c);
    }
    ConsoleWriteln("");
}

void CmdNtp(u32 argc, char** argv)
{
    // QEMU SLIRP doesn't run its own NTP server; callers pointing
    // here need an IP SLIRP will forward to. Public stratum-1/2
    // servers on UDP/123 work when SLIRP's outbound-UDP path is
    // open (the default).
    duetos::net::Ipv4Address server{{216, 239, 35, 0}}; // Google time1.google.com
    if (argc >= 2 && !ParseIpv4(argv[1], &server))
    {
        ConsoleWriteln("NTP: malformed server IP");
        return;
    }
    u32 iface_index = duetos::net::kInvalidNetInterfaceIndex;
    duetos::net::Ipv4InterfaceConfig config{};
    if (!duetos::net::Ipv4ConfigForTargetRead(server, &iface_index, &config))
    {
        ConsoleWriteln("NTP: no configured interface can route the request");
        return;
    }
    if (!duetos::net::NetNtpQuery(iface_index, server))
    {
        ConsoleWriteln("NTP: send failed (ARP miss for server + gateway)");
        return;
    }
    for (u32 i = 0; i < 200; ++i) // up to ~2 s
    {
        duetos::sched::SchedSleepTicks(1);
        const auto r = duetos::net::NetNtpResultRead();
        if (r.synced)
        {
            ConsoleWrite("NTP: unix_secs=");
            WriteU64Dec(r.unix_secs);
            ConsoleWrite("  stratum=");
            WriteU64Dec(r.stratum);
            ConsoleWriteln("");
            // Rough UTC decode — pure second division; no month /
            // leap-year handling. Proves the epoch is sane enough
            // to surface a recognisable time.
            const u64 rem = r.unix_secs % 86400;
            const u64 h = rem / 3600;
            const u64 m = (rem / 60) % 60;
            const u64 s = rem % 60;
            ConsoleWrite("NTP: ~ ");
            if (h < 10)
                ConsoleWriteChar('0');
            WriteU64Dec(h);
            ConsoleWriteChar(':');
            if (m < 10)
                ConsoleWriteChar('0');
            WriteU64Dec(m);
            ConsoleWriteChar(':');
            if (s < 10)
                ConsoleWriteChar('0');
            WriteU64Dec(s);
            ConsoleWriteln(" UTC (time-of-day)");
            return;
        }
    }
    ConsoleWriteln("NTP: no response within 2s (SLIRP UDP/123 blocked? server down?)");
}

void CmdNslookup(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("NSLOOKUP: usage: nslookup <name> [resolver_ip]");
        return;
    }
    u32 iface_index = duetos::net::kInvalidNetInterfaceIndex;
    duetos::net::Ipv4InterfaceConfig config{};
    duetos::net::Ipv4Address resolver{};
    if (argc >= 3)
    {
        if (!ParseIpv4(argv[2], &resolver))
        {
            ConsoleWriteln("NSLOOKUP: malformed resolver IP");
            return;
        }
        if (!duetos::net::Ipv4ConfigForTargetRead(resolver, &iface_index, &config))
        {
            ConsoleWriteln("NSLOOKUP: no configured interface can route the resolver");
            return;
        }
    }
    else if (!duetos::net::ActiveIpv4ConfigRead(&iface_index, &config, duetos::net::Ipv4ConfigRequirement::Dns))
    {
        ConsoleWriteln("NSLOOKUP: no configured interface/resolver");
        return;
    }
    if (argc < 3)
        resolver = config.dns;
    duetos::net::DnsQueryReceipt receipt = duetos::net::kInvalidDnsQueryReceipt;
    if (!duetos::net::NetDnsQueryA(iface_index, resolver, argv[1], &receipt))
    {
        ConsoleWriteln("NSLOOKUP: send failed (ARP miss, name too long, or no iface)");
        return;
    }
    for (u32 i = 0; i < 200; ++i) // wait up to ~2 seconds
    {
        duetos::sched::SchedSleepTicks(1);
        const auto r = duetos::net::NetDnsResultRead(receipt);
        if (r.superseded)
        {
            ConsoleWriteln("NSLOOKUP: query superseded by another lookup; retry");
            return;
        }
        if (r.resolved)
        {
            ConsoleWrite("NSLOOKUP: ");
            ConsoleWrite(argv[1]);
            ConsoleWrite(" -> ");
            for (u64 j = 0; j < 4; ++j)
            {
                if (j != 0)
                    ConsoleWriteChar('.');
                WriteU64Dec(r.ip.octets[j]);
            }
            ConsoleWriteln("");
            return;
        }
    }
    ConsoleWriteln("NSLOOKUP: no response within 2s (NXDOMAIN, no route, or server down)");
}

void CmdNic()
{
    const u64 n = duetos::drivers::net::NicCount();
    if (n == 0)
    {
        ConsoleWriteln("NIC: (none discovered)");
        return;
    }
    for (u64 i = 0; i < n; ++i)
    {
        duetos::drivers::net::NicInfo nic{};
        if (!duetos::drivers::net::NicSnapshot(i, &nic))
            break;
        ConsoleWrite("NIC ");
        WriteU64Dec(i);
        ConsoleWrite(": vid=");
        WriteU64Hex(nic.vendor_id, 4);
        ConsoleWrite(" did=");
        WriteU64Hex(nic.device_id, 4);
        ConsoleWrite("  vendor=");
        ConsoleWrite(nic.vendor);
        if (nic.family != nullptr)
        {
            ConsoleWrite(" family=");
            ConsoleWrite(nic.family);
        }
        if (nic.mac_valid)
        {
            ConsoleWrite(" mac=");
            for (u64 b = 0; b < 6; ++b)
            {
                if (b != 0)
                    ConsoleWrite(":");
                WriteU64Hex(nic.mac[b], 2);
            }
            ConsoleWrite(nic.link_up ? " link=UP" : " link=DOWN");
        }
        ConsoleWriteChar('\n');
    }
}

void CmdIfconfig()
{
    const duetos::u64 nics = duetos::drivers::net::NicCount();
    if (nics == 0)
    {
        ConsoleWriteln("IFCONFIG: no network interfaces (no PCI NICs discovered)");
        ConsoleWriteln("         (Wi-Fi adapters need a vendor driver — none online yet)");
        return;
    }
    for (duetos::u64 i = 0; i < nics; ++i)
    {
        duetos::drivers::net::NicInfo nic{};
        if (!duetos::drivers::net::NicSnapshot(i, &nic))
            break;
        const bool bound = duetos::net::InterfaceIsBound(static_cast<duetos::u32>(i));
        ConsoleWrite("net");
        WriteU64Dec(i);
        ConsoleWrite("  ");
        ConsoleWrite(nic.vendor);
        if (nic.family != nullptr)
        {
            ConsoleWriteChar(' ');
            ConsoleWrite(nic.family);
        }
        ConsoleWriteln("");
        ConsoleWrite("       link    ");
        ConsoleWriteln(nic.mac_valid && nic.link_up ? "UP" : "DOWN");
        if (nic.mac_valid)
        {
            ConsoleWrite("       ether   ");
            WriteMac(nic.mac);
            ConsoleWriteln("");
        }
        const auto ipv4 = duetos::net::InterfaceIpv4ConfigRead(static_cast<duetos::u32>(i));
        if (bound)
        {
            ConsoleWrite("       inet    ");
            WriteIpv4(ipv4.address);
            if (Ipv4IsZero(ipv4.address))
                ConsoleWriteln(" (waiting for DHCP)");
            else
            {
                if (ipv4.prefix_length != 0)
                {
                    ConsoleWrite("/");
                    WriteU64Dec(ipv4.prefix_length);
                }
                ConsoleWriteln(ipv4.source == duetos::net::Ipv4ConfigSource::Static ? " (static)" : "");
            }
        }
        else
        {
            ConsoleWriteln("       inet    (not bound to stack — driver hasn't called bind yet)");
        }
        const auto lease = duetos::net::DhcpLeaseRead(static_cast<duetos::u32>(i));
        if (bound && lease.valid)
        {
            ConsoleWrite("       gateway ");
            WriteIpv4(lease.router);
            ConsoleWriteln("");
            ConsoleWrite("       dns     ");
            WriteIpv4(lease.dns);
            ConsoleWriteln("");
            ConsoleWrite("       dhcp    server=");
            WriteIpv4(lease.server);
            ConsoleWrite("  lease=");
            WriteU64Dec(lease.lease_secs);
            ConsoleWriteln("s");
        }
        else if (bound && ipv4.source == duetos::net::Ipv4ConfigSource::Static)
        {
            if (!Ipv4IsZero(ipv4.gateway))
            {
                ConsoleWrite("       gateway ");
                WriteIpv4(ipv4.gateway);
                ConsoleWriteln("");
            }
            if (!Ipv4IsZero(ipv4.dns))
            {
                ConsoleWrite("       dns     ");
                WriteIpv4(ipv4.dns);
                ConsoleWriteln("");
            }
        }
        if (bound)
        {
            const auto ll6 = duetos::net::Ipv6InterfaceLinkLocal(static_cast<duetos::u32>(i));
            if (!duetos::net::Ipv6AddressIsZero(ll6))
            {
                ConsoleWrite("       inet6   ");
                WriteIpv6(ll6);
                ConsoleWriteln("/64 (link-local)");
            }
        }
    }
    ConsoleWrite("ARP cache: ");
    WriteU64Dec(duetos::net::ArpEntryCount());
    ConsoleWriteln(" live entries");
    const u32 ndp_live = duetos::net::ipv6::GlobalNdpLiveCount();
    ConsoleWrite("IPv6 NDP cache: ");
    WriteU64Dec(ndp_live);
    ConsoleWriteln(" live entries");
    if (ndp_live > 0u)
    {
        PrintIpv6NdpEntries();
    }
}

void CmdArp()
{
    const auto s = duetos::net::ArpStatsRead();
    ConsoleWrite("ARP HITS:       ");
    WriteU64Dec(s.lookups_hit);
    ConsoleWriteChar('\n');
    ConsoleWrite("ARP MISSES:     ");
    WriteU64Dec(s.lookups_miss);
    ConsoleWriteChar('\n');
    ConsoleWrite("ARP INSERTS:    ");
    WriteU64Dec(s.inserts);
    ConsoleWriteChar('\n');
    ConsoleWrite("ARP EVICTIONS:  ");
    WriteU64Dec(s.evictions);
    ConsoleWriteChar('\n');
    ConsoleWrite("ARP RX:         ");
    WriteU64Dec(s.rx_packets);
    ConsoleWriteChar('\n');
    ConsoleWrite("ARP REJECTS:    ");
    WriteU64Dec(s.rx_rejects);
    ConsoleWriteChar('\n');
}

void CmdIpv4()
{
    const auto s = duetos::net::Ipv4StatsRead();
    ConsoleWrite("IPV4 RX:        ");
    WriteU64Dec(s.rx_packets);
    ConsoleWriteChar('\n');
    ConsoleWrite("IPV4 BAD VER:   ");
    WriteU64Dec(s.rx_bad_version);
    ConsoleWriteChar('\n');
    ConsoleWrite("IPV4 BAD IHL:   ");
    WriteU64Dec(s.rx_bad_ihl);
    ConsoleWriteChar('\n');
    ConsoleWrite("IPV4 BAD LEN:   ");
    WriteU64Dec(s.rx_bad_length);
    ConsoleWriteChar('\n');
    ConsoleWrite("IPV4 BAD CSUM:  ");
    WriteU64Dec(s.rx_bad_checksum);
    ConsoleWriteChar('\n');
    ConsoleWrite("IPV4 RX UDP:    ");
    WriteU64Dec(s.rx_udp);
    ConsoleWriteChar('\n');
    ConsoleWrite("IPV4 RX TCP:    ");
    WriteU64Dec(s.rx_tcp);
    ConsoleWriteChar('\n');
    ConsoleWrite("IPV4 RX ICMP:   ");
    WriteU64Dec(s.rx_icmp);
    ConsoleWriteChar('\n');
    ConsoleWrite("IPV4 RX OTHER:  ");
    WriteU64Dec(s.rx_other_proto);
    ConsoleWriteChar('\n');
}

bool FindDhcpInterface(u32* out_iface_index)
{
    if (out_iface_index == nullptr)
        return false;
    const u64 count = duetos::net::InterfaceCount();
    for (u32 i = 0; i < count; ++i)
    {
        if (!duetos::net::InterfaceIsBound(i))
            continue;
        if (duetos::net::InterfaceIpv4ConfigRead(i).source == duetos::net::Ipv4ConfigSource::Static)
            continue;
        *out_iface_index = i;
        return true;
    }
    *out_iface_index = duetos::net::kInvalidNetInterfaceIndex;
    return false;
}

void CmdDhcp(u32 argc, char** argv)
{
    u32 iface_index = duetos::net::kInvalidNetInterfaceIndex;
    const bool has_dynamic_iface = FindDhcpInterface(&iface_index);
    if (argc >= 2 && (StrEq(argv[1], "renew") || StrEq(argv[1], "request") || StrEq(argv[1], "start")))
    {
        if (!has_dynamic_iface)
        {
            ConsoleWriteln("DHCP: no bound dynamic interface (static interfaces are unchanged)");
            return;
        }
        if (!duetos::net::DhcpStart(iface_index))
        {
            ConsoleWriteln("DHCP: start failed (transaction already in flight?)");
            return;
        }
        ConsoleWriteln("DHCP: DISCOVER sent — wait ~1s then re-run `dhcp` for the bound IP");
        for (u32 i = 0; i < 200; ++i)
        {
            duetos::sched::SchedSleepTicks(1);
            const auto poll = duetos::net::DhcpLeaseRead(iface_index);
            if (poll.valid)
                break;
        }
    }
    const auto lease = has_dynamic_iface ? duetos::net::DhcpLeaseRead(iface_index) : duetos::net::DhcpLease{};
    if (!lease.valid)
    {
        u32 active_iface = duetos::net::kInvalidNetInterfaceIndex;
        duetos::net::Ipv4InterfaceConfig active{};
        if (duetos::net::ActiveIpv4ConfigRead(&active_iface, &active) &&
            active.source == duetos::net::Ipv4ConfigSource::Static)
        {
            ConsoleWrite("DHCP: bypassed; net");
            WriteU64Dec(active_iface);
            ConsoleWrite(" is static at ");
            WriteIpv4(active.address);
            ConsoleWriteln("");
            return;
        }
        ConsoleWriteln("DHCP: no lease (server didn't respond, or transaction in flight)");
        ConsoleWriteln("      try: `dhcp renew`");
        return;
    }
    ConsoleWrite("DHCP: bound  ip=");
    WriteIpv4(lease.ip);
    ConsoleWriteln("");
    ConsoleWrite("      gateway=");
    WriteIpv4(lease.router);
    ConsoleWriteln("");
    ConsoleWrite("      dns    =");
    WriteIpv4(lease.dns);
    ConsoleWriteln("");
    ConsoleWrite("      server =");
    WriteIpv4(lease.server);
    ConsoleWriteln("");
    ConsoleWrite("      lease  =");
    WriteU64Dec(lease.lease_secs);
    ConsoleWriteln(" sec");
}

void CmdRoute(u32 argc, char** argv)
{
    (void)argv;
    u32 iface_index = duetos::net::kInvalidNetInterfaceIndex;
    duetos::net::Ipv4InterfaceConfig config{};
    if (!duetos::net::ActiveIpv4ConfigRead(&iface_index, &config))
    {
        ConsoleWriteln("ROUTE: no interface has an active IPv4 configuration");
        return;
    }
    ConsoleWrite("connected");
    if (config.prefix_length != 0)
    {
        ConsoleWrite(" /");
        WriteU64Dec(config.prefix_length);
    }
    else
    {
        ConsoleWrite(" (prefix unknown)");
    }
    ConsoleWrite(" dev net");
    WriteU64Dec(iface_index);
    ConsoleWrite("  src ");
    WriteIpv4(config.address);
    ConsoleWriteln("");
    if (!Ipv4IsZero(config.gateway))
    {
        ConsoleWrite("default via ");
        WriteIpv4(config.gateway);
        ConsoleWrite(" dev net");
        WriteU64Dec(iface_index);
        ConsoleWriteln("");
    }
    if (!Ipv4IsZero(config.dns))
    {
        ConsoleWrite("DNS via ");
        WriteIpv4(config.dns);
        ConsoleWriteln("");
    }
    if (argc < 2 || Ipv4IsZero(config.gateway))
        return;
    duetos::net::ArpEntry arp{};
    const bool arp_found = duetos::net::ArpLookup(iface_index, config.gateway, &arp);
    ConsoleWrite("gateway L2: ");
    if (!arp_found)
    {
        ConsoleWriteln("not in ARP cache (peer hasn't replied to ARP yet)");
        return;
    }
    const duetos::net::MacAddress gateway_mac = arp.mac;
    WriteMac(gateway_mac.octets);
    ConsoleWriteln("  (ARP cached)");
}

void CmdNetscan()
{
    const u64 nics = duetos::drivers::net::NicCount();
    bool any_wifi = false;
    bool any_eth = false;
    for (u64 i = 0; i < nics; ++i)
    {
        duetos::drivers::net::NicInfo nic{};
        if (!duetos::drivers::net::NicSnapshot(i, &nic))
            break;
        const bool wifiish = nic.subclass == duetos::drivers::net::kPciSubclassOther ||
                             duetos::drivers::net::nic_ids::NicFamilyLooksWireless(nic.family);
        if (wifiish)
            any_wifi = true;
        else
            any_eth = true;
    }
    ConsoleWriteln("WIRELESS NETWORKS:");
    if (any_wifi)
    {
        const auto wifi = duetos::drivers::net::WirelessStatusRead();
        if (wifi.drivers_online > 0)
        {
            ConsoleWrite("  wireless driver shell online for ");
            WriteU64Dec(wifi.drivers_online);
            ConsoleWrite(" of ");
            WriteU64Dec(wifi.adapters_detected);
            ConsoleWriteln(" adapter(s)");
            ConsoleWrite("  firmware: ready=");
            WriteU64Dec(wifi.firmware_ready);
            ConsoleWrite(" missing=");
            WriteU64Dec(wifi.firmware_missing);
            ConsoleWrite(" incompatible=");
            WriteU64Dec(wifi.firmware_incompatible);
            ConsoleWrite(" load-error=");
            WriteU64Dec(wifi.firmware_load_error);
            ConsoleWrite(" upload-failed=");
            WriteU64Dec(wifi.firmware_upload_failed);
            ConsoleWriteln("");
            if (wifi.firmware_ready == 0)
            {
                ConsoleWriteln("  cannot scan SSIDs yet: no wireless adapter has a usable firmware blob loaded");
            }
            else
            {
                ConsoleWriteln(
                    "  firmware ready on at least one adapter; 802.11 scan/assoc datapath is still not implemented");
            }
        }
        else
        {
            ConsoleWriteln("  wireless adapter detected, but driver shell did not bind");
            ConsoleWriteln("  (device ID outside iwlwifi / rtl88xx / bcm43xx match tables)");
        }
    }
    else
    {
        ConsoleWriteln("  (no wireless adapter detected)");
    }
    ConsoleWriteln("WIRED NETWORKS:");
    if (!any_eth)
    {
        ConsoleWriteln("  (no wired adapter detected)");
        return;
    }
    for (u64 i = 0; i < nics; ++i)
    {
        duetos::drivers::net::NicInfo nic{};
        if (!duetos::drivers::net::NicSnapshot(i, &nic))
            break;
        if (nic.subclass == duetos::drivers::net::kPciSubclassOther ||
            duetos::drivers::net::nic_ids::NicFamilyLooksWireless(nic.family))
            continue;
        ConsoleWrite("  net");
        WriteU64Dec(i);
        ConsoleWrite("  ");
        ConsoleWrite(nic.vendor);
        if (nic.family != nullptr)
        {
            ConsoleWriteChar(' ');
            ConsoleWrite(nic.family);
        }
        ConsoleWrite("  link=");
        ConsoleWrite(nic.mac_valid && nic.link_up ? "UP " : "DOWN ");
        if (duetos::net::InterfaceIsBound(static_cast<u32>(i)))
        {
            const auto ip = duetos::net::InterfaceIp(static_cast<u32>(i));
            if (!Ipv4IsZero(ip))
            {
                ConsoleWrite(" ip=");
                WriteIpv4(ip);
            }
        }
        ConsoleWriteln("");
    }
}

void CmdWifi(u32 argc, char** argv)
{
    if (argc >= 2 && (StrEq(argv[1], "info") || StrEq(argv[1], "inventory") || StrEq(argv[1], "hw")))
    {
        // Hardware inventory: walk every detected wireless adapter
        // (PCI + USB) and print what firmware basename it needs,
        // where to stage it, and current driver/firmware state.
        // Mirrors the boot-log block emitted by
        // `WirelessInventoryDump` but routed through the console
        // so an operator with a shell session can re-print it on
        // demand without rebooting.
        duetos::net::wireless::WirelessInventoryDump();
        return;
    }
    if (argc >= 2 && StrEq(argv[1], "help"))
    {
        ConsoleWriteln("wifi — Wi-Fi adapter / association / hardware test commands");
        ConsoleWriteln("  wifi                       short for `wifi status`");
        ConsoleWriteln("  wifi status                association state for iface 0");
        ConsoleWriteln("  wifi info                  hardware inventory (every detected adapter +");
        ConsoleWriteln("                             expected firmware basename + stage location)");
        ConsoleWriteln("  wifi scan                  active probe; lists nearby BSSIDs (driver-backed)");
        ConsoleWriteln("  wifi connect <ssid> [psk]  associate + DHCP; psk omitted = open auth");
        ConsoleWriteln("  wifi disconnect            tear down the active association");
        ConsoleWriteln("  wifi capture               dump captured frames from the diagnostic ring");
        ConsoleWriteln("");
        ConsoleWriteln("Hardware-test playbook (real-laptop bring-up):");
        ConsoleWriteln("  1. Boot DuetOS from the ISO; run `wifi info`.");
        ConsoleWriteln("  2. Note each adapter's expected basename + stage directory.");
        ConsoleWriteln("  3. Drop the matching `linux-firmware` blob(s) at the listed paths");
        ConsoleWriteln("     (or wrap with `tools/firmware/mkduetfw.py` and use `.duetfw`).");
        ConsoleWriteln("  4. Reboot; `wifi info` should now show fw=ready for each adapter.");
        ConsoleWriteln("  5. `wifi scan` to enumerate; `wifi connect <ssid> <psk>` to join.");
        return;
    }
    if (argc < 2 || StrEq(argv[1], "status"))
    {
        const auto st = duetos::net::WifiStatusRead(0);
        ConsoleWrite("WIFI: iface0 backend=");
        ConsoleWrite(st.backend_present ? "yes" : "no");
        ConsoleWrite(" connected=");
        ConsoleWrite(st.connected ? "yes" : "no");
        if (st.connected)
        {
            ConsoleWrite(" ssid=\"");
            ConsoleWrite(st.ssid);
            ConsoleWrite("\" security=");
            ConsoleWrite(st.security == duetos::net::WifiSecurity::Wpa2Psk ? "wpa2-psk" : "open");
        }
        ConsoleWriteln("");
        if (!st.backend_present)
            ConsoleWriteln("WIFI: no registered Wi-Fi backend yet");
        return;
    }
    if (StrEq(argv[1], "scan"))
    {
        duetos::net::WifiScanResult results[duetos::net::kWifiMaxScanResults] = {};
        u32 count = 0;
        if (!duetos::net::WifiScan(0, results, duetos::net::kWifiMaxScanResults, &count))
        {
            ConsoleWriteln("WIFI: scan failed (backend unavailable or driver refused)");
            return;
        }
        ConsoleWrite("WIFI: ");
        WriteU64Dec(count);
        ConsoleWriteln(" network(s)");
        for (u32 i = 0; i < count; ++i)
        {
            ConsoleWrite("  ");
            ConsoleWrite(results[i].ssid);
            ConsoleWrite("  ");
            ConsoleWrite(results[i].security == duetos::net::WifiSecurity::Wpa2Psk ? "WPA2" : "OPEN");
            ConsoleWrite("  rssi=");
            WriteI64Dec(results[i].rssi_dbm);
            ConsoleWriteln(" dBm");
        }
        return;
    }
    if (StrEq(argv[1], "connect"))
    {
        if (argc < 3)
        {
            ConsoleWriteln("WIFI: usage: wifi connect <ssid> [psk]");
            return;
        }
        const char* ssid = argv[2];
        const bool has_psk = argc >= 4;
        const auto sec = has_psk ? duetos::net::WifiSecurity::Wpa2Psk : duetos::net::WifiSecurity::Open;
        const char* psk = has_psk ? argv[3] : nullptr;
        if (!duetos::net::WifiConnect(0, ssid, sec, psk))
        {
            ConsoleWriteln("WIFI: connect failed (backend missing, invalid auth, or driver rejected)");
            return;
        }
        ConsoleWriteln("WIFI: associated; requesting DHCP lease ...");
        if (!duetos::net::DhcpStart(0))
        {
            ConsoleWriteln("WIFI: DHCP start failed");
            return;
        }
        duetos::net::DhcpLease lease = {};
        for (u32 i = 0; i < 300; ++i)
        {
            duetos::sched::SchedSleepTicks(1);
            lease = duetos::net::DhcpLeaseRead();
            if (lease.valid)
                break;
        }
        if (!lease.valid)
        {
            ConsoleWriteln("WIFI: no DHCP ACK");
            return;
        }
        ConsoleWrite("WIFI: connected ip=");
        WriteIpv4(lease.ip);
        ConsoleWrite(" gw=");
        WriteIpv4(lease.router);
        ConsoleWriteln("");
        return;
    }
    if (StrEq(argv[1], "disconnect"))
    {
        if (!duetos::net::WifiDisconnect(0))
        {
            ConsoleWriteln("WIFI: disconnect failed (backend unavailable or driver refused)");
            return;
        }
        ConsoleWriteln("WIFI: disconnected");
        return;
    }
    if (StrEq(argv[1], "activate") || StrEq(argv[1], "capture"))
    {
        const bool capture = StrEq(argv[1], "capture");
        duetos::core::CleanroomTraceRecord("wifi", capture ? "capture" : "activate", duetos::drivers::net::NicCount(),
                                           duetos::net::wireless::diag::TotalRecorded(), 0);
        if (capture)
            duetos::net::wireless::diag::Clear();

        if (!duetos::drivers::net::NetInit())
            ConsoleWriteln("WIFI: NIC activation refused (registry transition or quarantined teardown)");

        const auto wifi = duetos::drivers::net::WirelessStatusRead();
        ConsoleWrite("WIFI: inventory refreshed adapters=");
        WriteU64Dec(wifi.adapters_detected);
        ConsoleWrite(" drivers=");
        WriteU64Dec(wifi.drivers_online);
        ConsoleWrite(" fw-ready=");
        WriteU64Dec(wifi.firmware_ready);
        ConsoleWrite(" missing=");
        WriteU64Dec(wifi.firmware_missing);
        ConsoleWrite(" incompatible=");
        WriteU64Dec(wifi.firmware_incompatible);
        ConsoleWrite(" load-error=");
        WriteU64Dec(wifi.firmware_load_error);
        ConsoleWrite(" upload-failed=");
        WriteU64Dec(wifi.firmware_upload_failed);
        ConsoleWriteln("");

        for (u64 i = 0; i < duetos::drivers::net::NicCount(); ++i)
        {
            duetos::drivers::net::NicInfo nic{};
            if (!duetos::drivers::net::NicSnapshot(i, &nic))
                break;
            if (nic.subclass != duetos::drivers::net::kPciSubclassOther &&
                !duetos::drivers::net::nic_ids::NicFamilyLooksWireless(nic.family))
                continue;
            ConsoleWrite("  wifi");
            WriteU64Dec(i);
            ConsoleWrite(" vendor=");
            ConsoleWrite(nic.vendor != nullptr ? nic.vendor : "?");
            ConsoleWrite(" family=");
            ConsoleWrite(nic.family != nullptr ? nic.family : "?");
            ConsoleWrite(" did=");
            WriteU64Hex(nic.device_id);
            ConsoleWrite(" chip=");
            WriteU64Hex(nic.chip_id);
            ConsoleWrite(" online=");
            ConsoleWrite(nic.driver_online ? "yes" : "no");
            ConsoleWriteln("");
        }

        const auto fix = duetos::diag::FixJournalGetStats();
        ConsoleWrite("WIFI: capture rings wifi-diag retained=");
        WriteU64Dec(duetos::net::wireless::diag::EventCount());
        ConsoleWrite(" total=");
        WriteU64Dec(duetos::net::wireless::diag::TotalRecorded());
        ConsoleWrite(" crtrace=");
        WriteU64Dec(duetos::core::CleanroomTraceCount());
        ConsoleWrite(" fix-unique=");
        WriteU64Dec(fix.records_unique);
        ConsoleWrite(" fix-dedup=");
        WriteU64Dec(fix.dedup_hits);
        ConsoleWriteln("");

        if (capture)
        {
            duetos::net::wireless::diag::Dump(64);
            duetos::diag::FixJournalEmitBootSummary();
            ConsoleWriteln("WIFI: captured wifi diag, cleanroom trace counters, and fix-journal summary to serial");
        }
        return;
    }
    if (StrEq(argv[1], "diag"))
    {
        if (argc >= 3 && StrEq(argv[2], "clear"))
        {
            duetos::net::wireless::diag::Clear();
            ConsoleWriteln("WIFI: diag ring cleared");
            return;
        }
        u32 max = 0;
        if (argc >= 3)
        {
            // Optional event count cap. Parse as decimal.
            u32 n = 0;
            for (const char* p = argv[2]; *p != '\0'; ++p)
            {
                if (*p < '0' || *p > '9')
                {
                    n = 0;
                    break;
                }
                n = n * 10u + static_cast<u32>(*p - '0');
            }
            max = n;
        }
        ConsoleWrite("WIFI: dumping diag ring (");
        WriteU64Dec(duetos::net::wireless::diag::EventCount());
        ConsoleWrite(" retained, ");
        WriteU64Dec(duetos::net::wireless::diag::TotalRecorded());
        ConsoleWrite(" total, ");
        WriteU64Dec(duetos::net::wireless::diag::TotalDropped());
        ConsoleWriteln(" dropped) — see serial log");
        duetos::net::wireless::diag::Dump(max);
        return;
    }
    ConsoleWriteln("WIFI: usage: wifi <status|activate|capture|scan|connect|disconnect|diag [N|clear]>");
}

void CmdFwPolicy(u32 argc, char** argv)
{
    auto policy_name = [](duetos::core::FwSourcePolicy p) -> const char*
    {
        switch (p)
        {
        case duetos::core::FwSourcePolicy::OpenThenVendor:
            return "open-then-vendor";
        case duetos::core::FwSourcePolicy::OpenOnly:
            return "open-only";
        case duetos::core::FwSourcePolicy::VendorOnly:
            return "vendor-only";
        default:
            return "unknown";
        }
    };

    if (argc < 2 || StrEq(argv[1], "status"))
    {
        const auto s = duetos::core::FwBackendStatsRead();
        ConsoleWrite("FWPOLICY: ");
        ConsoleWrite(policy_name(s.policy));
        ConsoleWrite("  backend=");
        ConsoleWrite(s.kind == duetos::core::FwBackendKind::Vfs ? "vfs" : "none");
        ConsoleWrite("  lookups=");
        WriteU64Dec(s.lookups);
        ConsoleWrite("  hits=");
        WriteU64Dec(s.hits);
        ConsoleWrite("  misses=");
        WriteU64Dec(s.misses);
        ConsoleWriteln("");
        return;
    }

    if (StrEq(argv[1], "open-only"))
    {
        duetos::core::FwSetSourcePolicy(duetos::core::FwSourcePolicy::OpenOnly);
        ConsoleWriteln("FWPOLICY: set to open-only");
        return;
    }
    if (StrEq(argv[1], "vendor-only"))
    {
        duetos::core::FwSetSourcePolicy(duetos::core::FwSourcePolicy::VendorOnly);
        ConsoleWriteln("FWPOLICY: set to vendor-only");
        return;
    }
    if (StrEq(argv[1], "open-then-vendor"))
    {
        duetos::core::FwSetSourcePolicy(duetos::core::FwSourcePolicy::OpenThenVendor);
        ConsoleWriteln("FWPOLICY: set to open-then-vendor");
        return;
    }
    ConsoleWriteln("FWPOLICY: usage: fwpolicy <status|open-only|open-then-vendor|vendor-only>");
}

void CmdFwTrace(u32 argc, char** argv)
{
    if (argc >= 2 && StrEq(argv[1], "clear"))
    {
        duetos::core::FwTraceClear();
        ConsoleWriteln("FWTRACE: cleared");
        return;
    }

    u32 limit = duetos::core::FwTraceCount();
    if (argc >= 3 && StrEq(argv[1], "show"))
    {
        const i64 parsed = ParseInt(argv[2]);
        if (parsed > 0)
            limit = static_cast<u32>(parsed);
    }

    const u32 count = duetos::core::FwTraceCount();
    if (count == 0)
    {
        ConsoleWriteln("FWTRACE: empty");
        return;
    }

    if (limit > count)
        limit = count;
    const u32 start = count - limit;
    ConsoleWrite("FWTRACE: showing ");
    WriteU64Dec(limit);
    ConsoleWrite(" of ");
    WriteU64Dec(count);
    ConsoleWriteln(" entries");
    for (u32 i = start; i < count; ++i)
    {
        duetos::core::FwTraceEntry e{};
        if (!duetos::core::FwTraceRead(i, &e))
            continue;
        ConsoleWrite("  [");
        WriteU64Dec(i);
        ConsoleWrite("] policy=");
        switch (e.policy)
        {
        case duetos::core::FwSourcePolicy::OpenOnly:
            ConsoleWrite("open-only");
            break;
        case duetos::core::FwSourcePolicy::VendorOnly:
            ConsoleWrite("vendor-only");
            break;
        default:
            ConsoleWrite("open-then-vendor");
            break;
        }
        ConsoleWrite(" result=");
        ConsoleWrite(duetos::core::ErrorCodeName(e.result));
        ConsoleWrite(" vendor=\"");
        ConsoleWrite(e.vendor);
        ConsoleWrite("\" base=\"");
        ConsoleWrite(e.basename);
        ConsoleWrite("\" path=\"");
        ConsoleWrite(e.attempted_path);
        ConsoleWriteln("\"");
    }
}

void CmdCrTrace(u32 argc, char** argv)
{
    if (argc >= 2 && StrEq(argv[1], "clear"))
    {
        duetos::core::CleanroomTraceClear();
        ConsoleWriteln("CRTRACE: cleared");
        return;
    }
    if (argc >= 2 && StrEq(argv[1], "stats"))
    {
        ConsoleWrite("CRTRACE: boot=");
        WriteU64Dec(duetos::core::CleanroomTraceBootCount());
        ConsoleWrite("/");
        WriteU64Dec(duetos::core::kCleanroomTraceBootCapacity);
        ConsoleWrite("  rolling=");
        WriteU64Dec(duetos::core::CleanroomTraceRollingCount());
        ConsoleWrite("/");
        WriteU64Dec(duetos::core::kCleanroomTraceRollingCapacity);
        ConsoleWrite("  total=");
        WriteU64Dec(duetos::core::CleanroomTraceCount());
        ConsoleWriteln("");
        return;
    }
    if (argc >= 2 && StrEq(argv[1], "mark"))
    {
        if (argc < 4)
        {
            ConsoleWriteln("CRTRACE: USAGE: CRTRACE MARK <SUBSYS> <EVENT> [A [B [C]]]");
            return;
        }
        u64 a = 0;
        u64 b = 0;
        u64 c = 0;
        if (argc >= 5)
            ParseU64Str(argv[4], &a);
        if (argc >= 6)
            ParseU64Str(argv[5], &b);
        if (argc >= 7)
            ParseU64Str(argv[6], &c);
        duetos::core::CleanroomTraceRecord(argv[2], argv[3], a, b, c);
        ConsoleWrite("CRTRACE: marked ");
        ConsoleWrite(argv[2]);
        ConsoleWrite("::");
        ConsoleWriteln(argv[3]);
        return;
    }

    u32 limit = duetos::core::CleanroomTraceCount();
    if (argc >= 3 && StrEq(argv[1], "show"))
    {
        const i64 parsed = ParseInt(argv[2]);
        if (parsed > 0)
            limit = static_cast<u32>(parsed);
    }

    const u32 count = duetos::core::CleanroomTraceCount();
    if (count == 0)
    {
        ConsoleWriteln("CRTRACE: empty");
        return;
    }
    if (limit > count)
        limit = count;

    const u32 start = count - limit;
    ConsoleWrite("CRTRACE: showing ");
    WriteU64Dec(limit);
    ConsoleWrite(" of ");
    WriteU64Dec(count);
    ConsoleWriteln(" entries");
    duetos::arch::SerialWrite("\n=== CRTRACE DUMP BEGIN ===\n");
    for (u32 i = start; i < count; ++i)
    {
        duetos::core::CleanroomTraceEntry e{};
        if (!duetos::core::CleanroomTraceRead(i, &e))
            continue;
        ConsoleWrite("  [");
        WriteU64Dec(i);
        ConsoleWrite("] ");
        ConsoleWrite(e.subsystem);
        ConsoleWrite("::");
        ConsoleWrite(e.event);
        ConsoleWrite(" a=");
        WriteU64Hex(e.a);
        ConsoleWrite(" b=");
        WriteU64Hex(e.b);
        ConsoleWrite(" c=");
        WriteU64Hex(e.c);
        ConsoleWriteln("");
        duetos::arch::SerialWrite("CRTRACE [");
        duetos::arch::SerialWriteHex(i);
        duetos::arch::SerialWrite("] ");
        duetos::arch::SerialWrite(e.subsystem);
        duetos::arch::SerialWrite("::");
        duetos::arch::SerialWrite(e.event);
        duetos::core::CleanroomTraceWriteDecoded(e);
        duetos::arch::SerialWrite("\n");
    }
    duetos::arch::SerialWrite("=== CRTRACE DUMP END ===\n");
}

void CmdNet(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("NET: usage: net <up|status|test|ipv6|nfs|print>");
        return;
    }
    if (StrEq(argv[1], "up"))
    {
        u32 iface_index = duetos::net::kInvalidNetInterfaceIndex;
        duetos::net::Ipv4InterfaceConfig config{};
        if (duetos::net::ActiveIpv4ConfigRead(&iface_index, &config))
        {
            ConsoleWrite("NET UP: already configured net");
            WriteU64Dec(iface_index);
            ConsoleWrite(" ip=");
            WriteIpv4(config.address);
            ConsoleWriteln("");
            return;
        }
        if (!FindDhcpInterface(&iface_index))
        {
            ConsoleWriteln("NET UP: no bound dynamic interface");
            return;
        }
        if (!duetos::net::DhcpStart(iface_index))
        {
            ConsoleWriteln("NET UP: DHCP start failed");
            return;
        }
        ConsoleWriteln("NET UP: DHCP DISCOVER sent ...");
        duetos::net::DhcpLease lease{};
        for (u32 i = 0; i < 300; ++i)
        {
            duetos::sched::SchedSleepTicks(1);
            lease = duetos::net::DhcpLeaseRead(iface_index);
            if (lease.valid)
                break;
        }
        if (!lease.valid)
        {
            ConsoleWriteln("NET UP: timeout — no DHCP ACK in 3s");
            return;
        }
        ConsoleWrite("NET UP: bound  ip=");
        WriteIpv4(lease.ip);
        ConsoleWrite("  gw=");
        WriteIpv4(lease.router);
        ConsoleWrite("  dns=");
        WriteIpv4(lease.dns);
        ConsoleWriteln("");
        return;
    }
    if (StrEq(argv[1], "status"))
    {
        u32 iface_index = duetos::net::kInvalidNetInterfaceIndex;
        duetos::net::Ipv4InterfaceConfig config{};
        if (!duetos::net::ActiveIpv4ConfigRead(&iface_index, &config))
        {
            ConsoleWrite("NET: no active IPv4 configuration  bound-prefix=");
            WriteU64Dec(duetos::net::InterfaceCount());
            ConsoleWriteln("");
            return;
        }
        const char* source = config.source == duetos::net::Ipv4ConfigSource::Static   ? "STATIC"
                             : config.source == duetos::net::Ipv4ConfigSource::Dhcp   ? "DHCP"
                             : config.source == duetos::net::Ipv4ConfigSource::Driver ? "DRIVER"
                                                                                      : "NONE";
        ConsoleWrite("NET: net");
        WriteU64Dec(iface_index);
        ConsoleWrite("=UP  source=");
        ConsoleWrite(source);
        ConsoleWrite("  ip=");
        WriteIpv4(config.address);
        if (!Ipv4IsZero(config.gateway))
        {
            ConsoleWrite("  gw=");
            WriteIpv4(config.gateway);
        }
        ConsoleWrite("  arp=");
        WriteU64Dec(duetos::net::ArpEntryCount());
        ConsoleWrite("  ndp=");
        WriteU64Dec(duetos::net::ipv6::GlobalNdpLiveCount());
        ConsoleWriteln("");
        return;
    }
    if (StrEq(argv[1], "test"))
    {
        ConsoleWrite("NET TEST: address ... ");
        u32 iface_index = duetos::net::kInvalidNetInterfaceIndex;
        duetos::net::Ipv4InterfaceConfig config{};
        if (!duetos::net::ActiveIpv4ConfigRead(&iface_index, &config, duetos::net::Ipv4ConfigRequirement::Gateway))
        {
            if (!FindDhcpInterface(&iface_index) || !duetos::net::DhcpStart(iface_index))
            {
                ConsoleWriteln("FAIL (no configured or dynamic interface)");
                return;
            }
            for (u32 i = 0; i < 300; ++i)
            {
                duetos::sched::SchedSleepTicks(1);
                if (duetos::net::ActiveIpv4ConfigRead(&iface_index, &config,
                                                      duetos::net::Ipv4ConfigRequirement::Gateway))
                    break;
            }
        }
        if (config.source == duetos::net::Ipv4ConfigSource::None)
        {
            ConsoleWriteln("FAIL (no address)");
            return;
        }
        ConsoleWrite("OK ip=");
        WriteIpv4(config.address);
        ConsoleWriteln("");

        ConsoleWrite("NET TEST: gateway ARP ... ");
        if (Ipv4IsZero(config.gateway))
        {
            ConsoleWriteln("FAIL (no gateway configured)");
            return;
        }
        duetos::net::ArpEntry arp{};
        bool arp_found = duetos::net::ArpLookup(iface_index, config.gateway, &arp);
        if (!arp_found)
        {
            duetos::net::NetIcmpSendEcho(iface_index, config.gateway, 0xBEEF, 1);
            for (u32 i = 0; i < 100; ++i)
            {
                duetos::sched::SchedSleepTicks(1);
                arp_found = duetos::net::ArpLookup(iface_index, config.gateway, &arp);
                if (arp_found)
                    break;
            }
        }
        if (!arp_found)
        {
            ConsoleWriteln("FAIL (gateway didn't reply to ARP)");
            return;
        }
        ConsoleWrite("OK mac=");
        const duetos::net::MacAddress gateway_mac = arp.mac;
        WriteMac(gateway_mac.octets);
        ConsoleWriteln("");

        ConsoleWrite("NET TEST: dns ... ");
        duetos::net::DnsQueryReceipt dns_receipt = duetos::net::kInvalidDnsQueryReceipt;
        if (Ipv4IsZero(config.dns) || !duetos::net::NetDnsQueryA(iface_index, config.dns, "example.com", &dns_receipt))
        {
            ConsoleWriteln("FAIL (send rejected)");
            return;
        }
        duetos::net::DnsResult dr{};
        for (u32 i = 0; i < 300; ++i)
        {
            duetos::sched::SchedSleepTicks(1);
            dr = duetos::net::NetDnsResultRead(dns_receipt);
            if (dr.resolved || dr.superseded)
                break;
        }
        if (!dr.resolved)
        {
            ConsoleWriteln("FAIL (no reply)");
            return;
        }
        ConsoleWrite("OK example.com -> ");
        WriteIpv4(dr.ip);
        ConsoleWriteln("");

        ConsoleWrite("NET TEST: ping gateway ... ");
        duetos::net::NetPingArm(0xCAFE, 1);
        if (!duetos::net::NetIcmpSendEcho(iface_index, config.gateway, 0xCAFE, 1))
        {
            ConsoleWriteln("FAIL (send rejected)");
            return;
        }
        duetos::net::PingResult pr{};
        for (u32 i = 0; i < 200; ++i)
        {
            duetos::sched::SchedSleepTicks(1);
            pr = duetos::net::NetPingRead();
            if (pr.replied)
                break;
        }
        if (!pr.replied)
        {
            ConsoleWriteln("FAIL (no echo reply)");
            return;
        }
        ConsoleWrite("OK rtt~=");
        WriteU64Dec(pr.rtt_ticks * 10);
        ConsoleWriteln("ms");
        ConsoleWriteln("NET TEST: PASS — DuetOS is online");
        return;
    }
    if (StrEq(argv[1], "ipv6") || StrEq(argv[1], "ndp"))
    {
        char arg_buf[128] = {};
        JoinArgvTail(argc, argv, 2u, arg_buf, sizeof(arg_buf));
        CmdNetIpv6(arg_buf);
        return;
    }
    if (StrEq(argv[1], "nfs"))
    {
        char arg_buf[128] = {};
        JoinArgvTail(argc, argv, 2u, arg_buf, sizeof(arg_buf));
        CmdNetNfs(arg_buf);
        return;
    }
    if (StrEq(argv[1], "print") || StrEq(argv[1], "spooler"))
    {
        char arg_buf[128] = {};
        JoinArgvTail(argc, argv, 2u, arg_buf, sizeof(arg_buf));
        CmdNetPrint(arg_buf);
        return;
    }
    ConsoleWriteln("NET: usage: net <up|status|test|ipv6|nfs|print>");
}

void CmdUsbNet(u32 argc, char** argv)
{
    if (argc < 2 || StrEq(argv[1], "status"))
    {
        const auto cdc = duetos::drivers::usb::CdcEcmStatsRead();
        const auto rn = duetos::drivers::usb::RndisStatsRead();
        ConsoleWrite("USBNET: cdc-ecm=");
        ConsoleWrite(cdc.online ? "UP" : "down");
        ConsoleWrite("  rndis=");
        ConsoleWrite(rn.online ? "UP" : "down");
        if (cdc.online)
        {
            ConsoleWrite("  cdc-ecm-mac=");
            WriteMac(cdc.mac);
        }
        if (rn.online)
        {
            ConsoleWrite("  rndis-mac=");
            WriteMac(rn.mac);
        }
        ConsoleWriteln("");
        return;
    }
    if (StrEq(argv[1], "probe"))
    {
        ConsoleWriteln("USBNET: probing CDC-ECM ...");
        const bool cdc_ok = duetos::drivers::usb::CdcEcmProbe();
        if (cdc_ok)
        {
            ConsoleWriteln("USBNET: CDC-ECM bound on iface 1 — DHCP started");
            return;
        }
        ConsoleWriteln("USBNET: no CDC-ECM device. probing RNDIS ...");
        const bool rn_ok = duetos::drivers::usb::RndisProbe();
        if (rn_ok)
        {
            ConsoleWriteln("USBNET: RNDIS bound on iface 1 — DHCP started");
            return;
        }
        ConsoleWriteln("USBNET: no compatible USB-Ethernet device found "
                       "(supported: CDC-ECM, RNDIS — Android tether default)");
        return;
    }
    ConsoleWriteln("USBNET: usage: usbnet <probe|status>");
}

namespace
{

bool ParseFwDirection(const char* s, duetos::net::firewall::Direction* out)
{
    if (StrEq(s, "in") || StrEq(s, "ingress"))
    {
        *out = duetos::net::firewall::Direction::Ingress;
        return true;
    }
    if (StrEq(s, "out") || StrEq(s, "egress"))
    {
        *out = duetos::net::firewall::Direction::Egress;
        return true;
    }
    return false;
}

bool ParseFwProto(const char* s, duetos::net::firewall::Proto* out)
{
    if (StrEq(s, "any"))
    {
        *out = duetos::net::firewall::Proto::Any;
        return true;
    }
    if (StrEq(s, "icmp"))
    {
        *out = duetos::net::firewall::Proto::Icmp;
        return true;
    }
    if (StrEq(s, "tcp"))
    {
        *out = duetos::net::firewall::Proto::Tcp;
        return true;
    }
    if (StrEq(s, "udp"))
    {
        *out = duetos::net::firewall::Proto::Udp;
        return true;
    }
    return false;
}

bool ParseFwAction(const char* s, duetos::net::firewall::Action* out)
{
    if (StrEq(s, "allow"))
    {
        *out = duetos::net::firewall::Action::Allow;
        return true;
    }
    if (StrEq(s, "deny"))
    {
        *out = duetos::net::firewall::Action::Deny;
        return true;
    }
    return false;
}

// Parse "1.2.3.4" or "1.2.3.4/24" — bare addr defaults to /32.
bool ParseFwPrefix(const char* s, duetos::net::firewall::Ipv4Prefix* out)
{
    char addr_buf[32];
    u32 i = 0;
    while (s[i] != '\0' && s[i] != '/' && i < sizeof(addr_buf) - 1)
    {
        addr_buf[i] = s[i];
        ++i;
    }
    addr_buf[i] = '\0';
    if (!ParseIpv4(addr_buf, &out->addr))
    {
        return false;
    }
    if (s[i] == '\0')
    {
        out->mask_bits = 32;
        return true;
    }
    if (s[i] != '/')
    {
        return false;
    }
    const i64 mask = ParseInt(s + i + 1);
    if (mask < 0 || mask > 32)
    {
        return false;
    }
    out->mask_bits = static_cast<u8>(mask);
    return true;
}

// Parse "lo-hi" or bare "n" (== n-n) or "any".
bool ParseFwPortRange(const char* s, duetos::net::firewall::PortRange* out)
{
    if (StrEq(s, "any"))
    {
        out->lo = 0;
        out->hi = 0xFFFF;
        return true;
    }
    char buf[16];
    u32 i = 0;
    while (s[i] != '\0' && s[i] != '-' && i < sizeof(buf) - 1)
    {
        buf[i] = s[i];
        ++i;
    }
    buf[i] = '\0';
    const i64 lo = ParseInt(buf);
    if (lo < 0 || lo > 0xFFFF)
    {
        return false;
    }
    if (s[i] == '\0')
    {
        out->lo = static_cast<u16>(lo);
        out->hi = static_cast<u16>(lo);
        return true;
    }
    const i64 hi = ParseInt(s + i + 1);
    if (hi < lo || hi > 0xFFFF)
    {
        return false;
    }
    out->lo = static_cast<u16>(lo);
    out->hi = static_cast<u16>(hi);
    return true;
}

const char* DirectionLabel(duetos::net::firewall::Direction d)
{
    return d == duetos::net::firewall::Direction::Ingress ? "in " : "out";
}

const char* ProtoLabel(duetos::net::firewall::Proto p)
{
    using duetos::net::firewall::Proto;
    switch (p)
    {
    case Proto::Icmp:
        return "icmp";
    case Proto::Tcp:
        return "tcp ";
    case Proto::Udp:
        return "udp ";
    case Proto::Any:
    default:
        return "any ";
    }
}

void WriteFwPrefix(const duetos::net::firewall::Ipv4Prefix& p)
{
    WriteIpv4(p.addr);
    ConsoleWriteChar('/');
    WriteU64Dec(p.mask_bits);
}

void WriteFwPortRange(const duetos::net::firewall::PortRange& r)
{
    if (r.lo == 0 && r.hi == 0xFFFF)
    {
        ConsoleWrite("any");
        return;
    }
    WriteU64Dec(r.lo);
    if (r.lo != r.hi)
    {
        ConsoleWriteChar('-');
        WriteU64Dec(r.hi);
    }
}

void FirewallList()
{
    duetos::net::firewall::Rule snap[duetos::net::firewall::kFwMaxRules];
    const u32 n = duetos::net::firewall::FwSnapshot(snap, duetos::net::firewall::kFwMaxRules);
    ConsoleWrite("DEFAULT in=");
    ConsoleWrite(duetos::net::firewall::FwDefaultPolicy(duetos::net::firewall::Direction::Ingress) ==
                         duetos::net::firewall::Action::Allow
                     ? "allow"
                     : "deny");
    ConsoleWrite("  out=");
    ConsoleWriteln(duetos::net::firewall::FwDefaultPolicy(duetos::net::firewall::Direction::Egress) ==
                           duetos::net::firewall::Action::Allow
                       ? "allow"
                       : "deny");
    ConsoleWriteln("IDX DIR PROTO SRC                DST                SPORT     DPORT     ACTION HITS");
    bool any = false;
    for (u32 i = 0; i < n; ++i)
    {
        if (!snap[i].active)
        {
            continue;
        }
        any = true;
        WriteU64Dec(i);
        ConsoleWrite("   ");
        ConsoleWrite(DirectionLabel(snap[i].dir));
        ConsoleWriteChar(' ');
        ConsoleWrite(ProtoLabel(snap[i].proto));
        ConsoleWriteChar(' ');
        WriteFwPrefix(snap[i].src);
        ConsoleWrite("        ");
        WriteFwPrefix(snap[i].dst);
        ConsoleWriteChar(' ');
        WriteFwPortRange(snap[i].src_port);
        ConsoleWrite("    ");
        WriteFwPortRange(snap[i].dst_port);
        ConsoleWrite("    ");
        ConsoleWrite(snap[i].action == duetos::net::firewall::Action::Allow ? "allow" : "deny ");
        ConsoleWriteChar(' ');
        WriteU64Dec(snap[i].hits);
        ConsoleWriteln("");
    }
    if (!any)
    {
        ConsoleWriteln("(no active rules — only defaults apply)");
    }
}

void FirewallStats()
{
    const auto s = duetos::net::firewall::FwStatsRead();
    ConsoleWrite("FIREWALL: in checked=");
    WriteU64Dec(s.ingress_checked);
    ConsoleWrite(" denied=");
    WriteU64Dec(s.ingress_denied);
    ConsoleWrite("  out checked=");
    WriteU64Dec(s.egress_checked);
    ConsoleWrite(" denied=");
    WriteU64Dec(s.egress_denied);
    ConsoleWriteln("");
    ConsoleWrite("CONNTRACK: inserts=");
    WriteU64Dec(s.conntrack_inserts);
    ConsoleWrite(" hits=");
    WriteU64Dec(s.conntrack_hits);
    ConsoleWrite(" evictions=");
    WriteU64Dec(s.conntrack_evictions);
    ConsoleWriteln("");
}

void FirewallLog()
{
    duetos::net::firewall::DenialRecord rec[duetos::net::firewall::kFwLogCap];
    const u32 n = duetos::net::firewall::FwLogSnapshot(rec, duetos::net::firewall::kFwLogCap);
    if (n == 0)
    {
        ConsoleWrite("FIREWALL: no denials recorded (total=");
        WriteU64Dec(duetos::net::firewall::FwLogTotalCount());
        ConsoleWriteln(")");
        return;
    }
    ConsoleWrite("FIREWALL: ");
    WriteU64Dec(n);
    ConsoleWrite(" of ");
    WriteU64Dec(duetos::net::firewall::FwLogTotalCount());
    ConsoleWriteln(" recent denials (oldest first):");
    ConsoleWriteln("SEQ      TICK       DIR PROTO SRC                    DST                    RULE");
    for (u32 i = 0; i < n; ++i)
    {
        const auto& r = rec[i];
        WriteU64Dec(r.sequence);
        ConsoleWrite("  ");
        WriteU64Dec(r.ticks);
        ConsoleWrite("  ");
        ConsoleWrite(DirectionLabel(r.dir));
        ConsoleWriteChar(' ');
        ConsoleWrite(ProtoLabel(r.proto));
        ConsoleWriteChar(' ');
        WriteIpv4(r.src_ip);
        ConsoleWriteChar(':');
        WriteU64Dec(r.src_port);
        ConsoleWrite("    ");
        WriteIpv4(r.dst_ip);
        ConsoleWriteChar(':');
        WriteU64Dec(r.dst_port);
        ConsoleWrite("    ");
        if (r.matched_rule == duetos::net::firewall::kFwMaxRules)
        {
            ConsoleWrite("default");
        }
        else
        {
            WriteU64Dec(r.matched_rule);
        }
        ConsoleWriteln("");
    }
}

void FirewallConntrack()
{
    duetos::net::firewall::ConntrackEntry entries[duetos::net::firewall::kConntrackCap];
    const u32 n = duetos::net::firewall::ConntrackSnapshot(entries, duetos::net::firewall::kConntrackCap);
    if (n == 0)
    {
        ConsoleWriteln("FIREWALL: no active conntrack entries");
        return;
    }
    ConsoleWrite("FIREWALL: ");
    WriteU64Dec(n);
    ConsoleWriteln(" active conntrack entries:");
    ConsoleWriteln("PROTO LOCAL                  PEER                   EXPIRY-TICK");
    for (u32 i = 0; i < n; ++i)
    {
        const auto& e = entries[i];
        ConsoleWrite(ProtoLabel(e.proto));
        ConsoleWriteChar(' ');
        WriteIpv4(e.local_ip);
        ConsoleWriteChar(':');
        WriteU64Dec(e.local_port);
        ConsoleWrite("    ");
        WriteIpv4(e.peer_ip);
        ConsoleWriteChar(':');
        WriteU64Dec(e.peer_port);
        ConsoleWrite("    ");
        WriteU64Dec(e.expiry_ticks);
        ConsoleWriteln("");
    }
}

void FirewallUsage()
{
    ConsoleWriteln("FIREWALL: usage:");
    ConsoleWriteln("  firewall list");
    ConsoleWriteln("  firewall stats");
    ConsoleWriteln("  firewall log");
    ConsoleWriteln("  firewall conntrack");
    ConsoleWriteln("  firewall add <in|out> <any|tcp|udp|icmp> <src/mask> <dst/mask> "
                   "<sport|sport-range|any> <dport|dport-range|any> <allow|deny>");
    ConsoleWriteln("  firewall del <idx>");
    ConsoleWriteln("  firewall toggle <idx>");
    ConsoleWriteln("  firewall default <in|out> <allow|deny>");
    ConsoleWriteln("  firewall reset");
    ConsoleWriteln("  firewall except                    list operator exceptions");
    ConsoleWriteln("  firewall except <seq>              allow the denial with that log sequence");
    ConsoleWriteln("  firewall except add <dir:proto:addr/mask:port>");
}

} // namespace

void CmdFirewall(u32 argc, char** argv)
{
    if (argc < 2 || StrEq(argv[1], "list") || StrEq(argv[1], "ls"))
    {
        FirewallList();
        return;
    }
    if (StrEq(argv[1], "stats"))
    {
        FirewallStats();
        return;
    }
    if (StrEq(argv[1], "log"))
    {
        FirewallLog();
        return;
    }
    if (StrEq(argv[1], "conntrack") || StrEq(argv[1], "ct"))
    {
        FirewallConntrack();
        return;
    }
    if (StrEq(argv[1], "reset"))
    {
        duetos::net::firewall::FwInit();
        ConsoleWriteln("FIREWALL: rule table reset; defaults=allow/allow");
        return;
    }
    if (StrEq(argv[1], "default"))
    {
        if (argc < 4)
        {
            FirewallUsage();
            return;
        }
        duetos::net::firewall::Direction dir;
        duetos::net::firewall::Action act;
        if (!ParseFwDirection(argv[2], &dir) || !ParseFwAction(argv[3], &act))
        {
            FirewallUsage();
            return;
        }
        duetos::net::firewall::FwSetDefaultPolicy(dir, act);
        ConsoleWrite("FIREWALL: default ");
        ConsoleWrite(DirectionLabel(dir));
        ConsoleWrite(" set to ");
        ConsoleWriteln(act == duetos::net::firewall::Action::Allow ? "allow" : "deny");
        return;
    }
    if (StrEq(argv[1], "del") || StrEq(argv[1], "remove"))
    {
        if (argc < 3)
        {
            FirewallUsage();
            return;
        }
        const i64 idx = ParseInt(argv[2]);
        if (idx < 0 || idx >= static_cast<i64>(duetos::net::firewall::kFwMaxRules))
        {
            ConsoleWriteln("FIREWALL: index out of range");
            return;
        }
        duetos::net::firewall::FwRemove(static_cast<u32>(idx));
        ConsoleWriteln("FIREWALL: rule removed");
        return;
    }
    if (StrEq(argv[1], "toggle"))
    {
        if (argc < 3)
        {
            FirewallUsage();
            return;
        }
        const i64 idx = ParseInt(argv[2]);
        if (idx < 0 || idx >= static_cast<i64>(duetos::net::firewall::kFwMaxRules))
        {
            ConsoleWriteln("FIREWALL: index out of range");
            return;
        }
        duetos::net::firewall::FwToggle(static_cast<u32>(idx));
        ConsoleWriteln("FIREWALL: rule toggled");
        return;
    }
    if (StrEq(argv[1], "add"))
    {
        if (argc < 9)
        {
            FirewallUsage();
            return;
        }
        duetos::net::firewall::Rule r{};
        if (!ParseFwDirection(argv[2], &r.dir))
        {
            ConsoleWriteln("FIREWALL: bad direction (expected in / out)");
            return;
        }
        if (!ParseFwProto(argv[3], &r.proto))
        {
            ConsoleWriteln("FIREWALL: bad protocol (expected any / tcp / udp / icmp)");
            return;
        }
        if (!ParseFwPrefix(argv[4], &r.src))
        {
            ConsoleWriteln("FIREWALL: bad src prefix");
            return;
        }
        if (!ParseFwPrefix(argv[5], &r.dst))
        {
            ConsoleWriteln("FIREWALL: bad dst prefix");
            return;
        }
        if (!ParseFwPortRange(argv[6], &r.src_port))
        {
            ConsoleWriteln("FIREWALL: bad src port range");
            return;
        }
        if (!ParseFwPortRange(argv[7], &r.dst_port))
        {
            ConsoleWriteln("FIREWALL: bad dst port range");
            return;
        }
        if (!ParseFwAction(argv[8], &r.action))
        {
            ConsoleWriteln("FIREWALL: bad action (expected allow / deny)");
            return;
        }
        const u32 idx = duetos::net::firewall::FwAdd(r);
        if (idx >= duetos::net::firewall::kFwMaxRules)
        {
            ConsoleWriteln("FIREWALL: rule table full");
            return;
        }
        ConsoleWrite("FIREWALL: rule added at index ");
        WriteU64Dec(idx);
        ConsoleWriteln("");
        return;
    }
    if (StrEq(argv[1], "except"))
    {
        namespace fw = duetos::net::firewall;

        // Bare `firewall except` lists what is currently excepted.
        // The whole verb already sits behind kCapNetAdmin at the
        // dispatch site (shell_dispatch.cpp), so a guest PE cannot
        // reach any of this — installing an exception is exactly the
        // "steer traffic" power that gate exists to withhold.
        if (argc < 3)
        {
            ConsoleWrite("FIREWALL EXCEPTIONS: ");
            WriteU64Dec(fw::FwExceptionCount());
            ConsoleWrite(" (");
            WriteU64Dec(fw::FwCmdlineSeededCount());
            ConsoleWriteln(" from boot cmdline)");
            fw::Rule snap[fw::kFwMaxRules];
            const u32 n = fw::FwSnapshot(snap, fw::kFwMaxRules);
            for (u32 i = 0; i < n; ++i)
            {
                if (!snap[i].active || !snap[i].exception)
                    continue;
                ConsoleWrite("  [");
                WriteU64Dec(i);
                ConsoleWrite("] ");
                ConsoleWrite(snap[i].dir == fw::Direction::Ingress ? "in " : "out ");
                WriteFwPrefix(snap[i].dir == fw::Direction::Ingress ? snap[i].src : snap[i].dst);
                ConsoleWrite(" dport ");
                WriteU64Dec(snap[i].dst_port.lo);
                ConsoleWrite("-");
                WriteU64Dec(snap[i].dst_port.hi);
                ConsoleWriteln("");
            }
            ConsoleWriteln("USAGE: FIREWALL EXCEPT [<seq> | ADD <dir:proto:addr/mask:port>]");
            return;
        }

        if (StrEq(argv[2], "add"))
        {
            if (argc < 4)
            {
                ConsoleWriteln("USAGE: FIREWALL EXCEPT ADD <dir:proto:addr/mask:port>");
                return;
            }
            u32 idx = 0;
            const u32 len = static_cast<u32>(duetos::core::StrLen(argv[3]));
            if (!fw::FwExceptionAdd(argv[3], len, &idx))
            {
                ConsoleWriteln("FIREWALL EXCEPT: BAD SPEC OR RULE TABLE FULL");
                ConsoleWriteln("  example: in:tcp:10.0.2.2/32:8080");
                return;
            }
            ConsoleWrite("FIREWALL EXCEPT: added at index ");
            WriteU64Dec(idx);
            ConsoleWriteln("");
            return;
        }

        // `firewall except <seq>` — promote a logged denial.
        u64 seq = 0;
        if (!ParseU64Str(argv[2], &seq))
        {
            ConsoleWriteln("FIREWALL EXCEPT: EXPECTED A DENIAL SEQUENCE OR 'ADD'");
            return;
        }
        u32 idx = 0;
        if (!fw::FwExceptionFromDenial(seq, &idx))
        {
            ConsoleWriteln("FIREWALL EXCEPT: NO SUCH DENIAL (aged out of the log?) OR TABLE FULL");
            return;
        }
        ConsoleWrite("FIREWALL EXCEPT: denial ");
        WriteU64Dec(seq);
        ConsoleWrite(" allowed via rule index ");
        WriteU64Dec(idx);
        ConsoleWriteln("");
        return;
    }
    FirewallUsage();
}

namespace
{

void WriteHexU8(u8 v)
{
    auto nibble = [](u8 n) -> char { return static_cast<char>(n < 10 ? '0' + n : 'a' + (n - 10)); };
    char buf[3] = {nibble(u8((v >> 4) & 0xF)), nibble(u8(v & 0xF)), '\0'};
    ConsoleWrite(buf);
}

void WriteBdAddr(const u8 bd[6])
{
    // BD_ADDR is little-endian on the wire; render the canonical
    // human form (high-byte-first colon-separated).
    for (i32 i = 5; i >= 0; --i)
    {
        WriteHexU8(bd[i]);
        if (i > 0)
            ConsoleWriteChar(':');
    }
}

void WriteHexU16(u16 v)
{
    WriteHexU8(u8((v >> 8) & 0xFF));
    WriteHexU8(u8(v & 0xFF));
}

const char* BtHidKindName(duetos::net::bluetooth::BtHidKind k)
{
    switch (k)
    {
    case duetos::net::bluetooth::BtHidKind::LeHogp:
        return "le-hogp";
    case duetos::net::bluetooth::BtHidKind::Classic:
        return "classic-hidp";
    case duetos::net::bluetooth::BtHidKind::None:
        break;
    }
    return "?";
}

void BtPrintBtusb()
{
    const auto s = duetos::drivers::usb::BtusbStatsRead();
    ConsoleWrite("  btusb transport: ");
    if (!s.online)
    {
        ConsoleWriteln("offline (run `bt probe`)");
        return;
    }
    ConsoleWrite("online slot=");
    WriteHexU16(s.slot_id);
    ConsoleWrite(" acl_in=");
    WriteHexU16(s.acl_in_ep);
    ConsoleWrite(" acl_out=");
    WriteHexU16(s.acl_out_ep);
    ConsoleWrite(" evt_in=");
    WriteHexU16(s.event_in_ep);
    ConsoleWriteln("");
    ConsoleWrite("    acl rx pkts=");
    WriteU64Dec(s.acl_packets_rx);
    ConsoleWrite(" bytes=");
    WriteU64Dec(s.acl_bytes_rx);
    ConsoleWrite(" short_drops=");
    WriteU64Dec(s.acl_short_drops);
    ConsoleWrite(" hci_cmds=");
    WriteU64Dec(s.hci_cmds_sent);
    ConsoleWrite(" acl tx pkts=");
    WriteU64Dec(s.acl_packets_tx);
    ConsoleWriteln("");
}

void BtPrintHidKeyboards()
{
    const u32 hid = duetos::net::bluetooth::BtHidConnectionCount();
    ConsoleWrite("  HID keyboards: ");
    WriteU64Dec(hid);
    if (hid == 0)
    {
        ConsoleWriteln(" (none connected)");
        return;
    }
    ConsoleWriteln("");
    for (u32 i = 0; i < duetos::net::bluetooth::kBtHidMaxConnections; ++i)
    {
        const auto c = duetos::net::bluetooth::BtHidConnectionAt(i);
        if (!c.live)
            continue;
        ConsoleWrite("    acl=");
        WriteHexU16(c.acl_handle);
        ConsoleWrite(" kind=");
        ConsoleWrite(BtHidKindName(c.kind));
        ConsoleWrite((c.kind == duetos::net::bluetooth::BtHidKind::Classic) ? " int_cid=" : " rpt_handle=");
        WriteHexU16(c.match_id);
        ConsoleWrite(" reports=");
        WriteU64Dec(c.reports_seen);
        ConsoleWriteln("");
    }
}

// "AA:BB:CC:DD:EE:FF" (most significant first, as printed) -> HCI order.
bool ParseBdAddrText(const char* s, u8 out_lsb_first[6])
{
    if (s == nullptr)
        return false;
    for (u32 i = 0; i < 6u; ++i)
    {
        u32 v = 0;
        for (u32 k = 0; k < 2u; ++k)
        {
            const char c = s[i * 3u + k];
            u32 d = 0;
            if (c >= '0' && c <= '9')
                d = static_cast<u32>(c - '0');
            else if (c >= 'a' && c <= 'f')
                d = static_cast<u32>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                d = static_cast<u32>(c - 'A' + 10);
            else
                return false;
            v = (v << 4) | d;
        }
        const char sep = s[i * 3u + 2u];
        if ((i < 5u && sep != ':') || (i == 5u && sep != '\0'))
            return false;
        out_lsb_first[5u - i] = static_cast<u8>(v);
    }
    return true;
}

bool ParseBtHandle(const char* s, u16* out)
{
    u64 v = 0;
    if (!ParseU64Str(s, &v) || v > 0x0EFFu)
        return false;
    *out = static_cast<u16>(v);
    return true;
}

void BtPrintHost()
{
    const auto s = duetos::net::bluetooth::BtHostStatsRead();
    ConsoleWrite("  host stack: ");
    if (!s.attached)
    {
        ConsoleWriteln("not attached (run `bt probe`)");
        return;
    }
    ConsoleWrite("le_links=");
    WriteU64Dec(s.le_links);
    ConsoleWrite(" smp_bonds=");
    WriteU64Dec(s.smp_bonds);
    ConsoleWrite(" ssp_bonds=");
    WriteU64Dec(s.ssp_bonds);
    ConsoleWrite(" bond_conflicts=");
    WriteU64Dec(s.bond_conflicts);
    ConsoleWrite(" hid_untrusted_drops=");
    WriteU64Dec(duetos::net::bluetooth::BtHidUnauthorizedDrops());
    ConsoleWriteln("");
    ConsoleWrite("    hci cmds queued=");
    WriteU64Dec(s.hci_cmds_queued);
    ConsoleWrite(" dropped=");
    WriteU64Dec(s.hci_cmds_dropped);
    ConsoleWrite(" timeouts=");
    WriteU64Dec(s.hci_cmd_timeouts);
    ConsoleWrite(" credits=");
    WriteU64Dec(s.hci_cmd_credits);
    ConsoleWriteln("");
    ConsoleWrite("    le acl ");
    if (!s.acl_configured)
    {
        ConsoleWriteln("buffers unknown (LE Read Buffer Size pending)");
        return;
    }
    ConsoleWrite("frag=");
    WriteU64Dec(s.acl_fragment_bytes);
    ConsoleWrite(" credits=");
    WriteU64Dec(s.acl_credits_free);
    ConsoleWrite("/");
    WriteU64Dec(s.acl_credits_total);
    ConsoleWrite(" sent=");
    WriteU64Dec(s.acl_packets_sent);
    ConsoleWrite(" waited=");
    WriteU64Dec(s.acl_packets_waited);
    ConsoleWrite(" rejected=");
    WriteU64Dec(s.acl_pdus_rejected);
    ConsoleWriteln("");
}

// `bt connect|confirm|passkey|host`. Returns true if argv[1] was one of
// them. Pairing answers and new connections admit an input device that
// can type into the system, so they need admin.
bool CmdBtHost(u32 argc, char** argv)
{
    if (argc < 2)
        return false;
    if (StrEq(argv[1], "host"))
    {
        BtPrintHost();
        return true;
    }
    if (StrEq(argv[1], "connect"))
    {
        if (!RequireAdmin("BT"))
            return true;
        duetos::net::bluetooth::LeAddress a{};
        a.type = (argc >= 4 && StrEq(argv[3], "random")) ? 1u : 0u;
        if (argc < 3 || !ParseBdAddrText(argv[2], a.addr) ||
            (argc >= 4 && !StrEq(argv[3], "random") && !StrEq(argv[3], "public")))
        {
            ConsoleWriteln("BT: usage: bt connect <AA:BB:CC:DD:EE:FF> [public|random]");
            return true;
        }
        ConsoleWriteln(duetos::net::bluetooth::BtHostConnect(a) ? "BT: connecting (pairing answers: `bt confirm`)"
                                                                : "BT: connect refused (host not attached / busy)");
        return true;
    }
    if (StrEq(argv[1], "confirm"))
    {
        if (!RequireAdmin("BT"))
            return true;
        u16 h = 0;
        const bool yes = argc >= 4 && StrEq(argv[3], "yes");
        const bool no = argc >= 4 && StrEq(argv[3], "no");
        if (argc < 4 || !ParseBtHandle(argv[2], &h) || (!yes && !no))
        {
            ConsoleWriteln("BT: usage: bt confirm <handle> yes|no");
            return true;
        }
        ConsoleWriteln(duetos::net::bluetooth::BtHostConfirm(h, yes)
                           ? "BT: answer delivered"
                           : "BT: no pairing on that handle is waiting for a confirmation");
        return true;
    }
    if (StrEq(argv[1], "passkey"))
    {
        if (!RequireAdmin("BT"))
            return true;
        u16 h = 0;
        u64 pk = 0;
        if (argc < 4 || !ParseBtHandle(argv[2], &h) || !ParseU64Str(argv[3], &pk) || pk > 999999u)
        {
            ConsoleWriteln("BT: usage: bt passkey <handle> <000000-999999>");
            return true;
        }
        ConsoleWriteln(duetos::net::bluetooth::BtHostPasskey(h, static_cast<u32>(pk))
                           ? "BT: passkey delivered"
                           : "BT: no pairing on that handle is waiting for a passkey");
        return true;
    }
    return false;
}

} // namespace

void CmdBt(u32 argc, char** argv)
{
    if (CmdBtHost(argc, argv))
        return;
    if (argc >= 2 && StrEq(argv[1], "probe"))
    {
        ConsoleWriteln("BT: probing for a USB Bluetooth controller...");
        const bool ok = duetos::drivers::usb::BtusbProbe();
        ConsoleWrite("BT: btusb probe ");
        ConsoleWriteln(ok ? "online (ACL RX pump started)" : "no controller found / bring-up failed");
        return;
    }

    const u32 count = duetos::net::bluetooth::BluetoothDiagAdapterCount();
    const bool show_events = (argc >= 2 && StrEq(argv[1], "events"));

    if (count == 0)
    {
        ConsoleWriteln("BT: no Bluetooth adapter registered");
        ConsoleWriteln("    (USB Bluetooth: declare class=0xE0/sub=0x01/prog=0x01)");
        ConsoleWriteln("    (run `bt probe` to bring up an attached USB Bluetooth controller)");
        BtPrintBtusb();
        BtPrintHidKeyboards();
        return;
    }

    ConsoleWrite("BT: ");
    WriteU64Dec(count);
    ConsoleWriteln(" adapter(s)");

    for (u32 i = 0; i < duetos::net::bluetooth::kBluetoothMaxAdapters; ++i)
    {
        const auto& a = duetos::net::bluetooth::BluetoothDiagAdapter(i);
        if (!a.live)
            continue;
        ConsoleWrite("  [");
        WriteU64Dec(i);
        ConsoleWrite("] transport=");
        ConsoleWrite(duetos::net::bluetooth::BluetoothTransportName(a.transport));
        ConsoleWrite(" name=\"");
        ConsoleWrite(a.name);
        ConsoleWrite("\" mfr=");
        WriteHexU16(a.manufacturer_id);
        ConsoleWrite(" hci=");
        WriteHexU8(a.hci_version);
        ConsoleWrite(" lmp=");
        WriteHexU8(a.lmp_version);
        ConsoleWrite(" bdaddr=");
        if (a.bd_addr_valid)
            WriteBdAddr(a.bd_addr);
        else
            ConsoleWrite("?");
        ConsoleWriteln("");
        ConsoleWrite("       events=");
        WriteU64Dec(a.events_seen);
        ConsoleWrite(" cc=");
        WriteU64Dec(a.cmd_complete_seen);
        ConsoleWrite(" cs=");
        WriteU64Dec(a.cmd_status_seen);
        ConsoleWrite(" disc=");
        WriteU64Dec(a.disconnection_seen);
        ConsoleWrite(" le=");
        WriteU64Dec(a.le_meta_seen);
        ConsoleWrite(" unknown=");
        WriteU64Dec(a.unknown_seen);
        ConsoleWrite(" overflow=");
        WriteU64Dec(a.ring_overflows);
        ConsoleWriteln("");

        if (show_events)
        {
            const u32 fill = duetos::net::bluetooth::BluetoothDiagEventRingFill(i);
            ConsoleWrite("       events ring (");
            WriteU64Dec(fill);
            ConsoleWriteln("):");
            for (u32 e = 0; e < fill; ++e)
            {
                const auto& r = duetos::net::bluetooth::BluetoothDiagEventRingAt(i, e);
                ConsoleWrite("         seq=");
                WriteU64Dec(r.sequence);
                ConsoleWrite(" code=");
                WriteHexU8(r.event_code);
                ConsoleWrite(" plen=");
                WriteU64Dec(r.parameter_total_length);
                if (r.command_opcode != 0)
                {
                    ConsoleWrite(" opcode=");
                    WriteHexU16(r.command_opcode);
                }
                if (r.le_subevent != 0)
                {
                    ConsoleWrite(" le_sub=");
                    WriteHexU8(r.le_subevent);
                }
                if (r.event_code == duetos::net::bluetooth::kEvtCommandStatus)
                {
                    ConsoleWrite(" status=");
                    WriteHexU8(r.status);
                }
                ConsoleWriteln("");
            }
        }
    }

    BtPrintBtusb();
    BtPrintHidKeyboards();

    if (!show_events)
    {
        ConsoleWriteln("  (try `bt events` to dump per-adapter event ring, `bt probe` to bring up btusb)");
        ConsoleWriteln("  (`bt host` stack state; `bt connect <addr>`, `bt confirm <handle> yes|no`, "
                       "`bt passkey <handle> <n>` to pair)");
    }
}

// ---------------------------------------------------------------------------
// Live IPv6 Neighbor Cache, NFSv3 Transport, & IPP/USB Print Spooler Commands
// ---------------------------------------------------------------------------

void CmdNetIpv6(const char* args)
{
    char sub[32] = {};
    (void)NextArgToken(args, sub, sizeof(sub));
    if (sub[0] != '\0' && !StrEq(sub, "status") && !StrEq(sub, "ndp") && !StrEq(sub, "cache"))
    {
        ConsoleWriteln("IPV6: usage: ipv6 [status|ndp]");
        return;
    }

    const auto s = duetos::net::Ipv6StatsRead();
    ConsoleWrite("IPV6 RX:        pkts=");
    WriteU64Dec(s.rx_packets);
    ConsoleWrite(" icmpv6=");
    WriteU64Dec(s.rx_icmpv6);
    ConsoleWrite(" udp=");
    WriteU64Dec(s.rx_udp);
    ConsoleWrite(" tcp=");
    WriteU64Dec(s.rx_tcp);
    ConsoleWriteln("");
    ConsoleWrite("IPV6 EXT/DROP:  ext=");
    WriteU64Dec(s.rx_ext_headers);
    ConsoleWrite(" ext_drop=");
    WriteU64Dec(s.rx_ext_dropped);
    ConsoleWrite(" frag_drop=");
    WriteU64Dec(s.rx_frag_dropped);
    ConsoleWrite(" bad_len=");
    WriteU64Dec(s.rx_bad_length);
    ConsoleWriteln("");
    ConsoleWrite("IPV6 ND/TX:     ns_rx=");
    WriteU64Dec(s.nd_solicit_rx);
    ConsoleWrite(" na_tx=");
    WriteU64Dec(s.nd_advert_tx);
    ConsoleWrite(" udp_tx=");
    WriteU64Dec(s.tx_udp);
    ConsoleWrite(" tx_fail=");
    WriteU64Dec(s.tx_failures);
    ConsoleWriteln("");

    const u64 iface_count = duetos::net::InterfaceCount();
    for (u64 i = 0u; i < iface_count; ++i)
    {
        const u32 idx = static_cast<u32>(i);
        if (!duetos::net::InterfaceIsBound(idx))
            continue;
        const auto ll6 = duetos::net::Ipv6InterfaceLinkLocal(idx);
        const auto snm_ip = duetos::net::ipv6::DeriveSolicitedNodeMulticastIp(ll6);
        const auto snm_mac = duetos::net::ipv6::DeriveSolicitedNodeMulticastMac(ll6);
        ConsoleWrite("  net");
        WriteU64Dec(idx);
        ConsoleWrite(" ll=");
        WriteIpv6(ll6);
        ConsoleWrite(" snm=");
        WriteIpv6(snm_ip);
        ConsoleWrite(" mcast=");
        WriteMac(snm_mac.octets);
        ConsoleWriteln("");
    }

    const auto ns = duetos::net::ipv6::GlobalNdpStats();
    ConsoleWrite("NDP CACHE:      live=");
    WriteU64Dec(duetos::net::ipv6::GlobalNdpLiveCount());
    ConsoleWrite("/");
    WriteU64Dec(duetos::net::ipv6::kMaxNdpEntries);
    ConsoleWrite(" hits=");
    WriteU64Dec(ns.lookups_hit);
    ConsoleWrite(" misses=");
    WriteU64Dec(ns.lookups_miss);
    ConsoleWrite(" evict=");
    WriteU64Dec(ns.evictions);
    ConsoleWrite(" bad=");
    WriteU64Dec(ns.malformed_dropped);
    ConsoleWriteln("");
    PrintIpv6NdpEntries();
}

void CmdIpv6(u32 argc, char** argv)
{
    char arg_buf[128] = {};
    JoinArgvTail(argc, argv, 1u, arg_buf, sizeof(arg_buf));
    CmdNetIpv6(arg_buf);
}

void CmdNetNfs(const char* args)
{
    char sub[32] = {};
    const char* rest = NextArgToken(args, sub, sizeof(sub));
    if (sub[0] == '\0' || StrEq(sub, "status"))
    {
        const u32 count = duetos::net::nfs::NfsMountCount();
        ConsoleWrite("NFS: ");
        WriteU64Dec(count);
        ConsoleWrite("/");
        WriteU64Dec(duetos::net::nfs::kNfsMaxMounts);
        ConsoleWriteln(" active NFSv3 mount(s)");
        if (count == 0u)
        {
            ConsoleWriteln("  (no active mounts; run `nfs probe <ipv4>` to query Portmapper v2)");
            return;
        }
        for (u32 slot = 0u; slot < duetos::net::nfs::kNfsMaxMounts; ++slot)
        {
            const u32 h = duetos::net::nfs::NfsMountHandleAt(slot);
            if (h == duetos::net::nfs::kNfsInvalidHandle)
                continue;
            const duetos::net::nfs::NfsMountInfo* m = duetos::net::nfs::NfsGetMount(h);
            if (m == nullptr || !m->in_use)
                continue;
            ConsoleWrite("  [");
            WriteU64Dec(h);
            ConsoleWrite("] ");
            ConsoleWrite(m->name);
            ConsoleWrite(" on ");
            ConsoleWrite(m->mount_point);
            ConsoleWrite("  server=");
            ConsoleWrite(m->server);
            ConsoleWrite(":");
            ConsoleWrite(m->export_path);
            ConsoleWrite(m->read_only ? " (ro)" : " (rw)");
            ConsoleWrite(" xid=");
            WriteU64Dec(m->client.next_xid);
            ConsoleWrite(" last_nfs=");
            WriteU64Dec(m->client.last_nfs_stat);
            ConsoleWriteln("");
        }
        return;
    }

    if (StrEq(sub, "probe"))
    {
        char ip_tok[48] = {};
        (void)NextArgToken(rest, ip_tok, sizeof(ip_tok));
        duetos::net::Ipv4Address server_ip{};
        if (ip_tok[0] == '\0' || !ParseIpv4(ip_tok, &server_ip))
        {
            ConsoleWriteln("NFS: usage: nfs probe <ipv4>");
            return;
        }
        u32 iface_index = duetos::net::kInvalidNetInterfaceIndex;
        duetos::net::Ipv4InterfaceConfig cfg{};
        if (!duetos::net::Ipv4ConfigForTargetRead(server_ip, &iface_index, &cfg))
        {
            ConsoleWrite("NFS PROBE: no configured interface can route ");
            WriteIpv4(server_ip);
            ConsoleWriteln("");
            return;
        }
        ConsoleWrite("NFS PROBE: querying Portmapper v2 on ");
        WriteIpv4(server_ip);
        ConsoleWrite(" via net");
        WriteU64Dec(iface_index);
        ConsoleWriteln(" ...");
#if !defined(DUETOS_HOST_TEST)
        const duetos::net::nfs::NfsNetOps ops = duetos::net::nfs::MakeKernelNfsNetOps();
        duetos::net::nfs::NfsTransportConfig tcfg{};
        tcfg.timeout_ticks = 100u; // 1.0 s bounded probe
        tcfg.max_retransmits = 1u;
        tcfg.use_tcp = true;
        tcfg.portmap_port = duetos::net::nfs::kPortmapDefaultPort;

        u16 nfs_port = 0u;
        const bool nfs_ok = duetos::net::nfs::NfsPortmapGetPort(ops, server_ip, tcfg, duetos::net::nfs::kNfsProgram,
                                                                duetos::net::nfs::kNfsVersion3, true, &nfs_port);
        u16 mnt_port = 0u;
        const bool mnt_ok = duetos::net::nfs::NfsPortmapGetPort(ops, server_ip, tcfg, duetos::net::nfs::kMountProgram,
                                                                duetos::net::nfs::kMountVersion3, true, &mnt_port);

        ConsoleWrite("  NFSv3   (prog 100003 v3 tcp): ");
        if (nfs_ok)
        {
            ConsoleWrite("port ");
            WriteU64Dec(nfs_port);
            ConsoleWriteln("");
        }
        else
        {
            ConsoleWriteln("unreachable/unregistered");
        }
        ConsoleWrite("  MOUNTv3 (prog 100005 v3 tcp): ");
        if (mnt_ok)
        {
            ConsoleWrite("port ");
            WriteU64Dec(mnt_port);
            ConsoleWriteln("");
        }
        else
        {
            ConsoleWriteln("unreachable/unregistered");
        }
#else
        ConsoleWriteln("NFS PROBE: kernel socket backend unavailable in host test mode");
#endif
        return;
    }

    ConsoleWriteln("NFS: usage: nfs <status|probe <ipv4>>");
}

void CmdNetNfs(u32 argc, char** argv)
{
    char arg_buf[128] = {};
    JoinArgvTail(argc, argv, 1u, arg_buf, sizeof(arg_buf));
    CmdNetNfs(arg_buf);
}

void CmdNetPrint(const char* args)
{
    char sub[32] = {};
    (void)NextArgToken(args, sub, sizeof(sub));

    if (sub[0] == '\0' || StrEq(sub, "status"))
    {
        const auto s = duetos::net::spooler::SpoolerGetStats();
        const auto uvc = duetos::net::spooler::UvcRingGetStats();
        ConsoleWrite("PRINT: printers=");
        WriteU64Dec(s.printers_attached);
        ConsoleWrite("/");
        WriteU64Dec(duetos::net::spooler::kSpoolerMaxPrinters);
        ConsoleWrite("  active_jobs=");
        WriteU64Dec(s.active_jobs);
        ConsoleWrite("/");
        WriteU64Dec(duetos::net::spooler::kSpoolerMaxJobs);
        ConsoleWriteln("");
        ConsoleWrite("       ipp handled=");
        WriteU64Dec(s.ipp_requests_handled);
        ConsoleWrite(" rejected=");
        WriteU64Dec(s.ipp_requests_rejected);
        ConsoleWrite("  jobs submitted=");
        WriteU64Dec(s.jobs_submitted);
        ConsoleWrite(" completed=");
        WriteU64Dec(s.jobs_completed);
        ConsoleWrite(" canceled=");
        WriteU64Dec(s.jobs_canceled);
        ConsoleWriteln("");
        ConsoleWrite("       usb chunks=");
        WriteU64Dec(s.chunks_delivered);
        ConsoleWrite(" bytes=");
        WriteU64Dec(s.bytes_delivered);
        ConsoleWrite(" backpressure=");
        WriteU64Dec(s.sink_backpressure_events);
        ConsoleWrite(" resets=");
        WriteU64Dec(s.soft_resets);
        ConsoleWriteln("");
        ConsoleWrite("       uvc ring queued=");
        WriteU64Dec(uvc.queued_frames);
        ConsoleWrite("/");
        WriteU64Dec(duetos::net::spooler::kUvcRingSlots);
        ConsoleWrite(" completed=");
        WriteU64Dec(uvc.frames_completed);
        ConsoleWrite(" dropped_err=");
        WriteU64Dec(uvc.frames_dropped_error);
        ConsoleWriteln("");
        return;
    }

    if (StrEq(sub, "jobs"))
    {
        const auto s = duetos::net::spooler::SpoolerGetStats();
        ConsoleWrite("PRINT JOBS: active=");
        WriteU64Dec(s.active_jobs);
        ConsoleWrite(" submitted=");
        WriteU64Dec(s.jobs_submitted);
        ConsoleWrite(" completed=");
        WriteU64Dec(s.jobs_completed);
        ConsoleWrite(" canceled=");
        WriteU64Dec(s.jobs_canceled);
        ConsoleWriteln("");

        const u32 max_id = (s.jobs_submitted > duetos::net::spooler::kSpoolerMaxJobs)
                               ? s.jobs_submitted
                               : duetos::net::spooler::kSpoolerMaxJobs;
        const u32 min_id = (max_id > 64u) ? (max_id - 63u) : 1u;
        const u32 span = (max_id >= min_id) ? (max_id - min_id + 1u) : 0u;
        u32 shown = 0u;
        for (u32 n = 0u; n < span; ++n)
        {
            const u32 id = min_id + n;
            duetos::net::spooler::SpoolJobInfo info{};
            if (!duetos::net::spooler::SpoolerGetJobInfo(id, &info))
                continue;
            ConsoleWrite("  [#");
            WriteU64Dec(info.job_id);
            ConsoleWrite("] printer=");
            WriteU64Dec(info.printer_idx);
            ConsoleWrite(" state=");
            ConsoleWrite(SpoolJobStateLabel(info.state));
            ConsoleWrite(" copies=");
            WriteI64Dec(info.copies);
            ConsoleWrite(" bytes=");
            WriteU64Dec(info.delivered_bytes);
            ConsoleWrite("/");
            WriteU64Dec(info.payload_len);
            ConsoleWrite(" chunks=");
            WriteU64Dec(info.chunks_delivered);
            ConsoleWrite(" name=\"");
            ConsoleWrite(info.job_name);
            ConsoleWrite("\" fmt=");
            ConsoleWriteln(info.document_format);
            ++shown;
        }
        if (shown == 0u)
        {
            ConsoleWriteln("  (no spooled print jobs)");
        }
        return;
    }

    ConsoleWriteln("PRINT: usage: print <status|jobs>");
}

void CmdNetPrint(u32 argc, char** argv)
{
    char arg_buf[128] = {};
    JoinArgvTail(argc, argv, 1u, arg_buf, sizeof(arg_buf));
    CmdNetPrint(arg_buf);
}

namespace
{

// 64 hex characters -> 32 bytes. Returns false on any other length or a non-hex character.
bool WgParseHexKey(const char* s, duetos::u8 out[32])
{
    for (u32 i = 0; i < 32; ++i)
    {
        duetos::u8 v = 0;
        for (u32 n = 0; n < 2; ++n)
        {
            const char c = s[i * 2 + n];
            duetos::u8 d;
            if (c >= '0' && c <= '9')
                d = static_cast<duetos::u8>(c - '0');
            else if (c >= 'a' && c <= 'f')
                d = static_cast<duetos::u8>(10 + c - 'a');
            else if (c >= 'A' && c <= 'F')
                d = static_cast<duetos::u8>(10 + c - 'A');
            else
                return false;
            v = static_cast<duetos::u8>((v << 4) | d);
        }
        out[i] = v;
    }
    return s[64] == '\0';
}

// "a.b.c.d/len" -> prefix + length. A bare address means /32.
bool WgParseCidr(const char* s, duetos::net::Ipv4Address* ip, duetos::u8* len)
{
    char addr[20] = {};
    u32 n = 0;
    while (s[n] != '\0' && s[n] != '/' && n < sizeof(addr) - 1)
    {
        addr[n] = s[n];
        ++n;
    }
    if (!ParseIpv4(addr, ip))
        return false;
    *len = 32;
    if (s[n] == '/')
    {
        u16 v = 0;
        if (!ParseU16Decimal(s + n + 1, &v) || v > 32)
            return false;
        *len = static_cast<duetos::u8>(v);
    }
    else if (s[n] != '\0')
        return false;
    return true;
}

bool WgRequireAdmin()
{
    if (ShellLineIsAdmin())
        return true;
    ConsoleWriteln("WG: DENIED (admin role required)");
    return false;
}

} // namespace

// wg status | new PORT | peer IF PUBKEY64HEX IPV4 PORT CIDR | up IF [L2IFACE] | down | del IF
// The private key is generated in-kernel and never printed; the public key is shown as hex.
// The UDP transport is off until `wg up`.
void CmdWg(u32 argc, char** argv)
{
    namespace wgn = duetos::net::wireguard;
    const char* sub = (argc >= 2) ? argv[1] : "status";
    if (StrEq(sub, "status"))
    {
        const auto st = wgn::StatsRead();
        const auto us = duetos::net::wg_udp::WgUdpStatsRead();
        // The public key is the secret input to a handshake's mac1, and the peer endpoints identify
        // the remote side: both are admin-only; everyone else sees counts and session state.
        const bool admin = ShellLineIsAdmin();
        ConsoleWrite("WG: transport ");
        ConsoleWriteln(duetos::net::wg_udp::WgUdpActive() ? "UP" : "off");
        for (u32 i = 0; i < wgn::kWgMaxInterfaces; ++i)
        {
            duetos::u8 pub[wgn::kWgKeyBytes];
            if (!wgn::GetInterfacePublicKey(i, pub))
                continue;
            ConsoleWrite("  wg");
            WriteU64Dec(i);
            ConsoleWrite(" port ");
            WriteU64Dec(wgn::InterfaceListenPort(i));
            if (admin)
            {
                ConsoleWrite(" pub ");
                for (u32 k = 0; k < wgn::kWgKeyBytes; ++k)
                    WriteU64Hex(pub[k], 2);
            }
            else
            {
                ConsoleWrite(" pub (admin only)");
            }
            ConsoleWriteChar('\n');
            for (u32 p = 0; p < wgn::kWgMaxPeersPerInterface; ++p)
            {
                duetos::net::Ipv4Address ep{};
                duetos::u16 ep_port = 0;
                if (!wgn::GetPeerEndpoint(i, p, &ep, &ep_port))
                    continue;
                ConsoleWrite("    peer ");
                WriteU64Dec(p);
                if (admin)
                {
                    ConsoleWrite(" endpoint ");
                    WriteIpv4(ep);
                    ConsoleWriteChar(':');
                    WriteU64Dec(ep_port);
                }
                ConsoleWrite(wgn::PeerHasActiveSession(i, p) ? " session UP\n" : " no session\n");
            }
        }
        ConsoleWrite("  hs_tx=");
        WriteU64Dec(st.handshakes_init_tx);
        ConsoleWrite(" hs_rx=");
        WriteU64Dec(st.handshakes_init_rx);
        ConsoleWrite(" tx=");
        WriteU64Dec(st.transport_tx);
        ConsoleWrite(" rx=");
        WriteU64Dec(st.transport_rx);
        ConsoleWrite(" replay_drops=");
        WriteU64Dec(st.replay_drops);
        ConsoleWrite(" allowed_ip_drops=");
        WriteU64Dec(st.allowed_ip_drops);
        ConsoleWrite("\n  udp: queued=");
        WriteU64Dec(us.rx_queued);
        ConsoleWrite(" dropped=");
        WriteU64Dec(us.rx_dropped);
        ConsoleWrite(" tx=");
        WriteU64Dec(us.tx_sent);
        ConsoleWrite(" inner_in=");
        WriteU64Dec(us.inner_delivered);
        ConsoleWrite(" egress=");
        WriteU64Dec(us.egress_queued);
        ConsoleWriteChar('\n');
        return;
    }
    if (!WgRequireAdmin())
        return;
    if (StrEq(sub, "new") && argc >= 3)
    {
        u16 port = 0;
        if (!ParseU16Decimal(argv[2], &port) || port == 0)
        {
            ConsoleWriteln("WG: new: bad port");
            return;
        }
        const duetos::i32 id = wgn::CreateInterfaceGenerated(port);
        if (id < 0)
        {
            ConsoleWriteln("WG: new: failed (no free slot or entropy pool not seeded)");
            return;
        }
        ConsoleWrite("WG: created wg");
        WriteU64Dec(static_cast<u64>(id));
        ConsoleWriteln(" (see `wg status` for the public key)");
        return;
    }
    if (StrEq(sub, "peer") && argc >= 7)
    {
        u64 id = 0;
        u16 port = 0;
        duetos::u8 key[wgn::kWgKeyBytes];
        duetos::net::Ipv4Address ep{};
        duetos::net::Ipv4Address allowed{};
        duetos::u8 plen = 0;
        if (!ParseU64Str(argv[2], &id) || id >= wgn::kWgMaxInterfaces || !WgParseHexKey(argv[3], key) ||
            !ParseIpv4(argv[4], &ep) || !ParseU16Decimal(argv[5], &port) || !WgParseCidr(argv[6], &allowed, &plen))
        {
            ConsoleWriteln("WG: peer: usage wg peer IF PUBKEY64HEX ENDPOINT_IPV4 PORT ALLOWED_CIDR");
            return;
        }
        const duetos::i32 peer = wgn::AddPeer(static_cast<u32>(id), key, nullptr, ep, port);
        if (peer < 0)
        {
            ConsoleWriteln("WG: peer: failed");
            return;
        }
        if (!wgn::AddAllowedIp4(static_cast<u32>(id), static_cast<u32>(peer), allowed, plen))
        {
            // A peer with no AllowedIPs would be a half-configured entry; do not leave it behind.
            (void)wgn::RemovePeer(static_cast<u32>(id), static_cast<u32>(peer));
            ConsoleWriteln("WG: peer: failed (allowed-ip rejected, peer removed)");
            return;
        }
        ConsoleWrite("WG: peer ");
        WriteU64Dec(static_cast<u64>(peer));
        ConsoleWriteln(" added");
        return;
    }
    if (StrEq(sub, "up") && argc >= 3)
    {
        u64 id = 0;
        if (!ParseU64Str(argv[2], &id) || id >= wgn::kWgMaxInterfaces)
        {
            ConsoleWriteln("WG: up: bad interface");
            return;
        }
        u32 l2 = duetos::net::kInvalidNetInterfaceIndex;
        if (argc >= 4)
        {
            u64 v = 0;
            if (!ParseU64Str(argv[3], &v))
            {
                ConsoleWriteln("WG: up: bad L2 interface");
                return;
            }
            l2 = static_cast<u32>(v);
        }
        else
        {
            duetos::net::Ipv4InterfaceConfig cfg{};
            if (!duetos::net::ActiveIpv4ConfigRead(&l2, &cfg))
            {
                ConsoleWriteln("WG: up: no configured network interface");
                return;
            }
        }
        ConsoleWriteln(duetos::net::wg_udp::WgUdpStart(l2, static_cast<u32>(id))
                           ? "WG: transport UP"
                           : "WG: up: failed (port unusable/taken, or a transport is already active)");
        return;
    }
    if (StrEq(sub, "down"))
    {
        duetos::net::wg_udp::WgUdpStop();
        ConsoleWriteln("WG: transport stopped");
        return;
    }
    if (StrEq(sub, "del") && argc >= 3)
    {
        u64 id = 0;
        if (!ParseU64Str(argv[2], &id) || id >= wgn::kWgMaxInterfaces)
        {
            ConsoleWriteln("WG: del: bad interface");
            return;
        }
        (void)duetos::net::wg_udp::WgUdpStopIface(static_cast<u32>(id));
        ConsoleWriteln(wgn::DestroyInterface(static_cast<u32>(id)) ? "WG: interface destroyed"
                                                                   : "WG: del: no such interface");
        return;
    }
    ConsoleWriteln("WG: usage: wg status | new PORT | peer IF PUBKEY64HEX IPV4 PORT CIDR | up IF [L2] | down | del IF");
}

} // namespace duetos::core::shell::internal
