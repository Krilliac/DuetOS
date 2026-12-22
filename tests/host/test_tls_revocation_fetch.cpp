// Covers: kernel/net/tls_revocation_net.cpp - the name lookup of a revocation fetch. A failed fetch ends as
// "unavailable" and policy then lets the connection go on, so a lookup that was merely pushed out must be asked again:
//   - superseded lookups are repeated, a bounded number of times and inside one time budget, and each one goes to the
//     resolver of that moment;
//   - "no such name" is an answer and ends the fetch at once;
//   - Stop, a logout or the browser's own deadline (TlsSocketInterrupted) end the lookup and the wait for the reply.
// The TU and the HTTP client are real; the stack and socket calls below are scripted. Time passes only in them.

#include "debug/probes.h"
#include "host_test_helper.h"
#include "net/http.h"
#include "net/socket.h"
#include "net/stack.h"
#include "net/stream_poll.h"
#include "net/tls_revocation.h"
#include "net/tls_socket.h"
#include "sched/sched.h"
#include "time/tick.h"
#include "time/timekeeper.h"

#include <algorithm>
#include <cstring>
#include <string_view>
#include <vector>

using namespace duetos;

namespace
{

enum class Step : u8
{
    Answer,
    Superseded,
    SupersededLate, // after two silent seconds
    Rebound,        // superseded because the interface came back on another network
    NoSuchName,
    Silent,
    NotSent,
};

constexpr u64 kNever = ~u64(0);

std::vector<Step> g_script; // one step per lookup; the last one repeats
u32 g_lookups = 0;
u64 g_asked_at = 0;
u8 g_network = 0; // the interface index, and the last octet of its resolver
u64 g_stop_at = kNever;
bool g_server_silent = false;
u64 g_recv_timeout = 0;
usize g_reply_sent = 0;
u32 g_connects = 0;
net::tls::RevocationFetchFn g_fetch = nullptr;

u64 Now()
{
    return time::g_host_ticks;
}

void Pass(u64 ticks)
{
    time::g_host_ticks += ticks;
}

Step StepOf(u64 lookup)
{
    return g_script[lookup < g_script.size() ? lookup : g_script.size() - 1];
}

// Now() is the time the fetch took afterwards.
bool Fetch(std::vector<Step> script, u64 stop_at = kNever, bool server_silent = false)
{
    g_script = std::move(script);
    g_lookups = 0;
    g_network = 0;
    g_stop_at = stop_at;
    g_server_silent = server_silent;
    g_recv_timeout = 0;
    g_reply_sent = 0;
    g_connects = 0;
    time::g_host_ticks = 0;
    u8 body[64];
    u32 len = 0;
    return g_fetch("http://crl.example/ca.crl", nullptr, 0, nullptr, body, sizeof(body), &len, nullptr) && len == 3 &&
           std::memcmp(body, "crl", 3) == 0;
}

} // namespace

namespace duetos::net
{

bool ActiveIpv4ConfigRead(u32* out_iface_index, Ipv4InterfaceConfig* out_config, Ipv4ConfigRequirement)
{
    *out_iface_index = g_network;
    *out_config = Ipv4InterfaceConfig{};
    out_config->dns = Ipv4Address{{10, 0, 2, g_network}};
    return true;
}

void NetDnsQueryCancel(DnsQueryReceipt* receipt)
{
    *receipt = kInvalidDnsQueryReceipt;
}

bool NetDnsQueryA(u32 iface_index, Ipv4Address resolver, const char* name, DnsQueryReceipt* out_receipt)
{
    EXPECT_TRUE(std::strcmp(name, "crl.example") == 0);
    EXPECT_EQ(iface_index, u32(g_network));
    EXPECT_EQ(resolver.octets[3], g_network);
    *out_receipt = kInvalidDnsQueryReceipt;
    g_asked_at = Now();
    const Step step = StepOf(g_lookups++);
    if (step == Step::NotSent)
        return false;
    out_receipt->binding = NetInterfaceBinding{0, 1};
    out_receipt->transaction = g_lookups;
    return true;
}

DnsResult NetDnsResultWait(DnsQueryReceipt receipt, u64 max_ticks)
{
    DnsResult r{};
    switch (StepOf(receipt.transaction - 1))
    {
    case Step::Answer:
        r.resolved = true;
        r.ip = Ipv4Address{{198, 51, 100, 7}};
        break;
    case Step::Rebound:
        g_network = 1;
        r.superseded = true;
        break;
    case Step::Superseded:
        r.superseded = true;
        break;
    case Step::SupersededLate:
        r.superseded = Now() - g_asked_at >= 200;
        break;
    case Step::NoSuchName:
        r.superseded = true;
        r.no_such_name = true;
        break;
    default:
        break;
    }
    if (!r.resolved && !r.superseded)
        Pass(max_ticks); // a decided lookup returns at once, as the stack's does
    return r;
}

i32 SocketAlloc(u16, u16)
{
    return 1;
}
void SocketRelease(u32) {}
void SocketSetTcpNodelay(u32, bool) {}
void SocketSetRecvTimeout(u32, u64 ticks)
{
    g_recv_timeout = ticks;
}
bool SocketConnect(u32, Ipv4Address peer_ip, u16 peer_port)
{
    ++g_connects;
    return peer_ip.octets[3] == 7 && peer_port == 80;
}
i64 SocketSendStream(u32, const u8*, u32 len)
{
    return i64(len);
}
i64 SocketRecvStream(u32, u8* buf, u32 len)
{
    if (g_server_silent)
    {
        EXPECT_TRUE(g_recv_timeout != 0); // it would park for good
        Pass(g_recv_timeout);
        return kStreamRecvTimedOut;
    }
    constexpr std::string_view kReply = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ncrl";
    const usize n = std::min<usize>(len, kReply.size() - g_reply_sent);
    std::memcpy(buf, kReply.data() + g_reply_sent, n);
    g_reply_sent += n;
    return i64(n);
}

} // namespace duetos::net

namespace duetos::sched
{

void SchedSleepTicks(u64 ticks)
{
    Pass(ticks);
}

} // namespace duetos::sched

namespace duetos::debug
{

void ProbeFire(ProbeId, u64, u64) {}

} // namespace duetos::debug

namespace duetos::net::tls
{

TlsRevocationConfig TlsRevocationDefaultConfig()
{
    return TlsRevocationConfig{};
}
void TlsRevocationConfigure(const TlsRevocationConfig& cfg)
{
    g_fetch = cfg.fetch;
}
const TlsRevocationChecker* TlsRevocationGetChecker()
{
    return nullptr;
}
bool TlsSocketSetRevocationChecker(const TlsRevocationChecker*)
{
    return true;
}
bool TlsSocketInterrupted()
{
    return Now() >= g_stop_at;
}

} // namespace duetos::net::tls

namespace duetos::time
{

u64 RealtimeUnixFloored()
{
    return 1;
}

} // namespace duetos::time

int main()
{
    net::tls::TlsRevocationInstallDefault();
    ASSERT_TRUE(g_fetch != nullptr);

    EXPECT_TRUE(Fetch({Step::Answer}));
    EXPECT_EQ(g_lookups, 1u);
    EXPECT_EQ(Now(), 0u); // an answer that is there costs no tick

    EXPECT_TRUE(Fetch({Step::Superseded, Step::Answer}));
    EXPECT_EQ(g_lookups, 2u);
    EXPECT_TRUE(Fetch({Step::Superseded, Step::Superseded, Step::Answer}));
    EXPECT_EQ(g_lookups, 3u);

    // Bounded: a process that keeps winning cannot hold the handshake.
    EXPECT_FALSE(Fetch({Step::Superseded}));
    EXPECT_EQ(g_lookups, 5u); // kDnsRetryRevocation: four repeats
    EXPECT_EQ(g_connects, 0u);

    // The repeat goes to the resolver of the network the interface is on by then.
    EXPECT_TRUE(Fetch({Step::Rebound, Step::Answer}));
    EXPECT_EQ(g_lookups, 2u);

    EXPECT_FALSE(Fetch({Step::NoSuchName}));
    EXPECT_EQ(g_lookups, 1u);
    EXPECT_FALSE(Fetch({Step::NotSent}));
    EXPECT_EQ(g_lookups, 1u);

    // Three seconds for an answer, four and a half in all however often the lookup is pushed out.
    EXPECT_FALSE(Fetch({Step::Silent}));
    EXPECT_EQ(Now(), 300u);
    EXPECT_FALSE(Fetch({Step::Superseded, Step::Silent}));
    EXPECT_EQ(g_lookups, 2u);
    EXPECT_TRUE(Now() > 300u && Now() <= 450u);
    EXPECT_FALSE(Fetch({Step::SupersededLate}));
    EXPECT_EQ(g_lookups, 3u);
    EXPECT_EQ(Now(), 450u);

    // Stop ends the lookup at once and the wait for a silent server within one poll.
    EXPECT_FALSE(Fetch({Step::Silent}, 40));
    EXPECT_EQ(Now(), 40u);
    EXPECT_EQ(g_lookups, 1u);
    EXPECT_EQ(g_connects, 0u);
    EXPECT_FALSE(Fetch({Step::Answer}, 110, /*server_silent=*/true));
    EXPECT_EQ(g_connects, 1u);
    EXPECT_TRUE(Now() >= 110u && Now() < 110u + net::kStreamRecvPollTicks);
    // Nobody stops it: five seconds of silence end it.
    EXPECT_FALSE(Fetch({Step::Answer}, kNever, /*server_silent=*/true));
    EXPECT_EQ(Now(), 500u);
    return ::duetos_host_test::finish_main("tls_revocation_fetch");
}
