// Covers: kernel/net/tls_revocation_net.cpp - the name lookup of a revocation fetch. A failed fetch ends as
// "unavailable" and policy then lets the connection go on, so a lookup that was merely pushed out must be asked again:
//   - superseded lookups are repeated, a bounded number of times and inside one time budget;
//   - "no such name" is an answer and ends the fetch at once.
// The TU is real; the stack, socket and HTTP calls below are scripted.

#include "host_test_helper.h"
#include "net/http.h"
#include "net/socket.h"
#include "net/stack.h"
#include "net/tls_revocation.h"
#include "time/timekeeper.h"

#include <cstring>
#include <vector>

using namespace duetos;

namespace
{

enum class Step : u8
{
    Answer,
    Superseded,
    NoSuchName,
    Silent,
    NotSent,
};

std::vector<Step> g_script; // one step per lookup; the last one repeats
u32 g_lookups = 0;
u64 g_waited = 0;
u32 g_connects = 0;
net::tls::RevocationFetchFn g_fetch = nullptr;

Step StepOf(u64 lookup)
{
    return g_script[lookup < g_script.size() ? lookup : g_script.size() - 1];
}

bool Fetch(std::vector<Step> script)
{
    g_script = std::move(script);
    g_lookups = 0;
    g_waited = 0;
    g_connects = 0;
    u8 body[64];
    u32 len = 0;
    return g_fetch("http://crl.example/ca.crl", nullptr, 0, nullptr, body, sizeof(body), &len, nullptr) && len == 3;
}

} // namespace

namespace duetos::net
{

bool ActiveIpv4ConfigRead(u32* out_iface_index, Ipv4InterfaceConfig* out_config, Ipv4ConfigRequirement)
{
    *out_iface_index = 0;
    *out_config = Ipv4InterfaceConfig{};
    out_config->dns = Ipv4Address{{10, 0, 2, 3}};
    return true;
}

bool NetDnsQueryA(u32, Ipv4Address, const char* name, DnsQueryReceipt* out_receipt)
{
    EXPECT_TRUE(std::strcmp(name, "crl.example") == 0);
    *out_receipt = kInvalidDnsQueryReceipt;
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
    case Step::Superseded:
        r.superseded = true;
        break;
    case Step::NoSuchName:
        r.superseded = true;
        r.no_such_name = true;
        break;
    default:
        g_waited += max_ticks;
        break;
    }
    return r;
}

i32 SocketAlloc(u16, u16)
{
    return 1;
}
void SocketRelease(u32) {}
void SocketSetTcpNodelay(u32, bool) {}
void SocketSetRecvTimeout(u32, u64) {}
bool SocketConnect(u32, Ipv4Address peer_ip, u16 peer_port)
{
    ++g_connects;
    return peer_ip.octets[3] == 7 && peer_port == 80;
}
i64 SocketSendStream(u32, const u8*, u32 len)
{
    return i64(len);
}
i64 SocketRecvStream(u32, u8*, u32)
{
    return 0;
}

} // namespace duetos::net

namespace duetos::net::http
{

bool ParseUrl(const char*, bool* scheme_https, char* host, u32 host_cap, u16* port, char* path, u32 path_cap)
{
    *scheme_https = false;
    *port = 80;
    std::strncpy(host, "crl.example", host_cap);
    std::strncpy(path, "/ca.crl", path_cap);
    return true;
}

bool HttpRequest(const HttpRequestSpec& spec, HttpTransport*, HttpResult* out)
{
    std::memcpy(spec.body_buf, "crl", 3);
    out->status_code = 200;
    out->body_len = 3;
    out->body_framing_complete = true;
    return true;
}

} // namespace duetos::net::http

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

    EXPECT_TRUE(Fetch({Step::Superseded, Step::Answer}));
    EXPECT_EQ(g_lookups, 2u);
    EXPECT_TRUE(Fetch({Step::Superseded, Step::Superseded, Step::Answer}));
    EXPECT_EQ(g_lookups, 3u);

    // Bounded: a process that keeps winning cannot hold the handshake.
    EXPECT_FALSE(Fetch({Step::Superseded}));
    EXPECT_EQ(g_lookups, 3u);
    EXPECT_EQ(g_connects, 0u);

    EXPECT_FALSE(Fetch({Step::NoSuchName}));
    EXPECT_EQ(g_lookups, 1u);
    EXPECT_FALSE(Fetch({Step::NotSent}));
    EXPECT_EQ(g_lookups, 1u);

    // Three seconds in all, not per lookup.
    EXPECT_FALSE(Fetch({Step::Silent}));
    EXPECT_EQ(g_waited, 300u);
    EXPECT_FALSE(Fetch({Step::Superseded, Step::Silent}));
    EXPECT_EQ(g_lookups, 2u);
    EXPECT_TRUE(g_waited > 250u && g_waited <= 300u);
    return ::duetos_host_test::finish_main("tls_revocation_fetch");
}
