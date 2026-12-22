// fx-net: the assistant's request to a remote model. BrowserRemoteLlmTransport
// (browser.cpp) and SocketTransportRead (tls_socket.cpp) are compiled verbatim
// over the real FetchGuardTable, StreamRecvPolled and reply parser; the peer is
// a script on a fake clock.
//   - a model that thinks for a minute before its first byte still answers;
//   - the 180 s budget ends a silent one, Stop ends it at once;
//   - half a reply is never a reply, whichever way it was cut;
//   - a whole reply is taken when it is whole, not when the peer hangs up.

#include "apps/browser/assistant_backend.h"
#include "apps/browser/fetch_guard.h"
#include "crypto/wipe.h"
#include "host_test_helper.h"
#include "mm/kheap.h"
#include "net/http.h"
#include "net/stream_poll.h"
#include "security/persistence.h"
#include "sync/spinlock.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

using duetos::i32;
using duetos::i64;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{
struct Piece
{
    u64 after; // ticks of silence before it
    std::string bytes;
};
constexpr i64 kOrderlyClose = 0;
constexpr i64 kReset = -104;
constexpr i64 kStaysOpen = 1;

struct Peer
{
    std::vector<Piece> pieces{};
    i64 then = kOrderlyClose;
    size_t next = 0;
    size_t off = 0;
    u64 quiet = 0; // silence so far
} g_peer;

constexpr u64 kNever = ~0ull;
u64 g_now = 0;
u64 g_stop_at = kNever;
duetos::apps::browser::FetchGuardTable g_guards;
constexpr u64 kTask = 7;

u32 Seq()
{
    return g_now >= g_stop_at ? 2u : 1u;
}
bool Interrupted()
{
    return g_guards.Check(kTask, g_now, Seq()) != duetos::apps::browser::FetchStop::None;
}
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0u};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

// assistant_remote.cpp also seals the key; not used here.
namespace duetos::security
{
bool PersistenceEncode(const u8*, u32, u32, const char*, u32, const PersistenceParams&, u8*, u32, u32*)
{
    return false;
}
bool PersistenceDecode(const u8*, u32, const char*, u32, u8*, u32, u32*, u32*)
{
    return false;
}
} // namespace duetos::security

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(bytes);
}
void KFree(void* p)
{
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::net
{
struct Ipv4Address
{
    u8 octets[4];
};

// One receive with the socket's short poll timeout.
i64 SocketRecvStream(u32, u8* buf, u32 len)
{
    if (g_peer.next == g_peer.pieces.size() && g_peer.then != kStaysOpen)
        return g_peer.then;
    if (g_peer.next == g_peer.pieces.size() || g_peer.quiet < g_peer.pieces[g_peer.next].after)
    {
        g_now += kStreamRecvPollTicks;
        g_peer.quiet += kStreamRecvPollTicks;
        return kStreamRecvTimedOut;
    }
    const std::string& s = g_peer.pieces[g_peer.next].bytes;
    const size_t left = s.size() - g_peer.off;
    const size_t take = (len < left) ? len : left;
    std::memcpy(buf, s.data() + g_peer.off, take);
    g_peer.off += take;
    if (g_peer.off == s.size())
    {
        ++g_peer.next;
        g_peer.off = 0;
        g_peer.quiet = 0;
    }
    return static_cast<i64>(take);
}

namespace http
{
bool ParseUrl(const char*, bool* https, char* host, u32, u16* port, char* path, u32)
{
    *https = true;
    *port = 443;
    std::strcpy(host, "model.test");
    std::strcpy(path, "/v1/messages");
    return true;
}
} // namespace http

namespace tls
{
bool TlsSocketInterrupted()
{
    return Interrupted();
}
u64 TlsSocketIdleTicks()
{
    const u64 ticks = g_guards.IdleTicks(kTask);
    return ticks != 0 ? ticks : kStreamRecvIdleTicks;
}
#include "fx_net_tls_socket_read.inc"
} // namespace tls
} // namespace duetos::net

namespace duetos::apps::browser
{
namespace
{
enum class FetchStatus : u8
{
    Ok,
};
struct TlsState;
constexpr u64 kAssistantBudgetTicks = 180U * 100U; // as in browser.cpp

u32 FetchCancelSeq()
{
    return Seq();
}
bool BrowserFetchInterrupted()
{
    return Interrupted();
}
// browser.cpp's class without the scheduler, the clock and the lock.
class FetchGuardScope
{
  public:
    FetchGuardScope(u64 budget_ticks, u32 cancel_seq)
        : m_armed(g_guards.Enter(kTask, g_now, budget_ticks, cancel_seq))
    {
    }
    ~FetchGuardScope() { g_guards.Leave(m_armed); }
    FetchGuardScope(const FetchGuardScope&) = delete;
    FetchGuardScope& operator=(const FetchGuardScope&) = delete;
    bool Armed() const { return m_armed.slot != FetchGuardTable::kNoSlot; }
    void AllowSilence(u64 idle_ticks) const { g_guards.AllowSilence(kTask, idle_ticks); }

  private:
    FetchGuardTable::Armed m_armed;
};

bool ResolveHost(const char*, net::Ipv4Address* out)
{
    *out = net::Ipv4Address{{1, 1, 1, 1}};
    return true;
}
u64 g_handshake_idle = 0;
FetchStatus OpenTransport(bool, const char*, u16, net::http::HttpTransport* t, i32*, TlsState**, void*, void*,
                          const net::Ipv4Address*)
{
    g_handshake_idle = net::tls::TlsSocketIdleTicks();
    t->read = net::tls::SocketTransportRead;
    t->write = [](void*, const u8*, u32 len) -> i64 { return len; };
    t->ctx = nullptr;
    return FetchStatus::Ok;
}
void CloseTransport(i32, TlsState*) {}

#include "fx_net_remote_llm_transport.inc"
} // namespace

// "" when the request failed.
std::string Ask(std::vector<Piece> pieces, i64 then, u64 stop_at = kNever)
{
    g_peer = Peer{};
    g_peer.pieces = std::move(pieces);
    g_peer.then = then;
    g_now = 0;
    g_stop_at = stop_at;
    RemoteLlmRequest req{};
    req.url = "https://model.test/v1/messages";
    req.apiKey = "key";
    req.apiKeyLen = 3;
    req.bodyJson = "{}";
    req.bodyLen = 2;
    char resp[4096] = {};
    u32 len = 0;
    u32 status = 0;
    const bool ok = BrowserRemoteLlmTransport(req, resp, sizeof(resp), &len, &status, nullptr);
    EXPECT_EQ(g_guards.IdleTicks(kTask), 0u); // the limit ends with the request
    return ok ? std::string(resp, len) : std::string();
}

const std::string kJson = "{\"content\":[{\"type\":\"text\",\"text\":\"hello\"}]}";
const std::string kOk = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n";

std::string Sized(const std::string& name = "Content-Length")
{
    return kOk + name + ": " + std::to_string(kJson.size()) + "\r\n\r\n" + kJson;
}
std::string Chunked()
{
    char size[16];
    std::snprintf(size, sizeof(size), "%zx", kJson.size());
    return kOk + "Transfer-Encoding: chunked\r\n\r\n" + size + "\r\n" + kJson + "\r\n0\r\n\r\n";
}

void TestASlowModelStillAnswers()
{
    EXPECT_TRUE(Ask({{6000, Sized()}}, kOrderlyClose) == kJson); // 60 s before the first byte
    EXPECT_TRUE(g_now >= 6000u);
    EXPECT_EQ(g_handshake_idle, duetos::net::kStreamRecvIdleTicks); // a dead handshake still ends after 30 s

    // The budget ends a model that never answers, and Stop ends the wait.
    EXPECT_TRUE(Ask({}, kStaysOpen).empty());
    EXPECT_TRUE(g_now >= kAssistantBudgetTicks && g_now <= kAssistantBudgetTicks + 100u);
    EXPECT_TRUE(Ask({{6000, Sized()}}, kOrderlyClose, 4000).empty());
    EXPECT_TRUE(g_now <= 4100u);
}

void TestHalfAReplyIsNoReply()
{
    const std::string cut = Sized().substr(0, Sized().size() - 3); // the text itself is whole
    const std::string cut_chunked = Chunked().substr(0, Chunked().size() - 12);
    for (const i64 end : {kOrderlyClose, kReset, kStaysOpen})
    {
        EXPECT_TRUE(Ask({{0, cut}}, end).empty());
        EXPECT_TRUE(Ask({{0, cut_chunked}}, end).empty());
        EXPECT_TRUE(Ask({{0, kOk}}, end).empty()); // cut inside the headers
    }
    // Without a length only an orderly close marks the end.
    EXPECT_TRUE(Ask({{0, kOk + "\r\n" + kJson}}, kOrderlyClose) == kJson);
    EXPECT_TRUE(Ask({{0, kOk + "\r\n" + kJson}}, kReset).empty());
    // A length nobody can read, or longer than the buffer, is never reached.
    EXPECT_TRUE(Ask({{0, kOk + "Content-Length: 99999999999\r\n\r\n" + kJson}}, kReset).empty());
    EXPECT_TRUE(Ask({{0, kOk + "Content-Length: 4x\r\n\r\n" + kJson}}, kReset).empty());
    EXPECT_TRUE(Ask({{0, kOk + "Content-Length: 9000\r\n\r\n" + std::string(9000, 'a')}}, kOrderlyClose).empty());
}

// Servers that hang up without close_notify, or not at all, are common.
void TestAWholeReplyNeedsNoClose()
{
    for (const i64 end : {kOrderlyClose, kReset, kStaysOpen})
    {
        EXPECT_TRUE(Ask({{0, Sized()}}, end) == kJson);
        EXPECT_TRUE(Ask({{0, Sized("content-LENGTH")}}, end) == kJson);
        EXPECT_TRUE(Ask({{0, Chunked()}}, end).find(kJson) != std::string::npos);
        EXPECT_TRUE(g_now < 100u); // not after another wait
    }
    std::vector<Piece> dribble;
    for (const char c : Sized())
        dribble.push_back({0, std::string(1, c)});
    EXPECT_TRUE(Ask(dribble, kStaysOpen) == kJson);
}
} // namespace duetos::apps::browser

int main()
{
    duetos::apps::browser::TestASlowModelStillAnswers();
    duetos::apps::browser::TestHalfAReplyIsNoReply();
    duetos::apps::browser::TestAWholeReplyNeedsNoClose();
    return ::duetos_host_test::finish_main("browser_assistant_fetch");
}
