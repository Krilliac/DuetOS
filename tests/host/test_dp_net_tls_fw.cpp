// tests/host/test_dp_net_tls_fw.cpp
//
// Hosted regression & TSan concurrency suite for FIX-dp-net-tls-fw:
//   - gm:s29:00: FwEvaluate never calls NotifyShowKind synchronously on packet path
//   - gm:s31:00: TLS 1.2 fails closed when cert_verify_cb or ocsp_staple_cb is null
//   - gm:s33:00: Synthetic fixture root CAs are excluded from production x509::Verify store
//   - gm:s31:01: Loopback/AF_UNIX pipe ops pin pipe lifetime across concurrent SocketShutdown
//   - gm:s31:02: SocketSendUnixDgram validates peer family + generation and clears is_ipv6/src_ip6

#include "dp_net_tls_fw_fixtures.h"
#include "host_test_helper.h"

#include "core/boot_cmdline.h"
#include "debug/probes.h"
#include "drivers/net/net.h"
#include "drivers/video/notify.h"
#include "ipc/pipe_pool.h"
#include "mm/kheap.h"
#include "net/firewall.h"
#include "net/ipv6.h"
#include "net/socket.h"
#include "net/stack.h"
#include "net/tls.h"
#include "net/wifi.h"
#include "net/x509_verify.h"
#include "sched/sched.h"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace duetos;

// ---------------------------------------------------------------------------
// Hosted kernel stubs with NotifyShowKind spy + generation-tagged pipe pool
// ---------------------------------------------------------------------------

namespace
{

std::atomic<u32> g_notify_calls{0};
std::mutex g_notify_mu;
std::vector<std::string> g_notify_texts;
std::atomic<u32> g_sched_create_calls{0};
std::atomic<u32> g_wq_wake_calls{0};
std::atomic<u32> g_realtime_calls{0};

constexpr u32 kMockPipeCap = 32;

struct MockPipe
{
    bool live = false;
    u64 gen = 0;
    u32 read_refs = 0;
    u32 write_refs = 0;
    bool is_victim = false;
    std::string ring;
};

std::mutex g_pipe_mu;
MockPipe g_pipes[kMockPipeCap];
u64 g_pipe_gen_seq = 0;
std::atomic<u32> g_pipe_hijacks{0};
std::function<void(u32)> g_pipe_op_hook;

void ResetMockPipes()
{
    std::lock_guard<std::mutex> lk(g_pipe_mu);
    for (u32 i = 0; i < kMockPipeCap; ++i)
        g_pipes[i] = MockPipe{};
    g_pipe_op_hook = nullptr;
    g_pipe_hijacks.store(0, std::memory_order_relaxed);
}

u32 LiveMockPipeCount()
{
    std::lock_guard<std::mutex> lk(g_pipe_mu);
    u32 n = 0;
    for (u32 i = 1; i < kMockPipeCap; ++i)
    {
        if (g_pipes[i].live)
            ++n;
    }
    return n;
}

i32 AllocVictimPipe()
{
    const i32 v = duetos::ipc::PipeAlloc();
    if (v > 0 && static_cast<u32>(v) < kMockPipeCap)
    {
        std::lock_guard<std::mutex> lk(g_pipe_mu);
        g_pipes[v].is_victim = true;
        g_pipes[v].ring = "VICTIM_SECRET";
    }
    return v;
}

void ReleaseVictimPipe(i32 v)
{
    if (v > 0)
    {
        duetos::ipc::PipeReleaseRead(static_cast<u32>(v));
        duetos::ipc::PipeReleaseWrite(static_cast<u32>(v));
    }
}

void CheckPipeOpInvariant(u32 idx, bool is_read)
{
    u64 gen_before = 0;
    std::function<void(u32)> hook;
    {
        std::lock_guard<std::mutex> lk(g_pipe_mu);
        if (idx == 0 || idx >= kMockPipeCap || !g_pipes[idx].live || g_pipes[idx].is_victim ||
            (is_read ? g_pipes[idx].read_refs == 0u : g_pipes[idx].write_refs == 0u))
        {
            g_pipe_hijacks.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        gen_before = g_pipes[idx].gen;
        if (g_pipe_op_hook)
        {
            hook = std::move(g_pipe_op_hook);
            g_pipe_op_hook = nullptr;
        }
    }
    if (hook)
        hook(idx);
    {
        std::lock_guard<std::mutex> lk(g_pipe_mu);
        if (!g_pipes[idx].live || g_pipes[idx].is_victim || g_pipes[idx].gen != gen_before ||
            (is_read ? g_pipes[idx].read_refs == 0u : g_pipes[idx].write_refs == 0u))
        {
            g_pipe_hijacks.fetch_add(1, std::memory_order_relaxed);
        }
    }
}

} // namespace

namespace duetos::drivers::net
{
u64 NicCount()
{
    return 0;
}
bool NicSnapshot(u64, NicInfo*)
{
    return false;
}
} // namespace duetos::drivers::net

namespace duetos::net
{
void WifiInit() {}
} // namespace duetos::net

namespace duetos::sched
{
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    g_sched_create_calls.fetch_add(1, std::memory_order_relaxed);
    return TaskCreateResult{false, 0};
}
void SchedSleepTicks(u64) {}
void WaitQueueBlock(WaitQueue*) {}
bool WaitQueueBlockTimeout(WaitQueue*, u64)
{
    return false;
}
Task* WaitQueueWakeOne(WaitQueue*)
{
    g_wq_wake_calls.fetch_add(1, std::memory_order_relaxed);
    return nullptr;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64* sequence, u64 observed,
                                                                         u64)
{
    return __atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed ? WaitQueueBlockResult::SequenceChanged
                                                                   : WaitQueueBlockResult::TimedOut;
}
u64 WaitQueueWakeAll(WaitQueue*)
{
    return 0;
}
} // namespace duetos::sched

namespace duetos::ipc
{
i32 PipeAlloc()
{
    std::lock_guard<std::mutex> lk(g_pipe_mu);
    for (u32 i = 1; i < kMockPipeCap; ++i)
    {
        if (!g_pipes[i].live)
        {
            g_pipes[i] = MockPipe{};
            g_pipes[i].live = true;
            g_pipes[i].gen = ++g_pipe_gen_seq;
            g_pipes[i].read_refs = 1;
            g_pipes[i].write_refs = 1;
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

i64 PipeReadKernel(u32 idx, u8* dst, u64 len)
{
    CheckPipeOpInvariant(idx, true);
    std::lock_guard<std::mutex> lk(g_pipe_mu);
    if (idx == 0 || idx >= kMockPipeCap || !g_pipes[idx].live || dst == nullptr || len == 0)
        return 0;
    auto& r = g_pipes[idx].ring;
    if (r.empty())
        return g_pipes[idx].write_refs == 0 ? 0 : kPipeErrWouldBlock;
    const u64 n = (len < r.size()) ? len : r.size();
    std::memcpy(dst, r.data(), static_cast<std::size_t>(n));
    r.erase(0, static_cast<std::size_t>(n));
    return static_cast<i64>(n);
}

i64 PipeWriteKernel(u32 idx, const u8* src, u64 len)
{
    CheckPipeOpInvariant(idx, false);
    std::lock_guard<std::mutex> lk(g_pipe_mu);
    if (idx == 0 || idx >= kMockPipeCap || !g_pipes[idx].live || src == nullptr || len == 0)
        return 0;
    if (g_pipes[idx].read_refs == 0)
        return kPipeErrBrokenPipe;
    g_pipes[idx].ring.append(reinterpret_cast<const char*>(src), static_cast<std::size_t>(len));
    return static_cast<i64>(len);
}

i64 PipeTryReadKernel(u32 idx, u8* dst, u64 len)
{
    return PipeReadKernel(idx, dst, len);
}

i64 PipeTryPeekKernel(u32, u64, u8*, u64)
{
    std::abort(); // nothing here uses MSG_PEEK
}

i64 PipeTryWriteKernel(u32 idx, const u8* src, u64 len)
{
    return PipeWriteKernel(idx, src, len);
}

void PipeReleaseRead(u32 idx)
{
    std::lock_guard<std::mutex> lk(g_pipe_mu);
    if (idx == 0 || idx >= kMockPipeCap || !g_pipes[idx].live)
        return;
    if (g_pipes[idx].read_refs > 0)
        --g_pipes[idx].read_refs;
    if (g_pipes[idx].read_refs == 0 && g_pipes[idx].write_refs == 0)
        g_pipes[idx].live = false;
}

void PipeReleaseWrite(u32 idx)
{
    std::lock_guard<std::mutex> lk(g_pipe_mu);
    if (idx == 0 || idx >= kMockPipeCap || !g_pipes[idx].live)
        return;
    if (g_pipes[idx].write_refs > 0)
        --g_pipes[idx].write_refs;
    if (g_pipes[idx].read_refs == 0 && g_pipes[idx].write_refs == 0)
        g_pipes[idx].live = false;
}

bool PipeReadReady(u32 idx)
{
    CheckPipeOpInvariant(idx, true);
    std::lock_guard<std::mutex> lk(g_pipe_mu);
    if (idx == 0 || idx >= kMockPipeCap || !g_pipes[idx].live)
        return false;
    return !g_pipes[idx].ring.empty() || g_pipes[idx].write_refs == 0;
}

bool PipeWriteReady(u32 idx)
{
    CheckPipeOpInvariant(idx, false);
    std::lock_guard<std::mutex> lk(g_pipe_mu);
    if (idx == 0 || idx >= kMockPipeCap || !g_pipes[idx].live)
        return false;
    return true;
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

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::core
{
u64 RandomU64()
{
    static std::atomic<u64> s{0x9E3779B97F4A7C15ull};
    return s.fetch_add(0x517CC1B727220A95ull, std::memory_order_relaxed);
}
const char* FindBootCmdline(uptr)
{
    return nullptr;
}
} // namespace duetos::core

namespace duetos::drivers::video
{
void NotifyShowKind(const char* text, NotifyKind)
{
    g_notify_calls.fetch_add(1, std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(g_notify_mu);
    g_notify_texts.emplace_back(text != nullptr ? text : "");
}
} // namespace duetos::drivers::video

namespace duetos::time
{
u64 RealtimeUnixFloored()
{
    g_realtime_calls.fetch_add(1, std::memory_order_relaxed);
    return dp_net_tls_fw_fixtures::kNowInWindow;
}
} // namespace duetos::time

// ---------------------------------------------------------------------------
// Helpers for TLS 1.2 wire construction
// ---------------------------------------------------------------------------

namespace
{

using Bytes = std::vector<u8>;

void AppendU16(Bytes& b, u16 v)
{
    b.push_back(static_cast<u8>((v >> 8) & 0xFFu));
    b.push_back(static_cast<u8>(v & 0xFFu));
}

void AppendU24(Bytes& b, u32 v)
{
    b.push_back(static_cast<u8>((v >> 16) & 0xFFu));
    b.push_back(static_cast<u8>((v >> 8) & 0xFFu));
    b.push_back(static_cast<u8>(v & 0xFFu));
}

Bytes WrapHandshake(u8 type, const Bytes& body)
{
    Bytes out;
    out.push_back(type);
    AppendU24(out, static_cast<u32>(body.size()));
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

Bytes WrapRecord(u8 content_type, const Bytes& payload)
{
    Bytes out;
    out.push_back(content_type);
    out.push_back(0x03);
    out.push_back(0x03);
    AppendU16(out, static_cast<u16>(payload.size()));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

Bytes BuildServerHello12(u16 cipher, bool echo_status_request)
{
    Bytes body;
    AppendU16(body, net::tls::kVersionTls12);
    for (u32 i = 0; i < 32; ++i)
        body.push_back(static_cast<u8>(0x20u + i));
    body.push_back(0x00); // session_id_len
    AppendU16(body, cipher);
    body.push_back(0x00); // compression
    if (echo_status_request)
    {
        AppendU16(body, 4u);     // extensions len
        AppendU16(body, 0x0005); // status_request
        AppendU16(body, 0x0000); // empty ack
    }
    return WrapHandshake(net::tls::kHandshakeServerHello, body);
}

Bytes BuildCertificate12(const u8* leaf_der, u32 leaf_len)
{
    Bytes body;
    AppendU24(body, 3u + leaf_len);
    AppendU24(body, leaf_len);
    body.insert(body.end(), leaf_der, leaf_der + leaf_len);
    return WrapHandshake(net::tls::kHandshakeCertificate, body);
}

Bytes BuildCertificateStatus12(const u8* ocsp_der, u32 ocsp_len)
{
    Bytes body;
    body.push_back(0x01); // ocsp(1)
    AppendU24(body, ocsp_len);
    body.insert(body.end(), ocsp_der, ocsp_der + ocsp_len);
    return WrapHandshake(net::tls::kHandshakeCertificateStatus, body);
}

u8 TestNonZeroByte()
{
    return 0x42;
}

bool AcceptAnyCertForTest(const u8*, u32, const char*, void*)
{
    return true;
}

// ---------------------------------------------------------------------------
// 1. gm:s29:00 -- FwEvaluate must NEVER call NotifyShowKind synchronously
// ---------------------------------------------------------------------------

void TestFirewallEvaluateNeverNotifiesSync()
{
    using namespace duetos::net;
    using namespace duetos::net::firewall;
    FwInit();
    g_notify_calls.store(0, std::memory_order_relaxed);
    g_wq_wake_calls.store(0, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lk(g_notify_mu);
        g_notify_texts.clear();
    }

    FwSetDefaultPolicy(Direction::Ingress, Action::Deny);
    const Ipv4Address peer{{203, 0, 113, 9}};
    const Ipv4Address local{{198, 51, 100, 1}};
    const Action v = FwEvaluate(Direction::Ingress, Proto::Tcp, peer, local, 54321, 443, 0x02, nullptr);
    EXPECT_EQ(v, Action::Deny);
    // Packet path MUST NOT invoke NotifyShowKind / PcSpeakerBeep synchronously.
    EXPECT_EQ(g_notify_calls.load(std::memory_order_relaxed), 0u);
    EXPECT_EQ(FwPendingToastCount(), 1u);
    EXPECT_TRUE(g_wq_wake_calls.load(std::memory_order_relaxed) >= 1u);

    // Async worker drain delivers the queued denial toast off the packet path.
    EXPECT_EQ(FwDrainPendingToasts(0), 1u);
    EXPECT_EQ(FwPendingToastCount(), 0u);
    EXPECT_EQ(g_notify_calls.load(std::memory_order_relaxed), 1u);
    {
        std::lock_guard<std::mutex> lk(g_notify_mu);
        EXPECT_EQ(g_notify_texts.size(), 1u);
        if (!g_notify_texts.empty())
            EXPECT_TRUE(g_notify_texts[0].find("203.0.113.9:443") != std::string::npos);
    }
    EXPECT_EQ(FwDrainPendingToasts(0), 0u);
    FwInit();
}

// ---------------------------------------------------------------------------
// 1b. gm:s38:00 -- shell_wget WgetVerifyCertificateBody strict parse + X.509 verify
// ---------------------------------------------------------------------------

#include "dp_wget_verify_cert.inc"

void TestWgetVerifyCertificateBody()
{
    using namespace dp_net_tls_fw_fixtures;
    using namespace duetos::net::tls;

    g_realtime_calls.store(0, std::memory_order_relaxed);

    // Malformed / missing inputs fail closed before consulting clock/X.509.
    EXPECT_FALSE(WgetVerifyCertificateBody(nullptr, 0, "example.com", nullptr));
    const u8 too_short[5] = {0, 0, 2, 0, 0};
    EXPECT_FALSE(WgetVerifyCertificateBody(too_short, sizeof(too_short), "example.com", nullptr));
    const u8 empty_list[6] = {0, 0, 3, 0, 0, 0};
    EXPECT_FALSE(WgetVerifyCertificateBody(empty_list, sizeof(empty_list), "example.com", nullptr));
    EXPECT_EQ(g_realtime_calls.load(std::memory_order_relaxed), 0u);

    // Build a valid RFC 5246 7.4.2 Certificate body containing kFixtureLeafDer.
    Bytes body_leaf;
    const u32 leaf_len = static_cast<u32>(sizeof(kFixtureLeafDer));
    AppendU24(body_leaf, 3u + leaf_len);
    AppendU24(body_leaf, leaf_len);
    body_leaf.insert(body_leaf.end(), kFixtureLeafDer, kFixtureLeafDer + leaf_len);

    // Empty or null hostname rejected before X.509 verify.
    EXPECT_FALSE(WgetVerifyCertificateBody(body_leaf.data(), static_cast<u32>(body_leaf.size()), nullptr, nullptr));
    EXPECT_FALSE(WgetVerifyCertificateBody(body_leaf.data(), static_cast<u32>(body_leaf.size()), "", nullptr));
    EXPECT_EQ(g_realtime_calls.load(std::memory_order_relaxed), 0u);

    // Trailing byte past list_len fails closed before X.509 verify.
    Bytes body_trailing = body_leaf;
    body_trailing.push_back(0x00);
    EXPECT_FALSE(WgetVerifyCertificateBody(body_trailing.data(), static_cast<u32>(body_trailing.size()),
                                           "test.duetos.local", nullptr));
    // Truncated cert fails closed before X.509 verify.
    EXPECT_FALSE(WgetVerifyCertificateBody(body_leaf.data(), static_cast<u32>(body_leaf.size() - 1),
                                           "test.duetos.local", nullptr));
    EXPECT_EQ(g_realtime_calls.load(std::memory_order_relaxed), 0u);

    // Well-formed synthetic leaf chain reaches RealtimeUnixFloored + x509::Verify
    // and fails closed because synthetic test roots are excluded from production.
    EXPECT_FALSE(
        WgetVerifyCertificateBody(body_leaf.data(), static_cast<u32>(body_leaf.size()), "test.duetos.local", nullptr));
    EXPECT_EQ(g_realtime_calls.load(std::memory_order_relaxed), 1u);

    // Well-formed 2-cert chain (leaf + intermediate) parses both certs and reaches Verify.
    Bytes body_chain;
    const u32 leaf2_len = static_cast<u32>(sizeof(kFixtureLeaf2Der));
    const u32 inter_len = static_cast<u32>(sizeof(kFixtureInterDer));
    AppendU24(body_chain, 3u + leaf2_len + 3u + inter_len);
    AppendU24(body_chain, leaf2_len);
    body_chain.insert(body_chain.end(), kFixtureLeaf2Der, kFixtureLeaf2Der + leaf2_len);
    AppendU24(body_chain, inter_len);
    body_chain.insert(body_chain.end(), kFixtureInterDer, kFixtureInterDer + inter_len);
    EXPECT_FALSE(WgetVerifyCertificateBody(body_chain.data(), static_cast<u32>(body_chain.size()), "deep.duetos.local",
                                           nullptr));
    EXPECT_EQ(g_realtime_calls.load(std::memory_order_relaxed), 2u);

    // Wired directly as Connection::cert_verify_cb, an untrusted RSA server flight aborts.
    {
        auto c = std::make_unique<Connection>();
        const u8 crand[kClientRandomBytes] = {1};
        u8 pms[kPreMasterSecretBytes] = {0x03, 0x03};
        u8 out[1024] = {};
        EXPECT_TRUE(ConnectionStart(c.get(), crand, pms, "test.duetos.local", out, sizeof(out)) > 0);
        c->cert_verify_cb = &WgetVerifyCertificateBody;
        c->cert_verify_ctx = nullptr;
        Bytes payload = BuildServerHello12(kCipherTlsRsaAes128GcmSha256, false);
        const Bytes cert = BuildCertificate12(kFixtureLeafDer, leaf_len);
        const Bytes shd = WrapHandshake(kHandshakeServerHelloDone, {});
        payload.insert(payload.end(), cert.begin(), cert.end());
        payload.insert(payload.end(), shd.begin(), shd.end());
        const Bytes wire = WrapRecord(kContentHandshake, payload);
        const u32 out_len =
            ConnectionFeed(c.get(), wire.data(), static_cast<u32>(wire.size()), out, sizeof(out), TestNonZeroByte);
        EXPECT_EQ(out_len, 0u);
        EXPECT_EQ(c->state, State::Failed);
        EXPECT_EQ(g_realtime_calls.load(std::memory_order_relaxed), 3u);
    }
}

// ---------------------------------------------------------------------------
// 2. gm:s31:00 -- TLS 1.2 fails closed when cert_verify_cb or ocsp_staple_cb is null
// ---------------------------------------------------------------------------

void TestTls12FailClosedNullCallbacks()
{
    using namespace duetos::net::tls;
    using namespace dp_net_tls_fw_fixtures;

    // 2a. RSA cipher (0x009C) with null cert_verify_cb MUST fail closed.
    {
        auto c = std::make_unique<Connection>();
        u8 cr[kClientRandomBytes] = {1};
        u8 pms[kPreMasterSecretBytes] = {0x03, 0x03, 7};
        u8 ch[512];
        EXPECT_TRUE(ConnectionStart(c.get(), cr, pms, "test.duetos.local", ch, sizeof(ch)) > 0u);
        EXPECT_TRUE(c->cert_verify_cb == nullptr);

        Bytes hs = BuildServerHello12(kCipherTlsRsaAes128GcmSha256, false);
        Bytes cert = BuildCertificate12(kFixtureLeafDer, static_cast<u32>(sizeof(kFixtureLeafDer)));
        Bytes shd = WrapHandshake(kHandshakeServerHelloDone, {});
        hs.insert(hs.end(), cert.begin(), cert.end());
        hs.insert(hs.end(), shd.begin(), shd.end());
        Bytes rec = WrapRecord(kContentHandshake, hs);

        u8 out[2048];
        const u32 out_len =
            ConnectionFeed(c.get(), rec.data(), static_cast<u32>(rec.size()), out, sizeof(out), TestNonZeroByte);
        EXPECT_EQ(out_len, 0u);
        EXPECT_EQ(c->state, State::Failed);
    }

    // 2b. ECDHE-ECDSA cipher (0xC02B) with null cert_verify_cb MUST fail closed.
    {
        auto c = std::make_unique<Connection>();
        u8 cr[kClientRandomBytes] = {2};
        u8 pms[kPreMasterSecretBytes] = {0x03, 0x03, 8};
        u8 priv[kX25519KeyBytes] = {0x55};
        u8 ch[512];
        EXPECT_TRUE(ConnectionStart(c.get(), cr, pms, "ec.test.duetos.local", ch, sizeof(ch)) > 0u);
        ConnectionSetEcdheKey(c.get(), priv);
        EXPECT_TRUE(c->cert_verify_cb == nullptr);

        Bytes hs = BuildServerHello12(kCipherTlsEcdheEcdsaAes128GcmSha256, false);
        Bytes cert = BuildCertificate12(kEcFixtureLeafDer, static_cast<u32>(sizeof(kEcFixtureLeafDer)));
        hs.insert(hs.end(), cert.begin(), cert.end());
        Bytes rec = WrapRecord(kContentHandshake, hs);

        u8 out[2048];
        const u32 out_len =
            ConnectionFeed(c.get(), rec.data(), static_cast<u32>(rec.size()), out, sizeof(out), TestNonZeroByte);
        EXPECT_EQ(out_len, 0u);
        EXPECT_EQ(c->state, State::Failed);
    }

    // 2c. Stapled CertificateStatus with null ocsp_staple_cb MUST fail closed.
    {
        auto c = std::make_unique<Connection>();
        u8 cr[kClientRandomBytes] = {3};
        u8 pms[kPreMasterSecretBytes] = {0x03, 0x03, 9};
        u8 ch[512];
        EXPECT_TRUE(ConnectionStart(c.get(), cr, pms, "test.duetos.local", ch, sizeof(ch)) > 0u);
        c->cert_verify_cb = AcceptAnyCertForTest;
        c->status_request_offered = true;
        EXPECT_TRUE(c->ocsp_staple_cb == nullptr);

        const u8 dummy_ocsp[8] = {0x30, 0x06, 0x0A, 0x01, 0x00, 0xA0, 0x01, 0x00};
        Bytes hs = BuildServerHello12(kCipherTlsRsaAes128GcmSha256, true);
        Bytes cert = BuildCertificate12(kFixtureLeafDer, static_cast<u32>(sizeof(kFixtureLeafDer)));
        Bytes cs = BuildCertificateStatus12(dummy_ocsp, sizeof(dummy_ocsp));
        hs.insert(hs.end(), cert.begin(), cert.end());
        hs.insert(hs.end(), cs.begin(), cs.end());
        Bytes rec = WrapRecord(kContentHandshake, hs);

        u8 out[2048];
        const u32 out_len =
            ConnectionFeed(c.get(), rec.data(), static_cast<u32>(rec.size()), out, sizeof(out), TestNonZeroByte);
        EXPECT_EQ(out_len, 0u);
        EXPECT_EQ(c->state, State::Failed);
    }
}

// ---------------------------------------------------------------------------
// 3. gm:s33:00 -- Production x509::Verify store must NOT trust synthetic fixture roots
// ---------------------------------------------------------------------------

void TestX509ProductionStoreExcludesFixtureRoots()
{
    using namespace duetos::net::x509;
    using namespace dp_net_tls_fw_fixtures;

    const u8* const inter_chain[] = {kFixtureInterDer};
    const u32 inter_lens[] = {static_cast<u32>(sizeof(kFixtureInterDer))};

    // Production trust store MUST reject both synthetic RSA and ECDSA test roots.
    EXPECT_FALSE(Verify(kFixtureLeafDer, static_cast<u32>(sizeof(kFixtureLeafDer)), nullptr, nullptr, 0,
                        "test.duetos.local", kNowInWindow));
    EXPECT_FALSE(Verify(kFixtureLeaf2Der, static_cast<u32>(sizeof(kFixtureLeaf2Der)), inter_chain, inter_lens, 1,
                        "deep.duetos.local", kNowInWindow));
    EXPECT_FALSE(Verify(kEcFixtureLeafDer, static_cast<u32>(sizeof(kEcFixtureLeafDer)), nullptr, nullptr, 0,
                        "ec.test.duetos.local", kNowInWindow));

    const u8* issuer = nullptr;
    u32 issuer_len = 0;
    EXPECT_FALSE(FindLeafIssuer(kFixtureLeafDer, static_cast<u32>(sizeof(kFixtureLeafDer)), nullptr, nullptr, 0,
                                kNowInWindow, &issuer, &issuer_len));
    EXPECT_FALSE(FindLeafIssuer(kEcFixtureLeafDer, static_cast<u32>(sizeof(kEcFixtureLeafDer)), nullptr, nullptr, 0,
                                kNowInWindow, &issuer, &issuer_len));

    // Positive controls: explicit anchor verification still succeeds.
    EXPECT_TRUE(VerifyWithAnchor(kFixtureLeafDer, static_cast<u32>(sizeof(kFixtureLeafDer)), nullptr, nullptr, 0,
                                 "test.duetos.local", kNowInWindow, kFixtureRootDer,
                                 static_cast<u32>(sizeof(kFixtureRootDer))));
    EXPECT_TRUE(VerifyWithAnchor(kEcFixtureLeafDer, static_cast<u32>(sizeof(kEcFixtureLeafDer)), nullptr, nullptr, 0,
                                 "ec.test.duetos.local", kNowInWindow, kEcFixtureRootDer,
                                 static_cast<u32>(sizeof(kEcFixtureRootDer))));
}

// ---------------------------------------------------------------------------
// 4. gm:s31:01 -- Loopback / AF_UNIX stream pipe ops pinned across SocketShutdown
// ---------------------------------------------------------------------------

void TestLoopbackPipePinnedAcrossShutdown()
{
    using namespace duetos::net;
    ResetMockPipes();

    // 4a. Deterministic race on every loopback pipe operation.
    auto run_deterministic_case = [](const char* /*label*/, auto invoke_op)
    {
        i32 a = -1;
        i32 b = -1;
        EXPECT_TRUE(SocketPairUnix(kSocketTypeStream, &a, &b, 0));
        if (a < 0 || b < 0)
            return;

        i32 victim = -1;
        {
            std::lock_guard<std::mutex> lk(g_pipe_mu);
            g_pipe_op_hook = [&](u32 /*active_pipe*/)
            {
                (void)SocketShutdown(static_cast<u32>(a), 2u);
                SocketRelease(static_cast<u32>(b));
                b = -1;
                victim = AllocVictimPipe();
            };
        }

        invoke_op(static_cast<u32>(a));
        EXPECT_EQ(g_pipe_hijacks.load(std::memory_order_relaxed), 0u);

        if (b >= 0)
            SocketRelease(static_cast<u32>(b));
        SocketRelease(static_cast<u32>(a));
        ReleaseVictimPipe(victim);
        EXPECT_EQ(LiveMockPipeCount(), 0u);
    };

    const u8 payload[4] = {'T', 'E', 'S', 'T'};
    u8 rx[16] = {};
    run_deterministic_case("SocketPollEvents", [](u32 a) { (void)SocketPollEvents(a); });
    run_deterministic_case("SocketSendStream", [&](u32 a) { (void)SocketSendStream(a, payload, sizeof(payload)); });
    run_deterministic_case("SocketRecvStream", [&](u32 a) { (void)SocketRecvStream(a, rx, sizeof(rx)); });
    run_deterministic_case("SocketSendStreamNonblocking",
                           [&](u32 a) { (void)SocketSendStreamNonblocking(a, payload, sizeof(payload)); });
    run_deterministic_case("SocketRecvStreamNonblocking",
                           [&](u32 a) { (void)SocketRecvStreamNonblocking(a, rx, sizeof(rx)); });
    run_deterministic_case("SocketStreamReadReady", [](u32 a) { (void)SocketStreamReadReady(a); });
    run_deterministic_case("SocketStreamWriteReady", [](u32 a) { (void)SocketStreamWriteReady(a); });

    // 4b. Multi-threaded TSan stress: concurrent ops vs shutdown + peer close + victim alloc.
    for (u32 iter = 0; iter < 80u; ++iter)
    {
        i32 a = -1;
        i32 b = -1;
        EXPECT_TRUE(SocketPairUnix(kSocketTypeStream, &a, &b, 0));
        if (a < 0 || b < 0)
            break;

        std::atomic<bool> go{false};
        std::atomic<bool> done{false};
        std::thread worker(
            [&]()
            {
                while (!go.load(std::memory_order_acquire))
                {
                }
                u8 buf[8] = {};
                while (!done.load(std::memory_order_acquire))
                {
                    (void)SocketSendStreamNonblocking(static_cast<u32>(a), payload, sizeof(payload));
                    (void)SocketRecvStreamNonblocking(static_cast<u32>(a), buf, sizeof(buf));
                    (void)SocketPollEvents(static_cast<u32>(a));
                    (void)SocketStreamReadReady(static_cast<u32>(a));
                    (void)SocketStreamWriteReady(static_cast<u32>(a));
                }
            });

        go.store(true, std::memory_order_release);
        (void)SocketShutdown(static_cast<u32>(a), 2u);
        SocketRelease(static_cast<u32>(b));
        const i32 victim = AllocVictimPipe();
        done.store(true, std::memory_order_release);
        worker.join();

        SocketRelease(static_cast<u32>(a));
        ReleaseVictimPipe(victim);
    }
    EXPECT_EQ(g_pipe_hijacks.load(std::memory_order_relaxed), 0u);
    EXPECT_EQ(LiveMockPipeCount(), 0u);
}

// ---------------------------------------------------------------------------
// 5. gm:s31:02 -- SocketSendUnixDgram peer family/generation & clean is_ipv6/src_ip6
// ---------------------------------------------------------------------------

void TestUnixDgramPeerGenAndCleanMeta()
{
    using namespace duetos::net;

    // 5a. Cross-family slot reuse: AF_UNIX dgram peer closed, AF_INET UDP reuses slot.
    {
        const i32 srv = SocketAlloc(kSocketDomainUnix, kSocketTypeDgram);
        const i32 cli = SocketAlloc(kSocketDomainUnix, kSocketTypeDgram);
        EXPECT_TRUE(srv >= 0 && cli >= 0);
        const char kPath[] = "/tmp/dp_net_u1";
        EXPECT_TRUE(SocketBindUnix(static_cast<u32>(srv), kPath, static_cast<u32>(sizeof(kPath) - 1)));
        EXPECT_TRUE(SocketConnectUnix(static_cast<u32>(cli), kPath, static_cast<u32>(sizeof(kPath) - 1)));

        // Positive control before close: connected send reaches srv.
        const u8 ok_msg[2] = {'O', 'K'};
        EXPECT_EQ(SocketSendUnixDgram(static_cast<u32>(cli), nullptr, 0, ok_msg, sizeof(ok_msg)), 2);
        u8 buf[16] = {};
        u32 got_len = 0;
        EXPECT_EQ(SocketRecvDgramEx(static_cast<u32>(srv), buf, sizeof(buf), &got_len, nullptr, nullptr, nullptr,
                                    nullptr, true),
                  2);

        // Close srv and immediately reuse its pool slot for an AF_INET UDP victim.
        SocketRelease(static_cast<u32>(srv));
        const i32 victim = SocketAlloc(kSocketDomainInet, kSocketTypeDgram);
        EXPECT_EQ(victim, srv);

        const u8 hijack[6] = {'H', 'I', 'J', 'A', 'C', 'K'};
        EXPECT_EQ(SocketSendUnixDgram(static_cast<u32>(cli), nullptr, 0, hijack, sizeof(hijack)), -111);
        EXPECT_EQ(SocketRecvDgramEx(static_cast<u32>(victim), buf, sizeof(buf), &got_len, nullptr, nullptr, nullptr,
                                    nullptr, true),
                  -11);

        // Sibling peer resolvers MUST NOT alias the recycled victim slot.
        EXPECT_FALSE(SocketRefIsValid(SocketUnixPeerRef(static_cast<u32>(cli))));
        EXPECT_EQ(SocketUnixPeerOf(static_cast<u32>(cli)), -1);
        char peer_path[32] = {};
        u32 peer_path_len = 99;
        SocketGetUnixPeer(static_cast<u32>(cli), peer_path, sizeof(peer_path), &peer_path_len);
        EXPECT_EQ(peer_path_len, 0u);

        SocketRelease(static_cast<u32>(victim));
        SocketRelease(static_cast<u32>(cli));
    }

    // 5b. Same-family slot reuse: new AF_UNIX SOCK_DGRAM reuses same slot with fresh generation.
    {
        const i32 srv = SocketAlloc(kSocketDomainUnix, kSocketTypeDgram);
        const i32 cli = SocketAlloc(kSocketDomainUnix, kSocketTypeDgram);
        EXPECT_TRUE(srv >= 0 && cli >= 0);
        const char kPath[] = "/tmp/dp_net_u2";
        EXPECT_TRUE(SocketBindUnix(static_cast<u32>(srv), kPath, static_cast<u32>(sizeof(kPath) - 1)));
        EXPECT_TRUE(SocketConnectUnix(static_cast<u32>(cli), kPath, static_cast<u32>(sizeof(kPath) - 1)));
        SocketRelease(static_cast<u32>(srv));

        const i32 victim_unix = SocketAlloc(kSocketDomainUnix, kSocketTypeDgram);
        EXPECT_EQ(victim_unix, srv);
        const char kVictimPath[] = "/tmp/dp_net_victim";
        EXPECT_TRUE(
            SocketBindUnix(static_cast<u32>(victim_unix), kVictimPath, static_cast<u32>(sizeof(kVictimPath) - 1)));

        const u8 hijack[4] = {'N', 'O', 'P', 'E'};
        EXPECT_EQ(SocketSendUnixDgram(static_cast<u32>(cli), nullptr, 0, hijack, sizeof(hijack)), -111);
        EXPECT_FALSE(SocketRefIsValid(SocketUnixPeerRef(static_cast<u32>(cli))));
        EXPECT_EQ(SocketUnixPeerOf(static_cast<u32>(cli)), -1);
        char peer_path[32] = {};
        u32 peer_path_len = 99;
        SocketGetUnixPeer(static_cast<u32>(cli), peer_path, sizeof(peer_path), &peer_path_len);
        EXPECT_EQ(peer_path_len, 0u);

        SocketRelease(static_cast<u32>(victim_unix));
        SocketRelease(static_cast<u32>(cli));
    }

    // 5c. Fresh AF_UNIX SOCK_DGRAM ring + SocketSendUnixDgram must leave is_ipv6 == false
    //     and src_ip6 == ::ffff:0.0.0.0 (never uninitialized/stale heap bytes).
    {
        // Pre-poison an identically-sized allocation in the host heap so unzeroed KMalloc
        // surfaces non-zero bytes even without ASan malloc_fill_byte.
        constexpr u64 kRingBytes = sizeof(SocketDgram) * kSocketUdpRxQueueCap;
        void* poison = mm::KMalloc(kRingBytes);
        EXPECT_TRUE(poison != nullptr);
        if (poison != nullptr)
        {
            std::memset(poison, 0xA5, kRingBytes);
            mm::KFree(poison);
        }

        i32 a = -1;
        i32 b = -1;
        EXPECT_TRUE(SocketPairUnix(kSocketTypeDgram, &a, &b, 0));
        const u8 msg[3] = {'a', 'b', 'c'};
        EXPECT_EQ(SocketSendUnixDgram(static_cast<u32>(a), nullptr, 0, msg, sizeof(msg)), 3);

        u8 out[16] = {};
        u32 out_len = 0;
        Ipv6Address src6{};
        std::memset(&src6, 0x5A, sizeof(src6));
        u16 src_port = 0xFFFFu;
        const i64 n = SocketRecvDgramExV6(static_cast<u32>(b), out, sizeof(out), &out_len, &src6, &src_port, true);
        EXPECT_EQ(n, 3);
        EXPECT_EQ(src_port, 0u);
        const Ipv6Address expected = Ipv6AddressFromV4Mapped(Ipv4Address{});
        EXPECT_TRUE(Ipv6AddressEqual(src6, expected));

        SocketRelease(static_cast<u32>(a));
        SocketRelease(static_cast<u32>(b));
    }
}

} // namespace

int main()
{
    duetos::net::NetStackInit();
    TestFirewallEvaluateNeverNotifiesSync();
    TestWgetVerifyCertificateBody();
    TestTls12FailClosedNullCallbacks();
    TestX509ProductionStoreExcludesFixtureRoots();
    TestLoopbackPipePinnedAcrossShutdown();
    TestUnixDgramPeerGenAndCleanMeta();
    return duetos_host_test::finish_main("dp_net_tls_fw");
}
