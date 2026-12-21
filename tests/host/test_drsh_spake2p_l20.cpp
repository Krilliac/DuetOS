// test_drsh_spake2p_l20.cpp -- RFC 9383 SPAKE2+ and DRSH v3 handshake tests (OD #8).
// Covers:
//   - P-256 extensions (P256ScalarReduce40, P256PointMul/Add/Sub, edge/infinity rejection)
//   - RFC 9383 Appendix C points (M, N, L, shareP, shareV, Z, V) and §3.4 key schedule
//   - DRSH v3 interop vector cross-checked against Python tools/security/drsh_wire.py
//   - Server verifier stores no plaintext password and no w1
//   - Full DRSH v3 handshake success + mutual confirm (confirmV inside AuthOk seq 0)
//   - Wrong password -> BadCredentials + AuthFail
//   - Legacy v2 (0x0002) and v1 (0x0001) rejected by default
//   - Invalid shareP (off-curve, w0*M -> infinity) -> ProtocolError
//   - Unseeded RNG -> ProtocolError (fail-closed)
//   - AuthOk write failure -> ProtocolError + authenticated == false + keys wiped
//   - Concurrent handshakes (TSan coverage)

#include "host_test_helper.h"

#include "crypto/p256.h"
#include "crypto/spake2plus.h"
#include "crypto/wipe.h"
#include "crypto_host_shims.h"
#include "log/klog.h"
#include "net/drsh/drsh.h"
#include "net/drsh/drsh_internal.h"
#include "sched/sched.h"
#include "util/random.h"

#include <atomic>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

namespace
{
std::atomic<bool> g_rng_seeded{true};
thread_local duetos::u64 g_prng_state = 0xD1B54A32D192ED03ULL;

duetos::u64 NextRand64()
{
    g_prng_state += 0x9E3779B97F4A7C15ULL;
    duetos::u64 z = g_prng_state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}
} // namespace

namespace duetos::core
{
bool RandomIsSeeded()
{
    return g_rng_seeded.load(std::memory_order_acquire);
}
void RandomFillBytes(void* buf, u64 len)
{
    auto* p = static_cast<u8*>(buf);
    for (u64 i = 0; p != nullptr && i < len; ++i)
        p[i] = static_cast<u8>(NextRand64() >> 8);
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sched
{
void SchedYield() {}
} // namespace duetos::sched

using namespace duetos_host_test;
using namespace duetos::crypto;
using namespace duetos::net::drsh;
using namespace duetos::net::drsh::internal;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

std::vector<u8> FromHex(const char* hex)
{
    std::vector<u8> out;
    for (std::size_t i = 0; hex[i] != '\0' && hex[i + 1] != '\0'; i += 2)
    {
        const char pair[3] = {hex[i], hex[i + 1], '\0'};
        out.push_back(static_cast<u8>(std::strtoul(pair, nullptr, 16)));
    }
    return out;
}

bool EqHex(const u8* got, std::size_t len, const char* hex)
{
    const std::vector<u8> want = FromHex(hex);
    return want.size() == len && std::memcmp(got, want.data(), len) == 0;
}

bool AllZero(const void* p, std::size_t n)
{
    const auto* b = static_cast<const u8*>(p);
    for (std::size_t i = 0; i < n; ++i)
    {
        if (b[i] != 0)
            return false;
    }
    return true;
}

struct Wire
{
    std::vector<u8> s2c;
    std::size_t s2c_off = 0;
    std::vector<u8> c2s;
    std::size_t c2s_off = 0;
    int fail_s2c_write_at = -1; // 1-based write index to fail on server side
    int s2c_writes = 0;
};

struct End
{
    Wire* wire;
    bool is_server;
};

bool ReadExactCb(void* ctx, u8* buf, u32 len)
{
    auto* e = static_cast<End*>(ctx);
    std::vector<u8>& src = e->is_server ? e->wire->c2s : e->wire->s2c;
    std::size_t& off = e->is_server ? e->wire->c2s_off : e->wire->s2c_off;
    if (off + len > src.size())
        return false;
    if (len > 0)
        std::memcpy(buf, src.data() + off, len);
    off += len;
    return true;
}

bool WriteAllCb(void* ctx, const u8* buf, u32 len)
{
    auto* e = static_cast<End*>(ctx);
    if (e->is_server)
    {
        ++e->wire->s2c_writes;
        if (e->wire->fail_s2c_write_at > 0 && e->wire->s2c_writes >= e->wire->fail_s2c_write_at)
            return false;
    }
    std::vector<u8>& dst = e->is_server ? e->wire->s2c : e->wire->c2s;
    dst.insert(dst.end(), buf, buf + len);
    return true;
}

DrshTransport MakeTransport(End* e)
{
    DrshTransport t{};
    t.ctx = e;
    t.ReadExact = &ReadExactCb;
    t.WriteAll = &WriteAllCb;
    return t;
}

void AppendPlainFrame(std::vector<u8>& dst, u8 type, const u8* payload, u32 len)
{
    u8 hdr[kDrshFrameHdrBytes];
    BuildFrameHeader(type, kDrshChannelControl, static_cast<u16>(len), hdr);
    dst.insert(dst.end(), hdr, hdr + sizeof(hdr));
    if (len > 0)
        dst.insert(dst.end(), payload, payload + len);
    const u8 zero_mac[kDrshHmacTagBytes] = {};
    dst.insert(dst.end(), zero_mac, zero_mac + sizeof(zero_mac));
}

void BuildHello(u16 version, const u8 nonce[kDrshNonceBytes], u8 out[22])
{
    out[0] = static_cast<u8>((kDrshMagic >> 24) & 0xFFu);
    out[1] = static_cast<u8>((kDrshMagic >> 16) & 0xFFu);
    out[2] = static_cast<u8>((kDrshMagic >> 8) & 0xFFu);
    out[3] = static_cast<u8>(kDrshMagic & 0xFFu);
    out[4] = static_cast<u8>((version >> 8) & 0xFFu);
    out[5] = static_cast<u8>(version & 0xFFu);
    std::memcpy(out + 6, nonce, kDrshNonceBytes);
}

void TestRfc9383AppendixCVectors()
{
    EXPECT_TRUE(P256PointIsValid(kSpake2pM));
    EXPECT_TRUE(P256PointIsValid(kSpake2pN));

    const auto w0 = FromHex("bb8e1bbcf3c48f62c08db243652ae55d3e5586053fca77102994f23ad95491b3");
    const auto w1 = FromHex("7e945f34d78785b8a3ef44d0df5a1a97d6b3b460409a345ca7830387a74b1dba");
    const auto x = FromHex("d1232c8e8693d02368976c174e2088851b8365d0d79a9eee709c6a05a2fad539");
    const auto y = FromHex("717a72348a182085109c8d3917d6c43d59b224dc6a7fc4f0483232fa6516d8b3");

    u8 L[65]{};
    EXPECT_TRUE(P256PublicKey(w1.data(), L));
    EXPECT_TRUE(EqHex(L, 65,
                      "04eb7c9db3d9a9eb1f8adab81b5794c1f13ae3e225efbe91ea487425854c7fc0"
                      "0f00bfedcbd09b2400142d40a14f2064ef31dfaa903b91d1faea7093d835966efd"));

    u8 share_p[65]{};
    u8 share_v[65]{};
    EXPECT_TRUE(Spake2pComputeShareP(x.data(), w0.data(), share_p));
    EXPECT_TRUE(Spake2pComputeShareV(y.data(), w0.data(), share_v));
    EXPECT_TRUE(EqHex(share_p, 65,
                      "04ef3bd051bf78a2234ec0df197f7828060fe9856503579bb1733009042c15c0"
                      "c1de127727f418b5966afadfdd95a6e4591d171056b333dab97a79c7193e341727"));
    EXPECT_TRUE(EqHex(share_v, 65,
                      "04c0f65da0d11927bdf5d560c69e1d7d939a05b0e88291887d679fcadea75810"
                      "fb5cc1ca7494db39e82ff2f50665255d76173e09986ab46742c798a9a68437b048"));

    Spake2pVerifier ver{};
    ver.iterations = 2;
    std::memcpy(ver.w0, w0.data(), 32);
    std::memcpy(ver.L, L, 65);
    ver.valid = true;

    const char* ctx = "SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256 Test Vectors";
    const char* id_p = "client";
    const char* id_v = "server";
    Spake2pSessionKeys srv_k{};
    Spake2pSessionKeys cli_k{};
    EXPECT_TRUE(Spake2pVerifierFinish(ver, y.data(), share_v, share_p, reinterpret_cast<const u8*>(ctx),
                                      static_cast<u32>(std::strlen(ctx)), reinterpret_cast<const u8*>(id_p),
                                      static_cast<u32>(std::strlen(id_p)), reinterpret_cast<const u8*>(id_v),
                                      static_cast<u32>(std::strlen(id_v)), srv_k));
    EXPECT_TRUE(Spake2pProverFinish(x.data(), w0.data(), w1.data(), share_p, share_v, reinterpret_cast<const u8*>(ctx),
                                    static_cast<u32>(std::strlen(ctx)), reinterpret_cast<const u8*>(id_p),
                                    static_cast<u32>(std::strlen(id_p)), reinterpret_cast<const u8*>(id_v),
                                    static_cast<u32>(std::strlen(id_v)), cli_k));
    EXPECT_TRUE(std::memcmp(&srv_k, &cli_k, sizeof(srv_k)) == 0);
    // Cross-checked against independent Python RFC 9383 §3.4 implementation.
    EXPECT_TRUE(EqHex(srv_k.k_shared, 32, "0c5f8ccd1413423a54f6c1fb26ff01534a87f893779c6e68666d772bfd91f3e7"));
    EXPECT_TRUE(EqHex(srv_k.confirm_p, 32, "926cc713504b9b4d76c9162ded04b5493e89109f6d89462cd33adc46fda27527"));
    EXPECT_TRUE(EqHex(srv_k.confirm_v, 32, "9747bcc4f8fe9f63defee53ac9b07876d907d55047e6ff2def2e7529089d3e68"));
}

void TestDrshV3InteropVectorAndNoPasswordInVerifier()
{
    const char* pw = "correct horse";
    u8 salt[16];
    u8 ns[16];
    u8 nc[16];
    for (u32 i = 0; i < 16; ++i)
    {
        salt[i] = static_cast<u8>(0x10u + i);
        ns[i] = static_cast<u8>(0xA0u + i);
        nc[i] = static_cast<u8>(0xB0u + i);
    }
    u8 w0[32]{};
    u8 w1[32]{};
    EXPECT_TRUE(Spake2pDeriveW0W1(reinterpret_cast<const u8*>(pw), 13u, salt, 2u, w0, w1));
    EXPECT_TRUE(EqHex(w0, 32, "35e6321d35af52c29ea5a5cb6f86e1ca12a19486aeee2875d84c6052039ae96d"));
    EXPECT_TRUE(EqHex(w1, 32, "a0e535fcf12f33a2bf209e729134c5eefd4aa8c41e3e1467b1c3e36c23d461f9"));

    Spake2pVerifier ver{};
    EXPECT_TRUE(Spake2pDeriveVerifier(reinterpret_cast<const u8*>(pw), 13u, salt, 2u, ver));
    EXPECT_TRUE(ver.valid);
    EXPECT_TRUE(EqHex(ver.L, 65,
                      "043e7de5227d657005c685ec02323df62ceb4c90e44d958ccaa2a22c5c116ed5"
                      "d7e0d18d14bcaeb884e5303fccd907879ca8dc00c5b34dfb7a359ec8fc30d22d87"));

    // Neither plaintext password nor w1 appears inside the verifier struct.
    const auto* vb = reinterpret_cast<const u8*>(&ver);
    for (std::size_t i = 0; i + 13 <= sizeof(ver); ++i)
        EXPECT_TRUE(std::memcmp(vb + i, pw, 13) != 0);
    for (std::size_t i = 0; i + 32 <= sizeof(ver); ++i)
        EXPECT_TRUE(std::memcmp(vb + i, w1, 32) != 0);

    u8 x[32];
    u8 y[32];
    std::memset(x, 0x11, 32);
    std::memset(y, 0x22, 32);
    u8 share_p[65]{};
    u8 share_v[65]{};
    EXPECT_TRUE(Spake2pComputeShareP(x, w0, share_p));
    EXPECT_TRUE(Spake2pComputeShareV(y, w0, share_v));
    EXPECT_TRUE(EqHex(share_p, 65,
                      "04e8591e7a80f1aa8f2ec1f8b8959bd15f9a51833316e8988025e31bc4211e2b"
                      "5209f9ab994a40ae6630bda3607830e38d3e837b9331be7a9c4541d6268a5e0664"));
    EXPECT_TRUE(EqHex(share_v, 65,
                      "048c73dedc07aeb6dd3583242ce7019bec25bd0de367aa521aa524582a1a6983"
                      "2cd8a60f47b58859d6352b9826c8801e8a06d2a45c36fe56094e0a581b42b24b97"));

    static constexpr char kPrefix[] = "DRSH-v3-SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256";
    constexpr std::size_t kPrefixLen = sizeof(kPrefix) - 1;
    u8 ctx[kPrefixLen + 32]{};
    std::memcpy(ctx, kPrefix, kPrefixLen);
    std::memcpy(ctx + kPrefixLen, ns, 16);
    std::memcpy(ctx + kPrefixLen + 16, nc, 16);
    Spake2pSessionKeys srv_k{};
    Spake2pSessionKeys cli_k{};
    EXPECT_TRUE(Spake2pVerifierFinish(ver, y, share_v, share_p, ctx, static_cast<u32>(sizeof(ctx)),
                                      reinterpret_cast<const u8*>("drsh-client"), 11u,
                                      reinterpret_cast<const u8*>("drsh-server"), 11u, srv_k));
    EXPECT_TRUE(Spake2pProverFinish(x, w0, w1, share_p, share_v, ctx, static_cast<u32>(sizeof(ctx)),
                                    reinterpret_cast<const u8*>("drsh-client"), 11u,
                                    reinterpret_cast<const u8*>("drsh-server"), 11u, cli_k));
    EXPECT_TRUE(EqHex(srv_k.k_shared, 32, "ed37ba189067c039d67c3d4fb40e0733ed43fe142fd681111b17e41ee80801b5"));
    EXPECT_TRUE(EqHex(srv_k.confirm_p, 32, "8588804006c855ce1e0dde3662423a3abf818e9e74f046a47a0f4551bce55f09"));
    EXPECT_TRUE(EqHex(srv_k.confirm_v, 32, "ee7c6c442141dc61f4562ab576b193bf87a1f018a7487edd24ad4c3012bddc5a"));
    EXPECT_TRUE(std::memcmp(&srv_k, &cli_k, sizeof(srv_k)) == 0);
}

void TestScalarReduce40AndPointEdgeCases()
{
    // 40-byte zero -> 32-byte zero.
    const u8 zero40[40]{};
    u8 out[32]{};
    P256ScalarReduce40(zero40, out);
    EXPECT_TRUE(AllZero(out, 32));

    // 40-byte representation of group order n -> 0.
    const auto n_bytes = FromHex("0000000000000000ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    P256ScalarReduce40(n_bytes.data(), out);
    EXPECT_TRUE(AllZero(out, 32));

    // n + 1 -> 1.
    auto n1 = n_bytes;
    n1[39] = 0x52;
    P256ScalarReduce40(n1.data(), out);
    EXPECT_EQ(out[31], 1u);
    EXPECT_TRUE(AllZero(out, 31));

    // M - M = infinity -> must return false.
    u8 pt[65]{};
    EXPECT_FALSE(P256PointSub(kSpake2pM, kSpake2pM, pt));
    u8 bad_m[65]{};
    std::memcpy(bad_m, kSpake2pM, 65);
    bad_m[0] = 0x02;
    EXPECT_FALSE(P256PointAdd(bad_m, kSpake2pN, pt));
    const u8 zero32[32]{};
    EXPECT_FALSE(P256PointMul(zero32, kSpake2pM, pt));
    EXPECT_FALSE(P256PointMul(n_bytes.data() + 8, kSpake2pM, pt));
}

// Drive the real DRSH v3 ServerHandshake in two steps (with a client thread or
// sequential step — here two threads over a mutex+cv? Simpler: spawn server
// thread after feeding HelloC, wait for Spake2pS, feed Spake2pC + Auth, join).
void TestDrshV3HandshakeEndToEnd(bool wrong_pw, bool fail_auth_ok_write)
{
    const char* srv_pw = "correct horse";
    const char* cli_pw = wrong_pw ? "wrong horse!!" : srv_pw;
    u8 salt[16]{};
    for (u32 i = 0; i < 16; ++i)
        salt[i] = static_cast<u8>(0x20u + i);
    Spake2pVerifier ver{};
    EXPECT_TRUE(Spake2pDeriveVerifier(reinterpret_cast<const u8*>(srv_pw), 13u, salt, 2u, ver));

    // Step 1: client generates HelloC + waits for HelloS + Spake2pS via a
    // synchronized blocking pipe so real ServerHandshake drives both rounds.
    struct SyncPipe
    {
        std::mutex mu;
        std::condition_variable cv;
        std::vector<u8> s2c;
        std::size_t s2c_off = 0;
        std::vector<u8> c2s;
        std::size_t c2s_off = 0;
        bool closed = false;
        int fail_s2c_write_at = -1;
        int s2c_writes = 0;
    };
    struct SyncEnd
    {
        SyncPipe* p;
        bool srv;
    };
    auto read_cb = [](void* ctx, u8* buf, u32 len) -> bool
    {
        auto* e = static_cast<SyncEnd*>(ctx);
        std::unique_lock<std::mutex> lk(e->p->mu);
        std::vector<u8>& q = e->srv ? e->p->c2s : e->p->s2c;
        std::size_t& off = e->srv ? e->p->c2s_off : e->p->s2c_off;
        e->p->cv.wait(lk, [&] { return off + len <= q.size() || e->p->closed; });
        if (off + len > q.size())
            return false;
        if (len > 0)
            std::memcpy(buf, q.data() + off, len);
        off += len;
        return true;
    };
    auto write_cb = [](void* ctx, const u8* buf, u32 len) -> bool
    {
        auto* e = static_cast<SyncEnd*>(ctx);
        std::lock_guard<std::mutex> lk(e->p->mu);
        if (e->p->closed)
            return false;
        if (e->srv)
        {
            ++e->p->s2c_writes;
            if (e->p->fail_s2c_write_at > 0 && e->p->s2c_writes >= e->p->fail_s2c_write_at)
            {
                e->p->closed = true;
                e->p->cv.notify_all();
                return false;
            }
        }
        std::vector<u8>& q = e->srv ? e->p->s2c : e->p->c2s;
        q.insert(q.end(), buf, buf + len);
        e->p->cv.notify_all();
        return true;
    };
    auto close_pipe = [](SyncPipe& sp)
    {
        std::lock_guard<std::mutex> lk(sp.mu);
        sp.closed = true;
        sp.cv.notify_all();
    };
    (void)close_pipe;

    SyncPipe sp{};
    if (fail_auth_ok_write)
        sp.fail_s2c_write_at = 7; // 2 frames (6 chunks) = HelloS+Spake2pS; 3rd frame (AuthOk) starts at write 7
    SyncEnd srv_end{&sp, true};
    SyncEnd cli_end{&sp, false};
    DrshTransport st{};
    st.ctx = &srv_end;
    st.ReadExact = read_cb;
    st.WriteAll = write_cb;
    DrshTransport ct{};
    ct.ctx = &cli_end;
    ct.ReadExact = read_cb;
    ct.WriteAll = write_cb;

    DrshSession srv_sess{};
    HandshakeOutcome srv_out = HandshakeOutcome::ProtocolError;
    std::thread server_thread([&] { srv_out = ServerHandshake(st, ver, srv_sess); });

    DrshSession cli_sess{};
    u8 nc[16]{};
    for (u32 i = 0; i < 16; ++i)
        nc[i] = static_cast<u8>(0xC0u + i);
    u8 hello_c[22]{};
    BuildHello(kDrshVersion, nc, hello_c);
    EXPECT_TRUE(
        SendFrame(ct, cli_sess, kDrshFrameHelloC, kDrshChannelControl, hello_c, static_cast<u32>(sizeof(hello_c))));

    u8 type = 0, ch = 0;
    u8 buf[kDrshMaxPayload]{};
    u32 plen = 0;
    EXPECT_TRUE(RecvFrame(ct, cli_sess, &type, &ch, buf, &plen));
    EXPECT_EQ(type, static_cast<u8>(kDrshFrameHelloS));
    EXPECT_EQ(plen, 22u);
    EXPECT_EQ(static_cast<u32>((buf[4] << 8) | buf[5]), static_cast<u32>(kDrshVersion));
    u8 ns[16]{};
    std::memcpy(ns, buf + 6, 16);

    EXPECT_TRUE(RecvFrame(ct, cli_sess, &type, &ch, buf, &plen));
    EXPECT_EQ(type, static_cast<u8>(kDrshFrameSpake2pS));
    EXPECT_EQ(plen, 85u);
    const u32 rx_iters = (static_cast<u32>(buf[16]) << 24) | (static_cast<u32>(buf[17]) << 16) |
                         (static_cast<u32>(buf[18]) << 8) | static_cast<u32>(buf[19]);
    EXPECT_EQ(rx_iters, 2u);
    u8 share_v[65]{};
    std::memcpy(share_v, buf + 20, 65);

    u8 w0[32]{};
    u8 w1[32]{};
    EXPECT_TRUE(Spake2pDeriveW0W1(reinterpret_cast<const u8*>(cli_pw), 13u, buf, rx_iters, w0, w1));
    u8 x[32];
    std::memset(x, 0x33, 32);
    u8 share_p[65]{};
    EXPECT_TRUE(Spake2pComputeShareP(x, w0, share_p));
    EXPECT_TRUE(SendFrame(ct, cli_sess, kDrshFrameSpake2pC, kDrshChannelControl, share_p, 65u));

    static constexpr char kPrefix[] = "DRSH-v3-SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256";
    constexpr std::size_t kPrefixLen = sizeof(kPrefix) - 1;
    u8 ctx[kPrefixLen + 32]{};
    std::memcpy(ctx, kPrefix, kPrefixLen);
    std::memcpy(ctx + kPrefixLen, ns, 16);
    std::memcpy(ctx + kPrefixLen + 16, nc, 16);
    Spake2pSessionKeys cli_keys{};
    EXPECT_TRUE(Spake2pProverFinish(x, w0, w1, share_p, share_v, ctx, static_cast<u32>(sizeof(ctx)),
                                    reinterpret_cast<const u8*>("drsh-client"), 11u,
                                    reinterpret_cast<const u8*>("drsh-server"), 11u, cli_keys));
    EXPECT_TRUE(SendFrame(ct, cli_sess, kDrshFrameAuth, kDrshChannelControl, cli_keys.confirm_p, 32u));

    if (wrong_pw)
    {
        EXPECT_TRUE(RecvFrame(ct, cli_sess, &type, &ch, buf, &plen));
        EXPECT_EQ(type, static_cast<u8>(kDrshFrameAuthFail));
        server_thread.join();
        EXPECT_EQ(static_cast<u32>(srv_out), static_cast<u32>(HandshakeOutcome::BadCredentials));
        EXPECT_FALSE(srv_sess.authenticated);
        return;
    }

    DeriveSessionKeys(cli_keys.k_shared, ns, nc, DrshRole::Client, cli_sess);
    cli_sess.authenticated = true;

    if (fail_auth_ok_write)
    {
        server_thread.join();
        EXPECT_EQ(sp.s2c_writes, 7);
        EXPECT_EQ(static_cast<u32>(srv_out), static_cast<u32>(HandshakeOutcome::ProtocolError));
        EXPECT_FALSE(srv_sess.authenticated);
        EXPECT_TRUE(AllZero(srv_sess.tx_mac_key, sizeof(srv_sess.tx_mac_key)));
        EXPECT_TRUE(AllZero(srv_sess.rx_mac_key, sizeof(srv_sess.rx_mac_key)));
        return;
    }

    EXPECT_TRUE(RecvFrame(ct, cli_sess, &type, &ch, buf, &plen));
    EXPECT_EQ(type, static_cast<u8>(kDrshFrameAuthOk));
    EXPECT_EQ(plen, 32u);
    EXPECT_TRUE(std::memcmp(buf, cli_keys.confirm_v, 32) == 0);

    // Post-auth encrypted round trip works after AuthOk at s2c seq 0.
    const u8 ping_msg[] = "hello-v3";
    EXPECT_TRUE(SendFrame(ct, cli_sess, kDrshFrameChannelData, kDrshChannelShell, ping_msg, 8u));
    EXPECT_TRUE(RecvFrame(st, srv_sess, &type, &ch, buf, &plen));
    EXPECT_EQ(plen, 8u);
    EXPECT_TRUE(std::memcmp(buf, ping_msg, 8u) == 0);

    server_thread.join();
    EXPECT_EQ(static_cast<u32>(srv_out), static_cast<u32>(HandshakeOutcome::Ok));
    EXPECT_TRUE(srv_sess.authenticated);
}

void TestLegacyVersionsRejectedByDefault()
{
    const u8 pw[] = "secret-pw";
    u8 nc[16]{};
    u8 hello[22]{};

    // v2 (0x0002) rejected when allow_legacy_v2 is false (default).
    {
        Wire w{};
        End srv_end{&w, true};
        DrshTransport st = MakeTransport(&srv_end);
        BuildHello(0x0002u, nc, hello);
        AppendPlainFrame(w.c2s, kDrshFrameHelloC, hello, static_cast<u32>(sizeof(hello)));
        DrshSession sess{};
        EXPECT_EQ(static_cast<u32>(ServerHandshake(st, pw, 9u, sess)),
                  static_cast<u32>(HandshakeOutcome::ProtocolError));
        EXPECT_FALSE(sess.authenticated);
        EXPECT_TRUE(w.s2c.empty());
    }
    // v1 (0x0001) rejected even if allow_legacy_v2 is true.
    {
        Wire w{};
        End srv_end{&w, true};
        DrshTransport st = MakeTransport(&srv_end);
        BuildHello(0x0001u, nc, hello);
        AppendPlainFrame(w.c2s, kDrshFrameHelloC, hello, static_cast<u32>(sizeof(hello)));
        DrshSession sess{};
        EXPECT_EQ(static_cast<u32>(ServerHandshake(st, pw, 9u, sess, true)),
                  static_cast<u32>(HandshakeOutcome::ProtocolError));
        EXPECT_FALSE(sess.authenticated);
        EXPECT_TRUE(w.s2c.empty());
    }
}

void TestInvalidSharePAndUnseededRng()
{
    const char* pw = "correct horse";
    u8 salt[16]{};
    Spake2pVerifier ver{};
    EXPECT_TRUE(Spake2pDeriveVerifier(reinterpret_cast<const u8*>(pw), 13u, salt, 2u, ver));
    u8 nc[16]{};
    u8 hello[22]{};
    BuildHello(kDrshVersion, nc, hello);

    // 1. Unseeded RNG refuses before writing HelloS/Spake2pS.
    {
        g_rng_seeded.store(false, std::memory_order_release);
        Wire w{};
        End srv_end{&w, true};
        DrshTransport st = MakeTransport(&srv_end);
        AppendPlainFrame(w.c2s, kDrshFrameHelloC, hello, static_cast<u32>(sizeof(hello)));
        DrshSession sess{};
        EXPECT_EQ(static_cast<u32>(ServerHandshake(st, ver, sess)), static_cast<u32>(HandshakeOutcome::ProtocolError));
        EXPECT_TRUE(w.s2c.empty());
        g_rng_seeded.store(true, std::memory_order_release);
    }

    // 2. shareP == w0 * M (makes shareP - w0*M == infinity) -> ProtocolError.
    {
        Wire w{};
        End srv_end{&w, true};
        DrshTransport st = MakeTransport(&srv_end);
        u8 bad_share[65]{};
        EXPECT_TRUE(P256PointMul(ver.w0, kSpake2pM, bad_share));
        AppendPlainFrame(w.c2s, kDrshFrameHelloC, hello, static_cast<u32>(sizeof(hello)));
        AppendPlainFrame(w.c2s, kDrshFrameSpake2pC, bad_share, 65u);
        u8 fake_confirm[32]{};
        AppendPlainFrame(w.c2s, kDrshFrameAuth, fake_confirm, 32u);
        DrshSession sess{};
        EXPECT_EQ(static_cast<u32>(ServerHandshake(st, ver, sess)), static_cast<u32>(HandshakeOutcome::ProtocolError));
        EXPECT_FALSE(sess.authenticated);
    }

    // 3. Off-curve shareP -> ProtocolError.
    {
        Wire w{};
        End srv_end{&w, true};
        DrshTransport st = MakeTransport(&srv_end);
        u8 off_curve[65]{};
        std::memcpy(off_curve, kSpake2pM, 65);
        off_curve[64] ^= 0x01u;
        AppendPlainFrame(w.c2s, kDrshFrameHelloC, hello, static_cast<u32>(sizeof(hello)));
        AppendPlainFrame(w.c2s, kDrshFrameSpake2pC, off_curve, 65u);
        u8 fake_confirm[32]{};
        AppendPlainFrame(w.c2s, kDrshFrameAuth, fake_confirm, 32u);
        DrshSession sess{};
        EXPECT_EQ(static_cast<u32>(ServerHandshake(st, ver, sess)), static_cast<u32>(HandshakeOutcome::ProtocolError));
        EXPECT_FALSE(sess.authenticated);
    }
}

void TestConcurrentHandshakes()
{
    std::thread t1([] { TestDrshV3HandshakeEndToEnd(false, false); });
    std::thread t2([] { TestDrshV3HandshakeEndToEnd(true, false); });
    t1.join();
    t2.join();
}

} // namespace

int main()
{
    TestRfc9383AppendixCVectors();
    TestDrshV3InteropVectorAndNoPasswordInVerifier();
    TestScalarReduce40AndPointEdgeCases();
    TestDrshV3HandshakeEndToEnd(false, false);
    TestDrshV3HandshakeEndToEnd(true, false);
    TestDrshV3HandshakeEndToEnd(false, true);
    TestLegacyVersionsRejectedByDefault();
    TestInvalidSharePAndUnseededRng();
    TestConcurrentHandshakes();
    return finish_main("drsh_spake2p_l20");
}
