// The x86_64-debug-san kernel is built with -fsanitize=integer, and CI allows it no report at all. This builds the
// same sources the same way, with reports fatal, so a missing annotation fails here and not after a boot.
// Covers:
//   - the known-answer self-tests of kernel/crypto, of argon2id, blake2b, chacha20_poly1305 and password_hash in
//     kernel/security, of kernel/net/{ec,x509_verify,tls,tls13}.cpp, of kernel/net/wireless/{ccmp,gcmp}.cpp, of the
//     SPAKE2+ handshake in kernel/net/drsh and of kernel/drivers/tpm/tpm_crb_fde.cpp;
//   - the inputs those tests leave out: messages long enough to carry a block counter past one byte, the longest PRF
//     expansion, and the Bluetooth P-256 code, which has no self-test;
//   - NewestRange and the option writer in kernel/net/tcp_segment.cpp;
//   - CheckRunNotFree in kernel/mm/frame_allocator.cpp, which every frame free runs;
//   - the OCSP request and response code of kernel/net/x509_verify.cpp and ConstTimeByteEqMask, which no self-test
//     reaches;
//   - kernel/sched/sched_load_policy.h and the bucket hash of kernel/drivers/video/glyph_cache.cpp.
// Not covered: the self-tests of the protocol code around these primitives, for example those of
// kernel/net/{tls_socket,wireguard,smb2}.cpp, kernel/net/wireless/{eapol,fourway,wnetif}.cpp and
// kernel/security/auth.cpp. For those only the sanitizer boot shows a missing mark.
// Each check runs in its own child process, so that one report does not hide the next. Clang only.

#include <cstdio>

#if defined(__clang__) && defined(DUETOS_UBSAN)

#include "crypto_host_shims.h"
#include "host_test_helper.h"
#include "tls_revocation_fixtures.h"

#include "core/panic.h"
#include "crypto/aes.h"
#include "crypto/aes_ccm.h"
#include "crypto/aes_cmac.h"
#include "crypto/aes_gcm.h"
#include "crypto/aes_keywrap.h"
#include "crypto/asn1.h"
#include "crypto/bigint.h"
#include "crypto/blake2s.h"
#include "crypto/chacha20_poly1305.h"
#include "crypto/ed25519.h"
#include "crypto/hkdf.h"
#include "crypto/hmac.h"
#include "crypto/pbkdf2.h"
#include "crypto/prf.h"
#include "crypto/rsa.h"
#include "crypto/sha1.h"
#include "crypto/sha256.h"
#include "crypto/sha384.h"
#include "crypto/sha512.h"
#include "crypto/wipe.h"
#include "crypto/x509.h"
#include "drivers/tpm/tpm_crb_fde.h"
#include "drivers/video/glyph_cache.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "net/bluetooth/smp_crypto.h"
#include "net/drsh/drsh_internal.h"
#include "net/ec.h"
#include "net/tcp_internal.h"
#include "net/tls.h"
#include "net/tls13.h"
#include "net/wireless/ccmp.h"
#include "net/wireless/gcmp.h"
#include "net/x509_verify.h"
#include "sched/sched_load_policy.h"
#include "security/argon2id.h"
#include "security/blake2b.h"
#include "security/chacha20_poly1305.h"
#include "security/password_hash.h"
#include "util/compiler.h"
#include "util/random.h"

#include <sys/wait.h>
#include <unistd.h>

#include <cstdlib>
#include <cstring>
#include <initializer_list>

namespace duetos::arch
{
bool IsEmulator()
{
    return true;
}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}

// Fixed bytes: the self-tests compare results with each other, never with fresh randomness.
u64 RandomU64()
{
    static u64 state = 0x9E3779B97F4A7C15ULL;
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return state;
}
void RandomFillBytes(void* buf, u64 len)
{
    static u8 next = 1;
    for (u64 i = 0; i < len; ++i)
    {
        static_cast<u8*>(buf)[i] = next;
        next = static_cast<u8>((next * 5u + 1u) & 0xFFu);
    }
}
bool RandomIsSeeded()
{
    return true;
}
} // namespace duetos::core

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return bytes == 0 ? nullptr : std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::sched
{
void SchedYield() {}
} // namespace duetos::sched

namespace duetos::net::tcp::internal
{
u64 NowTicks()
{
    return 0x1234;
}
#include "ubsan_kat_put_be32.inc"
#include "ubsan_kat_newest_range.inc"
#include "ubsan_kat_build_options.inc"
} // namespace duetos::net::tcp::internal

// The state CheckRunNotFree reads, with the kernel's own two record types.
namespace frame_fake
{
using duetos::u32;
using duetos::u64;
using duetos::mm::kPageSizeLog2;
using duetos::mm::PhysAddr;
namespace core = duetos::core;

constexpr u32 kFramePoolDepth = 8;
#include "ubsan_kat_frame_pool.inc"
#include "ubsan_kat_freeing_run.inc"

using FramePools = FramePool[2];
FramePools g_frame_pools = {};
FramePools g_high_frame_pools = {}; // frames above 1 GiB park here
constexpr FramePools* kAllFramePools[] = {&g_frame_pools, &g_high_frame_pools};
FreeingRun g_freeing_runs[2] = {};
u32 g_freeing_run_count = 0;

bool BitmapIsUsed(u64)
{
    return true;
}

#include "ubsan_kat_check_run_not_free.inc"
} // namespace frame_fake

namespace
{

using namespace duetos;

// Runs `body` in a child and returns the child's wait status.
template <typename F> int StatusOf(F&& body)
{
    std::fflush(nullptr);
    const pid_t pid = fork();
    if (pid == 0)
    {
        const bool ok = body();
        std::fflush(nullptr);
        _exit(ok ? 0 : 1);
    }
    int status = -1;
    if (pid < 0 || waitpid(pid, &status, 0) != pid)
        return -1;
    return status;
}

u32 g_checks = 0;

template <typename F> void Check(const char* name, F&& body)
{
    ++g_checks;
    const int status = StatusOf(body);
    const bool ok = status != -1 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    std::printf("%-24s %s\n", name, ok ? "ok" : "FAIL");
    EXPECT_TRUE(ok);
}

// A self-test reports failure by a FAIL line and the boot self-test probe, or by a panic.
void SelfTest(const char* name, void (*run)())
{
    Check(name,
          [run]
          {
              run();
              const bool ok = g_crypto_probe_fail_fires == 0 && g_crypto_serial.find("FAIL") == std::string::npos;
              if (!ok)
                  std::fputs(g_crypto_serial.c_str(), stdout);
              return ok;
          });
}

// Without this the whole file would pass with the sanitizer switched off.
void TestSanitizerIsLive()
{
    std::puts("expected: one unsigned-overflow report, from the canary");
    const int status = StatusOf(
        []
        {
            volatile u32 top = 0xFFFFFFFFu;
            volatile u32 sum = top + 1u;
            return sum == 0;
        });
    EXPECT_FALSE(status != -1 && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

void TestCryptoSelfTests()
{
    SelfTest("sha1", crypto::Sha1SelfTest);
    SelfTest("sha256", crypto::Sha256SelfTest);
    SelfTest("sha384", crypto::Sha384SelfTest);
    SelfTest("sha512", crypto::Sha512SelfTest);
    SelfTest("ed25519", crypto::Ed25519SelfTest);
    SelfTest("chacha20-poly1305", crypto::ChaCha20Poly1305SelfTest);
    SelfTest("blake2s", crypto::Blake2sSelfTest);
    SelfTest("hmac", crypto::HmacSelfTest);
    SelfTest("pbkdf2", crypto::Pbkdf2SelfTest);
    SelfTest("prf", crypto::PrfSelfTest);
    SelfTest("aes", crypto::AesSelfTest);
    SelfTest("aes-keywrap", crypto::AesKeyWrapSelfTest);
    SelfTest("aes-gcm", crypto::AesGcmSelfTest);
    SelfTest("aes-ccm", crypto::AesCcmSelfTest);
    Check("aes-cmac", [] { return crypto::AesCmacSelfTest(); });
    SelfTest("bigint", crypto::BigIntSelfTest);
    SelfTest("asn1", crypto::asn1::Asn1SelfTest);
    SelfTest("rsa", crypto::RsaSelfTest);
    SelfTest("hkdf", crypto::HkdfSelfTest);
    SelfTest("x509", crypto::x509::X509SelfTest);
    SelfTest("ec", net::ec::EcSelfTest);
    SelfTest("x509-verify", net::x509::X509VerifySelfTest);
    SelfTest("gcmp", net::wireless::GcmpSelfTest);
    SelfTest("ccmp", net::wireless::CcmpSelfTest);
    SelfTest("blake2b", security::Blake2bSelfTest);
    SelfTest("security-chacha20", security::ChaCha20Poly1305SelfTest);
    SelfTest("argon2id", security::Argon2idSelfTest);
    SelfTest("password-hash", security::PasswordHashSelfTest);
    SelfTest("password-hash-v2", security::PasswordHashV2SelfTest);
    SelfTest("tls12", net::tls::TlsSelfTest);
    SelfTest("tls13", net::tls::Tls13SelfTest);
    Check("drsh spake2+", net::drsh::internal::RunSpake2pSelfTest);
    SelfTest("tpm-crb-fde", drivers::tpm::crb::TpmCrbFdeSelfTest);
}

// Seals `msg` and opens it again with the given pair of functions.
u8 g_long_msg[5000];
u8 g_long_ct[sizeof(g_long_msg)];
u8 g_long_back[sizeof(g_long_msg)];
u8 g_long_prf[256 * 20]; // the most Prf gives: 256 HMAC-SHA1 blocks

bool RoundTripped()
{
    return std::memcmp(g_long_msg, g_long_back, sizeof(g_long_msg)) == 0;
}

// What the known answers leave out: messages long enough to carry a block counter past one byte, and the longest
// PRF expansion.
void TestLongInputs()
{
    static constexpr u8 kKey[32] = {1, 2, 3};
    static constexpr u8 kNonce[12] = {4, 5, 6};
    constexpr u32 n = sizeof(g_long_msg);
    for (u32 i = 0; i < n; ++i)
        g_long_msg[i] = static_cast<u8>(i % 251u);

    Check("aes-gcm long record",
          []
          {
              u8 tag[16];
              return crypto::AesGcm128Encrypt(kKey, kNonce, nullptr, 0, g_long_msg, n, g_long_ct, tag) &&
                     crypto::AesGcm128Decrypt(kKey, kNonce, nullptr, 0, g_long_ct, n, tag, g_long_back) &&
                     RoundTripped();
          });
    Check("tpm fde gcm long",
          []
          {
              u8 tag[16];
              return drivers::tpm::crb::FdeAesGcm256Encrypt(kKey, kNonce, nullptr, 0, g_long_msg, n, g_long_ct, tag) &&
                     drivers::tpm::crb::FdeAesGcm256Decrypt(kKey, kNonce, nullptr, 0, g_long_ct, n, tag, g_long_back) &&
                     RoundTripped();
          });
    Check("aes-ccm long",
          []
          {
              u8 tag[16];
              return crypto::AesCcm128Encrypt(kKey, kNonce, 12, nullptr, 0, g_long_msg, n, g_long_ct, tag, 16) &&
                     crypto::AesCcm128Decrypt(kKey, kNonce, 12, nullptr, 0, g_long_ct, n, tag, 16, g_long_back) &&
                     RoundTripped();
          });
    Check("chacha20-poly1305 long",
          []
          {
              u8 tag[16];
              return crypto::ChaCha20Poly1305Seal(kKey, kNonce, nullptr, 0, g_long_msg, n, g_long_ct, tag) &&
                     crypto::ChaCha20Poly1305Open(kKey, kNonce, nullptr, 0, g_long_ct, n, tag, g_long_back) &&
                     RoundTripped();
          });
    Check("prf longest",
          []
          {
              crypto::Prf(kKey, sizeof(kKey), "label", g_long_msg, 76, sizeof(g_long_prf) * 8, g_long_prf);
              return true;
          });
    Check("hashes and macs long",
          []
          {
              u8 digest[64];
              crypto::Sha1Hash(g_long_msg, n, digest);
              crypto::Sha256Hash(g_long_msg, n, digest);
              crypto::Sha384Hash(g_long_msg, n, digest);
              crypto::Sha512Hash(g_long_msg, n, digest);
              crypto::HmacSha1(kKey, sizeof(kKey), g_long_msg, n, digest);
              crypto::HmacSha256(kKey, sizeof(kKey), g_long_msg, n, digest);
              crypto::AesCmac128(kKey, g_long_msg, n, digest);
              return crypto::Blake2sHash(g_long_msg, n, digest);
          });
}

// The Bluetooth LE secure-connections key agreement, which runs on every pairing.
void TestSmpP256()
{
    Check("bt smp p-256",
          []
          {
              namespace smp = net::bluetooth;
              static constexpr u8 kPrivA[32] = {0x11, 0x22, 0x33};
              static constexpr u8 kPrivB[32] = {0x44, 0x55, 0x66};
              smp::P256PublicKey a{};
              smp::P256PublicKey b{};
              u8 ab[32];
              u8 ba[32];
              return smp::P256DerivePublicKey(kPrivA, &a) && smp::P256DerivePublicKey(kPrivB, &b) &&
                     smp::P256Ecdh(kPrivA, b, ab) && smp::P256Ecdh(kPrivB, a, ba) && std::memcmp(ab, ba, 32) == 0;
          });
}

// OCSP names the issuer by a SHA-1 that x509_verify.cpp keeps to itself, so no self-test above reaches it.
void TestOcsp()
{
    using namespace tls_revocation_fixtures;
    constexpr u64 now = kFixtureEpoch + 3600;
    Check("ocsp request",
          []
          {
              u8 out[sizeof(k_req_ec_leaf_sha1)];
              const u32 n = net::x509::BuildOcspRequest(k_ec_leaf, sizeof(k_ec_leaf), k_ec_ca, sizeof(k_ec_ca), nullptr,
                                                        0, out, sizeof(out));
              return n == sizeof(out) && std::memcmp(out, k_req_ec_leaf_sha1, n) == 0;
          });
    Check("ocsp response",
          []
          {
              return net::x509::VerifyOcspResponse(k_ec_leaf, sizeof(k_ec_leaf), k_ec_ca, sizeof(k_ec_ca),
                                                   k_resp_good_ca, sizeof(k_resp_good_ca),
                                                   now) == net::x509::RevocationStatus::Good;
          });
}

// The mask for equal bytes is all ones, which is also what a wrapping subtraction would give.
void TestByteEqMask()
{
    Check("const-time byte eq",
          []
          {
              for (u32 a = 0; a < 256; ++a)
                  for (u32 b = 0; b < 256; ++b)
                      if (crypto::ConstTimeByteEqMask(static_cast<u8>(a), static_cast<u8>(b)) != (a == b ? 0xFFu : 0u))
                          return false;
              return true;
          });
}

void TestNewestRange()
{
    using net::tcp::internal::NewestRange;
    using net::tcp::internal::Tcb;
    // The newest segment lies below the run examined first: its distance from that run's left edge wraps.
    Check("tcp newest run below",
          []
          {
              static Tcb t{};
              t.oo_count = 2;
              t.oo_ranges[0] = {300, 400};
              t.oo_ranges[1] = {100, 200};
              t.oo_newest = 100;
              return NewestRange(t) == 1;
          });
    // A run that crosses the end of the sequence space.
    Check("tcp newest run wraps",
          []
          {
              static Tcb t{};
              t.oo_count = 1;
              t.oo_ranges[0] = {0xFFFFFFF0u, 0x10u};
              t.oo_newest = 5;
              return NewestRange(t) == 0;
          });
}

// The SACK blocks of an ACK: the run of the newest segment first, then the others from the highest down.
void TestSackOption()
{
    using net::tcp::internal::BuildOptionsWithAccEcn;
    using net::tcp::internal::kFlagAck;
    using net::tcp::internal::Tcb;
    const auto leftEdge = [](const u8* p) { return u32(p[0]) << 24 | u32(p[1]) << 16 | u32(p[2]) << 8 | p[3]; };
    // Every run count up to the four that fit, with the newest segment in every run. The walk down the runs must end
    // both by having filled its blocks and by running out of runs.
    for (u32 runs = 1; runs <= 4; ++runs)
    {
        for (u32 newest = 0; newest < runs; ++newest)
        {
            Check("tcp sack option",
                  [runs, newest, leftEdge]
                  {
                      static Tcb t{};
                      t.peer_supports_sack = true;
                      t.oo_count = runs;
                      for (u32 i = 0; i < runs; ++i)
                          t.oo_ranges[i] = {100 + 200 * i, 200 + 200 * i};
                      t.oo_newest = 100 + 200 * newest;
                      u8 opts[40] = {};
                      const u32 n = BuildOptionsWithAccEcn(t, kFlagAck, opts, sizeof(opts), nullptr);
                      bool ok = n == 4 + 8 * runs && leftEdge(opts + 4) == 100 + 200 * newest;
                      u32 block = 1;
                      for (u32 i = runs; i > 0; --i)
                          if (i - 1 != newest)
                              ok = ok && leftEdge(opts + 4 + 8 * block++) == 100 + 200 * (i - 1);
                      return ok;
                  });
        }
    }
}

// The walk's edges: more runs than blocks, a newest segment that has been delivered since, and no room for a block.
void TestSackOptionLimits()
{
    using net::tcp::kReassRangesMax;
    using net::tcp::internal::BuildOptionsWithAccEcn;
    using net::tcp::internal::kFlagAck;
    using net::tcp::internal::Tcb;
    static Tcb t{};
    t.peer_supports_sack = true;
    t.oo_count = kReassRangesMax;
    for (u32 i = 0; i < t.oo_count; ++i)
        t.oo_ranges[i] = {100 + 200 * i, 200 + 200 * i};
    // {option budget, expected length}: four blocks, one block, none.
    constexpr u32 kCases[][2] = {{40, 36}, {12, 12}, {11, 0}, {0, 0}};
    for (const auto& c : kCases)
    {
        Check("tcp sack limits",
              [&c]
              {
                  t.oo_newest = 1; // below every run: delivered
                  u8 opts[40] = {};
                  return BuildOptionsWithAccEcn(t, kFlagAck, opts, c[0], nullptr) == c[1];
              });
    }
}

void TestNextCpuAfter()
{
    Check("sched next cpu",
          []
          {
              // Every previous CPU, against every single-CPU mask and the full one.
              for (u32 after = 0; after < 32; ++after)
              {
                  for (u32 bit = 0; bit < 32; ++bit)
                      if (sched::load::NextCpuAfter(1u << bit, after) != bit)
                          return false;
                  if (sched::load::NextCpuAfter(0xFFFFFFFFu, after) != (after + 1) % 32)
                      return false;
              }
              return sched::load::NextCpuAfter(1u, 0xFFFFFFFFu) == 0;
          });
}

void TestGlyphHash()
{
    Check("glyph cache hash",
          []
          {
              static drivers::video::GlyphCache cache;
              static const u8 face[4] = {};
              const drivers::video::GlyphCacheKey key{face, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFF};
              drivers::video::GlyphCacheBitmap out{};
              return !cache.Find(key, &out);
          });
}

void TestCheckRunNotFree()
{
    // A pooled frame below the run being freed, which every free on a warm CPU meets.
    Check("free above a pool entry",
          []
          {
              frame_fake::g_frame_pools[0].count = 1;
              frame_fake::g_frame_pools[0].frames[0] = 5 * 4096;
              frame_fake::CheckRunNotFree(100, 4);
              return true;
          });
    // First and last frame of the run, and the frames next to it.
    for (const u64 frame : {99u, 100u, 103u, 104u})
    {
        const bool inside = frame >= 100 && frame < 104;
        const int status = StatusOf(
            [frame]
            {
                frame_fake::g_frame_pools[1].count = 1;
                frame_fake::g_frame_pools[1].frames[0] = frame * 4096;
                frame_fake::CheckRunNotFree(100, 4);
                return true;
            });
        const bool returned = status != -1 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        std::printf("pool frame %llu: %s\n", static_cast<unsigned long long>(frame), returned ? "accepted" : "refused");
        EXPECT_EQ(returned, !inside);
    }
    // The same for a frame above 1 GiB, which parks in the pools of its own.
    constexpr u64 kHigh = 0x40000; // frame number of 1 GiB
    for (const u64 frame : {kHigh + 99, kHigh + 100, kHigh + 103, kHigh + 104})
    {
        const bool inside = frame >= kHigh + 100 && frame < kHigh + 104;
        const int status = StatusOf(
            [frame]
            {
                frame_fake::g_high_frame_pools[1].count = 1;
                frame_fake::g_high_frame_pools[1].frames[0] = frame * 4096;
                frame_fake::CheckRunNotFree(kHigh + 100, 4);
                return true;
            });
        const bool returned = status != -1 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        EXPECT_EQ(returned, !inside);
    }
}

} // namespace

#endif

int main()
{
#if defined(__clang__) && defined(DUETOS_UBSAN)
    TestSanitizerIsLive();
    TestCryptoSelfTests();
    TestLongInputs();
    TestSmpP256();
    TestOcsp();
    TestByteEqMask();
    TestNewestRange();
    TestSackOption();
    TestSackOptionLimits();
    TestNextCpuAfter();
    TestGlyphHash();
    TestCheckRunNotFree();
    std::printf("%u checks\n", g_checks);
    return ::duetos_host_test::finish_main("ubsan_integer_kat");
#else
    std::printf("SKIPPED: -fsanitize=integer needs clang on a Unix host\n");
    return 77;
#endif
}
