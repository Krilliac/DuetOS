// The x86_64-debug-san kernel is built with -fsanitize=integer, and CI allows it no report at all. This builds the
// same sources the same way, with reports fatal, so a missing annotation fails here and not after a boot.
// Covers:
//   - the known-answer self-test of every crypto TU the kernel has one for (kernel/crypto, kernel/security,
//     kernel/net/ec.cpp, kernel/net/x509_verify.cpp, kernel/net/wireless/{ccmp,gcmp}.cpp);
//   - NewestRange and the option writer in kernel/net/tcp_segment.cpp;
//   - CheckRunNotFree in kernel/mm/frame_allocator.cpp, which every frame free runs;
//   - kernel/sched/sched_load_policy.h and the bucket hash of kernel/drivers/video/glyph_cache.cpp.
// Each check runs in its own child process, so that one report does not hide the next. Clang only.

#include <cstdio>

#if defined(__clang__) && defined(DUETOS_UBSAN)

#include "crypto_host_shims.h"
#include "host_test_helper.h"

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
#include "crypto/x509.h"
#include "drivers/video/glyph_cache.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "net/ec.h"
#include "net/tcp_internal.h"
#include "net/wireless/ccmp.h"
#include "net/wireless/gcmp.h"
#include "net/x509_verify.h"
#include "sched/sched_load_policy.h"
#include "security/blake2b.h"
#include "security/chacha20_poly1305.h"
#include "util/compiler.h"

#include <sys/wait.h>
#include <unistd.h>

#include <initializer_list>

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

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

FramePool g_frame_pools[2] = {};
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
}

} // namespace

#endif

int main()
{
#if defined(__clang__) && defined(DUETOS_UBSAN)
    TestSanitizerIsLive();
    TestCryptoSelfTests();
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
