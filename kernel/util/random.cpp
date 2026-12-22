#include "util/random.h"

#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "core/panic.h"
#include "crypto/chacha20_poly1305.h"
#include "crypto/sha256.h"
#include "crypto/wipe.h"
#include "log/klog.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#include "util/compiler.h"
#include "util/result.h"

#if defined(_MSC_VER)
#include <immintrin.h>
#endif

// Image-base symbols from the linker script. The kernel is linked at a
// fixed 1 MiB physical base (linker.ld), so these are link-time
// constants: they domain-separate the seed per build but add NO
// boot-to-boot entropy. The only varying seed inputs on a Splitmix-tier
// CPU are RDTSC readings; that is why RandomIsSeeded stays false until
// credited entropy (CPU RDSEED/RDRAND at init, TPM / virtio-rng, or the
// health-tested TSC-jitter collector via RandomMix) is hashed into the DRBG.
extern "C" char _kernel_start_phys[];
extern "C" char _kernel_end_phys[];

namespace duetos::core
{

#if defined(DUETOS_HOST_TEST) && defined(DUETOS_RANDOM_HOST_CPU_STUB)
// Host-test seam for simulating a stuck-at-constant CPU RNG (e.g. Ryzen 3000 /
// AMD 15h/16h returning all-ones with CF=1). Never compiled into the kernel.
bool HostStubRdrandStep(u64* out);
bool HostStubRdseedStep(u64* out);
#endif

namespace
{

struct DrbgState
{
    u8 key[crypto::kSha256DigestBytes];
    u64 counter;
    bool seeded;
    // The previous word the CPU generator returned, to notice one that sticks.
    bool have_last_cpu_word;
    u64 last_cpu_word;
    // Bytes of credited entropy hashed into `key` (saturating): the CPU
    // RDSEED/RDRAND seed drawn in RandomInit plus whatever RandomMix
    // credited (TPM / virtio-rng / health-tested TSC jitter).
    // Keyed on the DRBG state, not on the CPU tier: all output comes from
    // the DRBG, so it is seeded only when the DRBG holds hardware entropy.
    u64 credited_bytes;
    // RandomMix has already logged a health-check rejection this boot.
    // Decided under g_rng_lock (RandomMix runs on several CPUs: TPM init,
    // virtio-rng probe and refill); the WARN itself is emitted outside it.
    bool health_reject_logged;
};

constinit sync::SpinLock g_rng_lock{};
constinit EntropyTier g_tier = EntropyTier::Splitmix;
constinit DrbgState g_drbg = {};
constinit RandomStats g_stats = {};

void StoreLe64(u8 out[8], u64 v)
{
    for (u32 i = 0; i < 8; ++i)
        out[i] = static_cast<u8>((v >> (i * 8)) & 0xFFu);
}

u64 ReadTsc()
{
    return ::duetos::arch::TscRead();
}

bool IsSeededLocked()
{
    return g_drbg.credited_bytes >= kRandomSeedCreditBytes;
}

void CreditLocked(u64 credit)
{
    const u64 room = ~u64{0} - g_drbg.credited_bytes;
    g_drbg.credited_bytes += (credit > room) ? room : credit;
}

void DrbgMixBytesLocked(const u8* data, u64 len)
{
    u8 counter_le[8];
    u8 len_le[8];
    u8 new_key[crypto::kSha256DigestBytes];
    crypto::ScopeWipe wipe_ctr{counter_le, sizeof(counter_le)};
    crypto::ScopeWipe wipe_len{len_le, sizeof(len_le)};
    crypto::ScopeWipe wipe_key{new_key, sizeof(new_key)};

    StoreLe64(counter_le, g_drbg.counter);
    StoreLe64(len_le, len);

    const u8 domain = 0x4D; // 'M' = mix/reseed
    crypto::Sha256Ctx ctx;
    crypto::Sha256Init(ctx);
    crypto::Sha256Update(ctx, g_drbg.key, sizeof(g_drbg.key));
    crypto::Sha256Update(ctx, counter_le, sizeof(counter_le));
    crypto::Sha256Update(ctx, &domain, 1);
    crypto::Sha256Update(ctx, len_le, sizeof(len_le));
    if (data != nullptr && len > 0)
    {
        // Feed in u32 chunks so callers passing > 4 GiB won't truncate.
        u64 off = 0;
        while (off < len)
        {
            const u64 rem = len - off;
            const u32 take = (rem > 0x10000000ULL) ? 0x10000000u : static_cast<u32>(rem);
            crypto::Sha256Update(ctx, data + off, take);
            off += take;
        }
    }
    crypto::Sha256Final(ctx, new_key);
    for (u32 i = 0; i < crypto::kSha256DigestBytes; ++i)
        g_drbg.key[i] = new_key[i];
    ++g_drbg.counter;
    g_drbg.seeded = true;
}

void DrbgEnsureSeededLocked()
{
    if (g_drbg.seeded)
        return;
    volatile u8 stack_anchor = 0;
    u64 raw[6] = {
        ReadTsc(),
        arch::HpetReadCounter(),
        ::duetos::time::TickCount(),
        reinterpret_cast<u64>(_kernel_start_phys),
        reinterpret_cast<u64>(_kernel_end_phys),
        reinterpret_cast<u64>(&stack_anchor),
    };
    u8 seed[48];
    crypto::ScopeWipe wipe_raw{raw, sizeof(raw)};
    crypto::ScopeWipe wipe_seed{seed, sizeof(seed)};
    for (u32 i = 0; i < 6; ++i)
        StoreLe64(seed + i * 8, raw[i]);
    DrbgMixBytesLocked(seed, sizeof(seed));
}

// Forward-secure SHA-256 CTR-DRBG step: emits one 256-bit output block
// and immediately ratchets `g_drbg.key` forward so leaking any output
// cannot invert `key` or predict past/future outputs.
//
// Each block also hashes a fresh RDTSC reading into both the output and
// the ratchet, so the state keeps absorbing draw-time (and therefore
// interrupt / scheduling) jitter after the clock-poor early-boot seed.
// So do the `cpu_len` bytes the caller drew from the CPU generator, if any.
// Both inputs are deliberately uncredited: they never move RandomIsSeeded.
// Cost: key(32) + counter(8) + domain(1) + tsc(8) = 49 bytes is one SHA-256
// compression per hash, and two with CPU words.
void DrbgBlockLocked(u8 out[crypto::kSha256DigestBytes], const u8* cpu_bytes, u32 cpu_len)
{
    DrbgEnsureSeededLocked();
    u8 counter_le[8];
    u8 tsc_le[8];
    u8 next_key[crypto::kSha256DigestBytes];
    crypto::ScopeWipe wipe_ctr{counter_le, sizeof(counter_le)};
    crypto::ScopeWipe wipe_tsc{tsc_le, sizeof(tsc_le)};
    crypto::ScopeWipe wipe_next{next_key, sizeof(next_key)};
    StoreLe64(counter_le, g_drbg.counter);
    StoreLe64(tsc_le, ReadTsc());

    const u8 out_domain = 0x01;
    crypto::Sha256Ctx ctx;
    crypto::Sha256Init(ctx);
    crypto::Sha256Update(ctx, g_drbg.key, sizeof(g_drbg.key));
    crypto::Sha256Update(ctx, counter_le, sizeof(counter_le));
    crypto::Sha256Update(ctx, &out_domain, 1);
    crypto::Sha256Update(ctx, tsc_le, sizeof(tsc_le));
    crypto::Sha256Update(ctx, cpu_bytes, cpu_len);
    crypto::Sha256Final(ctx, out);

    const u8 key_domain = 0x02;
    crypto::Sha256Init(ctx);
    crypto::Sha256Update(ctx, g_drbg.key, sizeof(g_drbg.key));
    crypto::Sha256Update(ctx, counter_le, sizeof(counter_le));
    crypto::Sha256Update(ctx, &key_domain, 1);
    crypto::Sha256Update(ctx, tsc_le, sizeof(tsc_le));
    crypto::Sha256Update(ctx, cpu_bytes, cpu_len);
    crypto::Sha256Final(ctx, next_key);

    for (u32 i = 0; i < crypto::kSha256DigestBytes; ++i)
        g_drbg.key[i] = next_key[i];
    ++g_drbg.counter;
}

// RDRAND wrapper — retries up to 10x per the Intel recommendation.
// CF set on success. Returns the 64-bit value on success;
// `ErrorCode::NotReady` if every retry attempt saw CF clear.
::duetos::core::Result<u64> TryRdrandLocked()
{
    ++g_stats.rdrand_calls;
    for (u32 i = 0; i < 10; ++i)
    {
#if defined(DUETOS_HOST_TEST) && defined(DUETOS_RANDOM_HOST_CPU_STUB)
        u64 val = 0;
        if (HostStubRdrandStep(&val))
        {
            ++g_stats.rdrand_successes;
            return val;
        }
#elif defined(_MSC_VER)
#if defined(_M_X64)
        unsigned long long val = 0;
        if (_rdrand64_step(&val) != 0)
        {
            ++g_stats.rdrand_successes;
            return static_cast<u64>(val);
        }
#else
        break;
#endif
#else
        u64 val;
        u8 cf;
        asm volatile("rdrand %0; setc %1" : "=r"(val), "=r"(cf));
        if (cf)
        {
            ++g_stats.rdrand_successes;
            return val;
        }
#endif
    }
    return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
}

// RDSEED wrapper — same shape, different MSR. RDSEED can fail more
// often under load; Intel recommends up to 100 retries for seed
// stretching. We compromise at 32 to bound latency.
::duetos::core::Result<u64> TryRdseedLocked()
{
    ++g_stats.rdseed_calls;
    for (u32 i = 0; i < 32; ++i)
    {
#if defined(DUETOS_HOST_TEST) && defined(DUETOS_RANDOM_HOST_CPU_STUB)
        u64 val = 0;
        if (HostStubRdseedStep(&val))
        {
            ++g_stats.rdseed_successes;
            return val;
        }
#elif defined(_MSC_VER)
#if defined(_M_X64)
        unsigned long long val = 0;
        if (_rdseed64_step(&val) != 0)
        {
            ++g_stats.rdseed_successes;
            return static_cast<u64>(val);
        }
#else
        break;
#endif
#else
        u64 val;
        u8 cf;
        asm volatile("rdseed %0; setc %1" : "=r"(val), "=r"(cf));
        if (cf)
        {
            ++g_stats.rdseed_successes;
            return val;
        }
#endif
    }
    return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
}

// One word from the best CPU source of the current tier, or NotReady when
// there is none or its retries ran out.
::duetos::core::Result<u64> CpuWordLocked()
{
    if (g_tier == EntropyTier::Rdseed)
    {
        if (auto r = TryRdseedLocked(); r.has_value())
            return r;
    }
    if (g_tier >= EntropyTier::Rdrand)
        return TryRdrandLocked();
    return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
}

// The whole locked part of one request: hash up to four CPU words, one per 8
// requested bytes, into one DRBG block and ratchet. The work does not depend
// on `len` beyond that, so neither does the time with interrupts off.
//
// A CPU word that equals the one before it (probability 2^-64 for a working
// generator) means the source is stuck, which RandomInit cannot have seen if
// it happens later. It is dropped for good and the DRBG carries on alone.
// Returns true for the request that found this, so the caller can log it
// after releasing the lock.
bool RequestBlockLocked(u8 out[crypto::kSha256DigestBytes], u64 len)
{
    u8 cpu_bytes[crypto::kSha256DigestBytes];
    crypto::ScopeWipe wipe_cpu{cpu_bytes, sizeof(cpu_bytes)};
    const u64 want = (len < sizeof(cpu_bytes)) ? (len + 7) / 8 * 8 : sizeof(cpu_bytes);
    u32 got = 0;
    bool stuck = false;
    while (got < want && !stuck)
    {
        const auto word = CpuWordLocked();
        if (!word.has_value())
            break;
        stuck = g_drbg.have_last_cpu_word && word.value() == g_drbg.last_cpu_word;
        g_drbg.have_last_cpu_word = true;
        g_drbg.last_cpu_word = word.value();
        StoreLe64(cpu_bytes + got, word.value());
        got += 8;
    }
    if (stuck)
        g_tier = EntropyTier::Splitmix;
    if (got == 0)
        ++g_stats.splitmix_calls;
    DrbgBlockLocked(out, cpu_bytes, got);
    g_stats.bytes_produced += len;
    return stuck;
}

// Takes g_rng_lock for one request. `out` is the DRBG block; the caller wipes it.
void RequestBlock(u8 out[crypto::kSha256DigestBytes], u64 len)
{
    bool stuck = false;
    {
        sync::SpinLockGuard guard{g_rng_lock};
        stuck = RequestBlockLocked(out, len);
    }
    if (stuck)
        KLOG_WARN("core/random", "CPU RNG repeated a word; source dropped, the DRBG continues without it");
}

// Minimal credit health check, NOT an SP 800-90B entropy estimator:
// reject a buffer whose most common byte value covers more than a quarter
// of it (plus one). Catches a stuck-at source (all 0x00 / all 0xFF) and a
// virtio-rng device that writes a few bytes into the zeroed buffer but
// reports the full used_len. A uniform 16-byte buffer fails it with
// probability ~1e-6, which only costs that pull its credit.
bool CreditHealthCheck(const u8* bytes, u64 len)
{
    // A single byte cannot be judged; credit nothing for it.
    if (bytes == nullptr || len < 2)
        return false;
    // Examine at most 256 bytes so the u16 histogram cannot overflow.
    // Every hardware caller hands in <= 64 bytes per pull.
    const u64 examined = (len < 256) ? len : 256;
    u16 counts[256] = {};
    u16 most_common = 0;
    for (u64 i = 0; i < examined; ++i)
    {
        const u16 c = ++counts[bytes[i]];
        if (c > most_common)
            most_common = c;
    }
    return most_common <= examined / 4 + 1;
}

// Hash kRandomSeedCreditBytes of CPU RNG output into the DRBG key and
// credit the drawn bytes ONLY if they pass both a 64-bit word-repetition
// check (rejecting any duplicate among the four 64-bit draws, modelled on
// Linux's RDRAND/RDSEED health check — Linux uses 8 samples with adjacent
// difference — so a repeated non-uniform word like 0x0123456789ABCDEF cannot
// pass the byte histogram) and CreditHealthCheck.
// A CPU RNG that reports CF=1 while returning a constant is still hashed in
// (cannot worsen the state) but earns zero credit and sets
// `*out_health_failed` so RandomInit demotes the tier to the unseeded DRBG.
// One that starts to repeat later is caught by RequestBlockLocked.
u64 SeedDrbgFromCpuLocked(bool has_rdrand, bool* out_health_failed)
{
    if (out_health_failed != nullptr)
        *out_health_failed = false;
    u8 hw_seed[kRandomSeedCreditBytes];
    crypto::ScopeWipe wipe_hw{hw_seed, sizeof(hw_seed)};
    constexpr u64 kMaxWords = kRandomSeedCreditBytes / 8;
    u64 words[kMaxWords] = {};
    crypto::ScopeWipe wipe_words{words, sizeof(words)};
    u64 word_count = 0;
    u64 got = 0;
    while (got + 8 <= sizeof(hw_seed))
    {
        u64 v = 0;
        bool ok = false;
        if (g_tier == EntropyTier::Rdseed)
        {
            if (auto r = TryRdseedLocked(); r.has_value())
            {
                v = r.value();
                ok = true;
            }
        }
        if (!ok && has_rdrand)
        {
            if (auto r = TryRdrandLocked(); r.has_value())
            {
                v = r.value();
                ok = true;
            }
        }
        if (!ok)
            break;
        words[word_count++] = v;
        StoreLe64(hw_seed + got, v);
        got += 8;
    }
    if (got > 0)
    {
        DrbgMixBytesLocked(hw_seed, got);
        bool repeated_word = false;
        for (u64 i = 0; i < word_count && !repeated_word; ++i)
        {
            for (u64 j = i + 1; j < word_count; ++j)
            {
                if (words[i] == words[j])
                {
                    repeated_word = true;
                    break;
                }
            }
        }
        if (repeated_word || !CreditHealthCheck(hw_seed, got))
        {
            if (out_health_failed != nullptr)
                *out_health_failed = true;
            return 0;
        }
        CreditLocked(got);
    }
    return got;
}

} // namespace

void RandomInit()
{
    static constinit bool s_done = false;
    KASSERT(!s_done, "core/random", "RandomInit called twice");
    s_done = true;

    volatile u8 stack_anchor = 0;
    u64 raw[6] = {
        ReadTsc(),
        arch::HpetReadCounter(),
        ::duetos::time::TickCount(),
        reinterpret_cast<u64>(_kernel_start_phys),
        reinterpret_cast<u64>(_kernel_end_phys),
        reinterpret_cast<u64>(&stack_anchor),
    };
    u8 boot_seed[48];
    crypto::ScopeWipe wipe_raw{raw, sizeof(raw)};
    crypto::ScopeWipe wipe_seed{boot_seed, sizeof(boot_seed)};
    for (u32 i = 0; i < 6; ++i)
        StoreLe64(boot_seed + i * 8, raw[i]);

    const bool has_rdseed = arch::CpuHas(arch::kCpuFeatRdseed);
    const bool has_rdrand = arch::CpuHas(arch::kCpuFeatRdrand);

    EntropyTier chosen_tier = EntropyTier::Splitmix;
    u64 cpu_seed_bytes = 0;
    bool cpu_health_failed = false;
    {
        sync::SpinLockGuard guard{g_rng_lock};
        DrbgMixBytesLocked(boot_seed, sizeof(boot_seed));
        if (has_rdseed)
        {
            if (TryRdseedLocked().has_value())
                g_tier = EntropyTier::Rdseed;
        }
        if (g_tier < EntropyTier::Rdseed && has_rdrand)
        {
            if (TryRdrandLocked().has_value())
                g_tier = EntropyTier::Rdrand;
        }
        if (g_tier != EntropyTier::Splitmix)
        {
            cpu_seed_bytes = SeedDrbgFromCpuLocked(has_rdrand, &cpu_health_failed);
            if (cpu_health_failed)
            {
                // Stuck-at CPU RNG (e.g. constant 0xFF with CF=1): stop
                // drawing from it. RandomIsSeeded stays false until TPM /
                // virtio-rng / jitter credit.
                g_tier = EntropyTier::Splitmix;
            }
        }
        chosen_tier = g_tier;
    }

    arch::SerialWrite("[random] tier=");
    switch (chosen_tier)
    {
    case EntropyTier::Rdseed:
        arch::SerialWrite("RDSEED (NIST TRNG)");
        break;
    case EntropyTier::Rdrand:
        arch::SerialWrite("RDRAND (NIST DRBG — no RDSEED on this CPU)");
        break;
    default:
        // Unseeded until TPM / virtio-rng bytes are credited; persistence
        // sealing refuses to run until then (RandomIsSeeded).
        arch::SerialWrite("sha256-ctr-drbg (TSC-seeded fallback; seeded=no until a hardware RNG is credited)");
        break;
    }
    arch::SerialWrite("\n");
    if (cpu_health_failed)
    {
        KLOG_WARN("core/random", "CPU RNG seed failed the credit health check; demoted to unseeded DRBG");
    }
    else if (chosen_tier != EntropyTier::Splitmix && cpu_seed_bytes < kRandomSeedCreditBytes)
    {
        // CPU RNG advertised and answered the probe, then failed while
        // seeding: the pool stays unseeded until TPM / virtio-rng credit.
        KLOG_WARN_V("core/random", "CPU RNG failed while seeding the DRBG; credited bytes", cpu_seed_bytes);
    }
}

EntropyTier RandomCurrentTier()
{
    sync::SpinLockGuard guard{g_rng_lock};
    return g_tier;
}

bool RandomIsSeeded()
{
    sync::SpinLockGuard guard{g_rng_lock};
    return IsSeededLocked();
}

void RandomFillBytes(void* buf, u64 len)
{
    if (buf == nullptr)
        return;
    // One key per MiB keeps the ChaCha20 block counter far from its end.
    constexpr u64 kBytesPerKey = 1u << 20;
    auto* dst = static_cast<u8*>(buf);
    while (len > 0)
    {
        const u64 part = (len < kBytesPerKey) ? len : kBytesPerKey;
        u8 block[crypto::kSha256DigestBytes];
        crypto::ScopeWipe wipe_block{block, sizeof(block)};
        RequestBlock(block, part);
        if (part <= sizeof(block))
        {
            for (u64 i = 0; i < part; ++i)
                dst[i] = block[i];
        }
        else
        {
            // Expand the block outside the lock. The key is used once, so a
            // fixed nonce is fine; the keystream over zeros is the output.
            static_assert(sizeof(block) == crypto::kChaCha20KeyBytes);
            const u8 nonce[crypto::kChaCha20NonceBytes] = {};
            for (u64 i = 0; i < part; ++i)
                dst[i] = 0;
            crypto::ChaCha20Xor(block, 0, nonce, dst, dst, part);
        }
        dst += part;
        len -= part;
    }
}

u64 RandomU64()
{
    u8 block[crypto::kSha256DigestBytes];
    crypto::ScopeWipe wipe_block{block, sizeof(block)};
    RequestBlock(block, 8);
    u64 v = 0;
    for (u32 b = 0; b < 8; ++b)
        v |= static_cast<u64>(block[b]) << (b * 8);
    return v;
}

RandomStats RandomStatsRead()
{
    sync::SpinLockGuard guard{g_rng_lock};
    return g_stats;
}

void RandomMix(const void* buf, u64 len)
{
    if (buf == nullptr || len == 0)
        return;
    const auto* bytes = static_cast<const u8*>(buf);
    const bool healthy = CreditHealthCheck(bytes, len);
    const u64 credit = healthy ? len : 0;

    bool became_seeded = false;
    bool log_rejection = false;
    u64 credited_total = 0;
    {
        sync::SpinLockGuard guard{g_rng_lock};
        const bool was_seeded = IsSeededLocked();
        // Rejected buffers are still hashed in: mixing cannot make the
        // DRBG key more predictable, it just earns no credit.
        DrbgMixBytesLocked(bytes, len);
        CreditLocked(credit);
        credited_total = g_drbg.credited_bytes;
        became_seeded = !was_seeded && IsSeededLocked();
        // One rejection WARN per boot, claimed under the lock so concurrent
        // callers never race on an unsynchronised once-flag.
        if (!healthy && len >= 2 && !g_drbg.health_reject_logged)
        {
            g_drbg.health_reject_logged = true;
            log_rejection = true;
        }
    }
    // Log outside g_rng_lock: klog takes its own locks.
    if (became_seeded)
        KLOG_INFO_V("core/random", "pool seeded from credited entropy source; credited bytes", credited_total);
    if (log_rejection)
        KLOG_WARN("core/random", "hardware RNG buffer failed the credit health check; mixed without credit");
}

Uuid UuidV4()
{
    Uuid u;
    RandomFillBytes(u.bytes, 16);
    // Version 4 — high nibble of byte 6 = 0100.
    u.bytes[6] = u8((u.bytes[6] & 0x0F) | 0x40);
    // Variant 10 — high two bits of byte 8 = 10.
    u.bytes[8] = u8((u.bytes[8] & 0x3F) | 0x80);
    return u;
}

void UuidFormat(const Uuid& u, char* out)
{
    if (out == nullptr)
        return;
    static const char hex[] = "0123456789abcdef";
    // Dash positions in the canonical form:
    //   8-4-4-4-12 chars = dashes after bytes 3, 5, 7, 9 (1-based index).
    u64 pos = 0;
    for (u64 i = 0; i < 16; ++i)
    {
        out[pos++] = hex[(u.bytes[i] >> 4) & 0x0F];
        out[pos++] = hex[u.bytes[i] & 0x0F];
        if (i == 3 || i == 5 || i == 7 || i == 9)
            out[pos++] = '-';
    }
    out[pos] = '\0';
}

void RandomSelfTest()
{
    u8 buf[64];
    RandomFillBytes(buf, sizeof(buf));
    // Sanity asserts — none are cryptographic, just "did the
    // generator do something". A real RNG test (entropy estimate,
    // Dieharder, NIST STS) is user-space.
    bool all_zero = true;
    bool all_ff = true;
    bool monotonic = true;
    u8 prev = buf[0];
    for (u64 i = 0; i < sizeof(buf); ++i)
    {
        if (buf[i] != 0)
            all_zero = false;
        if (buf[i] != 0xFF)
            all_ff = false;
        if (i > 0 && buf[i] != u8(prev + 1))
            monotonic = false;
        prev = buf[i];
    }
    if (all_zero || all_ff || monotonic)
    {
        Log(LogLevel::Warn, "core/random", "self-test failed — all-zero / all-ff / monotonic");
        return;
    }
    arch::SerialWrite("[random] self-test OK — 64 bytes non-trivial (first 8 = ");
    for (u64 i = 0; i < 8; ++i)
    {
        if (i != 0)
            arch::SerialWrite(":");
        arch::SerialWriteHex(buf[i]);
    }
    arch::SerialWrite(")\n");

    // UUID self-test: generate one, format it, verify the
    // version + variant bits are set correctly per RFC 4122.
    const Uuid u = UuidV4();
    char uuid_str[37];
    UuidFormat(u, uuid_str);
    const u8 ver = static_cast<u8>((u.bytes[6] >> 4) & 0x0F);
    const u8 var = static_cast<u8>((u.bytes[8] >> 6) & 0x03);
    if (ver != 4 || var != 0b10)
    {
        Log(LogLevel::Warn, "core/random", "UUID self-test failed — version/variant bits wrong");
    }
    else
    {
        arch::SerialWrite("[uuid] v4 self-test OK — ");
        arch::SerialWrite(uuid_str);
        arch::SerialWrite(" (version=4 variant=10)\n");
    }
}

} // namespace duetos::core
