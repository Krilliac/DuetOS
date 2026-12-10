#include "util/random.h"

#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "core/panic.h"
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

// Image-base symbols from the linker script — used as a last-ditch
// non-constant input to the DRBG seed when every clock reads zero.
// UEFI / KASLR loaders place the kernel at a runtime-chosen address,
// so the address of `_kernel_start_phys` differs boot-to-boot even
// on a deterministic VM where TSC / HPET / tick are all synchronised
// at zero. Without this the fallback seed is a single compiled-in
// constant, which is observable in the binary.
extern "C" char _kernel_start_phys[];
extern "C" char _kernel_end_phys[];

namespace duetos::core
{

namespace
{

struct DrbgState
{
    u8 key[crypto::kSha256DigestBytes];
    u64 counter;
    bool seeded;
    bool external_mixed;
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
void DrbgBlockLocked(u8 out[crypto::kSha256DigestBytes])
{
    DrbgEnsureSeededLocked();
    u8 counter_le[8];
    u8 next_key[crypto::kSha256DigestBytes];
    crypto::ScopeWipe wipe_ctr{counter_le, sizeof(counter_le)};
    crypto::ScopeWipe wipe_next{next_key, sizeof(next_key)};
    StoreLe64(counter_le, g_drbg.counter);

    const u8 out_domain = 0x01;
    crypto::Sha256Ctx ctx;
    crypto::Sha256Init(ctx);
    crypto::Sha256Update(ctx, g_drbg.key, sizeof(g_drbg.key));
    crypto::Sha256Update(ctx, counter_le, sizeof(counter_le));
    crypto::Sha256Update(ctx, &out_domain, 1);
    crypto::Sha256Final(ctx, out);

    const u8 key_domain = 0x02;
    crypto::Sha256Init(ctx);
    crypto::Sha256Update(ctx, g_drbg.key, sizeof(g_drbg.key));
    crypto::Sha256Update(ctx, counter_le, sizeof(counter_le));
    crypto::Sha256Update(ctx, &key_domain, 1);
    crypto::Sha256Final(ctx, next_key);

    for (u32 i = 0; i < crypto::kSha256DigestBytes; ++i)
        g_drbg.key[i] = next_key[i];
    ++g_drbg.counter;
}

u64 DrbgU64Locked()
{
    u8 block[crypto::kSha256DigestBytes];
    crypto::ScopeWipe wipe_block{block, sizeof(block)};
    DrbgBlockLocked(block);
    u64 v = 0;
    for (u32 b = 0; b < 8; ++b)
        v |= static_cast<u64>(block[b]) << (b * 8);
    return v;
}

// RDRAND wrapper — retries up to 10x per the Intel recommendation.
// CF set on success. Returns the 64-bit value on success;
// `ErrorCode::NotReady` if every retry attempt saw CF clear.
::duetos::core::Result<u64> TryRdrandLocked()
{
    ++g_stats.rdrand_calls;
    for (u32 i = 0; i < 10; ++i)
    {
#if defined(_MSC_VER)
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
#if defined(_MSC_VER)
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

// Pick the best source available under `g_rng_lock`. Updates stats.
// When TPM/virtio-rng entropy has been mixed via `RandomMix`, XORs the
// forward-secure DRBG output into hardware RNG draws too (defense in depth).
// Falls back to the forward-secure SHA-256 CTR-DRBG on non-RDRAND CPUs or
// repeated hardware-source exhaustion.
u64 GenU64Locked()
{
    if (g_tier == EntropyTier::Rdseed)
    {
        if (auto r = TryRdseedLocked(); r.has_value())
            return g_drbg.external_mixed ? (r.value() ^ DrbgU64Locked()) : r.value();
    }
    if (g_tier >= EntropyTier::Rdrand)
    {
        if (auto r = TryRdrandLocked(); r.has_value())
            return g_drbg.external_mixed ? (r.value() ^ DrbgU64Locked()) : r.value();
    }
    ++g_stats.splitmix_calls;
    return DrbgU64Locked();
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
        arch::SerialWrite("sha256-ctr-drbg (TSC/HPET/KASLR-seeded fallback)");
        break;
    }
    arch::SerialWrite("\n");
}

EntropyTier RandomCurrentTier()
{
    sync::SpinLockGuard guard{g_rng_lock};
    return g_tier;
}

void RandomFillBytes(void* buf, u64 len)
{
    if (buf == nullptr || len == 0)
        return;
    sync::SpinLockGuard guard{g_rng_lock};
    auto* dst = static_cast<u8*>(buf);
    u64 i = 0;
    while (i + 8 <= len)
    {
        const u64 v = GenU64Locked();
        for (u64 b = 0; b < 8; ++b)
            dst[i + b] = u8((v >> (b * 8)) & 0xFF);
        i += 8;
    }
    if (i < len)
    {
        const u64 v = GenU64Locked();
        for (u64 b = 0; i < len; ++b, ++i)
            dst[i] = u8((v >> (b * 8)) & 0xFF);
    }
    g_stats.bytes_produced += len;
}

u64 RandomU64()
{
    sync::SpinLockGuard guard{g_rng_lock};
    const u64 v = GenU64Locked();
    g_stats.bytes_produced += 8;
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
    sync::SpinLockGuard guard{g_rng_lock};
    DrbgMixBytesLocked(static_cast<const u8*>(buf), len);
    g_drbg.external_mixed = true;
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
