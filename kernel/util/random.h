#pragma once

#include "util/types.h"

/*
 * DuetOS — kernel entropy source, v0.
 *
 * All output comes from one SHA-256 CTR-DRBG. It is seeded at init from
 * RDTSC + HPET + tick count (both 0 that early) + a stack address, every
 * block hashes a fresh RDTSC, and every request hashes in up to four words
 * from the CPU generator of the current tier:
 *
 *   1. RDSEED  (if CpuFeatRdseed) - the CPU's TRNG. Slow, can fail on
 *      busy cores; falls back to RDRAND.
 *   2. RDRAND  (if CpuFeatRdrand) - the CPU's DRBG.
 *   3. None (tier named Splitmix) - CPUs without RDRAND (pre-Ivy Bridge,
 *      QEMU `-cpu qemu64`), and CPUs whose generator repeated a word.
 *
 * A raw CPU word never reaches a caller. The output is only unpredictable
 * once a hardware RNG (CPU at init, TPM, virtio-rng) or the health-tested
 * TSC-jitter source (RandomCollectJitter) has been credited - see
 * RandomIsSeeded.
 *
 * Locking: one IRQ-safe spinlock, held for one block per request (at most
 * four CPU words and two hashes) whatever the length. Longer requests
 * expand that block with ChaCha20 after the lock is released.
 *
 * Init logs the tier actually in use so a reader of the boot log
 * can tell at a glance whether ASLR/canaries have hardware
 * backing.
 *
 * Context: kernel.
 */

namespace duetos::core
{

enum class EntropyTier : u8
{
    Splitmix = 0, // software fallback only
    Rdrand,       // CPU DRBG available
    Rdseed,       // CPU TRNG available (strictly stronger than Rdrand)
};

/// Seed the pool from TSC + HPET + uptime, probe RDRAND/RDSEED, hash
/// `kRandomSeedCreditBytes` of CPU RNG output into the DRBG when one is
/// present, log the chosen tier. Safe single-init.
void RandomInit();

/// The CPU tier the pool is currently operating at. Diagnostic: a
/// Splitmix tier says nothing about whether TPM / virtio-rng bytes
/// were credited later. Consumers that need unpredictable output
/// gate on `RandomIsSeeded()`, not on this.
EntropyTier RandomCurrentTier();

/// Credited hardware-RNG bytes hashed into the DRBG that make the pool
/// seeded: 32 bytes = 256 bits, the SHA-256 DRBG's security strength.
inline constexpr u64 kRandomSeedCreditBytes = 32;

/// True when the pool's output is unpredictable to an attacker who
/// knows the boot clock: at least `kRandomSeedCreditBytes` of
/// hardware-RNG bytes have been hashed into the DRBG, drawn from CPU
/// RDSEED/RDRAND in `RandomInit` or credited from TPM2 GetRandom /
/// virtio-rng through `RandomMix`. Keyed on the DRBG, not the CPU tier,
/// so a CPU generator that is dropped or runs out of retries later does
/// not change the answer.
/// Key and nonce consumers MUST refuse to run while this is false: a
/// TSC-only seed is modelable and a repeated salt+nonce pair under one
/// password reuses the ChaCha20 keystream. They draw through
/// `RandomFillKeyBytes`, which makes the check for them. Never turns
/// false again once true.
///
/// A pre-RDRAND CPU with no TPM and no virtio-rng is seeded by the
/// health-tested TSC-jitter source (`RandomCollectJitter`).
///
/// GAP: such a CPU whose TSC jitter fails the SP 800-90B health tests
/// (coarse or virtualised TSC) never becomes seeded — revisit with a
/// boot-loader RNG handoff (EFI_RNG_PROTOCOL via the direct UEFI loader;
/// Multiboot2 defines no entropy tag).
bool RandomIsSeeded();

/// Fill `buf` with `len` random bytes. Any context, any length; always
/// succeeds. Keys and nonces use `RandomFillKeyBytes` instead.
void RandomFillBytes(void* buf, u64 len);

/// Random bytes for a key, a secret scalar or a nonce. Returns false and
/// writes nothing while the pool is unseeded: the caller must give up, not
/// fall back to another source. Any context, any length.
[[nodiscard]] inline bool RandomFillKeyBytes(void* buf, u64 len)
{
    if (!RandomIsSeeded())
        return false;
    RandomFillBytes(buf, len);
    return true;
}

/// 64 bits of randomness.
u64 RandomU64();

/// Diagnostics counters. Visible via the `rand` shell command with
/// its `-s` flag (once landed).
struct RandomStats
{
    u64 rdseed_calls;
    u64 rdseed_successes;
    u64 rdrand_calls;
    u64 rdrand_successes;
    u64 splitmix_calls; // requests served with no CPU word (historical name)
    u64 bytes_produced;
};
RandomStats RandomStatsRead();

/// Boot-time self-test: produces 64 bytes, asserts the buffer
/// isn't all-zeros / all-0xFF / trivially monotonic. Logs result.
void RandomSelfTest();

/// Mix `len` bytes from a HARDWARE RNG (TPM2 GetRandom, virtio-rng) or
/// from `RandomCollectJitter`'s SHA-256-conditioned output (32 bytes from
/// >= 320 assessed bits) into the pool and credit them toward
/// `RandomIsSeeded()`. Only those sources may call this: every byte counts
/// as one byte of credit. Timing jitter drawn inside DRBG blocks (each
/// block hashes a fresh RDTSC) is never credited. Calling with
/// `len == 0` or `buf == nullptr` is a safe no-op so callers don't
/// need to guard.
///
/// Bytes from an untrusted source cannot WORSEN the pool — they are
/// hashed into the DRBG key, so the post-mix state is at least as
/// unpredictable as before. A minimal health check (not an SP 800-90B
/// estimator) withholds credit from a single byte and from any buffer
/// whose most common byte value covers more than a quarter of it: a
/// stuck-at source, or a virtio-rng device that writes a few bytes but
/// reports the full length. Such buffers are still mixed in.
void RandomMix(const void* buf, u64 len);

// TSC-jitter entropy source (util/random_jitter.cpp). SP 800-90B section 4.4
// health-test parameters for an assessed H = 1/kRandomJitterOsr bit per
// sample and alpha = 2^-30 (tests/host/test_entropy_jitter_l20.cpp re-derives
// both cutoffs from the 90B formulas).
inline constexpr u32 kRandomJitterOsr = 3;
inline constexpr u32 kRandomJitterRctCutoff = 1u + 30u * kRandomJitterOsr; // 1 + ceil(30 / H)
inline constexpr u32 kRandomJitterAptWindow = 512;
inline constexpr u32 kRandomJitterAptCutoff = 458; // 1 + CRITBINOM(512, 2^-H, 1 - 2^-30)
/// Non-stuck samples conditioned into one 256-bit credit (256 + 64 safety bits).
inline constexpr u32 kRandomJitterRequiredSamples = kRandomJitterOsr * (256u + 64u);
inline constexpr u32 kRandomJitterMaxSamples = 2u * kRandomJitterRequiredSamples;

/// Collect TSC-jitter entropy and, if every sample passed the RCT/APT
/// health tests and enough were non-stuck, credit 32 conditioned bytes via
/// RandomMix. No-op (false) when the pool is already seeded or two runs have
/// already been refused this boot (one retry). Returns true iff the pool is
/// seeded after the credit. Boot task only: spins for a few milliseconds.
bool RandomCollectJitter();

// -------------------------------------------------------------------
// UUID v4 — RFC 4122 §4.4 "random-based" UUID.
//
// 128 bits of randomness with two bytes tweaked:
//   byte 6, bits 7..4 = 0100  (version 4)
//   byte 8, bits 7..6 = 10    (variant = RFC 4122)
// Remaining 122 bits come from the entropy pool. Collision
// probability for 10^9 UUIDs is around 10^-20.
// -------------------------------------------------------------------

/// 16-byte storage shape. No namespacing — byte layout is network-
/// byte-order per RFC 4122 (big-endian fields on the wire; we
/// store in-memory as raw bytes and format at print time).
struct Uuid
{
    u8 bytes[16];
};

/// Generate a v4 UUID from the entropy pool. Safe to call from
/// any context once RandomInit has run.
Uuid UuidV4();

/// Format a UUID as the canonical 36-char lowercase string
/// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` into `out`. `out` must
/// have capacity for at least 37 bytes (36 chars + NUL).
void UuidFormat(const Uuid& uuid, char* out);

} // namespace duetos::core
