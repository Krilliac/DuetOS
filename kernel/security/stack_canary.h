#pragma once

#include "util/compiler.h"
#include "util/types.h"

/*
 * DuetOS stack-canary public surface.
 *
 * The compiler symbols (__stack_chk_guard + __stack_chk_fail) live
 * in stack_canary.cpp and aren't called directly from C++ code.
 * What IS called from C++ — at the very start of early single-CPU
 * boot in `BootBringupEarly` — is the CSPRNG stack-canary rotation.
 */

namespace duetos::core
{

inline constexpr duetos::u64 kCanaryBootSeed = 0x0123456789ABCDEFULL;

enum class CanaryEntropySource : duetos::u8
{
    kBootSeed = 0,
    kTscMixed = 1,
    kRdRand = 2,
    kRdSeed = 3,
};

/// Mix raw hardware entropy and a timestamp counter via SplitMix64 so
/// even the non-CSPRNG fallback produces well-diffused bits, guarantees
/// a non-NUL low byte (odd bit 0), and never returns 0 or `kCanaryBootSeed`.
[[nodiscard]] DUETOS_NO_SANITIZE_WRAP inline constexpr duetos::u64 MixCanaryEntropy(duetos::u64 primary,
                                                                                    duetos::u64 tsc) noexcept
{
    duetos::u64 z = primary ^ (tsc * 0x9E3779B97F4A7C15ULL + 0xBF58476D1CE4E5B9ULL);
    z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
    z = z ^ (z >> 31U);
    z |= 1ULL;
    if (z == kCanaryBootSeed)
    {
        z ^= 0xA5A55A5AA5A55A58ULL;
    }
    return z;
}

/// Replace the boot-constant / early-RDTSC stack canary with a per-boot
/// CSPRNG value (CPUID-gated RDSEED / RDRAND, mixed with RDTSC via
/// SplitMix64). MUST be called during single-CPU early boot before APs
/// start or interrupts enable, and from a caller marked
/// `no_stack_protector` (or one that never returns).
void RandomizeStackCanary();

/// Return which entropy source produced the active `__stack_chk_guard`
/// without revealing the canary value itself.
[[nodiscard]] CanaryEntropySource StackCanaryEntropySource();

/// Return the symbolic label of the active canary entropy source
/// (`boot-seed`, `tsc-mixed`, `rdrand`, or `rdseed`).
[[nodiscard]] const char* StackCanaryEntropySourceName();

} // namespace duetos::core
