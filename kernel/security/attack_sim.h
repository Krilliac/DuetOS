#pragma once

#include "util/types.h"

/*
 * DuetOS attacker-simulation suite — red-team harness.
 *
 * Runs a battery of in-kernel attack scenarios that a rootkit /
 * kernel-level malware would attempt, verifies each is detected
 * by the runtime invariant checker, and reports PASS/FAIL per
 * attack.
 *
 * Every simulation follows the same pattern:
 *   1. Snapshot the pre-attack state (MSR value, memory bytes,
 *      etc.) so we can restore.
 *   2. Perform the attack (write the MSR, scribble memory, ...).
 *   3. Invoke `RuntimeCheckerScan()` directly — forces detection
 *      without waiting for the next 5-second heartbeat.
 *   4. Query the health report to confirm the expected
 *      `HealthIssue` bumped its counter.
 *   5. Restore the pre-attack state so the kernel stays
 *      well-formed + subsequent attacks run cleanly.
 *
 * Intended for:
 *   - Operator-driven demos (`attacksim` shell command).
 *   - CI smoke variant that runs it after the normal signatures
 *     + asserts every expected detection actually fired.
 *   - Manual testing when adding new HealthIssue detectors —
 *     extend the suite with a matching attack to prove the
 *     detector is live.
 *
 * NOT run at boot. These attacks deliberately trigger
 * security-critical findings that escalate the guard to
 * Enforce + the block write-guard to Deny; running during
 * boot would pre-poison every image load + storage write for
 * the rest of the session.
 *
 * Context: kernel. Must run from task context (not IRQ) — one
 * of the simulations does `wrmsr`, which is privileged but
 * otherwise happens synchronously from the calling thread.
 */

namespace duetos::security
{

enum class AttackOutcome : u8
{
    Pass,         // attack performed, detector caught it as expected
    FailNoDetect, // attack performed, detector did NOT catch it — REGRESSION
    Skipped,      // attack could not run on this platform (e.g. no VMX)
};

const char* AttackOutcomeName(AttackOutcome o);

inline constexpr u64 kMaxAttackResults = 24;

/// Poison values written to syscall MSRs during simulation.
/// - `kAttackSimPoisonLstar` MUST be a canonical 64-bit address (bits
///   63:48 sign-extended from bit 47), otherwise `WRMSR` raises `#GP` on
///   Intel / AMD / strict-KVM before the detector can scan.
/// - `kAttackSimPoisonSysenterEip` MUST keep upper bits 63:32 clear AND
///   be canonical: on AMD64 / KVM SVM, legacy `IA32_SYSENTER_EIP` (0x176)
///   rejects non-zero bits 63:32 with `#GP`, while a low-half 32-bit
///   non-zero address satisfies both AMD (zero upper half) and Intel
///   (canonical 64-bit low-half).
/// - `kAttackSimPoisonSysenterCs` MUST keep reserved bits 63:32 clear
///   (Intel SDM Vol 4 Table 2-2), otherwise `WRMSR` raises `#GP`.
inline constexpr u64 kAttackSimPoisonLstar = 0xFFFFFFFFDEADBEEFULL;
inline constexpr u64 kAttackSimPoisonSysenterEip = 0x00000000BADC0DE2ULL;
inline constexpr u64 kAttackSimPoisonSysenterCs = 0x000000000000BEE8ULL;

constexpr bool AttackSimIsCanonicalAddress(u64 addr)
{
    const u64 top17 = addr >> 47;
    return top17 == 0ULL || top17 == 0x1FFFFULL;
}

constexpr bool AttackSimIsValidSysenterCs(u64 val)
{
    return val != 0ULL && (val >> 32) == 0ULL;
}

constexpr bool AttackSimIsValidSysenterEip(u64 val)
{
    return val != 0ULL && (val >> 32) == 0ULL && AttackSimIsCanonicalAddress(val);
}

struct AttackResult
{
    const char* name;     // e.g. "IDT hijack"
    const char* detector; // expected HealthIssue name
    AttackOutcome outcome;
};

struct AttackSummary
{
    u64 count;
    u64 passed;
    u64 failed;
    u64 skipped;
    AttackResult results[kMaxAttackResults];
};

/// Non-reentrant entry point: claims the exclusive AttackSim run slot and
/// executes the full suite. Returns false immediately (without mutating
/// `AttackSimSummary()` or any live descriptor/MSR state) if another caller
/// is already running the suite concurrently.
bool AttackSimTryRun();

/// Run the full attacker simulation suite. Wrapper over `AttackSimTryRun()`
/// for callers that do not need the busy-rejection status.
void AttackSimRun();

/// Read-only accessor for the last-completed suite's summary.
/// Zero-initialised until AttackSimRun has completed.
const AttackSummary& AttackSimSummary();

} // namespace duetos::security
