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

/// Maximum byte length of an x86-64 conditional jump (`jcc rel8` = 2 bytes,
/// near `0F 8x rel32` = 6 bytes). Clang-18's integrated assembler relaxes
/// `je label` to the 6-byte near encoding in Debug builds (`-mrelax-all`),
/// while Release builds emit the 2-byte short encoding.
inline constexpr u32 kAttackSimMaxJccPatchBytes = 6;

/// Saved opcode bytes from `AttackSimGatedAccess_jcc` so the exact patched
/// instruction length (2 or 6 bytes) is restored cleanly.
struct AttackSimBranchPatchSnapshot
{
    u8 saved[kAttackSimMaxJccPatchBytes];
    u32 len;
};

/// Decode the exact byte length of an x86-64 `Jcc` instruction at `bytes`.
/// Returns 2 for short `70..7F rel8`, 6 for near `0F 80..8F rel32`, or 0 if
/// `bytes` is null, truncated, or not a supported conditional jump opcode.
constexpr u32 AttackSimJccInstructionLength(const u8* bytes, u64 avail)
{
    if (bytes == nullptr || avail == 0)
        return 0;
    const u8 b0 = bytes[0];
    if (b0 >= 0x70u && b0 <= 0x7Fu)
        return (avail >= 2u) ? 2u : 0u;
    if (b0 == 0x0Fu && avail >= 2u)
    {
        const u8 b1 = bytes[1];
        if (b1 >= 0x80u && b1 <= 0x8Fu)
            return (avail >= 6u) ? 6u : 0u;
    }
    return 0;
}

/// Snapshot the `Jcc` instruction bytes at `target` into `*out_snap` and
/// overwrite all `len` bytes (2 or 6) with `0x90` (NOP). Fails closed without
/// mutating `target` when the opcode is unrecognised or truncated.
constexpr bool AttackSimApplyBranchNopPatch(u8* target, u64 avail, AttackSimBranchPatchSnapshot* out_snap)
{
    if (target == nullptr || out_snap == nullptr)
        return false;
    const u32 len = AttackSimJccInstructionLength(target, avail);
    if (len == 0 || len > kAttackSimMaxJccPatchBytes)
    {
        out_snap->len = 0;
        return false;
    }
    for (u32 i = 0; i < kAttackSimMaxJccPatchBytes; ++i)
        out_snap->saved[i] = (i < len) ? target[i] : 0u;
    out_snap->len = len;
    for (u32 i = 0; i < len; ++i)
        target[i] = 0x90u;
    return true;
}

/// Restore the previously snapshotted `Jcc` instruction bytes back into
/// `target` and clear `*snap`.
constexpr bool AttackSimRestoreBranchNopPatch(u8* target, u64 avail, AttackSimBranchPatchSnapshot* snap)
{
    if (target == nullptr || snap == nullptr)
        return false;
    const u32 len = snap->len;
    if (len == 0 || len > kAttackSimMaxJccPatchBytes || len > avail)
        return false;
    for (u32 i = 0; i < len; ++i)
        target[i] = snap->saved[i];
    for (u32 i = 0; i < kAttackSimMaxJccPatchBytes; ++i)
        snap->saved[i] = 0u;
    snap->len = 0;
    return true;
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
