// tests/host/test_redteam_purple_contract.cpp
//
// Hosted contract tests covering:
//   - kernel/diag/runtime_checker.h (production Panic policy preservation +
//     tightly-scoped AttackSim suppression allowlist)
//   - kernel/security/attack_sim.h  (canonical LSTAR / SYSENTER_EIP and
//     valid 32-bit SYSENTER_CS poison constants)
//   - kernel/security/purple_team.h (coverage percentage math edge cases)
//   - kernel/security/gui_fuzz.h    (decimal/0x-hex/bare-hex seed parsing,
//     u32 overflow rejection, cmdline extraction, non-PASS failure exit codes)
//   - kernel/security/auth_pentest.h (`authpentest=force` gate policy +
//     5-phase brute-force probe invariant evaluator)

#include "diag/boot_observe.h"
#include "diag/runtime_checker.h"
#include "host_test_helper.h"
#include "security/attack_sim.h"
#include "security/auth_pentest.h"
#include "security/gui_fuzz.h"
#include "security/purple_team.h"

#include <cstring>

using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::core::HealthIssue;
using duetos::core::HealthResponse;
using duetos::core::kRuntimeCheckerEferNxeBit;
using duetos::core::Phase;
using duetos::core::RuntimeCheckerEferNxeIntact;
using duetos::core::RuntimeCheckerEffectiveResponse;
using duetos::core::RuntimeCheckerIsSuppressibleForAttackSim;
using duetos::diag::BootExitCode;
using duetos::diag::EncodeExit;
using duetos::security::AttackSimIsCanonicalAddress;
using duetos::security::AttackSimIsValidSysenterCs;
using duetos::security::AttackSimIsValidSysenterEip;
using duetos::security::AuthPentestEvaluateFailureMask;
using duetos::security::AuthPentestObservations;
using duetos::security::AuthPentestShouldRun;
using duetos::security::GuiFuzzCmdlineGet;
using duetos::security::GuiFuzzParseSeed;
using duetos::security::GuiFuzzParseU32Dec;
using duetos::security::kAttackSimPoisonLstar;
using duetos::security::kAttackSimPoisonSysenterCs;
using duetos::security::kAttackSimPoisonSysenterEip;
using duetos::security::kAuthPentestFailAuditEvents;
using duetos::security::kAuthPentestFailNoLockout;
using duetos::security::kAuthPentestFailPhase1Success;
using duetos::security::kAuthPentestFailPhase2Bypass;
using duetos::security::kAuthPentestFailPhase3Bypass;
using duetos::security::kAuthPentestFailPhase3Unlocked;
using duetos::security::kAuthPentestFailPhase4Stranded;
using duetos::security::kAuthPentestFailViewNotLocked;
using duetos::security::kGuiFuzzExitPass;
using duetos::security::PurpleTeamComputeCoveragePct;

static void TestRuntimeCheckerPanicSuppressionPolicy()
{
    // Strictly allowlisted simulation issues only.
    EXPECT_TRUE(RuntimeCheckerIsSuppressibleForAttackSim(HealthIssue::KernelTextModified));
    EXPECT_TRUE(RuntimeCheckerIsSuppressibleForAttackSim(HealthIssue::StackCanaryZero));
    EXPECT_FALSE(RuntimeCheckerIsSuppressibleForAttackSim(HealthIssue::None));
    EXPECT_FALSE(RuntimeCheckerIsSuppressibleForAttackSim(HealthIssue::HeapPoolMismatch));
    EXPECT_FALSE(RuntimeCheckerIsSuppressibleForAttackSim(HealthIssue::HeapUnderflow));
    EXPECT_FALSE(RuntimeCheckerIsSuppressibleForAttackSim(HealthIssue::FramesOverflow));
    EXPECT_FALSE(RuntimeCheckerIsSuppressibleForAttackSim(HealthIssue::FeatureControlUnlocked));
    EXPECT_FALSE(RuntimeCheckerIsSuppressibleForAttackSim(HealthIssue::IdtModified));
    EXPECT_FALSE(RuntimeCheckerIsSuppressibleForAttackSim(HealthIssue::Count));

    // Production default (no guard active): Panic-class findings stay Panic.
    EXPECT_EQ(
        RuntimeCheckerEffectiveResponse(HealthIssue::KernelTextModified, HealthResponse::Panic, HealthIssue::None),
        HealthResponse::Panic);
    EXPECT_EQ(RuntimeCheckerEffectiveResponse(HealthIssue::StackCanaryZero, HealthResponse::Panic, HealthIssue::None),
              HealthResponse::Panic);
    EXPECT_EQ(RuntimeCheckerEffectiveResponse(HealthIssue::HeapPoolMismatch, HealthResponse::Panic, HealthIssue::None),
              HealthResponse::Panic);

    // Guard active for KernelTextModified: ONLY KernelTextModified downgrades;
    // every other Panic-class finding still halts immediately.
    EXPECT_EQ(RuntimeCheckerEffectiveResponse(HealthIssue::KernelTextModified, HealthResponse::Panic,
                                              HealthIssue::KernelTextModified),
              HealthResponse::LogOnly);
    EXPECT_EQ(RuntimeCheckerEffectiveResponse(HealthIssue::StackCanaryZero, HealthResponse::Panic,
                                              HealthIssue::KernelTextModified),
              HealthResponse::Panic);
    EXPECT_EQ(RuntimeCheckerEffectiveResponse(HealthIssue::HeapPoolMismatch, HealthResponse::Panic,
                                              HealthIssue::KernelTextModified),
              HealthResponse::Panic);
    EXPECT_EQ(RuntimeCheckerEffectiveResponse(HealthIssue::FramesOverflow, HealthResponse::Panic,
                                              HealthIssue::KernelTextModified),
              HealthResponse::Panic);

    // Guard active for StackCanaryZero: ONLY StackCanaryZero downgrades.
    EXPECT_EQ(RuntimeCheckerEffectiveResponse(HealthIssue::StackCanaryZero, HealthResponse::Panic,
                                              HealthIssue::StackCanaryZero),
              HealthResponse::LogOnly);
    EXPECT_EQ(RuntimeCheckerEffectiveResponse(HealthIssue::KernelTextModified, HealthResponse::Panic,
                                              HealthIssue::StackCanaryZero),
              HealthResponse::Panic);

    // Non-allowlisted Panic findings CANNOT be suppressed even if explicitly named.
    EXPECT_EQ(RuntimeCheckerEffectiveResponse(HealthIssue::HeapPoolMismatch, HealthResponse::Panic,
                                              HealthIssue::HeapPoolMismatch),
              HealthResponse::Panic);
    EXPECT_EQ(
        RuntimeCheckerEffectiveResponse(HealthIssue::HeapUnderflow, HealthResponse::Panic, HealthIssue::HeapUnderflow),
        HealthResponse::Panic);
    EXPECT_EQ(RuntimeCheckerEffectiveResponse(HealthIssue::FramesOverflow, HealthResponse::Panic,
                                              HealthIssue::FramesOverflow),
              HealthResponse::Panic);
    EXPECT_EQ(RuntimeCheckerEffectiveResponse(HealthIssue::FeatureControlUnlocked, HealthResponse::Panic,
                                              HealthIssue::FeatureControlUnlocked),
              HealthResponse::Panic);

    // Heal / Isolate / LogOnly policies are untouched by suppression.
    EXPECT_EQ(RuntimeCheckerEffectiveResponse(HealthIssue::IdtModified, HealthResponse::Heal,
                                              HealthIssue::KernelTextModified),
              HealthResponse::Heal);
    EXPECT_EQ(RuntimeCheckerEffectiveResponse(HealthIssue::TaskStackOverflow, HealthResponse::Isolate,
                                              HealthIssue::KernelTextModified),
              HealthResponse::Isolate);
}

static void TestAttackSimMsrPoisonContracts()
{
    EXPECT_TRUE(AttackSimIsCanonicalAddress(kAttackSimPoisonLstar));
    EXPECT_TRUE(AttackSimIsCanonicalAddress(kAttackSimPoisonSysenterEip));
    EXPECT_EQ(kAttackSimPoisonSysenterEip >> 32, 0ULL);
    EXPECT_TRUE(AttackSimIsValidSysenterEip(kAttackSimPoisonSysenterEip));
    EXPECT_TRUE(AttackSimIsValidSysenterCs(kAttackSimPoisonSysenterCs));

    // Regression checks against the previously-faulting non-canonical /
    // reserved-bit-set MSR poisons that raised #GP on Intel / AMD KVM.
    EXPECT_FALSE(AttackSimIsCanonicalAddress(0xBADC0DECAFE00002ULL));
    EXPECT_FALSE(AttackSimIsCanonicalAddress(0x0000800000000000ULL));
    EXPECT_FALSE(AttackSimIsCanonicalAddress(0xFFFF7FFFFFFFFFFFULL));
    EXPECT_TRUE(AttackSimIsCanonicalAddress(0x00007FFFFFFFFFFFULL));
    EXPECT_TRUE(AttackSimIsCanonicalAddress(0xFFFF800000000000ULL));

    // AMD64 / KVM SVM rejects bits 63:32 set in legacy IA32_SYSENTER_EIP
    // (0x176) with #GP even when the 64-bit address is canonical.
    EXPECT_FALSE(AttackSimIsValidSysenterEip(0xFFFFFFFFBADC0DE2ULL));
    EXPECT_FALSE(AttackSimIsValidSysenterEip(0x0000000100000002ULL));
    EXPECT_FALSE(AttackSimIsValidSysenterEip(0ULL));
    EXPECT_TRUE(AttackSimIsValidSysenterEip(0x00000000BADC0DE2ULL));

    EXPECT_FALSE(AttackSimIsValidSysenterCs(0xCAFEBABEDEAD0001ULL));
    EXPECT_FALSE(AttackSimIsValidSysenterCs(0ULL));
    EXPECT_FALSE(AttackSimIsValidSysenterCs(0x0000000100000008ULL));
    EXPECT_TRUE(AttackSimIsValidSysenterCs(0x000000000000BEE8ULL));

    // EFER.NXE drift predicate shared by CheckControlRegisters() and
    // RuntimeCheckerProbeEferNxe_ForAttackSim().
    const u64 efer_with_nxe = kRuntimeCheckerEferNxeBit | 0x501ULL;
    const u64 efer_without_nxe = efer_with_nxe & ~kRuntimeCheckerEferNxeBit;
    EXPECT_TRUE(RuntimeCheckerEferNxeIntact(efer_with_nxe, efer_with_nxe));
    EXPECT_FALSE(RuntimeCheckerEferNxeIntact(efer_with_nxe, efer_without_nxe));
    EXPECT_TRUE(RuntimeCheckerEferNxeIntact(efer_without_nxe, efer_without_nxe));
    EXPECT_TRUE(RuntimeCheckerEferNxeIntact(efer_without_nxe, efer_with_nxe));
}

static void TestPurpleTeamCoverageMath()
{
    EXPECT_EQ(PurpleTeamComputeCoveragePct(20, 20, 0), 100u);
    EXPECT_EQ(PurpleTeamComputeCoveragePct(20, 17, 3), 100u);
    EXPECT_EQ(PurpleTeamComputeCoveragePct(20, 10, 0), 50u);
    EXPECT_EQ(PurpleTeamComputeCoveragePct(20, 1, 0), 5u);
    EXPECT_EQ(PurpleTeamComputeCoveragePct(20, 0, 20), 0u);
    EXPECT_EQ(PurpleTeamComputeCoveragePct(0, 0, 0), 0u);
    // Guard against skipped > run underflow and passed > effective > 100%.
    EXPECT_EQ(PurpleTeamComputeCoveragePct(10, 5, 12), 0u);
    EXPECT_EQ(PurpleTeamComputeCoveragePct(10, 25, 0), 100u);
}

static void TestGuiFuzzParsingAndExitCodes()
{
    u64 seed = 0;
    // Decimal strings MUST parse as base-10 (previously multiplied by 16).
    EXPECT_TRUE(GuiFuzzParseSeed("42", &seed));
    EXPECT_EQ(seed, 42ULL);
    EXPECT_TRUE(GuiFuzzParseSeed("1234567890", &seed));
    EXPECT_EQ(seed, 1234567890ULL);
    EXPECT_TRUE(GuiFuzzParseSeed("0", &seed));
    EXPECT_EQ(seed, 0ULL);

    // 0x / 0X prefixed hex MUST succeed (previously rejected 'x').
    EXPECT_TRUE(GuiFuzzParseSeed("0x1234", &seed));
    EXPECT_EQ(seed, 0x1234ULL);
    EXPECT_TRUE(GuiFuzzParseSeed("0XDEADbeef", &seed));
    EXPECT_EQ(seed, 0xDEADBEEFULL);
    EXPECT_TRUE(GuiFuzzParseSeed("0xFFFFFFFFFFFFFFFF", &seed));
    EXPECT_EQ(seed, 0xFFFFFFFFFFFFFFFFULL);

    // Bare hex containing a-f / A-F parses as base-16.
    EXPECT_TRUE(GuiFuzzParseSeed("deadbeef", &seed));
    EXPECT_EQ(seed, 0xDEADBEEFULL);
    EXPECT_TRUE(GuiFuzzParseSeed("9E3779B97F4A7C15", &seed));
    EXPECT_EQ(seed, 0x9E3779B97F4A7C15ULL);

    // Invalid and overflowing inputs rejected.
    EXPECT_FALSE(GuiFuzzParseSeed(nullptr, &seed));
    EXPECT_FALSE(GuiFuzzParseSeed("42", nullptr));
    EXPECT_FALSE(GuiFuzzParseSeed("", &seed));
    EXPECT_FALSE(GuiFuzzParseSeed("0x", &seed));
    EXPECT_FALSE(GuiFuzzParseSeed("0xG", &seed));
    EXPECT_FALSE(GuiFuzzParseSeed("-1", &seed));
    EXPECT_FALSE(GuiFuzzParseSeed("18446744073709551616", &seed));
    EXPECT_FALSE(GuiFuzzParseSeed("0x10000000000000000", &seed));

    // Strict u32 decimal parser + overflow rejection.
    u32 secs = 0;
    EXPECT_TRUE(GuiFuzzParseU32Dec("0", &secs));
    EXPECT_EQ(secs, 0u);
    EXPECT_TRUE(GuiFuzzParseU32Dec("25", &secs));
    EXPECT_EQ(secs, 25u);
    EXPECT_TRUE(GuiFuzzParseU32Dec("4294967295", &secs));
    EXPECT_EQ(secs, 4294967295u);
    EXPECT_FALSE(GuiFuzzParseU32Dec("4294967296", &secs));
    EXPECT_FALSE(GuiFuzzParseU32Dec("", &secs));
    EXPECT_FALSE(GuiFuzzParseU32Dec("0x10", &secs));
    EXPECT_FALSE(GuiFuzzParseU32Dec(nullptr, &secs));

    // Cmdline token extraction.
    char buf[32] = {};
    const char* cl = "boot=desktop\tautologin=1 gui-fuzz=30 gui-fuzz-seed=0xCAFE";
    EXPECT_TRUE(GuiFuzzCmdlineGet(cl, "gui-fuzz", buf, sizeof(buf)));
    EXPECT_EQ(std::strcmp(buf, "30"), 0);
    EXPECT_TRUE(GuiFuzzCmdlineGet(cl, "gui-fuzz-seed", buf, sizeof(buf)));
    EXPECT_EQ(std::strcmp(buf, "0xCAFE"), 0);
    EXPECT_FALSE(GuiFuzzCmdlineGet(cl, "gui-fuzz-missing", buf, sizeof(buf)));
    EXPECT_TRUE(GuiFuzzCmdlineGet("boot=desktop gui-fuzz autologin=1", "gui-fuzz", buf, sizeof(buf)));
    EXPECT_EQ(std::strcmp(buf, ""), 0);

    // Fail-closed exit codes must NEVER collide with PASS (0x10).
    for (u32 p = 0; p < static_cast<u32>(Phase::kPhaseCount); ++p)
    {
        const u8 fail_code = EncodeExit(BootExitCode::PhaseInitFail, static_cast<Phase>(p));
        EXPECT_NE(fail_code, kGuiFuzzExitPass);
        EXPECT_EQ(static_cast<u8>(fail_code & 0xF0u), static_cast<u8>(BootExitCode::PhaseInitFail));
    }
}

static void TestAuthPentestContracts()
{
    // Gate policy: default bare-metal release only, plus `authpentest=force`.
    EXPECT_TRUE(AuthPentestShouldRun(/*is_emulator=*/false, /*is_debug=*/false, /*force=*/false));
    EXPECT_FALSE(AuthPentestShouldRun(/*is_emulator=*/true, /*is_debug=*/false, /*force=*/false));
    EXPECT_FALSE(AuthPentestShouldRun(/*is_emulator=*/false, /*is_debug=*/true, /*force=*/false));
    EXPECT_FALSE(AuthPentestShouldRun(/*is_emulator=*/true, /*is_debug=*/true, /*force=*/false));
    EXPECT_TRUE(AuthPentestShouldRun(/*is_emulator=*/true, /*is_debug=*/true, /*force=*/true));
    EXPECT_TRUE(AuthPentestShouldRun(/*is_emulator=*/true, /*is_debug=*/false, /*force=*/true));
    EXPECT_TRUE(AuthPentestShouldRun(/*is_emulator=*/false, /*is_debug=*/true, /*force=*/true));

    // Baseline passing observations across all 5 phases.
    AuthPentestObservations good{};
    good.probe_attempts = 8;
    good.phase1_successes = 0;
    good.phase1_lockout_at = 5;
    good.account_view_ok = true;
    good.account_locked = true;
    good.phase2_correct_pw_accepted_while_locked = false;
    good.phase3_post_lock_successes = 0;
    good.phase3_still_locked = true;
    good.phase4_legit_after_unlock = true;
    good.fail_events = 12;
    good.lock_events = 1;
    good.unlock_events = 1;
    good.success_events = 1;
    EXPECT_EQ(AuthPentestEvaluateFailureMask(good), 0u);

    // Every single invariant failure must produce its exact non-zero bit.
    {
        auto bad = good;
        bad.phase1_successes = 1;
        EXPECT_EQ(AuthPentestEvaluateFailureMask(bad), kAuthPentestFailPhase1Success);
    }
    {
        auto bad = good;
        bad.phase1_lockout_at = 0;
        EXPECT_EQ(AuthPentestEvaluateFailureMask(bad), kAuthPentestFailNoLockout);
    }
    {
        auto bad = good;
        bad.account_locked = false;
        EXPECT_EQ(AuthPentestEvaluateFailureMask(bad), kAuthPentestFailViewNotLocked);
    }
    {
        auto bad = good;
        bad.phase2_correct_pw_accepted_while_locked = true;
        EXPECT_EQ(AuthPentestEvaluateFailureMask(bad), kAuthPentestFailPhase2Bypass);
    }
    {
        auto bad = good;
        bad.phase3_post_lock_successes = 1;
        EXPECT_EQ(AuthPentestEvaluateFailureMask(bad), kAuthPentestFailPhase3Bypass);
    }
    {
        auto bad = good;
        bad.phase3_still_locked = false;
        EXPECT_EQ(AuthPentestEvaluateFailureMask(bad), kAuthPentestFailPhase3Unlocked);
    }
    {
        auto bad = good;
        bad.phase4_legit_after_unlock = false;
        EXPECT_EQ(AuthPentestEvaluateFailureMask(bad), kAuthPentestFailPhase4Stranded);
    }
    {
        auto bad = good;
        bad.lock_events = 0;
        EXPECT_EQ(AuthPentestEvaluateFailureMask(bad), kAuthPentestFailAuditEvents);
    }
}

int main()
{
    TestRuntimeCheckerPanicSuppressionPolicy();
    TestAttackSimMsrPoisonContracts();
    TestPurpleTeamCoverageMath();
    TestGuiFuzzParsingAndExitCodes();
    TestAuthPentestContracts();
    return ::duetos_host_test::finish_main("redteam_purple_contract");
}
