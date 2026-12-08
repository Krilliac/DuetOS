// test_security_tpm_guard_kcfi_wave25.cpp — hosted unit tests for Wave 25 Track 16:
//   1. TPM 2.0 SHA-256 PCR extend-chain replay (`TpmReplayEventLogToPcr`,
//      `TpmReplaySerializedEventLogToPcr`) and PCR-bound HMAC-SHA256 sealed
//      golden baseline manifest (`TpmSealGoldenBaseline`, `TpmVerifySealedBaseline`)
//      closing the `tpm_measure.cpp:74` baseline-isolation GAP.
//   2. TPM 2.0 CRB FDE PCR-policy unseal gate (`FdeVerifyPcrPolicyGate`,
//      `FdeExtractSealedPolicyDigest`, `FdeEvaluateAndUnlockWithPinnedPolicy`)
//      refusing key release on PCR 0/4/7/8 or pinned-policy divergence.
//   3. Per-Image Exploit Guard depth (`ExploitGuardPolicy`, `ExploitGuardTable`,
//      `NormalizeImageBasename`, `CfgTargetBitmap`, `ThreadStackBounds`,
//      `ShadowStackCheckState`, `GuardCheckImagePolicy`,
//      `GuardValidateIndirectCallTarget`, `GuardCheckStackPivot`, audit counters).
//   4. KCFI constant-time type-hash matching (`KcfiConstTimeTypeHashEqual`) and
//      bounded livepatch trampoline target verification (`VerifyLivepatchTrampoline`,
//      kernel `.text` bounds, 4-byte KCFI prologue match, rejection stats).
//   5. Intel CSME HFSTS1/HFSTS2 and AMD PSP/ASP `PSP_C2PMSG` + CPUID 0x8000001F
//      read-only hardware posture decoders (`DecodeIntelCsmePosture`,
//      `DecodeAmdPspPosture`).
//
// Linked production kernel TUs (with DUETOS_HOST_TEST=1):
//   - kernel/drivers/tpm/tpm_measure.cpp
//   - kernel/drivers/tpm/tpm_crb_fde.cpp
//   - kernel/drivers/tpm/tpm_crb.cpp
//   - kernel/security/kcfi.cpp
//   - kernel/security/me_psp_guard.cpp
//   - kernel/crypto/aes.cpp
//   - kernel/crypto/hmac.cpp
//   - kernel/crypto/sha1.cpp
//   - kernel/crypto/sha256.cpp

#include "crypto_host_shims.h"
#include "host_test_helper.h"

#include "crypto/sha256.h"
#include "crypto/wipe.h"
#include "drivers/tpm/tpm.h"
#include "drivers/tpm/tpm_crb.h"
#include "drivers/tpm/tpm_crb_fde.h"
#include "drivers/tpm/tpm_measure.h"
#include "log/klog.h"
#include "net/firewall.h"
#include "security/guard_mitigations.h"
#include "security/kcfi.h"
#include "security/me_psp_guard.h"

#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::drivers::tpm
{
bool TpmPresent()
{
    return false;
}
::duetos::core::Result<void> TpmPcrRead(u32, u8[32])
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};
}
::duetos::core::Result<void> TpmPcrExtend(u32, const u8[32])
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};
}
} // namespace duetos::drivers::tpm

namespace duetos::net::firewall
{
u32 FwAdd(const Rule&)
{
    return 0u;
}
u32 FwSnapshot(Rule*, u32)
{
    return 0u;
}
} // namespace duetos::net::firewall

namespace
{

using namespace duetos_host_test;
namespace tpm = duetos::drivers::tpm;
namespace crb = duetos::drivers::tpm::crb;
namespace crypto = duetos::crypto;
namespace sec = duetos::security;
namespace kcfi = duetos::security::kcfi;

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::usize;
using duetos::core::ErrorCode;
using duetos::core::Result;

void WriteBe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[1] = static_cast<u8>(v & 0xFFu);
}

void WriteBe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>((v >> 24u) & 0xFFu);
    p[1] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[3] = static_cast<u8>(v & 0xFFu);
}

void WriteLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void WriteLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void WriteLe64(u8* p, u64 v)
{
    WriteLe32(p, static_cast<u32>(v & 0xFFFFFFFFULL));
    WriteLe32(p + 4u, static_cast<u32>((v >> 32u) & 0xFFFFFFFFULL));
}

std::vector<u8> BuildAcpiTpm2Table(u64 control_area_pa, u32 start_method)
{
    std::vector<u8> tbl(52u, 0u);
    tbl[0] = 'T';
    tbl[1] = 'P';
    tbl[2] = 'M';
    tbl[3] = '2';
    WriteLe32(tbl.data() + 4u, 52u);
    tbl[8] = 4u;
    WriteLe16(tbl.data() + 36u, 0u);
    WriteLe64(tbl.data() + 40u, control_area_pa);
    WriteLe32(tbl.data() + 48u, start_method);
    u32 sum = 0u;
    for (usize i = 0u; i < tbl.size(); ++i)
    {
        sum += static_cast<u32>(tbl[i]);
    }
    tbl[9] = static_cast<u8>((256u - (sum & 0xFFu)) & 0xFFu);
    return tbl;
}

std::vector<u8> SerializeEventLog(const std::vector<tpm::TpmEventLogEntry>& entries)
{
    const u32 count = static_cast<u32>(entries.size());
    std::vector<u8> out(tpm::kTpmEventLogHeaderWireBytes + count * tpm::kTpmEventLogEntryWireBytes, 0u);
    WriteBe32(out.data() + 0u, tpm::kTpmEventLogMagic);
    WriteBe16(out.data() + 4u, tpm::kTpmEventLogVersion);
    WriteBe16(out.data() + 6u, 0u);
    WriteBe32(out.data() + 8u, count);
    for (u32 i = 0u; i < count; ++i)
    {
        u8* dst = out.data() + tpm::kTpmEventLogHeaderWireBytes + i * tpm::kTpmEventLogEntryWireBytes;
        WriteBe32(dst + 0u, entries[i].pcr_index);
        WriteBe32(dst + 4u, entries[i].event_type);
        std::memcpy(dst + 8u, entries[i].digest, tpm::kTpmMeasureDigestBytes);
        WriteBe32(dst + 40u, entries[i].event_size);
    }
    return out;
}

tpm::TpmEventLogEntry MakeEvent(u32 pcr, u32 ev_type, const char* payload)
{
    tpm::TpmEventLogEntry e{};
    e.pcr_index = pcr;
    e.event_type = ev_type;
    const u32 plen = static_cast<u32>(std::strlen(payload));
    e.event_size = plen;
    crypto::Sha256Hash(reinterpret_cast<const u8*>(payload), plen, e.digest);
    return e;
}

bool AllBytesZero(const u8* buf, usize len)
{
    for (usize i = 0u; i < len; ++i)
    {
        if (buf[i] != 0u)
        {
            return false;
        }
    }
    return true;
}

void FillPattern(u8* buf, usize len, u8 base)
{
    for (usize i = 0u; i < len; ++i)
    {
        buf[i] = static_cast<u8>(base + static_cast<u8>(i * 11u + 5u));
    }
}

// ---------------------------------------------------------------------------
// 1. TPM 2.0 Event-Log PCR Replay & Sealed Golden Baseline Isolation Tests
// ---------------------------------------------------------------------------

void TestTpmEventLogReplayAndSealedBaseline()
{
    std::vector<tpm::TpmEventLogEntry> log = {
        MakeEvent(0u, 0x00000008u, "s-crtm-version-1.0"),          MakeEvent(0u, 0x00000001u, "uefi-dxe-firmware-blob"),
        MakeEvent(4u, 0x00000004u, "duetos-bootx64.efi"),          MakeEvent(7u, 0x80000001u, "secureboot=1;pk=duetos"),
        MakeEvent(8u, 0x0000000Du, "loglevel=info guard=enforce"),
    };

    // Independently replay through CrbPcrBank to cross-check SHA-256 extend math.
    crb::CrbPcrBank ref_bank{};
    ref_bank.Reset();
    for (const auto& ev : log)
    {
        EXPECT_TRUE(ref_bank.Extend(ev.pcr_index, ev.digest).has_value());
    }

    tpm::TpmPcrBankSnapshot snap{};
    const u32 pcr_mask = crb::kFdeRecommendedPcrMask;
    EXPECT_EQ(tpm::TpmReplayEventLogToPcr(log.data(), static_cast<u32>(log.size()), static_cast<u32>(log.size()), &snap,
                                          ref_bank.values, pcr_mask),
              tpm::TpmReplayStatus::Ok);
    EXPECT_EQ(snap.replayed_events, 5u);
    EXPECT_EQ(snap.extended_mask, pcr_mask);
    EXPECT_EQ(std::memcmp(snap.values[0], ref_bank.values[0], 32u), 0);
    EXPECT_EQ(std::memcmp(snap.values[4], ref_bank.values[4], 32u), 0);
    EXPECT_EQ(std::memcmp(snap.values[7], ref_bank.values[7], 32u), 0);
    EXPECT_EQ(std::memcmp(snap.values[8], ref_bank.values[8], 32u), 0);

    // Truncated entry count rejected fail-closed.
    EXPECT_EQ(tpm::TpmReplayEventLogToPcr(log.data(), 4u, 5u, &snap), tpm::TpmReplayStatus::TruncatedLog);
    EXPECT_EQ(tpm::TpmReplayEventLogToPcr(log.data(), 0u, 0u, &snap), tpm::TpmReplayStatus::TruncatedLog);

    // Out-of-range PCR index rejected.
    std::vector<tpm::TpmEventLogEntry> bad_pcr_log = log;
    bad_pcr_log[2].pcr_index = 24u;
    EXPECT_EQ(tpm::TpmReplayEventLogToPcr(bad_pcr_log.data(), 5u, 5u, &snap), tpm::TpmReplayStatus::InvalidPcrIndex);

    // Single-bit hardware PCR divergence detected.
    crb::CrbPcrBank drifted_bank = ref_bank;
    drifted_bank.values[4][17] = static_cast<u8>(drifted_bank.values[4][17] ^ 0x04u);
    EXPECT_EQ(tpm::TpmReplayEventLogToPcr(log.data(), 5u, 5u, &snap, drifted_bank.values, pcr_mask),
              tpm::TpmReplayStatus::PcrDivergence);

    // Serialized DTEL wire event-log replay: valid, truncated, trailing, bad magic.
    std::vector<u8> wire_log = SerializeEventLog(log);
    EXPECT_EQ(tpm::TpmReplaySerializedEventLogToPcr(wire_log.data(), static_cast<u32>(wire_log.size()), &snap,
                                                    ref_bank.values, pcr_mask),
              tpm::TpmReplayStatus::Ok);
    EXPECT_EQ(tpm::TpmReplaySerializedEventLogToPcr(wire_log.data(), static_cast<u32>(wire_log.size()) - 1u, &snap),
              tpm::TpmReplayStatus::TruncatedLog);
    EXPECT_EQ(tpm::TpmReplaySerializedEventLogToPcr(wire_log.data(), 8u, &snap), tpm::TpmReplayStatus::TruncatedLog);

    std::vector<u8> trailing_log = wire_log;
    trailing_log.push_back(0x00u);
    EXPECT_EQ(tpm::TpmReplaySerializedEventLogToPcr(trailing_log.data(), static_cast<u32>(trailing_log.size()), &snap),
              tpm::TpmReplayStatus::MalformedLog);

    std::vector<u8> bad_magic = wire_log;
    bad_magic[0] = 'X';
    EXPECT_EQ(tpm::TpmReplaySerializedEventLogToPcr(bad_magic.data(), static_cast<u32>(bad_magic.size()), &snap),
              tpm::TpmReplayStatus::MalformedLog);

    // Sealed golden baseline manifest: isolates baseline from untrusted mutable storage.
    u8 sealed_key[32];
    u8 salt[16];
    FillPattern(sealed_key, sizeof(sealed_key), 0x41u);
    FillPattern(salt, sizeof(salt), 0x73u);

    tpm::TpmSealedBaselineManifest manifest{};
    const u16 flags = tpm::kTpmBaselineFlagRequireEventLog | tpm::kTpmBaselineFlagImmutablePcrBound;
    EXPECT_TRUE(tpm::TpmSealGoldenBaseline(ref_bank.values, pcr_mask, 12ULL, sealed_key, salt,
                                           static_cast<u32>(log.size()), flags, &manifest));

    // Verify happy path.
    EXPECT_EQ(tpm::TpmVerifySealedBaseline(manifest, ref_bank.values, sealed_key, 12ULL, pcr_mask, log.data(),
                                           static_cast<u32>(log.size())),
              tpm::TpmBaselineVerifyStatus::Verified);

    // Anti-rollback floor enforcement.
    EXPECT_EQ(tpm::TpmVerifySealedBaseline(manifest, ref_bank.values, sealed_key, 13ULL, pcr_mask, log.data(),
                                           static_cast<u32>(log.size())),
              tpm::TpmBaselineVerifyStatus::RollbackRejected);

    // Forged epoch bump caught by HMAC-SHA256.
    {
        tpm::TpmSealedBaselineManifest forged = manifest;
        forged.policy_epoch = 99ULL;
        EXPECT_EQ(tpm::TpmVerifySealedBaseline(forged, ref_bank.values, sealed_key, 50ULL, pcr_mask, log.data(),
                                               static_cast<u32>(log.size())),
                  tpm::TpmBaselineVerifyStatus::HmacTamper);
    }

    // Single-bit HMAC tamper rejected.
    {
        tpm::TpmSealedBaselineManifest tampered = manifest;
        tampered.hmac_tag[31] = static_cast<u8>(tampered.hmac_tag[31] ^ 0x01u);
        EXPECT_EQ(tpm::TpmVerifySealedBaseline(tampered, ref_bank.values, sealed_key, 12ULL, pcr_mask, log.data(),
                                               static_cast<u32>(log.size())),
                  tpm::TpmBaselineVerifyStatus::HmacTamper);
    }

    // Single-bit expected composite digest tamper rejected.
    {
        tpm::TpmSealedBaselineManifest tampered = manifest;
        tampered.expected_composite_digest[0] = static_cast<u8>(tampered.expected_composite_digest[0] ^ 0x80u);
        EXPECT_EQ(tpm::TpmVerifySealedBaseline(tampered, ref_bank.values, sealed_key, 12ULL, pcr_mask, log.data(),
                                               static_cast<u32>(log.size())),
                  tpm::TpmBaselineVerifyStatus::PcrDigestDivergence);
    }

    // Single-bit PCR policy digest tamper rejected.
    {
        tpm::TpmSealedBaselineManifest tampered = manifest;
        tampered.pcr_policy_digest[15] = static_cast<u8>(tampered.pcr_policy_digest[15] ^ 0x10u);
        EXPECT_EQ(tpm::TpmVerifySealedBaseline(tampered, ref_bank.values, sealed_key, 12ULL, pcr_mask, log.data(),
                                               static_cast<u32>(log.size())),
                  tpm::TpmBaselineVerifyStatus::PolicyDigestDivergence);
    }

    // Evil-maid attack: attacker modifies boot cmdline (PCR 8) AND rewrites the
    // on-disk manifest's expected composite + policy digests to match the new PCRs,
    // without possessing the TPM-sealed key -> MUST fail closed with HmacTamper!
    {
        crb::CrbPcrBank evil_bank = ref_bank;
        const auto evil_ev = MakeEvent(8u, 0x0000000Du, "guard=off");
        EXPECT_TRUE(evil_bank.Extend(8u, evil_ev.digest).has_value());

        tpm::TpmSealedBaselineManifest forged = manifest;
        EXPECT_TRUE(evil_bank.ComputeCompositeDigest(pcr_mask, forged.expected_composite_digest).has_value());
        EXPECT_TRUE(evil_bank.ComputePolicyDigest(pcr_mask, forged.pcr_policy_digest).has_value());

        EXPECT_EQ(tpm::TpmVerifySealedBaseline(forged, evil_bank.values, sealed_key, 12ULL, pcr_mask, log.data(),
                                               static_cast<u32>(log.size())),
                  tpm::TpmBaselineVerifyStatus::HmacTamper);
    }

    // Wrong sealed key rejected.
    {
        u8 wrong_key[32];
        std::memcpy(wrong_key, sealed_key, sizeof(wrong_key));
        wrong_key[3] = static_cast<u8>(wrong_key[3] ^ 0x02u);
        EXPECT_EQ(tpm::TpmVerifySealedBaseline(manifest, ref_bank.values, wrong_key, 12ULL, pcr_mask, log.data(),
                                               static_cast<u32>(log.size())),
                  tpm::TpmBaselineVerifyStatus::HmacTamper);
    }

    // Required PCR mask missing a required PCR (e.g. PCR 10) -> PcrMaskMismatch.
    EXPECT_EQ(tpm::TpmVerifySealedBaseline(manifest, ref_bank.values, sealed_key, 12ULL, pcr_mask | (1u << 10u),
                                           log.data(), static_cast<u32>(log.size())),
              tpm::TpmBaselineVerifyStatus::PcrMaskMismatch);

    // Truncated event log when RequireEventLog is set -> EventLogDivergence.
    EXPECT_EQ(tpm::TpmVerifySealedBaseline(manifest, ref_bank.values, sealed_key, 12ULL, pcr_mask, log.data(), 4u),
              tpm::TpmBaselineVerifyStatus::EventLogDivergence);
    EXPECT_EQ(tpm::TpmVerifySealedBaseline(manifest, ref_bank.values, sealed_key, 12ULL, pcr_mask, nullptr, 0u),
              tpm::TpmBaselineVerifyStatus::EventLogDivergence);

    // Production self-test runs cleanly.
    g_crypto_serial.clear();
    tpm::TpmMeasureSelfTest();
    EXPECT_NE(g_crypto_serial.find("[tpm-measure-selftest] PASS"), std::string::npos);
}

// ---------------------------------------------------------------------------
// 2. TPM 2.0 CRB FDE PCR-Policy Unseal Gate Tests (PCR 0 / 4 / 7 / 8)
// ---------------------------------------------------------------------------

void TestFdePcrPolicyUnsealGate()
{
    crb::CrbPcrBank bank{};
    bank.Reset();
    EXPECT_TRUE(bank.ExtendData(0u, reinterpret_cast<const u8*>("fw-pcr0"), 7u).has_value());
    EXPECT_TRUE(bank.ExtendData(4u, reinterpret_cast<const u8*>("img-pcr4"), 8u).has_value());
    EXPECT_TRUE(bank.ExtendData(7u, reinterpret_cast<const u8*>("sb-pcr7"), 7u).has_value());
    EXPECT_TRUE(bank.ExtendData(8u, reinterpret_cast<const u8*>("cmd-pcr8"), 8u).has_value());

    u8 sim_buf[256] = {};
    crb::CrbSimulatedDevice dev{};
    dev.Init(sim_buf, static_cast<u32>(sizeof(sim_buf)), sim_buf, static_cast<u32>(sizeof(sim_buf)));
    const crb::CrbRegOps ops = dev.MakeOps();

    const std::vector<u8> tbl = BuildAcpiTpm2Table(0xFED40040ULL, static_cast<u32>(crb::AcpiStartMethod::CrbMmio));
    crb::CrbAcpiProbeResult probe{};
    EXPECT_TRUE(crb::TpmCrbProbeFromAcpiTable(tbl.data(), tbl.size(), ops, &probe).has_value());

    u8 master_key[32];
    u8 salt[16];
    u8 root_fdek[32];
    u8 uuid[16];
    FillPattern(master_key, sizeof(master_key), 0x12u);
    FillPattern(salt, sizeof(salt), 0x34u);
    FillPattern(root_fdek, sizeof(root_fdek), 0x56u);
    FillPattern(uuid, sizeof(uuid), 0x78u);

    crb::FdeVolumeKeyHeader hdr{};
    EXPECT_TRUE(crb::FdeProvisionRootKey(bank, crb::kFdeRecommendedPcrMask, master_key, salt, root_fdek, 20ULL, uuid,
                                         &hdr, crb::kFdePolicyCheckCrbHealth | crb::kFdePolicyVerifyLocalQuote)
                    .has_value());

    // Seal a matching golden baseline manifest and verify its policy digest agrees
    // byte-for-byte with the FDE header's sealed policy digest.
    u8 baseline_key[32];
    FillPattern(baseline_key, sizeof(baseline_key), 0x9Au);
    tpm::TpmSealedBaselineManifest manifest{};
    EXPECT_TRUE(tpm::TpmSealGoldenBaseline(bank.values, crb::kFdeRecommendedPcrMask, 20ULL, baseline_key, salt, 0u,
                                           tpm::kTpmBaselineFlagImmutablePcrBound, &manifest));

    u8 extracted_policy[32] = {};
    EXPECT_TRUE(crb::FdeExtractSealedPolicyDigest(hdr, extracted_policy).has_value());
    EXPECT_EQ(std::memcmp(extracted_policy, manifest.pcr_policy_digest, 32u), 0);

    // Happy path unlock with pinned policy digest.
    u8 unlocked[32] = {};
    crb::FdePcrPolicyGateResult diag{};
    EXPECT_TRUE(crb::FdeEvaluateAndUnlockWithPinnedPolicy(probe, &ops, bank, master_key, hdr, 20ULL,
                                                          crb::kFdeRecommendedPcrMask, manifest.pcr_policy_digest,
                                                          unlocked, &diag)
                    .has_value());
    EXPECT_TRUE(diag.policy_matched);
    EXPECT_EQ(diag.missing_required_pcrs, 0u);
    EXPECT_EQ(std::memcmp(unlocked, root_fdek, 32u), 0);

    // Diverging ANY of PCR 0, 4, 7, or 8 refuses key release BEFORE unseal and scrubs output.
    const u32 bound_pcrs[4] = {0u, 4u, 7u, 8u};
    for (u32 idx = 0u; idx < 4u; ++idx)
    {
        crb::CrbPcrBank mutated = bank;
        const u8 tamper[4] = {'b', 'a', 'd', static_cast<u8>('0' + idx)};
        EXPECT_TRUE(mutated.ExtendData(bound_pcrs[idx], tamper, 4u).has_value());

        std::memset(unlocked, 0xCC, sizeof(unlocked));
        crb::FdePcrPolicyGateResult bad_diag{};
        const Result<void> r = crb::FdeEvaluateAndUnlockWithPinnedPolicy(
            probe, &ops, mutated, master_key, hdr, 20ULL, crb::kFdeRecommendedPcrMask, manifest.pcr_policy_digest,
            unlocked, &bad_diag);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::PermissionDenied);
        EXPECT_FALSE(bad_diag.policy_matched);
        EXPECT_TRUE(AllBytesZero(unlocked, sizeof(unlocked)));
    }

    // Pinned policy mismatch (single bit flipped in external pinned digest) refused.
    {
        u8 bad_pinned[32];
        std::memcpy(bad_pinned, manifest.pcr_policy_digest, 32u);
        bad_pinned[10] = static_cast<u8>(bad_pinned[10] ^ 0x01u);
        std::memset(unlocked, 0xCC, sizeof(unlocked));
        const Result<void> r = crb::FdeEvaluateAndUnlockWithPinnedPolicy(
            probe, &ops, bank, master_key, hdr, 20ULL, crb::kFdeRecommendedPcrMask, bad_pinned, unlocked, &diag);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::PermissionDenied);
        EXPECT_FALSE(diag.policy_matched);
        EXPECT_TRUE(AllBytesZero(unlocked, sizeof(unlocked)));
    }

    // Missing required PCR coverage reports exact missing mask bits.
    {
        crb::FdeVolumeKeyHeader weak_hdr{};
        const u32 weak_mask = (1u << 0u) | (1u << 7u);
        EXPECT_TRUE(
            crb::FdeProvisionRootKey(bank, weak_mask, master_key, salt, root_fdek, 20ULL, uuid, &weak_hdr).has_value());
        crb::FdePcrPolicyGateResult miss_diag{};
        const Result<void> r =
            crb::FdeVerifyPcrPolicyGate(bank, weak_hdr, crb::kFdeRecommendedPcrMask, nullptr, &miss_diag);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::PermissionDenied);
        EXPECT_EQ(miss_diag.missing_required_pcrs, (1u << 4u) | (1u << 8u));
    }

    // Production self-test runs cleanly.
    g_crypto_serial.clear();
    crb::TpmCrbFdeSelfTest();
    EXPECT_NE(g_crypto_serial.find("[tpm-crb-fde-selftest] PASS"), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("FAIL"), std::string::npos);
}

// ---------------------------------------------------------------------------
// 3. Per-Image Exploit Guard Policies (SHA-256/Basename, CFG, Stack Pivot, ROP)
// ---------------------------------------------------------------------------

struct RopHookCtx
{
    u32 invocations = 0u;
    bool allow = true;
};

bool TestRopShadowHook(const sec::ShadowStackCheckState& state, void* raw_ctx) noexcept
{
    auto* ctx = static_cast<RopHookCtx*>(raw_ctx);
    if (ctx == nullptr)
    {
        return false;
    }
    ++ctx->invocations;
    return ctx->allow && (state.expected_return_va == state.actual_return_va);
}

void TestPerImageExploitGuardDepth()
{
    // Basename normalization & traversal rejection.
    char norm[sec::kMaxImagePolicyNameLen] = {};
    EXPECT_TRUE(sec::NormalizeImageBasename("C:\\Program Files\\App\\Browser.EXE", norm));
    EXPECT_STREQ(norm, "browser.exe");
    EXPECT_TRUE(sec::NormalizeImageBasename("/usr/bin/  Helper.DLL ", norm));
    EXPECT_STREQ(norm, "helper.dll");
    EXPECT_FALSE(sec::NormalizeImageBasename("", norm));
    EXPECT_FALSE(sec::NormalizeImageBasename("..", norm));
    EXPECT_FALSE(sec::NormalizeImageBasename(".", norm));
    EXPECT_FALSE(sec::NormalizeImageBasename("/bad/..", norm));

    auto table = std::make_unique<sec::ExploitGuardTable>();
    table->Clear();

    u8 sha_browser[32];
    u8 sha_other[32];
    FillPattern(sha_browser, sizeof(sha_browser), 0x20u);
    FillPattern(sha_other, sizeof(sha_other), 0x90u);

    // Install basename policy (Hardened) and SHA-256 policy (Strict).
    EXPECT_TRUE(table->SetPolicy("C:\\Apps\\Worker.exe", nullptr, sec::ExploitGuardPolicy::Hardened()));
    EXPECT_TRUE(table->SetPolicy("browser.exe", sha_browser, sec::ExploitGuardPolicy::Strict()));
    EXPECT_EQ(table->Count(), 2u);

    // SHA-256 match takes precedence even if an attacker renames the binary!
    EXPECT_EQ(table->ResolvePolicy("/tmp/renamed_evil.exe", sha_browser), sec::ExploitGuardPolicy::Strict());
    EXPECT_EQ(table->ResolvePolicy("/apps/WORKER.EXE", sha_other), sec::ExploitGuardPolicy::Hardened());
    EXPECT_EQ(table->ResolvePolicy("unknown.exe", sha_other), sec::ExploitGuardPolicy::Permissive());

    // Image policy enforcement: strict W^X / dynamic code + unsigned DLL block.
    sec::ExploitGuardImageQuery q_unsigned_dll{};
    q_unsigned_dll.image_name = "renamed.dll";
    q_unsigned_dll.image_sha256 = sha_browser;
    q_unsigned_dll.is_dll = true;
    q_unsigned_dll.is_signed = false;
    q_unsigned_dll.requests_wx_or_dynamic_code = true;
    const sec::ExploitGuardQueryResult r_deny = sec::GuardCheckImagePolicy(*table, q_unsigned_dll);
    EXPECT_FALSE(r_deny.allowed);
    EXPECT_EQ(r_deny.violation_mask, sec::kEgViolationDynamicCode | sec::kEgViolationUnsignedDll);

    sec::ExploitGuardImageQuery q_signed_dll{};
    q_signed_dll.image_name = "signed.dll";
    q_signed_dll.image_sha256 = sha_browser;
    q_signed_dll.is_dll = true;
    q_signed_dll.is_signed = true;
    q_signed_dll.requests_wx_or_dynamic_code = false;
    const sec::ExploitGuardQueryResult r_allow = sec::GuardCheckImagePolicy(*table, q_signed_dll);
    EXPECT_TRUE(r_allow.allowed);
    EXPECT_EQ(r_allow.violation_mask, sec::kEgViolationNone);

    // CFG target-bitmap validation.
    auto bitmap = std::make_unique<sec::CfgTargetBitmap>();
    constexpr u64 kImgBase = 0x0000000140000000ULL;
    EXPECT_TRUE(bitmap->Init(kImgBase, 0x8000ULL, 4u)); // 16-byte slots
    EXPECT_TRUE(bitmap->MarkValidTarget(kImgBase + 0x0100ULL));
    EXPECT_TRUE(bitmap->MarkValidTarget(kImgBase + 0x0240ULL));
    EXPECT_FALSE(bitmap->MarkValidTarget(kImgBase + 0x0103ULL)); // unaligned rejected

    EXPECT_TRUE(
        sec::GuardValidateIndirectCallTarget(*table, "browser.exe", sha_browser, bitmap.get(), kImgBase + 0x0100ULL)
            .allowed);
    const auto cfg_miss =
        sec::GuardValidateIndirectCallTarget(*table, "browser.exe", sha_browser, bitmap.get(), kImgBase + 0x0110ULL);
    EXPECT_FALSE(cfg_miss.allowed);
    EXPECT_EQ(cfg_miss.violation_mask, sec::kEgViolationCfgInvalidTarget);

    // Mid-instruction unaligned ROP gadget target rejected.
    const auto cfg_unaligned =
        sec::GuardValidateIndirectCallTarget(*table, "browser.exe", sha_browser, bitmap.get(), kImgBase + 0x0104ULL);
    EXPECT_FALSE(cfg_unaligned.allowed);
    EXPECT_EQ(cfg_unaligned.violation_mask, sec::kEgViolationCfgInvalidTarget);

    // Null bitmap fails closed under Strict policy.
    const auto cfg_null =
        sec::GuardValidateIndirectCallTarget(*table, "browser.exe", sha_browser, nullptr, kImgBase + 0x0100ULL);
    EXPECT_FALSE(cfg_null.allowed);
    EXPECT_EQ(cfg_null.violation_mask, sec::kEgViolationCfgInvalidTarget | sec::kEgViolationMissingMetadata);

    // Stack-pivot detection & ROP / CET shadow-stack verification hook.
    RopHookCtx hook_ctx{};
    table->RegisterRopShadowStackHook(&TestRopShadowHook, &hook_ctx);

    sec::ThreadStackBounds bounds{};
    bounds.stack_limit = 0x00007FF000000000ULL;
    bounds.stack_base = 0x00007FF000020000ULL;
    bounds.guard_size = 0x2000ULL;
    bounds.require_16b_alignment = true;

    sec::ShadowStackCheckState ss{};
    ss.expected_return_va = kImgBase + 0x0100ULL;
    ss.actual_return_va = kImgBase + 0x0100ULL;
    ss.ssp_limit = 0x00007FF100000000ULL;
    ss.ssp_base = 0x00007FF100004000ULL;
    ss.ssp = 0x00007FF100003FF8ULL;
    ss.cet_active = true;

    // Clean RSP + clean shadow stack passes.
    EXPECT_TRUE(
        sec::GuardCheckStackPivot(*table, "browser.exe", sha_browser, 0x00007FF00001F000ULL, bounds, &ss).allowed);
    EXPECT_EQ(hook_ctx.invocations, 1u);

    // Heap pivot (RSP outside thread stack bounds) blocked.
    const auto pivot_heap =
        sec::GuardCheckStackPivot(*table, "browser.exe", sha_browser, 0x0000000000801000ULL, bounds, &ss);
    EXPECT_FALSE(pivot_heap.allowed);
    EXPECT_EQ(pivot_heap.violation_mask, sec::kEgViolationStackPivot);

    // Landing inside guard page blocked.
    const auto pivot_guard =
        sec::GuardCheckStackPivot(*table, "browser.exe", sha_browser, 0x00007FF000001000ULL, bounds, &ss);
    EXPECT_FALSE(pivot_guard.allowed);
    EXPECT_EQ(pivot_guard.violation_mask, sec::kEgViolationStackPivot);

    // Misaligned RSP blocked when require_16b_alignment is set.
    const auto pivot_align =
        sec::GuardCheckStackPivot(*table, "browser.exe", sha_browser, 0x00007FF00001F008ULL, bounds, &ss);
    EXPECT_FALSE(pivot_align.allowed);
    EXPECT_EQ(pivot_align.violation_mask, sec::kEgViolationStackPivot);

    // ROP return address tamper blocked by shadow-stack check.
    sec::ShadowStackCheckState ss_bad = ss;
    ss_bad.actual_return_va = kImgBase + 0x0999ULL;
    const auto rop_bad =
        sec::GuardCheckStackPivot(*table, "browser.exe", sha_browser, 0x00007FF00001F000ULL, bounds, &ss_bad);
    EXPECT_FALSE(rop_bad.allowed);
    EXPECT_EQ(rop_bad.violation_mask, sec::kEgViolationShadowStackMismatch);

    // Custom hook veto blocks even when struct fields match.
    hook_ctx.allow = false;
    const auto hook_veto =
        sec::GuardCheckStackPivot(*table, "browser.exe", sha_browser, 0x00007FF00001F000ULL, bounds, &ss);
    EXPECT_FALSE(hook_veto.allowed);
    EXPECT_EQ(hook_veto.violation_mask, sec::kEgViolationShadowStackMismatch);
    hook_ctx.allow = true;

    // Missing shadow stack state under Strict policy fails closed.
    const auto ss_missing =
        sec::GuardCheckStackPivot(*table, "browser.exe", sha_browser, 0x00007FF00001F000ULL, bounds, nullptr);
    EXPECT_FALSE(ss_missing.allowed);
    EXPECT_EQ(ss_missing.violation_mask, sec::kEgViolationShadowStackMismatch | sec::kEgViolationMissingMetadata);

    // Verify live audit counters.
    const sec::ExploitGuardAuditCounters c = table->AuditCounters();
    EXPECT_EQ(c.image_policy_checks, 2ULL);
    EXPECT_EQ(c.image_policy_denies, 1ULL);
    EXPECT_EQ(c.dynamic_code_blocks, 1ULL);
    EXPECT_EQ(c.unsigned_dll_blocks, 1ULL);
    EXPECT_EQ(c.cfg_checks, 4ULL);
    EXPECT_EQ(c.cfg_blocks, 3ULL);
    EXPECT_EQ(c.stack_pivot_checks, 7ULL);
    EXPECT_EQ(c.stack_pivot_blocks, 3ULL);
    EXPECT_EQ(c.rop_shadow_checks, 7ULL);
    EXPECT_EQ(c.rop_shadow_blocks, 3ULL);
}

// ---------------------------------------------------------------------------
// 4. KCFI Constant-Time Matching & Bounded Livepatch Trampoline Validation
// ---------------------------------------------------------------------------

void TestKcfiConstantTimeAndLivepatchTrampoline()
{
    // Constant-time 32-bit type-hash matcher across every single bit flip.
    const u32 hash_ok = kcfi::KcfiTypeHashString("duetos::i32(duetos::u64,void*)");
    const u32 hash_other = kcfi::KcfiTypeHashString("void(duetos::u32)");
    EXPECT_TRUE(kcfi::KcfiConstTimeTypeHashEqual(hash_ok, hash_ok));
    for (u32 bit = 0u; bit < 32u; ++bit)
    {
        EXPECT_FALSE(kcfi::KcfiConstTimeTypeHashEqual(hash_ok, hash_ok ^ (1u << bit)));
    }

    u8 prologue[kcfi::kKcfiPrologueHashBytes] = {};
    kcfi::KcfiEncodePrologueHash(hash_ok, prologue);
    EXPECT_EQ(kcfi::KcfiDecodePrologueHash(prologue), hash_ok);

    auto reg = std::make_unique<kcfi::KcfiRegistry>();
    reg->Reset(kcfi::KcfiMode::Enforce);

    constexpr u64 kTextStart = 0xFFFFFFFF80100000ULL;
    constexpr u64 kTextEnd = 0xFFFFFFFF80300000ULL;
    constexpr u64 kPatchSite = kTextStart + 0x00004000ULL;
    constexpr u64 kTargetGood = kTextStart + 0x00010000ULL;
    constexpr u64 kTargetNoExec = kTextStart + 0x00020000ULL;
    constexpr u64 kTargetEdge = kTextStart; // prologue [text_start-4, text_start) is outside .text!

    // Invalid kernel .text bounds rejected.
    EXPECT_FALSE(reg->SetKernelTextBounds(kTextEnd, kTextStart));
    EXPECT_FALSE(reg->SetKernelTextBounds(kTextStart, kTextStart + 3ULL));
    EXPECT_FALSE(reg->SetKernelTextBounds(0x0000800000000000ULL, 0x0000800000100000ULL));

    // Trampoline check before .text bounds configured fails closed.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetGood, hash_ok, prologue),
              kcfi::KcfiTrampolineVerdict::OutsideKernelText);

    EXPECT_TRUE(reg->SetKernelTextBounds(kTextStart, kTextEnd));
    EXPECT_TRUE(reg->SetExecutableWindow(kTextStart, kTextEnd - kTextStart));
    EXPECT_TRUE(reg->RegisterTarget(kTargetGood, hash_ok, 1u, true));
    EXPECT_TRUE(reg->RegisterTarget(kTargetNoExec, hash_ok, 1u, false));
    EXPECT_TRUE(reg->RegisterTarget(kTargetEdge, hash_ok, 1u, true));

    // Valid trampoline passes.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetGood, hash_ok, prologue),
              kcfi::KcfiTrampolineVerdict::Valid);

    // Non-canonical patch site or target rejected.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(0x0000800000001000ULL, kTargetGood, hash_ok, prologue),
              kcfi::KcfiTrampolineVerdict::NonCanonicalTarget);
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, 0x123456789ABCDEF0ULL, hash_ok, prologue),
              kcfi::KcfiTrampolineVerdict::NonCanonicalTarget);

    // Prologue boundary outside .text or target past text_end rejected.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetEdge, hash_ok, prologue),
              kcfi::KcfiTrampolineVerdict::OutsideKernelText);
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTextEnd, hash_ok, prologue),
              kcfi::KcfiTrampolineVerdict::OutsideKernelText);

    // Out-of-range rel32 displacement (> +2 GiB) rejected.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(0xFFFFFFFF00000000ULL, kTargetGood, hash_ok, prologue),
              kcfi::KcfiTrampolineVerdict::InvalidRel32Displacement);

    // Unregistered target inside .text rejected.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTextStart + 0x00050000ULL, hash_ok, prologue),
              kcfi::KcfiTrampolineVerdict::UnregisteredTarget);

    // Non-executable target rejected.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetNoExec, hash_ok, prologue),
              kcfi::KcfiTrampolineVerdict::NotExecutable);

    // Type hash mismatch rejected.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetGood, hash_other, prologue),
              kcfi::KcfiTrampolineVerdict::TypeHashMismatch);

    // Unreadable prologue rejected.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetGood, hash_ok, nullptr),
              kcfi::KcfiTrampolineVerdict::PrologueUnreadable);

    // Tampered 4-byte KCFI prologue word rejected.
    u8 bad_prologue[kcfi::kKcfiPrologueHashBytes] = {};
    kcfi::KcfiEncodePrologueHash(hash_ok ^ 0x00000001u, bad_prologue);
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetGood, hash_ok, bad_prologue),
              kcfi::KcfiTrampolineVerdict::PrologueHashMismatch);

    const kcfi::KcfiTrampolineRejectionStats st = reg->TrampolineStats();
    EXPECT_EQ(st.total_checks, 12ULL);
    EXPECT_EQ(st.accepted, 1ULL);
    EXPECT_EQ(st.rejected, 11ULL);
    EXPECT_EQ(st.non_canonical_rejections, 2ULL);
    EXPECT_EQ(st.outside_text_rejections, 3ULL);
    EXPECT_EQ(st.rel32_range_rejections, 1ULL);
    EXPECT_EQ(st.unregistered_rejections, 1ULL);
    EXPECT_EQ(st.not_executable_rejections, 1ULL);
    EXPECT_EQ(st.type_mismatch_rejections, 1ULL);
    EXPECT_EQ(st.unreadable_prologue_rejections, 1ULL);
    EXPECT_EQ(st.prologue_hash_rejections, 1ULL);

    // Global facade round-trip.
    kcfi::KcfiInit(kcfi::KcfiMode::Enforce);
    EXPECT_TRUE(kcfi::KcfiSetKernelTextBounds(kTextStart, kTextEnd));
    EXPECT_EQ(kcfi::KcfiGetKernelTextBounds().text_start, kTextStart);
    EXPECT_TRUE(kcfi::KcfiRegisterTarget(kTargetGood, hash_ok, 7u, true));
    EXPECT_EQ(kcfi::KcfiVerifyLivepatchTrampoline(kPatchSite, kTargetGood, hash_ok, prologue),
              kcfi::KcfiTrampolineVerdict::Valid);
    EXPECT_EQ(kcfi::KcfiGetTrampolineStats().accepted, 1ULL);
}

// ---------------------------------------------------------------------------
// 5. Intel CSME & AMD PSP/ASP Read-Only Hardware Posture Decoders
// ---------------------------------------------------------------------------

void TestCsmeAndAmdPspReadOnlyDecoders()
{
    // Intel CSME: Normal operational posture.
    {
        const u32 hfsts1 = static_cast<u32>(sec::kCsmeWorkStateNormal) | sec::kHfsts1FwInitComplete |
                           (2u << sec::kHfsts1ResetCountShift);
        const u32 hfsts2 = (3u << sec::kHfsts2PhaseShift);
        const sec::CsmeHardwarePosture p = sec::DecodeIntelCsmePosture(hfsts1, hfsts2);
        EXPECT_TRUE(p.valid);
        EXPECT_EQ(p.mode, sec::CsmeOperationMode::Normal);
        EXPECT_STREQ(sec::CsmeOperationModeName(p.mode), "normal");
        EXPECT_TRUE(p.fw_init_complete);
        EXPECT_FALSE(p.manufacturing_mode);
        EXPECT_FALSE(p.flash_descriptor_override);
        EXPECT_EQ(p.working_state, sec::kCsmeWorkStateNormal);
        EXPECT_EQ(p.reset_count, 2u);
        EXPECT_EQ(p.boot_phase, 3u);
    }

    // Intel CSME: HAP / Soft Temporary Disable posture.
    {
        const u32 hfsts1 = static_cast<u32>(sec::kCsmeWorkStateDisabled) |
                           (static_cast<u32>(sec::kCsmeRawOpModeSoftTempDisable) << sec::kHfsts1OpModeShift);
        const sec::CsmeHardwarePosture p = sec::DecodeIntelCsmePosture(hfsts1, sec::kHfsts2PowerGated);
        EXPECT_TRUE(p.valid);
        EXPECT_EQ(p.mode, sec::CsmeOperationMode::HapDisabled);
        EXPECT_TRUE(p.power_gated);
    }

    // Intel CSME: Recovery posture (FPT bad + forced recovery).
    {
        const u32 hfsts1 = static_cast<u32>(sec::kCsmeWorkStateRecovery) | sec::kHfsts1FptBad |
                           sec::kHfsts1BupLoadFailure | (3u << sec::kHfsts1ErrorCodeShift);
        const u32 hfsts2 = sec::kHfsts2ForceBootRecovery | sec::kHfsts2NftpLoadFailure;
        const sec::CsmeHardwarePosture p = sec::DecodeIntelCsmePosture(hfsts1, hfsts2);
        EXPECT_TRUE(p.valid);
        EXPECT_EQ(p.mode, sec::CsmeOperationMode::Recovery);
        EXPECT_TRUE(p.fpt_bad);
        EXPECT_TRUE(p.bup_load_failure);
        EXPECT_TRUE(p.nftp_load_failure);
        EXPECT_TRUE(p.recovery_forced);
        EXPECT_EQ(p.error_code, 3u);
    }

    // Intel CSME: Manufacturing mode (SPI descriptor unlocked).
    {
        const u32 hfsts1 =
            static_cast<u32>(sec::kCsmeWorkStateNormal) | sec::kHfsts1ManufacturingMode | sec::kHfsts1FwInitComplete;
        const sec::CsmeHardwarePosture p = sec::DecodeIntelCsmePosture(hfsts1, 0u);
        EXPECT_TRUE(p.valid);
        EXPECT_EQ(p.mode, sec::CsmeOperationMode::Manufacturing);
        EXPECT_TRUE(p.manufacturing_mode);
        EXPECT_FALSE(p.flash_descriptor_override);
    }

    // Intel CSME: Flash descriptor security override jumper / MEI msg.
    {
        const u32 hfsts1 = static_cast<u32>(sec::kCsmeWorkStateNormal) |
                           (static_cast<u32>(sec::kCsmeRawOpModeSecOverrideJumper) << sec::kHfsts1OpModeShift);
        const sec::CsmeHardwarePosture p = sec::DecodeIntelCsmePosture(hfsts1, 0u);
        EXPECT_TRUE(p.valid);
        EXPECT_EQ(p.mode, sec::CsmeOperationMode::SecurityOverride);
        EXPECT_TRUE(p.flash_descriptor_override);
    }

    // Intel CSME: Absent / detached PCI reads (0xFFFFFFFF / 0x00000000) fail closed.
    EXPECT_FALSE(sec::DecodeIntelCsmePosture(0xFFFFFFFFu, 0xFFFFFFFFu).valid);
    EXPECT_EQ(sec::DecodeIntelCsmePosture(0xFFFFFFFFu, 0xFFFFFFFFu).mode, sec::CsmeOperationMode::Unavailable);
    EXPECT_FALSE(sec::DecodeIntelCsmePosture(0x00000000u, 0x00000000u).valid);

    // AMD PSP / ASP: Operational with PSB + fTPM + TSME + ROM Armor + SEV-SNP.
    {
        const u32 c2p = sec::kPspC2pMsgReady | sec::kPspC2pMsgFusedSecureBoot | sec::kPspC2pMsgDebugLockOn |
                        sec::kPspC2pMsgFtpmEnabled | sec::kPspC2pMsgTsmeEnabled | sec::kPspC2pMsgRomArmorEnabled;
        const u32 cpuid_1f = sec::kAmdCpuid8000001fSme | sec::kAmdCpuid8000001fSev | sec::kAmdCpuid8000001fSevEs |
                             sec::kAmdCpuid8000001fSevSnp;
        const sec::AmdPspHardwarePosture p = sec::DecodeAmdPspPosture(c2p, cpuid_1f);
        EXPECT_TRUE(p.valid);
        EXPECT_EQ(p.mode, sec::AmdPspMode::Operational);
        EXPECT_STREQ(sec::AmdPspModeName(p.mode), "operational");
        EXPECT_TRUE(p.psp_ready);
        EXPECT_TRUE(p.platform_secure_boot);
        EXPECT_TRUE(p.debug_locked);
        EXPECT_TRUE(p.ftpm_enabled);
        EXPECT_TRUE(p.tsme_enabled);
        EXPECT_TRUE(p.rom_armor_enabled);
        EXPECT_TRUE(p.sme_supported);
        EXPECT_TRUE(p.sev_supported);
        EXPECT_TRUE(p.sev_es_supported);
        EXPECT_TRUE(p.sev_snp_supported);
        EXPECT_EQ(p.status_code, 0u);
    }

    // AMD PSP: Recovery & Fault postures.
    {
        const sec::AmdPspHardwarePosture rec = sec::DecodeAmdPspPosture(sec::kPspC2pMsgRecovery, 0u);
        EXPECT_TRUE(rec.valid);
        EXPECT_EQ(rec.mode, sec::AmdPspMode::Recovery);
        EXPECT_TRUE(rec.recovery_mode);

        const sec::AmdPspHardwarePosture flt = sec::DecodeAmdPspPosture(sec::kPspC2pMsgReady | 0x0013u, 0u);
        EXPECT_TRUE(flt.valid);
        EXPECT_EQ(flt.mode, sec::AmdPspMode::Fault);
        EXPECT_EQ(flt.status_code, 0x0013u);
    }

    // AMD PSP: Unbacked MMIO fails closed.
    EXPECT_FALSE(sec::DecodeAmdPspPosture(0xFFFFFFFFu, 0xFFFFFFFFu).valid);
    EXPECT_EQ(sec::DecodeAmdPspPosture(0xFFFFFFFFu, 0xFFFFFFFFu).mode, sec::AmdPspMode::Unavailable);
    EXPECT_FALSE(sec::DecodeAmdPspPosture(0x00000000u, 0u).valid);

    // Record/query + MePspGuardSelfTest.
    sec::MePspGuardInit();
    sec::MePspGuardRecordCsmePosture(static_cast<u32>(sec::kCsmeWorkStateNormal) | sec::kHfsts1FwInitComplete, 0u);
    sec::MePspGuardRecordAmdPspPosture(sec::kPspC2pMsgReady | sec::kPspC2pMsgFtpmEnabled, sec::kAmdCpuid8000001fSme);
    EXPECT_EQ(sec::MePspGuardCsmePosture().mode, sec::CsmeOperationMode::Normal);
    EXPECT_TRUE(sec::MePspGuardAmdPspPosture().ftpm_enabled);

    g_crypto_serial.clear();
    sec::MePspGuardSelfTest();
    EXPECT_NE(g_crypto_serial.find("[me-psp-selftest] PASS"), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("FAIL"), std::string::npos);
}

} // namespace

int main()
{
    TestTpmEventLogReplayAndSealedBaseline();
    TestFdePcrPolicyUnsealGate();
    TestPerImageExploitGuardDepth();
    TestKcfiConstantTimeAndLivepatchTrampoline();
    TestCsmeAndAmdPspReadOnlyDecoders();
    return finish_main("test_security_tpm_guard_kcfi_wave25");
}
