// test_security_tpm_guard_kcfi_wave25.cpp — hosted unit tests for Wave 25 Track 16:
//   1. TPM 2.0 SHA-256 PCR extend-chain replay (`TpmReplayEventLogToPcr`,
//      `TpmReplaySerializedEventLogToPcr`) and PCR-bound HMAC-SHA256 sealed
//      golden baseline manifest (`TpmSealGoldenBaseline`, `TpmVerifySealedBaseline`).
//      Pure logic only: the boot-path tripwire is not wired to it yet (see the
//      GAP on `TpmMeasureBoot`). Replay starts DRTM PCRs 17-22 at all-0xFF.
//   2. TPM 2.0 CRB FDE PCR-policy unseal gate (`FdeVerifyPcrPolicyGate`,
//      `FdeExtractSealedPolicyDigest`, `FdeEvaluateAndUnlockWithPinnedPolicy`)
//      refusing key release on PCR 0/4/7/8 or pinned-policy divergence, and
//      rejecting any pinned-digest length other than 32.
//   3. Per-Image Exploit Guard depth (`ExploitGuardPolicy`, `ExploitGuardTable`,
//      `NormalizeImageBasename`, `CfgTargetBitmap`, `ThreadStackBounds`,
//      `ShadowStackCheckState`, `GuardCheckImagePolicy`,
//      `GuardValidateIndirectCallTarget`, `GuardCheckStackPivot`, audit counters).
//   4. KCFI constant-time type-hash matching (`KcfiConstTimeTypeHashEqual`) and
//      bounded livepatch trampoline target verification (`VerifyLivepatchTrampoline`,
//      kernel `.text` bounds for target prologue AND patch site, validator-read
//      4-byte KCFI prologue via the `KcfiHostTestSetImageText` seam, rejection stats).
//   5. Intel CSME HFSTS1/HFSTS2 (coreboot `union me_hfsts1/2`) and AMD PSP
//      capability register (Linux `union psp_cap_register`) + CPUID 0x8000001F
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

    // Platform-reset PCR values: DRTM PCRs 17-22 replay from all-0xFF, every
    // other PCR (including 16 and 23) from all-zero.
    {
        const std::vector<tpm::TpmEventLogEntry> drtm_log = {
            MakeEvent(17u, 0x00000401u, "drtm-sinit-acm"),
            MakeEvent(23u, 0x00000001u, "app-specific"),
        };
        tpm::TpmPcrBankSnapshot dsnap{};
        EXPECT_EQ(tpm::TpmReplayEventLogToPcr(drtm_log.data(), 2u, 2u, &dsnap), tpm::TpmReplayStatus::Ok);

        u8 ff[32];
        u8 zero[32];
        std::memset(ff, 0xFF, sizeof(ff));
        std::memset(zero, 0x00, sizeof(zero));
        u8 want17[32];
        u8 want23[32];
        crypto::Sha256Ctx c{};
        crypto::Sha256Init(c);
        crypto::Sha256Update(c, ff, 32u);
        crypto::Sha256Update(c, drtm_log[0].digest, 32u);
        crypto::Sha256Final(c, want17);
        crypto::Sha256Init(c);
        crypto::Sha256Update(c, zero, 32u);
        crypto::Sha256Update(c, drtm_log[1].digest, 32u);
        crypto::Sha256Final(c, want23);

        EXPECT_EQ(std::memcmp(dsnap.values[17], want17, 32u), 0);
        EXPECT_EQ(std::memcmp(dsnap.values[23], want23, 32u), 0);
        for (u32 p = tpm::kTpmDrtmPcrFirst; p <= tpm::kTpmDrtmPcrLast; ++p)
        {
            if (p != 17u)
            {
                EXPECT_EQ(std::memcmp(dsnap.values[p], ff, 32u), 0);
            }
        }
        EXPECT_TRUE(AllBytesZero(dsnap.values[16], 32u));
        EXPECT_TRUE(AllBytesZero(dsnap.values[0], 32u));

        // The serialized path uses the same initial values.
        const std::vector<u8> drtm_wire = SerializeEventLog(drtm_log);
        tpm::TpmPcrBankSnapshot wsnap{};
        EXPECT_EQ(tpm::TpmReplaySerializedEventLogToPcr(drtm_wire.data(), static_cast<u32>(drtm_wire.size()), &wsnap),
                  tpm::TpmReplayStatus::Ok);
        EXPECT_EQ(std::memcmp(wsnap.values[17], want17, 32u), 0);
        EXPECT_EQ(std::memcmp(wsnap.values[20], ff, 32u), 0);
    }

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
                                                          crb::kFdeRecommendedPcrMask, manifest.pcr_policy_digest, 32u,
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
            probe, &ops, mutated, master_key, hdr, 20ULL, crb::kFdeRecommendedPcrMask, manifest.pcr_policy_digest, 32u,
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
            probe, &ops, bank, master_key, hdr, 20ULL, crb::kFdeRecommendedPcrMask, bad_pinned, 32u, unlocked, &diag);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::PermissionDenied);
        EXPECT_FALSE(diag.policy_matched);
        EXPECT_TRUE(AllBytesZero(unlocked, sizeof(unlocked)));
    }

    // Pinned policy digest length must be exactly 32 when supplied and 0 when absent.
    {
        crb::FdePcrPolicyGateResult len_diag{};
        EXPECT_TRUE(crb::FdeVerifyPcrPolicyGate(bank, hdr, crb::kFdeRecommendedPcrMask, manifest.pcr_policy_digest, 32u,
                                                &len_diag)
                        .has_value());
        EXPECT_TRUE(len_diag.policy_matched);
        const u32 bad_lens[3] = {0u, 31u, 33u};
        for (u32 i = 0u; i < 3u; ++i)
        {
            const Result<void> r = crb::FdeVerifyPcrPolicyGate(bank, hdr, crb::kFdeRecommendedPcrMask,
                                                               manifest.pcr_policy_digest, bad_lens[i], &len_diag);
            EXPECT_FALSE(r.has_value());
            EXPECT_EQ(r.error(), ErrorCode::InvalidArgument);
            EXPECT_FALSE(len_diag.policy_matched);
        }
        const Result<void> r_null =
            crb::FdeVerifyPcrPolicyGate(bank, hdr, crb::kFdeRecommendedPcrMask, nullptr, 32u, &len_diag);
        EXPECT_FALSE(r_null.has_value());
        EXPECT_EQ(r_null.error(), ErrorCode::InvalidArgument);

        std::memset(unlocked, 0xCC, sizeof(unlocked));
        const Result<void> r_unlock = crb::FdeEvaluateAndUnlockWithPinnedPolicy(
            probe, &ops, bank, master_key, hdr, 20ULL, crb::kFdeRecommendedPcrMask, manifest.pcr_policy_digest, 16u,
            unlocked, &len_diag);
        EXPECT_FALSE(r_unlock.has_value());
        EXPECT_EQ(r_unlock.error(), ErrorCode::InvalidArgument);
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
            crb::FdeVerifyPcrPolicyGate(bank, weak_hdr, crb::kFdeRecommendedPcrMask, nullptr, 0u, &miss_diag);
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

// Fake kernel image `.text` for the KCFI host seam. The validator never reads
// `.text` (replacement prologues live in the livepatch arena), so the reader
// only stands in for the kernel's readable image mapping and counts calls.
struct FakeKernelText
{
    u32 reads;
};

bool FakeKernelTextReader(u64, u8* out, u32, void* ctx) noexcept
{
    auto* t = static_cast<FakeKernelText*>(ctx);
    if (t == nullptr || out == nullptr)
    {
        return false;
    }
    ++t->reads;
    return false;
}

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

    // The compile-time default is what the kernel uses; the host build has
    // no `-fsanitize=kcfi`, so both modes are driven through the override.
    kcfi::KcfiHostTestOverridePrologueHash(false, false);
    EXPECT_EQ(kcfi::KcfiPrologueHashEnforced(), kcfi::kKcfiBuiltWithPrologues);
    kcfi::KcfiHostTestOverridePrologueHash(true, true);
    EXPECT_TRUE(kcfi::KcfiPrologueHashEnforced());

    auto reg = std::make_unique<kcfi::KcfiRegistry>();
    reg->Reset(kcfi::KcfiMode::Enforce);

    constexpr u64 kTextStart = 0xFFFFFFFF80100000ULL;
    constexpr u64 kTextEnd = 0xFFFFFFFF80300000ULL;
    constexpr u64 kPatchSite = kTextStart + 0x00004000ULL;
    constexpr u64 kArenaBase = 0xFFFFFFFF80400000ULL;
    constexpr u64 kArenaSize = 0x1000ULL;
    constexpr u64 kTargetGood = kArenaBase + 0x100ULL;
    constexpr u64 kTargetNoExec = kArenaBase + 0x200ULL;
    constexpr u64 kTargetBadPrologue = kArenaBase + 0x300ULL;
    constexpr u64 kTargetEdge = kArenaBase; // prologue [base-4, base) is outside the arena
    constexpr u64 kTargetInText = kTextStart + 0x00010000ULL;
    constexpr u64 kPrologueBytes = kcfi::kKcfiPrologueHashBytes;

    // Staged replacement code: 0xCC filler with KCFI prologue words in front
    // of the good (matching) and the tampered target.
    std::vector<u8> arena(static_cast<size_t>(kArenaSize), 0xCCu);
    kcfi::KcfiEncodePrologueHash(hash_ok, arena.data() + (kTargetGood - kPrologueBytes - kArenaBase));
    kcfi::KcfiEncodePrologueHash(hash_ok ^ 0x00000001u,
                                 arena.data() + (kTargetBadPrologue - kPrologueBytes - kArenaBase));

    FakeKernelText fake{};

    // With no kernel image .text available nothing can be configured.
    kcfi::KcfiHostTestSetImageText(0ULL, 0ULL, nullptr, nullptr);
    EXPECT_FALSE(reg->SetKernelTextBounds(kTextStart, kTextEnd));

    kcfi::KcfiHostTestSetImageText(kTextStart, kTextEnd, &FakeKernelTextReader, &fake);

    // Invalid kernel .text bounds rejected, including any span past the image.
    EXPECT_FALSE(reg->SetKernelTextBounds(kTextEnd, kTextStart));
    EXPECT_FALSE(reg->SetKernelTextBounds(kTextStart, kTextStart + 3ULL));
    EXPECT_FALSE(reg->SetKernelTextBounds(0x0000800000000000ULL, 0x0000800000100000ULL));
    EXPECT_FALSE(reg->SetKernelTextBounds(kTextStart, kTextEnd + 0x1000ULL));
    EXPECT_FALSE(reg->SetKernelTextBounds(kTextStart - 0x1000ULL, kTextEnd));

    // Invalid livepatch arenas rejected.
    EXPECT_FALSE(reg->SetLivepatchArena(0ULL, kArenaSize, arena.data()));
    EXPECT_FALSE(reg->SetLivepatchArena(kArenaBase, 0ULL, arena.data()));
    EXPECT_FALSE(reg->SetLivepatchArena(kArenaBase, kArenaSize, nullptr));
    EXPECT_FALSE(reg->SetLivepatchArena(0x0000800000000000ULL, kArenaSize, arena.data()));
    EXPECT_FALSE(reg->SetLivepatchArena(0x00007FFFFFFFF000ULL, 0x2000ULL, arena.data()));
    EXPECT_FALSE(reg->SetLivepatchArena(0xFFFFFFFFFFFFF000ULL, 0x2000ULL, arena.data()));
    EXPECT_TRUE(reg->LivepatchArena().backing == nullptr);

    // Trampoline check before .text bounds configured fails closed.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetGood, hash_ok),
              kcfi::KcfiTrampolineVerdict::OutsideKernelText);

    EXPECT_TRUE(reg->SetKernelTextBounds(kTextStart, kTextEnd));
    EXPECT_TRUE(reg->SetExecutableWindow(kTextStart, (kArenaBase + kArenaSize) - kTextStart));
    EXPECT_TRUE(reg->RegisterTarget(kTargetGood, hash_ok, 1u, true));
    EXPECT_TRUE(reg->RegisterTarget(kTargetNoExec, hash_ok, 1u, false));
    EXPECT_TRUE(reg->RegisterTarget(kTargetEdge, hash_ok, 1u, true));
    EXPECT_TRUE(reg->RegisterTarget(kTargetBadPrologue, hash_ok, 1u, true));
    EXPECT_TRUE(reg->RegisterTarget(kTargetInText, hash_ok, 1u, true));

    // ... and before a livepatch arena is registered.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetGood, hash_ok),
              kcfi::KcfiTrampolineVerdict::OutsideLivepatchArena);

    EXPECT_TRUE(reg->SetLivepatchArena(kArenaBase, kArenaSize, arena.data()));
    EXPECT_EQ(reg->LivepatchArena().base_va, kArenaBase);
    EXPECT_EQ(reg->LivepatchArena().size, kArenaSize);

    // --- KCFI build (prologue hash enforced) ---------------------------------

    // Valid trampoline passes; the prologue came from the arena backing and
    // nothing was read from .text.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetGood, hash_ok), kcfi::KcfiTrampolineVerdict::Valid);
    EXPECT_EQ(fake.reads, 0u);

    // Non-canonical patch site or target rejected.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(0x0000800000001000ULL, kTargetGood, hash_ok),
              kcfi::KcfiTrampolineVerdict::NonCanonicalTarget);
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, 0x123456789ABCDEF0ULL, hash_ok),
              kcfi::KcfiTrampolineVerdict::NonCanonicalTarget);

    // Replacement targets must be staged arena code: a registered target in
    // .text, one past the arena, and one whose prologue would precede the
    // arena are all rejected.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetInText, hash_ok),
              kcfi::KcfiTrampolineVerdict::OutsideLivepatchArena);
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kArenaBase + kArenaSize, hash_ok),
              kcfi::KcfiTrampolineVerdict::OutsideLivepatchArena);
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetEdge, hash_ok),
              kcfi::KcfiTrampolineVerdict::OutsideLivepatchArena);

    // The 5-byte patch site must lie inside .text: straddling text_end,
    // sitting below text_start, and sitting in the arena are all rejected.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kTextEnd - 2ULL, kTargetGood, hash_ok),
              kcfi::KcfiTrampolineVerdict::OutsideKernelText);
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kTextStart - 0x1000ULL, kTargetGood, hash_ok),
              kcfi::KcfiTrampolineVerdict::OutsideKernelText);
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kArenaBase + 0x800ULL, kTargetGood, hash_ok),
              kcfi::KcfiTrampolineVerdict::OutsideKernelText);

    // Unregistered target inside the arena rejected.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kArenaBase + 0x400ULL, hash_ok),
              kcfi::KcfiTrampolineVerdict::UnregisteredTarget);

    // Non-executable target rejected.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetNoExec, hash_ok),
              kcfi::KcfiTrampolineVerdict::NotExecutable);

    // Type hash mismatch rejected.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetGood, hash_other),
              kcfi::KcfiTrampolineVerdict::TypeHashMismatch);

    // Tampered 4-byte KCFI prologue word in front of the replacement rejected.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetBadPrologue, hash_ok),
              kcfi::KcfiTrampolineVerdict::PrologueHashMismatch);

    kcfi::KcfiTrampolineRejectionStats st = reg->TrampolineStats();
    EXPECT_EQ(st.total_checks, 15ULL);
    EXPECT_EQ(st.accepted, 1ULL);
    EXPECT_EQ(st.accepted_without_prologue_hash, 0ULL);
    EXPECT_EQ(st.rejected, 14ULL);
    EXPECT_EQ(st.non_canonical_rejections, 2ULL);
    EXPECT_EQ(st.outside_text_rejections, 4ULL);
    EXPECT_EQ(st.outside_arena_rejections, 4ULL);
    EXPECT_EQ(st.rel32_range_rejections, 0ULL);
    EXPECT_EQ(st.unregistered_rejections, 1ULL);
    EXPECT_EQ(st.not_executable_rejections, 1ULL);
    EXPECT_EQ(st.type_mismatch_rejections, 1ULL);
    EXPECT_EQ(st.unreadable_prologue_rejections, 0ULL);
    EXPECT_EQ(st.prologue_hash_rejections, 1ULL);

    // --- Non-KCFI build: only the prologue comparison is skipped ---------------
    kcfi::KcfiHostTestOverridePrologueHash(true, false);
    EXPECT_FALSE(kcfi::KcfiPrologueHashEnforced());

    // The tampered prologue and the arena-base target now pass (no function
    // carries a prologue hash), and the skip is recorded.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetBadPrologue, hash_ok),
              kcfi::KcfiTrampolineVerdict::Valid);
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetEdge, hash_ok), kcfi::KcfiTrampolineVerdict::Valid);
    // Every other check still applies.
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetInText, hash_ok),
              kcfi::KcfiTrampolineVerdict::OutsideLivepatchArena);
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kArenaBase + kArenaSize, hash_ok),
              kcfi::KcfiTrampolineVerdict::OutsideLivepatchArena);
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kTextStart - 0x1000ULL, kTargetGood, hash_ok),
              kcfi::KcfiTrampolineVerdict::OutsideKernelText);
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetGood, hash_other),
              kcfi::KcfiTrampolineVerdict::TypeHashMismatch);
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetNoExec, hash_ok),
              kcfi::KcfiTrampolineVerdict::NotExecutable);

    st = reg->TrampolineStats();
    EXPECT_EQ(st.total_checks, 22ULL);
    EXPECT_EQ(st.accepted, 3ULL);
    EXPECT_EQ(st.accepted_without_prologue_hash, 2ULL);
    EXPECT_EQ(st.rejected, 19ULL);
    EXPECT_EQ(st.outside_arena_rejections, 6ULL);
    EXPECT_EQ(st.outside_text_rejections, 5ULL);

    // Clearing the arena refuses everything again.
    EXPECT_TRUE(reg->SetLivepatchArena(0ULL, 0ULL, nullptr));
    EXPECT_EQ(reg->VerifyLivepatchTrampoline(kPatchSite, kTargetGood, hash_ok),
              kcfi::KcfiTrampolineVerdict::OutsideLivepatchArena);

    // Out-of-range rel32 displacement (> +/-2 GiB) needs a .text span wider than
    // 2 GiB so the patch site can sit far enough below the arena.
    {
        constexpr u64 kWideStart = 0xFFFFFFFF00000000ULL;
        kcfi::KcfiHostTestSetImageText(kWideStart, kTextEnd, &FakeKernelTextReader, &fake);
        auto wide = std::make_unique<kcfi::KcfiRegistry>();
        wide->Reset(kcfi::KcfiMode::Enforce);
        EXPECT_TRUE(wide->SetKernelTextBounds(kWideStart, kTextEnd));
        EXPECT_TRUE(wide->SetLivepatchArena(kArenaBase, kArenaSize, arena.data()));
        EXPECT_TRUE(wide->RegisterTarget(kTargetGood, hash_ok, 1u, true));
        EXPECT_EQ(wide->VerifyLivepatchTrampoline(kWideStart, kTargetGood, hash_ok),
                  kcfi::KcfiTrampolineVerdict::InvalidRel32Displacement);
        EXPECT_EQ(wide->TrampolineStats().rel32_range_rejections, 1ULL);
        kcfi::KcfiHostTestSetImageText(kTextStart, kTextEnd, &FakeKernelTextReader, &fake);
    }

    // Global facade round-trip (KCFI build).
    kcfi::KcfiHostTestOverridePrologueHash(true, true);
    kcfi::KcfiInit(kcfi::KcfiMode::Enforce);
    EXPECT_TRUE(kcfi::KcfiSetKernelTextBounds(kTextStart, kTextEnd));
    EXPECT_EQ(kcfi::KcfiGetKernelTextBounds().text_start, kTextStart);
    EXPECT_TRUE(kcfi::KcfiRegisterTarget(kTargetGood, hash_ok, 7u, true));
    EXPECT_EQ(kcfi::KcfiVerifyLivepatchTrampoline(kPatchSite, kTargetGood, hash_ok),
              kcfi::KcfiTrampolineVerdict::OutsideLivepatchArena);
    EXPECT_TRUE(kcfi::KcfiSetLivepatchArena(kArenaBase, kArenaSize, arena.data()));
    EXPECT_EQ(kcfi::KcfiVerifyLivepatchTrampoline(kPatchSite, kTargetGood, hash_ok),
              kcfi::KcfiTrampolineVerdict::Valid);
    EXPECT_EQ(kcfi::KcfiGetTrampolineStats().accepted, 1ULL);
    EXPECT_EQ(kcfi::KcfiGetTrampolineStats().outside_arena_rejections, 1ULL);
    EXPECT_TRUE(kcfi::KcfiSetLivepatchArena(0ULL, 0ULL, nullptr));

    EXPECT_STREQ(kcfi::KcfiTrampolineVerdictName(kcfi::KcfiTrampolineVerdict::OutsideLivepatchArena),
                 "OutsideLivepatchArena");

    kcfi::KcfiHostTestOverridePrologueHash(false, false);
    kcfi::KcfiHostTestSetImageText(0ULL, 0ULL, nullptr, nullptr);
}

// ---------------------------------------------------------------------------
// 5. Intel CSME & AMD PSP/ASP Read-Only Hardware Posture Decoders
// ---------------------------------------------------------------------------

void TestCsmeAndAmdPspReadOnlyDecoders()
{
    // Intel CSME: Normal operational posture; HFSTS2 fields at the coreboot
    // `union me_hfsts2` positions (cpu_replaced 4+8, low_power 9,
    // current_state 16-23, current_pmevent 24-27, progress_code 28-31).
    {
        const u32 hfsts1 =
            static_cast<u32>(sec::kCsmeWorkStateNormal) | sec::kHfsts1FwInitComplete | sec::kHfsts1BootOptionsPresent;
        const u32 hfsts2 = sec::kHfsts2CpuReplacedSts | sec::kHfsts2CpuReplacedValid | sec::kHfsts2LowPowerState |
                           (0x5Au << sec::kHfsts2CurrentStateShift) | (0x3u << sec::kHfsts2CurrentPmEventShift) |
                           (0xBu << sec::kHfsts2ProgressCodeShift);
        const sec::CsmeHardwarePosture p = sec::DecodeIntelCsmePosture(hfsts1, hfsts2);
        EXPECT_TRUE(p.valid);
        EXPECT_EQ(p.mode, sec::CsmeOperationMode::Normal);
        EXPECT_STREQ(sec::CsmeOperationModeName(p.mode), "normal");
        EXPECT_TRUE(p.fw_init_complete);
        EXPECT_TRUE(p.boot_options_present);
        EXPECT_FALSE(p.manufacturing_mode);
        EXPECT_FALSE(p.flash_descriptor_override);
        EXPECT_EQ(p.working_state, sec::kCsmeWorkStateNormal);
        EXPECT_TRUE(p.hfsts2_valid);
        EXPECT_TRUE(p.cpu_replaced);
        EXPECT_TRUE(p.low_power_state);
        EXPECT_EQ(p.current_state, 0x5Au);
        EXPECT_EQ(p.current_pmevent, 0x3u);
        EXPECT_EQ(p.progress_code, 0xBu);
    }

    // Exact bit positions (guards against the previous mis-decode).
    EXPECT_EQ(sec::kHfsts2CpuReplacedSts, 1u << 4u);
    EXPECT_EQ(sec::kHfsts2CpuReplacedValid, 1u << 8u);
    EXPECT_EQ(sec::kHfsts2LowPowerState, 1u << 9u);
    EXPECT_EQ(sec::kHfsts2CurrentStateMask, 0x00FF0000u);
    EXPECT_EQ(sec::kHfsts2CurrentPmEventMask, 0x0F000000u);
    EXPECT_EQ(sec::kHfsts2ProgressCodeMask, 0xF0000000u);
    EXPECT_EQ(sec::kHfsts1BootOptionsPresent, 1u << 24u);
    EXPECT_EQ(sec::kHfsts1D3SupportValid, 1u << 30u);
    EXPECT_EQ(sec::kHfsts1D0i3SupportValid, 1u << 31u);

    // HFSTS2 reserved bits (0-3, 5-7, 10-15) decode to nothing, and
    // cpu_replaced_sts without cpu_replaced_valid is not a replacement. In
    // particular bit 10 is reserved and must NOT force Recovery.
    {
        const u32 hfsts1 = static_cast<u32>(sec::kCsmeWorkStateNormal) | sec::kHfsts1FwInitComplete;
        const sec::CsmeHardwarePosture p = sec::DecodeIntelCsmePosture(hfsts1, 0x0000FCEFu);
        EXPECT_TRUE(p.valid);
        EXPECT_EQ(p.mode, sec::CsmeOperationMode::Normal);
        EXPECT_FALSE(p.cpu_replaced);
        EXPECT_FALSE(p.low_power_state);
        EXPECT_EQ(p.current_state, 0u);
        EXPECT_EQ(p.current_pmevent, 0u);
        EXPECT_EQ(p.progress_code, 0u);

        const sec::CsmeHardwarePosture q = sec::DecodeIntelCsmePosture(hfsts1, sec::kHfsts2CpuReplacedSts);
        EXPECT_FALSE(q.cpu_replaced);
    }

    // HFSTS1 reserved bits 20-23 do not leak into operation mode or state.
    {
        const u32 hfsts1 = static_cast<u32>(sec::kCsmeWorkStateNormal) | sec::kHfsts1FwInitComplete | (0xFu << 20u);
        const sec::CsmeHardwarePosture p = sec::DecodeIntelCsmePosture(hfsts1, 0u);
        EXPECT_TRUE(p.valid);
        EXPECT_EQ(p.raw_operation_mode, 0u);
        EXPECT_EQ(p.mode, sec::CsmeOperationMode::Normal);
    }

    // Unbacked HFSTS2 (all-1s) leaves every HFSTS2 field clear.
    {
        const sec::CsmeHardwarePosture p = sec::DecodeIntelCsmePosture(
            static_cast<u32>(sec::kCsmeWorkStateNormal) | sec::kHfsts1FwInitComplete, 0xFFFFFFFFu);
        EXPECT_TRUE(p.valid);
        EXPECT_FALSE(p.hfsts2_valid);
        EXPECT_FALSE(p.cpu_replaced);
        EXPECT_FALSE(p.low_power_state);
        EXPECT_EQ(p.progress_code, 0u);
    }

    // Intel CSME: HAP / Soft Temporary Disable posture.
    {
        const u32 hfsts1 = static_cast<u32>(sec::kCsmeWorkStateDisabled) |
                           (static_cast<u32>(sec::kCsmeRawOpModeSoftTempDisable) << sec::kHfsts1OpModeShift);
        const sec::CsmeHardwarePosture p = sec::DecodeIntelCsmePosture(hfsts1, sec::kHfsts2LowPowerState);
        EXPECT_TRUE(p.valid);
        EXPECT_EQ(p.mode, sec::CsmeOperationMode::HapDisabled);
        EXPECT_TRUE(p.low_power_state);
    }

    // Intel CSME: Recovery posture (HFSTS1 working state + FPT bad + BUP load failure).
    {
        const u32 hfsts1 = static_cast<u32>(sec::kCsmeWorkStateRecovery) | sec::kHfsts1FptBad |
                           sec::kHfsts1BupLoadFailure | (3u << sec::kHfsts1ErrorCodeShift);
        const sec::CsmeHardwarePosture p = sec::DecodeIntelCsmePosture(hfsts1, 0u);
        EXPECT_TRUE(p.valid);
        EXPECT_EQ(p.mode, sec::CsmeOperationMode::Recovery);
        EXPECT_TRUE(p.fpt_bad);
        EXPECT_TRUE(p.bup_load_failure);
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

    // AMD PSP capability bit positions (Linux `union psp_cap_register`).
    EXPECT_EQ(sec::kPspCapSecurityReporting, 1u << 7u);
    EXPECT_EQ(sec::kPspCapFusedPart, 1u << 8u);
    EXPECT_EQ(sec::kPspCapBootIntegrity, 1u << 9u);
    EXPECT_EQ(sec::kPspCapDebugLockOn, 1u << 10u);
    EXPECT_EQ(sec::kPspCapTsmeStatus, 1u << 13u);
    EXPECT_EQ(sec::kPspCapAntiRollbackStatus, 1u << 15u);
    EXPECT_EQ(sec::kPspCapRpmcProductionEnabled, 1u << 16u);
    EXPECT_EQ(sec::kPspCapRpmcSpiromAvailable, 1u << 17u);
    EXPECT_EQ(sec::kPspCapHspTpmAvailable, 1u << 18u);
    EXPECT_EQ(sec::kPspCapRomArmorEnforced, 1u << 19u);

    // AMD PSP: security_reporting set -> security bits decoded Set / Clear.
    {
        const u32 cap = sec::kPspCapSev | sec::kPspCapTee | sec::kPspCapSfs | sec::kPspCapSecurityReporting |
                        sec::kPspCapFusedPart | sec::kPspCapDebugLockOn | sec::kPspCapTsmeStatus |
                        sec::kPspCapHspTpmAvailable | sec::kPspCapRomArmorEnforced;
        const u32 cpuid_1f = sec::kAmdCpuid8000001fSme | sec::kAmdCpuid8000001fSev | sec::kAmdCpuid8000001fSevEs |
                             sec::kAmdCpuid8000001fSevSnp;
        const sec::AmdPspHardwarePosture p = sec::DecodeAmdPspPosture(cap, cpuid_1f);
        EXPECT_TRUE(p.valid);
        EXPECT_EQ(p.mode, sec::AmdPspMode::SecurityReporting);
        EXPECT_STREQ(sec::AmdPspModeName(p.mode), "security-reporting");
        EXPECT_TRUE(p.psp_sev);
        EXPECT_TRUE(p.psp_tee);
        EXPECT_FALSE(p.psp_dbc_thru_ext);
        EXPECT_TRUE(p.psp_sfs);
        EXPECT_TRUE(p.security_reporting);
        EXPECT_EQ(p.fused_part, sec::PspSecurityBit::Set);
        EXPECT_EQ(p.boot_integrity, sec::PspSecurityBit::Clear);
        EXPECT_EQ(p.debug_lock_on, sec::PspSecurityBit::Set);
        EXPECT_EQ(p.tsme_status, sec::PspSecurityBit::Set);
        EXPECT_EQ(p.anti_rollback_status, sec::PspSecurityBit::Clear);
        EXPECT_EQ(p.rpmc_production_enabled, sec::PspSecurityBit::Clear);
        EXPECT_EQ(p.rpmc_spirom_available, sec::PspSecurityBit::Clear);
        EXPECT_EQ(p.hsp_tpm_available, sec::PspSecurityBit::Set);
        EXPECT_EQ(p.rom_armor_enforced, sec::PspSecurityBit::Set);
        EXPECT_TRUE(p.sme_supported);
        EXPECT_TRUE(p.sev_supported);
        EXPECT_TRUE(p.sev_es_supported);
        EXPECT_TRUE(p.sev_snp_supported);
    }

    // AMD PSP: security_reporting clear -> bits 8+ are Unknown even when set.
    {
        const u32 cap =
            sec::kPspCapSev | sec::kPspCapFusedPart | sec::kPspCapDebugLockOn | sec::kPspCapRomArmorEnforced;
        const sec::AmdPspHardwarePosture p = sec::DecodeAmdPspPosture(cap, 0u);
        EXPECT_TRUE(p.valid);
        EXPECT_EQ(p.mode, sec::AmdPspMode::NoSecurityReporting);
        EXPECT_TRUE(p.psp_sev);
        EXPECT_FALSE(p.security_reporting);
        EXPECT_EQ(p.fused_part, sec::PspSecurityBit::Unknown);
        EXPECT_EQ(p.debug_lock_on, sec::PspSecurityBit::Unknown);
        EXPECT_EQ(p.rom_armor_enforced, sec::PspSecurityBit::Unknown);
        EXPECT_EQ(p.tsme_status, sec::PspSecurityBit::Unknown);
    }

    // AMD PSP: bits above 19 (where the old decoder read ROM Armor / TSME /
    // fTPM / debug-lock / ready) are reserved and decode to nothing.
    {
        const u32 cap = sec::kPspCapSev | sec::kPspCapSecurityReporting | 0xFFF00000u;
        const sec::AmdPspHardwarePosture p = sec::DecodeAmdPspPosture(cap, 0u);
        EXPECT_TRUE(p.valid);
        EXPECT_EQ(p.mode, sec::AmdPspMode::SecurityReporting);
        EXPECT_EQ(p.rom_armor_enforced, sec::PspSecurityBit::Clear);
        EXPECT_EQ(p.tsme_status, sec::PspSecurityBit::Clear);
        EXPECT_EQ(p.debug_lock_on, sec::PspSecurityBit::Clear);
        EXPECT_EQ(p.hsp_tpm_available, sec::PspSecurityBit::Clear);
    }

    // AMD PSP: Unbacked MMIO fails closed.
    EXPECT_FALSE(sec::DecodeAmdPspPosture(0xFFFFFFFFu, 0xFFFFFFFFu).valid);
    EXPECT_EQ(sec::DecodeAmdPspPosture(0xFFFFFFFFu, 0xFFFFFFFFu).mode, sec::AmdPspMode::Unavailable);
    EXPECT_EQ(sec::DecodeAmdPspPosture(0xFFFFFFFFu, 0u).fused_part, sec::PspSecurityBit::Unknown);
    EXPECT_FALSE(sec::DecodeAmdPspPosture(0x00000000u, 0u).valid);

    // Record/query + MePspGuardSelfTest.
    sec::MePspGuardInit();
    sec::MePspGuardRecordCsmePosture(static_cast<u32>(sec::kCsmeWorkStateNormal) | sec::kHfsts1FwInitComplete, 0u);
    sec::MePspGuardRecordAmdPspPosture(sec::kPspCapSev | sec::kPspCapSecurityReporting | sec::kPspCapHspTpmAvailable,
                                       sec::kAmdCpuid8000001fSme);
    EXPECT_EQ(sec::MePspGuardCsmePosture().mode, sec::CsmeOperationMode::Normal);
    EXPECT_EQ(sec::MePspGuardAmdPspPosture().hsp_tpm_available, sec::PspSecurityBit::Set);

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
