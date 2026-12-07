// test_tpm_crb_fde_wave21.cpp — hosted unit tests for Wave 21 Track 3:
//   1. ACPI "TPM2" CRB & CRB+ACPI-Start auto-probe adapter (valid CRB MMIO,
//      valid CRB+ACPI-Start with hook, missing ACPI-Start hook rejection,
//      non-CRB method rejection, absent/0xFF/0x00 hardware fail-closed,
//      corrupt/truncated ACPI table rejection).
//   2. Constant-time NIST SP 800-38D AES-256-GCM primitive verification.
//   3. FDE root-unlock metadata codec (FdeEncodeHeader / FdeDecodeHeader) +
//      FdeProvisionRootKey & FdeEvaluateAndUnlock happy paths (live CRB MMIO,
//      live CRB+ACPI-Start + health check + local quote, unbound PCR extend,
//      and explicit dual-opt-in software fallback).
//   4. Security refusals: evil-maid PCR tamper, anti-rollback epoch refusal,
//      forged epoch upgrade AAD rejection, required PCR mask refusal,
//      AES-256-GCM ciphertext / tag / nonce / AAD tamper, forged probe refusal,
//      and live CRB health fault refusal.
//   5. Deterministic buffer scrub checks across all failure exits, FdeScrubKey,
//      FdeScrubHeader, failed FdeDecodeHeader, and ScopeWipe.
//   6. TpmCrbFdeSelfTest() PASS verdict captured in g_crypto_serial.
//
// Linked production kernel TUs:
//   - kernel/drivers/tpm/tpm_crb_fde.cpp
//   - kernel/drivers/tpm/tpm_crb.cpp
//   - kernel/crypto/aes.cpp
//   - kernel/crypto/hmac.cpp
//   - kernel/crypto/sha1.cpp
//   - kernel/crypto/sha256.cpp

#include "crypto_host_shims.h"
#include "host_test_helper.h"

#include "crypto/aes.h"
#include "crypto/wipe.h"
#include "drivers/tpm/tpm_crb.h"
#include "drivers/tpm/tpm_crb_fde.h"

#include <cstring>
#include <vector>

using namespace duetos_host_test;
namespace crb = duetos::drivers::tpm::crb;
namespace crypto = duetos::crypto;

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::usize;
using duetos::core::ErrorCode;
using duetos::core::Result;

namespace
{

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

void FixAcpiChecksum(std::vector<u8>& tbl)
{
    tbl[9] = 0u;
    u32 sum = 0u;
    for (usize i = 0u; i < tbl.size(); ++i)
    {
        sum += static_cast<u32>(tbl[i]);
    }
    tbl[9] = static_cast<u8>((256u - (sum & 0xFFu)) & 0xFFu);
}

std::vector<u8> BuildAcpiTpm2Table(u32 total_len, u16 platform_class, u64 control_area_pa, u32 start_method,
                                   u8 revision = 4u)
{
    std::vector<u8> tbl(total_len, 0u);
    tbl[0] = 'T';
    tbl[1] = 'P';
    tbl[2] = 'M';
    tbl[3] = '2';
    WriteLe32(tbl.data() + 4u, total_len);
    tbl[8] = revision;
    WriteLe16(tbl.data() + 36u, platform_class);
    WriteLe64(tbl.data() + 40u, control_area_pa);
    WriteLe32(tbl.data() + 48u, start_method);
    FixAcpiChecksum(tbl);
    return tbl;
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

bool AllBytesEqual(const u8* buf, usize len, u8 val)
{
    for (usize i = 0u; i < len; ++i)
    {
        if (buf[i] != val)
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
        buf[i] = static_cast<u8>(base + static_cast<u8>(i * 7u + 3u));
    }
}

// ---------------------------------------------------------------------------
// 1. ACPI TPM2 CRB & CRB+ACPI-Start auto-probe adapter tests
// ---------------------------------------------------------------------------

void TestAcpiCrbAutoProbe()
{
    constexpr u32 kSimCap = 256u;
    u8 sim_buf[kSimCap] = {};
    crb::CrbSimulatedDevice dev{};
    dev.Init(sim_buf, kSimCap, sim_buf, kSimCap, 0x15D1u, 0x001Bu, 0x02u);
    const crb::CrbRegOps ops = dev.MakeOps();

    // Valid CRB MMIO (start_method = 7).
    {
        const std::vector<u8> tbl =
            BuildAcpiTpm2Table(52u, 0u, 0xFED40040ULL, static_cast<u32>(crb::AcpiStartMethod::CrbMmio));
        crb::CrbAcpiProbeResult res{};
        const Result<void> r = crb::TpmCrbProbeFromAcpiTable(tbl.data(), tbl.size(), ops, &res);
        EXPECT_TRUE(r.has_value());
        EXPECT_TRUE(res.present);
        EXPECT_EQ(res.status, crb::CrbAcpiProbeStatus::ReadyCrb);
        EXPECT_FALSE(res.uses_acpi_start);
        EXPECT_TRUE(res.acpi_start_hook_ready);
        EXPECT_EQ(res.acpi.control_area_pa, 0xFED40040ULL);
        EXPECT_EQ(res.acpi.start_method, crb::AcpiStartMethod::CrbMmio);
        EXPECT_EQ(res.device.vendor_id, 0x15D1u);
        EXPECT_EQ(res.device.device_id, 0x001Bu);
        EXPECT_EQ(res.device.revision_id, 0x02u);
        EXPECT_EQ(res.device.cmd_size, kSimCap);
    }

    // Valid 76-byte CRB + ACPI Start (start_method = 8) with log area and wired hook.
    {
        std::vector<u8> tbl =
            BuildAcpiTpm2Table(76u, 1u, 0xFED40040ULL, static_cast<u32>(crb::AcpiStartMethod::CrbCrbAndAcpiStart));
        WriteLe32(tbl.data() + 64u, 0x10000u);
        WriteLe64(tbl.data() + 68u, 0x7F000000ULL);
        FixAcpiChecksum(tbl);

        crb::CrbAcpiProbeResult res{};
        const Result<void> r = crb::TpmCrbProbeFromAcpiTable(tbl.data(), tbl.size(), ops, &res);
        EXPECT_TRUE(r.has_value());
        EXPECT_TRUE(res.present);
        EXPECT_EQ(res.status, crb::CrbAcpiProbeStatus::ReadyCrbAcpiStart);
        EXPECT_TRUE(res.uses_acpi_start);
        EXPECT_TRUE(res.acpi_start_hook_ready);
        EXPECT_TRUE(res.acpi.has_log_area);
        EXPECT_EQ(res.acpi.log_area_min_len, 0x10000u);
        EXPECT_EQ(res.acpi.log_area_start_pa, 0x7F000000ULL);
    }

    // CRB + ACPI Start (start_method = 8) without ACPI-start hook fails closed.
    {
        const std::vector<u8> tbl =
            BuildAcpiTpm2Table(52u, 0u, 0xFED40040ULL, static_cast<u32>(crb::AcpiStartMethod::CrbCrbAndAcpiStart));
        crb::CrbRegOps no_hook = ops;
        no_hook.acpi_start_hook = nullptr;

        crb::CrbAcpiProbeResult res{};
        const Result<void> r = crb::TpmCrbProbeFromAcpiTable(tbl.data(), tbl.size(), no_hook, &res);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::NotReady);
        EXPECT_FALSE(res.present);
        EXPECT_EQ(res.status, crb::CrbAcpiProbeStatus::MissingAcpiStartHook);
        EXPECT_TRUE(res.uses_acpi_start);
        EXPECT_FALSE(res.acpi_start_hook_ready);
    }

    // Non-CRB ACPI start methods rejected cleanly with distinct status NonCrbMethod.
    {
        const crb::AcpiStartMethod non_crb_methods[3] = {
            crb::AcpiStartMethod::FifoMmio,
            crb::AcpiStartMethod::AcpiStart,
            crb::AcpiStartMethod::ArmSmc,
        };
        for (u32 i = 0u; i < 3u; ++i)
        {
            const std::vector<u8> tbl = BuildAcpiTpm2Table(52u, 0u, 0ULL, static_cast<u32>(non_crb_methods[i]));
            crb::CrbAcpiProbeResult res{};
            const Result<void> r = crb::TpmCrbProbeFromAcpiTable(tbl.data(), tbl.size(), ops, &res);
            EXPECT_FALSE(r.has_value());
            EXPECT_EQ(r.error(), ErrorCode::Unsupported);
            EXPECT_FALSE(res.present);
            EXPECT_EQ(res.status, crb::CrbAcpiProbeStatus::NonCrbMethod);
            EXPECT_EQ(res.acpi.start_method, non_crb_methods[i]);
        }
    }

    // Absent / all-0xFF / all-0x00 hardware fails closed with NoResponder + NoDevice.
    {
        const std::vector<u8> tbl =
            BuildAcpiTpm2Table(52u, 0u, 0xFED40040ULL, static_cast<u32>(crb::AcpiStartMethod::CrbMmio));
        const u64 bad_intf_ids[4] = {
            0xFFFFFFFFFFFFFFFFULL,
            0x0000000000000000ULL,
            crb::MakeIntfId(0xFFFFu, 0x1234u, 1u),
            crb::MakeIntfId(0x0000u, 0x1234u, 1u),
        };
        for (u32 i = 0u; i < 4u; ++i)
        {
            crb::CrbSimulatedDevice absent_dev{};
            absent_dev.Init(sim_buf, kSimCap, sim_buf, kSimCap);
            absent_dev.intf_id = bad_intf_ids[i];

            crb::CrbAcpiProbeResult res{};
            const Result<void> r = crb::TpmCrbProbeFromAcpiTable(tbl.data(), tbl.size(), absent_dev.MakeOps(), &res);
            EXPECT_FALSE(r.has_value());
            EXPECT_EQ(r.error(), ErrorCode::NoDevice);
            EXPECT_FALSE(res.present);
            EXPECT_EQ(res.status, crb::CrbAcpiProbeStatus::NoResponder);
        }
    }

    // Hardware faults: FIFO INTF_ID type, corrupt cmd_pa, locality reject.
    {
        const std::vector<u8> tbl =
            BuildAcpiTpm2Table(52u, 0u, 0xFED40040ULL, static_cast<u32>(crb::AcpiStartMethod::CrbMmio));

        crb::CrbSimulatedDevice fault_dev{};
        fault_dev.Init(sim_buf, kSimCap, sim_buf, kSimCap);
        fault_dev.intf_id = crb::MakeIntfId(0x15D1u, 0x001Bu, 1u, crb::kIntfTypeFifo);
        crb::CrbAcpiProbeResult res{};
        const Result<void> r1 = crb::TpmCrbProbeFromAcpiTable(tbl.data(), tbl.size(), fault_dev.MakeOps(), &res);
        EXPECT_FALSE(r1.has_value());
        EXPECT_EQ(r1.error(), ErrorCode::Unsupported);
        EXPECT_FALSE(res.present);
        EXPECT_EQ(res.status, crb::CrbAcpiProbeStatus::HardwareFault);

        fault_dev.Init(sim_buf, kSimCap, sim_buf, kSimCap);
        fault_dev.reject_locality = true;
        const Result<void> r2 = crb::TpmCrbProbeFromAcpiTable(tbl.data(), tbl.size(), fault_dev.MakeOps(), &res, 4u);
        EXPECT_FALSE(r2.has_value());
        EXPECT_EQ(r2.error(), ErrorCode::Timeout);
        EXPECT_FALSE(res.present);
        EXPECT_EQ(res.status, crb::CrbAcpiProbeStatus::HardwareFault);
    }

    // Invalid / truncated / bad-checksum ACPI TPM2 tables and null arguments.
    {
        std::vector<u8> tbl =
            BuildAcpiTpm2Table(52u, 0u, 0xFED40040ULL, static_cast<u32>(crb::AcpiStartMethod::CrbMmio));
        crb::CrbAcpiProbeResult res{};

        EXPECT_EQ(crb::TpmCrbProbeFromAcpiTable(nullptr, 52u, ops, &res).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(crb::TpmCrbProbeFromAcpiTable(tbl.data(), tbl.size(), ops, nullptr).error(),
                  ErrorCode::InvalidArgument);
        EXPECT_EQ(crb::TpmCrbProbeFromAcpiTable(tbl.data(), tbl.size(), ops, &res, 0u).error(),
                  ErrorCode::InvalidArgument);

        EXPECT_EQ(crb::TpmCrbProbeFromAcpiTable(tbl.data(), 40u, ops, &res).error(), ErrorCode::Truncated);
        EXPECT_EQ(res.status, crb::CrbAcpiProbeStatus::InvalidTable);
        EXPECT_FALSE(res.present);

        tbl[9] = static_cast<u8>(tbl[9] ^ 0xFFu);
        EXPECT_EQ(crb::TpmCrbProbeFromAcpiTable(tbl.data(), tbl.size(), ops, &res).error(), ErrorCode::Corrupt);
        EXPECT_EQ(res.status, crb::CrbAcpiProbeStatus::InvalidTable);
        EXPECT_FALSE(res.present);
    }
}

// ---------------------------------------------------------------------------
// 2. AES-256-GCM primitive mathematical & tamper verification
// ---------------------------------------------------------------------------

void TestFdeAesGcm256Primitive()
{
    u8 key[crypto::kAes256KeyBytes] = {};
    u8 iv[crb::kFdeGcmNonceBytes] = {};
    FillPattern(key, sizeof(key), 0x11u);
    FillPattern(iv, sizeof(iv), 0x5Au);

    // Empty PT + empty AAD: GCM tag MUST equal AES-256(key, IV || 0x00000001).
    {
        u8 tag[crb::kFdeGcmTagBytes] = {};
        EXPECT_TRUE(crb::FdeAesGcm256Encrypt(key, iv, nullptr, 0u, nullptr, 0u, nullptr, tag));

        crypto::AesCtx ctx{};
        crypto::AesKeyExpand256(ctx, key);
        u8 j0[16] = {};
        std::memcpy(j0, iv, crb::kFdeGcmNonceBytes);
        j0[15] = 1u;
        u8 expected_tag[16] = {};
        crypto::AesEncryptBlock(ctx, j0, expected_tag);
        EXPECT_EQ(std::memcmp(tag, expected_tag, 16u), 0);
        EXPECT_TRUE(crb::FdeAesGcm256Decrypt(key, iv, nullptr, 0u, nullptr, 0u, tag, nullptr));
    }

    // 32-byte key plaintext + AAD round-trip + tamper checks.
    {
        const u8 aad[19] = {'d', 'u', 'e', 't', 'o', 's', '-', 'a', 'a', 'd',
                            '-', 't', 'e', 's', 't', '-', '2', '5', '6'};
        u8 pt[32] = {};
        u8 ct[32] = {};
        u8 rt[32] = {};
        u8 tag[16] = {};
        FillPattern(pt, sizeof(pt), 0x33u);

        EXPECT_TRUE(crb::FdeAesGcm256Encrypt(key, iv, aad, static_cast<u32>(sizeof(aad)), pt,
                                             static_cast<u32>(sizeof(pt)), ct, tag));
        EXPECT_NE(std::memcmp(ct, pt, sizeof(pt)), 0);

        EXPECT_TRUE(crb::FdeAesGcm256Decrypt(key, iv, aad, static_cast<u32>(sizeof(aad)), ct,
                                             static_cast<u32>(sizeof(ct)), tag, rt));
        EXPECT_EQ(std::memcmp(rt, pt, sizeof(pt)), 0);

        // Tampered ciphertext must fail WITHOUT writing to output buffer.
        u8 bad_ct[32];
        std::memcpy(bad_ct, ct, sizeof(ct));
        bad_ct[15] = static_cast<u8>(bad_ct[15] ^ 0x01u);
        std::memset(rt, 0xEE, sizeof(rt));
        EXPECT_FALSE(crb::FdeAesGcm256Decrypt(key, iv, aad, static_cast<u32>(sizeof(aad)), bad_ct,
                                              static_cast<u32>(sizeof(bad_ct)), tag, rt));
        EXPECT_TRUE(AllBytesEqual(rt, sizeof(rt), 0xEEu));

        // Tampered AAD must fail.
        u8 bad_aad[19];
        std::memcpy(bad_aad, aad, sizeof(aad));
        bad_aad[0] = static_cast<u8>(bad_aad[0] ^ 0x80u);
        EXPECT_FALSE(crb::FdeAesGcm256Decrypt(key, iv, bad_aad, static_cast<u32>(sizeof(bad_aad)), ct,
                                              static_cast<u32>(sizeof(ct)), tag, rt));
        EXPECT_TRUE(AllBytesEqual(rt, sizeof(rt), 0xEEu));

        // Oversized AAD lengths (including >= 0xFFFFFFF1u wrap boundary) must fail closed.
        u8 sentinel_ct[32];
        u8 sentinel_tag[16];
        std::memset(sentinel_ct, 0xCC, sizeof(sentinel_ct));
        std::memset(sentinel_tag, 0xDD, sizeof(sentinel_tag));
        EXPECT_FALSE(crb::FdeAesGcm256Encrypt(key, iv, aad, 0xFFFFFFF1u, pt, static_cast<u32>(sizeof(pt)), sentinel_ct,
                                              sentinel_tag));
        EXPECT_TRUE(AllBytesEqual(sentinel_ct, sizeof(sentinel_ct), 0xCCu));
        EXPECT_TRUE(AllBytesEqual(sentinel_tag, sizeof(sentinel_tag), 0xDDu));
        EXPECT_FALSE(crb::FdeAesGcm256Encrypt(key, iv, aad, 0x80000001u, pt, static_cast<u32>(sizeof(pt)), sentinel_ct,
                                              sentinel_tag));

        std::memset(rt, 0xEE, sizeof(rt));
        EXPECT_FALSE(crb::FdeAesGcm256Decrypt(key, iv, aad, 0xFFFFFFF1u, ct, static_cast<u32>(sizeof(ct)), tag, rt));
        EXPECT_TRUE(AllBytesEqual(rt, sizeof(rt), 0xEEu));
        EXPECT_FALSE(crb::FdeAesGcm256Decrypt(key, iv, aad, 0x80000001u, ct, static_cast<u32>(sizeof(ct)), tag, rt));
        EXPECT_TRUE(AllBytesEqual(rt, sizeof(rt), 0xEEu));
    }
}

// ---------------------------------------------------------------------------
// 3. FDE header codec + provision & unlock happy paths
// ---------------------------------------------------------------------------

void TestFdeProvisionCodecAndUnlockHappyPath()
{
    crb::CrbPcrBank bank{};
    bank.Reset();
    const u8 m0[8] = {'u', 'e', 'f', 'i', 'b', 'o', 'o', 't'};
    const u8 m4[6] = {'k', 'e', 'r', 'n', 'e', 'l'};
    const u8 m7[6] = {'s', 'e', 'c', 'b', 't', '1'};
    EXPECT_TRUE(bank.ExtendData(0u, m0, static_cast<u32>(sizeof(m0))).has_value());
    EXPECT_TRUE(bank.ExtendData(4u, m4, static_cast<u32>(sizeof(m4))).has_value());
    EXPECT_TRUE(bank.ExtendData(7u, m7, static_cast<u32>(sizeof(m7))).has_value());

    u8 master_key[crb::kDigestBytes] = {};
    u8 salt[crb::kEnvelopeSaltBytes] = {};
    u8 root_fdek[crb::kFdeRootKeyBytes] = {};
    u8 volume_uuid[crb::kFdeVolumeUuidBytes] = {};
    FillPattern(master_key, sizeof(master_key), 0x10u);
    FillPattern(salt, sizeof(salt), 0x40u);
    FillPattern(root_fdek, sizeof(root_fdek), 0x80u);
    FillPattern(volume_uuid, sizeof(volume_uuid), 0xC0u);

    const u32 pcr_mask = (1u << 0u) | (1u << 4u) | (1u << 7u);
    const u64 epoch = 42ULL;
    const u32 policy = crb::kFdePolicyCheckCrbHealth | crb::kFdePolicyVerifyLocalQuote;

    crb::FdeVolumeKeyHeader hdr{};
    EXPECT_TRUE(crb::FdeProvisionRootKey(bank, pcr_mask, master_key, salt, root_fdek, epoch, volume_uuid, &hdr, policy)
                    .has_value());
    EXPECT_EQ(hdr.magic, crb::kFdeHeaderMagic);
    EXPECT_EQ(hdr.version, crb::kFdeHeaderVersion);
    EXPECT_EQ(hdr.policy_flags, policy);
    EXPECT_EQ(hdr.pcr_mask, pcr_mask);
    EXPECT_EQ(hdr.epoch, epoch);
    EXPECT_EQ(hdr.sealed_vmk_len, static_cast<u16>(crb::kFdeSealedVmkWireBytes));
    EXPECT_EQ(std::memcmp(hdr.volume_uuid, volume_uuid, sizeof(volume_uuid)), 0);
    // Wrapped key ciphertext must not match plaintext FDEK.
    EXPECT_NE(std::memcmp(hdr.wrapped_fdek, root_fdek, sizeof(root_fdek)), 0);

    // Wire encode + decode round-trip.
    u8 wire_buf[crb::kFdeHeaderMaxWireBytes] = {};
    EXPECT_EQ(crb::FdeEncodeHeader(hdr, wire_buf, 32u).error(), ErrorCode::BufferTooSmall);

    const Result<u32> wire_len = crb::FdeEncodeHeader(hdr, wire_buf, static_cast<u32>(sizeof(wire_buf)));
    EXPECT_TRUE(wire_len.has_value());
    if (!wire_len.has_value())
    {
        return;
    }
    EXPECT_EQ(wire_len.value(), crb::kFdeHeaderFixedWireBytes + crb::kFdeSealedVmkWireBytes);

    crb::FdeVolumeKeyHeader decoded{};
    EXPECT_TRUE(crb::FdeDecodeHeader(wire_buf, wire_len.value(), &decoded).has_value());
    EXPECT_EQ(decoded.magic, hdr.magic);
    EXPECT_EQ(decoded.version, hdr.version);
    EXPECT_EQ(decoded.policy_flags, hdr.policy_flags);
    EXPECT_EQ(decoded.pcr_mask, hdr.pcr_mask);
    EXPECT_EQ(decoded.epoch, hdr.epoch);
    EXPECT_EQ(decoded.sealed_vmk_len, hdr.sealed_vmk_len);
    EXPECT_EQ(std::memcmp(decoded.volume_uuid, hdr.volume_uuid, sizeof(hdr.volume_uuid)), 0);
    EXPECT_EQ(std::memcmp(decoded.gcm_nonce, hdr.gcm_nonce, sizeof(hdr.gcm_nonce)), 0);
    EXPECT_EQ(std::memcmp(decoded.wrapped_fdek, hdr.wrapped_fdek, sizeof(hdr.wrapped_fdek)), 0);
    EXPECT_EQ(std::memcmp(decoded.gcm_tag, hdr.gcm_tag, sizeof(hdr.gcm_tag)), 0);
    EXPECT_EQ(std::memcmp(decoded.sealed_vmk_wire, hdr.sealed_vmk_wire, hdr.sealed_vmk_len), 0);

    // Decode rejections: truncated, trailing garbage, bad magic, bad version, unknown policy bit.
    {
        crb::FdeVolumeKeyHeader bad_out{};
        EXPECT_EQ(crb::FdeDecodeHeader(wire_buf, wire_len.value() - 1u, &bad_out).error(), ErrorCode::Truncated);

        u8 oversize[crb::kFdeHeaderMaxWireBytes + 1u] = {};
        std::memcpy(oversize, wire_buf, wire_len.value());
        EXPECT_EQ(crb::FdeDecodeHeader(oversize, wire_len.value() + 1u, &bad_out).error(), ErrorCode::Corrupt);

        u8 bad_wire[crb::kFdeHeaderMaxWireBytes] = {};
        std::memcpy(bad_wire, wire_buf, wire_len.value());
        bad_wire[0] = 'X';
        EXPECT_EQ(crb::FdeDecodeHeader(bad_wire, wire_len.value(), &bad_out).error(), ErrorCode::Corrupt);

        std::memcpy(bad_wire, wire_buf, wire_len.value());
        bad_wire[5] = 2u; // version 2 unsupported
        EXPECT_EQ(crb::FdeDecodeHeader(bad_wire, wire_len.value(), &bad_out).error(), ErrorCode::Corrupt);

        std::memcpy(bad_wire, wire_buf, wire_len.value());
        bad_wire[6] = 0x80u; // undefined policy flag bit
        EXPECT_EQ(crb::FdeDecodeHeader(bad_wire, wire_len.value(), &bad_out).error(), ErrorCode::Corrupt);
    }

    // Happy path 1: live CRB MMIO probe + CRB health check + local quote.
    {
        constexpr u32 kSimCap = 256u;
        u8 sim_buf[kSimCap] = {};
        crb::CrbSimulatedDevice dev{};
        dev.Init(sim_buf, kSimCap, sim_buf, kSimCap);
        const crb::CrbRegOps ops = dev.MakeOps();

        const std::vector<u8> tbl =
            BuildAcpiTpm2Table(52u, 0u, 0xFED40040ULL, static_cast<u32>(crb::AcpiStartMethod::CrbMmio));
        crb::CrbAcpiProbeResult probe{};
        const auto pr = crb::TpmCrbProbeFromAcpiTable(tbl.data(), tbl.size(), ops, &probe);
        EXPECT_TRUE(pr.has_value());
        if (!pr.has_value())
        {
            return;
        }

        u8 unlocked[crb::kFdeRootKeyBytes] = {};
        const u32 required_mask = (1u << 0u) | (1u << 7u);
        EXPECT_TRUE(crb::FdeEvaluateAndUnlock(probe, &ops, bank, master_key, decoded, 10ULL, required_mask, unlocked)
                        .has_value());
        EXPECT_EQ(std::memcmp(unlocked, root_fdek, sizeof(root_fdek)), 0);
        EXPECT_EQ(dev.commands_executed, 1u);

        // Extending an UNBOUND PCR (PCR 15) must not break unlock.
        crb::CrbPcrBank bank_unbound = bank;
        EXPECT_TRUE(bank_unbound.ExtendData(15u, m4, static_cast<u32>(sizeof(m4))).has_value());
        std::memset(unlocked, 0, sizeof(unlocked));
        EXPECT_TRUE(crb::FdeEvaluateAndUnlock(probe, &ops, bank_unbound, master_key, decoded, 42ULL, pcr_mask, unlocked)
                        .has_value());
        EXPECT_EQ(std::memcmp(unlocked, root_fdek, sizeof(root_fdek)), 0);
        EXPECT_EQ(dev.commands_executed, 2u);
    }

    // Happy path 2: live CRB + ACPI Start probe with CRB health check invoking acpi_start_hook.
    {
        constexpr u32 kSimCap = 256u;
        u8 sim_buf[kSimCap] = {};
        crb::CrbSimulatedDevice dev{};
        dev.Init(sim_buf, kSimCap, sim_buf, kSimCap);
        dev.wait_for_acpi_start = true;
        const crb::CrbRegOps ops = dev.MakeOps();

        const std::vector<u8> tbl =
            BuildAcpiTpm2Table(52u, 0u, 0xFED40040ULL, static_cast<u32>(crb::AcpiStartMethod::CrbCrbAndAcpiStart));
        crb::CrbAcpiProbeResult probe{};
        const auto pr = crb::TpmCrbProbeFromAcpiTable(tbl.data(), tbl.size(), ops, &probe);
        EXPECT_TRUE(pr.has_value());
        if (!pr.has_value())
        {
            return;
        }

        u8 unlocked[crb::kFdeRootKeyBytes] = {};
        EXPECT_TRUE(
            crb::FdeEvaluateAndUnlock(probe, &ops, bank, master_key, decoded, 42ULL, pcr_mask, unlocked).has_value());
        EXPECT_EQ(std::memcmp(unlocked, root_fdek, sizeof(root_fdek)), 0);
        EXPECT_EQ(dev.acpi_start_count, 1u);
    }

    // Happy path 3 & dual-opt-in gate: software fallback when hardware TPM is absent.
    {
        crb::FdeVolumeKeyHeader sw_hdr{};
        EXPECT_TRUE(crb::FdeProvisionRootKey(bank, pcr_mask, master_key, salt, root_fdek, epoch, volume_uuid, &sw_hdr,
                                             crb::kFdePolicyAllowSoftwareFallback)
                        .has_value());

        crb::CrbAcpiProbeResult absent_probe{};
        absent_probe.present = false;
        absent_probe.status = crb::CrbAcpiProbeStatus::NoResponder;

        u8 unlocked[crb::kFdeRootKeyBytes] = {};
        // Without caller software fallback bit -> refused with NoDevice.
        EXPECT_EQ(crb::FdeEvaluateAndUnlock(absent_probe, nullptr, bank, master_key, sw_hdr, epoch, pcr_mask, unlocked)
                      .error(),
                  ErrorCode::NoDevice);

        // Strict hardware header (decoded) WITH caller fallback bit -> refused with PermissionDenied.
        EXPECT_EQ(crb::FdeEvaluateAndUnlock(absent_probe, nullptr, bank, master_key, decoded, epoch, pcr_mask, unlocked,
                                            crb::kFdePolicyAllowSoftwareFallback)
                      .error(),
                  ErrorCode::PermissionDenied);

        // Dual opt-in (header AND caller set kFdePolicyAllowSoftwareFallback) -> succeeds.
        EXPECT_TRUE(crb::FdeEvaluateAndUnlock(absent_probe, nullptr, bank, master_key, sw_hdr, epoch, pcr_mask,
                                              unlocked, crb::kFdePolicyAllowSoftwareFallback)
                        .has_value());
        EXPECT_EQ(std::memcmp(unlocked, root_fdek, sizeof(root_fdek)), 0);
    }
}

// ---------------------------------------------------------------------------
// 4. Security refusals: evil-maid PCR tamper, anti-rollback, GCM/AAD tamper
// ---------------------------------------------------------------------------

void TestFdeSecurityRefusalsAndTamper()
{
    crb::CrbPcrBank bank{};
    bank.Reset();
    const u8 m0[4] = {'b', 'o', 'o', 't'};
    const u8 m7[4] = {'s', 'e', 'c', 'b'};
    EXPECT_TRUE(bank.ExtendData(0u, m0, 4u).has_value());
    EXPECT_TRUE(bank.ExtendData(7u, m7, 4u).has_value());

    constexpr u32 kSimCap = 256u;
    u8 sim_buf[kSimCap] = {};
    crb::CrbSimulatedDevice dev{};
    dev.Init(sim_buf, kSimCap, sim_buf, kSimCap);
    const crb::CrbRegOps ops = dev.MakeOps();

    const std::vector<u8> tbl =
        BuildAcpiTpm2Table(52u, 0u, 0xFED40040ULL, static_cast<u32>(crb::AcpiStartMethod::CrbMmio));
    crb::CrbAcpiProbeResult probe{};
    const auto pr = crb::TpmCrbProbeFromAcpiTable(tbl.data(), tbl.size(), ops, &probe);
    EXPECT_TRUE(pr.has_value());
    if (!pr.has_value())
    {
        return;
    }

    u8 master_key[crb::kDigestBytes] = {};
    u8 salt[crb::kEnvelopeSaltBytes] = {};
    u8 root_fdek[crb::kFdeRootKeyBytes] = {};
    u8 volume_uuid[crb::kFdeVolumeUuidBytes] = {};
    FillPattern(master_key, sizeof(master_key), 0x22u);
    FillPattern(salt, sizeof(salt), 0x66u);
    FillPattern(root_fdek, sizeof(root_fdek), 0x99u);
    FillPattern(volume_uuid, sizeof(volume_uuid), 0xAAu);

    const u32 pcr_mask = (1u << 0u) | (1u << 7u);
    const u64 epoch = 10ULL;

    crb::FdeVolumeKeyHeader hdr{};
    const auto prov = crb::FdeProvisionRootKey(bank, pcr_mask, master_key, salt, root_fdek, epoch, volume_uuid, &hdr);
    EXPECT_TRUE(prov.has_value());
    if (!prov.has_value())
    {
        return;
    }

    u8 out_fdek[crb::kFdeRootKeyBytes] = {};

    // 1. Evil-maid PCR tamper: mutating PCR 7 fails closed with PermissionDenied.
    {
        crb::CrbPcrBank evil_bank = bank;
        const u8 evil_payload[4] = {'e', 'v', 'i', 'l'};
        EXPECT_TRUE(evil_bank.ExtendData(7u, evil_payload, 4u).has_value());

        std::memset(out_fdek, 0xA5, sizeof(out_fdek));
        const Result<void> r =
            crb::FdeEvaluateAndUnlock(probe, &ops, evil_bank, master_key, hdr, epoch, pcr_mask, out_fdek);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::PermissionDenied);
        EXPECT_TRUE(AllBytesZero(out_fdek, sizeof(out_fdek)));
    }

    // 2. Anti-rollback epoch refusal: hdr.epoch (10) < min_epoch (11).
    {
        std::memset(out_fdek, 0xA5, sizeof(out_fdek));
        const Result<void> r = crb::FdeEvaluateAndUnlock(probe, &ops, bank, master_key, hdr, 11ULL, pcr_mask, out_fdek);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::PermissionDenied);
        EXPECT_TRUE(AllBytesZero(out_fdek, sizeof(out_fdek)));
    }

    // 3. Forged epoch upgrade (attacker edits hdr.epoch to bypass min_epoch) caught by GCM AAD!
    {
        crb::FdeVolumeKeyHeader forged = hdr;
        forged.epoch = 99ULL;
        std::memset(out_fdek, 0xA5, sizeof(out_fdek));
        const Result<void> r =
            crb::FdeEvaluateAndUnlock(probe, &ops, bank, master_key, forged, 50ULL, pcr_mask, out_fdek);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::Corrupt);
        EXPECT_TRUE(AllBytesZero(out_fdek, sizeof(out_fdek)));
    }

    // 4. Required PCR mask not covered by header -> PermissionDenied.
    {
        const u32 stricter_mask = (1u << 0u) | (1u << 4u) | (1u << 7u);
        std::memset(out_fdek, 0xA5, sizeof(out_fdek));
        const Result<void> r =
            crb::FdeEvaluateAndUnlock(probe, &ops, bank, master_key, hdr, epoch, stricter_mask, out_fdek);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::PermissionDenied);
        EXPECT_TRUE(AllBytesZero(out_fdek, sizeof(out_fdek)));
    }

    // 5. AES-256-GCM wrapped ciphertext tamper -> Corrupt.
    {
        crb::FdeVolumeKeyHeader tampered = hdr;
        tampered.wrapped_fdek[11] = static_cast<u8>(tampered.wrapped_fdek[11] ^ 0x04u);
        std::memset(out_fdek, 0xA5, sizeof(out_fdek));
        const Result<void> r =
            crb::FdeEvaluateAndUnlock(probe, &ops, bank, master_key, tampered, epoch, pcr_mask, out_fdek);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::Corrupt);
        EXPECT_TRUE(AllBytesZero(out_fdek, sizeof(out_fdek)));
    }

    // 6. AES-256-GCM tag tamper -> Corrupt.
    {
        crb::FdeVolumeKeyHeader tampered = hdr;
        tampered.gcm_tag[15] = static_cast<u8>(tampered.gcm_tag[15] ^ 0x01u);
        std::memset(out_fdek, 0xA5, sizeof(out_fdek));
        const Result<void> r =
            crb::FdeEvaluateAndUnlock(probe, &ops, bank, master_key, tampered, epoch, pcr_mask, out_fdek);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::Corrupt);
        EXPECT_TRUE(AllBytesZero(out_fdek, sizeof(out_fdek)));
    }

    // 7. AES-256-GCM nonce tamper -> Corrupt.
    {
        crb::FdeVolumeKeyHeader tampered = hdr;
        tampered.gcm_nonce[5] = static_cast<u8>(tampered.gcm_nonce[5] ^ 0x20u);
        std::memset(out_fdek, 0xA5, sizeof(out_fdek));
        const Result<void> r =
            crb::FdeEvaluateAndUnlock(probe, &ops, bank, master_key, tampered, epoch, pcr_mask, out_fdek);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::Corrupt);
        EXPECT_TRUE(AllBytesZero(out_fdek, sizeof(out_fdek)));
    }

    // 8. AAD tamper: volume_uuid flip AND policy_flags downgrade flip -> Corrupt.
    {
        crb::FdeVolumeKeyHeader tampered = hdr;
        tampered.volume_uuid[7] = static_cast<u8>(tampered.volume_uuid[7] ^ 0x40u);
        std::memset(out_fdek, 0xA5, sizeof(out_fdek));
        const Result<void> r1 =
            crb::FdeEvaluateAndUnlock(probe, &ops, bank, master_key, tampered, epoch, pcr_mask, out_fdek);
        EXPECT_FALSE(r1.has_value());
        EXPECT_EQ(r1.error(), ErrorCode::Corrupt);
        EXPECT_TRUE(AllBytesZero(out_fdek, sizeof(out_fdek)));

        // Attacker tries to flip kFdePolicyAllowSoftwareFallback in on-disk header -> caught by GCM AAD!
        tampered = hdr;
        tampered.policy_flags |= crb::kFdePolicyAllowSoftwareFallback;
        crb::CrbAcpiProbeResult absent_probe{};
        absent_probe.present = false;
        absent_probe.status = crb::CrbAcpiProbeStatus::NoResponder;
        std::memset(out_fdek, 0xA5, sizeof(out_fdek));
        const Result<void> r2 = crb::FdeEvaluateAndUnlock(absent_probe, nullptr, bank, master_key, tampered, epoch,
                                                          pcr_mask, out_fdek, crb::kFdePolicyAllowSoftwareFallback);
        EXPECT_FALSE(r2.has_value());
        EXPECT_EQ(r2.error(), ErrorCode::Corrupt);
        EXPECT_TRUE(AllBytesZero(out_fdek, sizeof(out_fdek)));
    }

    // 9. Sealed VMK wire envelope tamper -> Corrupt.
    {
        crb::FdeVolumeKeyHeader tampered = hdr;
        tampered.sealed_vmk_wire[crb::kEnvelopeHeaderBytes] =
            static_cast<u8>(tampered.sealed_vmk_wire[crb::kEnvelopeHeaderBytes] ^ 0x80u);
        std::memset(out_fdek, 0xA5, sizeof(out_fdek));
        const Result<void> r =
            crb::FdeEvaluateAndUnlock(probe, &ops, bank, master_key, tampered, epoch, pcr_mask, out_fdek);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::Corrupt);
        EXPECT_TRUE(AllBytesZero(out_fdek, sizeof(out_fdek)));
    }

    // 10. Wrong TPM master key -> Corrupt.
    {
        u8 wrong_master[crb::kDigestBytes];
        std::memcpy(wrong_master, master_key, sizeof(master_key));
        wrong_master[0] = static_cast<u8>(wrong_master[0] ^ 0x01u);
        std::memset(out_fdek, 0xA5, sizeof(out_fdek));
        const Result<void> r =
            crb::FdeEvaluateAndUnlock(probe, &ops, bank, wrong_master, hdr, epoch, pcr_mask, out_fdek);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::Corrupt);
        EXPECT_TRUE(AllBytesZero(out_fdek, sizeof(out_fdek)));
    }

    // 11. Forged CrbAcpiProbeResult (present=true with 0xFFFF VID) -> BadState.
    {
        crb::CrbAcpiProbeResult forged_probe = probe;
        forged_probe.device.vendor_id = 0xFFFFu;
        std::memset(out_fdek, 0xA5, sizeof(out_fdek));
        const Result<void> r =
            crb::FdeEvaluateAndUnlock(forged_probe, &ops, bank, master_key, hdr, epoch, pcr_mask, out_fdek);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::BadState);
        EXPECT_TRUE(AllBytesZero(out_fdek, sizeof(out_fdek)));
    }

    // 12. Live CRB hardware health fault when caller requests kFdePolicyCheckCrbHealth -> IoError.
    {
        dev.inject_fatal_error = true;
        std::memset(out_fdek, 0xA5, sizeof(out_fdek));
        const Result<void> r = crb::FdeEvaluateAndUnlock(probe, &ops, bank, master_key, hdr, epoch, pcr_mask, out_fdek,
                                                         crb::kFdePolicyCheckCrbHealth);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::IoError);
        EXPECT_TRUE(AllBytesZero(out_fdek, sizeof(out_fdek)));
    }
}

// ---------------------------------------------------------------------------
// 5. Buffer scrub checks
// ---------------------------------------------------------------------------

void TestFdeBufferScrubbing()
{
    // FdeScrubKey wipes all 32 bytes.
    u8 key_buf[crb::kFdeRootKeyBytes];
    FillPattern(key_buf, sizeof(key_buf), 0x7Eu);
    EXPECT_FALSE(AllBytesZero(key_buf, sizeof(key_buf)));
    crb::FdeScrubKey(key_buf);
    EXPECT_TRUE(AllBytesZero(key_buf, sizeof(key_buf)));

    // FdeScrubHeader wipes the entire FdeVolumeKeyHeader struct.
    crb::FdeVolumeKeyHeader hdr{};
    std::memset(&hdr, 0x5A, sizeof(hdr));
    crb::FdeScrubHeader(&hdr);
    EXPECT_TRUE(AllBytesZero(reinterpret_cast<const u8*>(&hdr), sizeof(hdr)));

    // Failed FdeDecodeHeader wipes caller output buffer rather than leaving stale bytes.
    std::memset(&hdr, 0x5A, sizeof(hdr));
    const u8 bogus[16] = {0xDEu, 0xADu, 0xBEu, 0xEFu};
    EXPECT_EQ(crb::FdeDecodeHeader(bogus, static_cast<u32>(sizeof(bogus)), &hdr).error(), ErrorCode::Truncated);
    EXPECT_TRUE(AllBytesZero(reinterpret_cast<const u8*>(&hdr), sizeof(hdr)));

    // ScopeWipe deterministically scrubs sensitive stack storage on scope exit.
    u8 scratch[32];
    FillPattern(scratch, sizeof(scratch), 0x3Du);
    {
        crypto::ScopeWipe guard{scratch, sizeof(scratch)};
        EXPECT_FALSE(AllBytesZero(scratch, sizeof(scratch)));
    }
    EXPECT_TRUE(AllBytesZero(scratch, sizeof(scratch)));
}

// ---------------------------------------------------------------------------
// 6. TpmCrbFdeSelfTest() PASS line verification in g_crypto_serial
// ---------------------------------------------------------------------------

void TestTpmCrbFdeSelfTest()
{
    g_crypto_serial.clear();
    crb::TpmCrbFdeSelfTest();
    EXPECT_NE(g_crypto_serial.find("[tpm-crb-fde-selftest] PASS"), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("FAIL"), std::string::npos);
}

} // namespace

int main()
{
    TestAcpiCrbAutoProbe();
    TestFdeAesGcm256Primitive();
    TestFdeProvisionCodecAndUnlockHappyPath();
    TestFdeSecurityRefusalsAndTamper();
    TestFdeBufferScrubbing();
    TestTpmCrbFdeSelfTest();
    return finish_main("test_tpm_crb_fde_wave21");
}
