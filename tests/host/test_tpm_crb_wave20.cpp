// test_tpm_crb_wave20.cpp — hosted unit tests for Wave 20 Track 3:
//   1. ACPI "TPM2" table parser (valid CRB/TIS/ARM SMC, bad checksum,
//      truncated, invalid platform class, unknown start method, misaligned PA).
//   2. CRB MMIO register block fail-closed absent-chip probe
//      (0xFFFFFFFF / 0x00000000 VID/DID) and buffer-size clamping (<= 4096).
//   3. CRB locality + Idle <-> Ready -> CTRL_START (+ ACPI-Start hook) ->
//      Response -> Cancel / Error-Reset recovery state machine.
//   4. 24-PCR SHA-256 bank + TPM2_Quote attestation body builder/verifier
//      (magic, type, nonce mismatch, PCR mismatch, trailing-byte rejection).
//   5. PCR-policy-bound sealed-object envelope codec (Encrypt-then-MAC with
//      HMAC-SHA256 verified before unsealing, tamper & wrong-PCR rejection).
//   6. TpmCrbSelfTest() PASS verdict captured in g_crypto_serial.
//
// Linked production kernel TUs:
//   - kernel/drivers/tpm/tpm_crb.cpp
//   - kernel/crypto/hmac.cpp
//   - kernel/crypto/sha1.cpp
//   - kernel/crypto/sha256.cpp

#include "crypto_host_shims.h"
#include "host_test_helper.h"

#include "crypto/sha256.h"
#include "drivers/tpm/tpm_crb.h"
#include "drivers/tpm/tpm_seal.h"
#include "drivers/tpm/tpm_wire.h"

#include <cstring>
#include <vector>

using namespace duetos_host_test;
namespace tpm = duetos::drivers::tpm;
namespace crb = duetos::drivers::tpm::crb;
namespace wire = duetos::drivers::tpm::wire;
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

u16 ReadBe16(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8u) | static_cast<u16>(p[1]));
}

u32 ReadBe32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24u) | (static_cast<u32>(p[1]) << 16u) | (static_cast<u32>(p[2]) << 8u) |
           static_cast<u32>(p[3]);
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

// ---------------------------------------------------------------------------
// 1. ACPI "TPM2" table parser tests
// ---------------------------------------------------------------------------

void TestAcpiTpm2TableParser()
{
    // Valid 52-byte CRB MMIO (start_method = 7), Client platform.
    {
        std::vector<u8> tbl =
            BuildAcpiTpm2Table(52u, 0u, 0xFED40040ULL, static_cast<u32>(crb::AcpiStartMethod::CrbMmio));
        crb::AcpiTpm2Info info{};
        const Result<void> r = crb::ParseAcpiTpm2Table(tbl.data(), tbl.size(), &info);
        EXPECT_TRUE(r.has_value());
        EXPECT_EQ(info.table_length, 52u);
        EXPECT_EQ(info.revision, 4u);
        EXPECT_EQ(info.platform_class, 0u);
        EXPECT_EQ(info.control_area_pa, 0xFED40040ULL);
        EXPECT_EQ(info.start_method, crb::AcpiStartMethod::CrbMmio);
        EXPECT_EQ(info.start_params_len, 0u);
        EXPECT_FALSE(info.has_log_area);
    }

    // Valid 76-byte CRB + ACPI Start (start_method = 8) with params + LAML/LASA, Server platform.
    {
        std::vector<u8> tbl =
            BuildAcpiTpm2Table(76u, 1u, 0xFED40040ULL, static_cast<u32>(crb::AcpiStartMethod::CrbCrbAndAcpiStart));
        tbl[52] = 0xAAu;
        tbl[63] = 0x55u;
        WriteLe32(tbl.data() + 64u, 0x10000u);
        WriteLe64(tbl.data() + 68u, 0x7F000000ULL);
        FixAcpiChecksum(tbl);

        crb::AcpiTpm2Info info{};
        const Result<void> r = crb::ParseAcpiTpm2Table(tbl.data(), tbl.size(), &info);
        EXPECT_TRUE(r.has_value());
        EXPECT_EQ(info.platform_class, 1u);
        EXPECT_EQ(info.start_method, crb::AcpiStartMethod::CrbCrbAndAcpiStart);
        EXPECT_TRUE(crb::IsCrbStartMethod(info.start_method));
        EXPECT_TRUE(crb::UsesAcpiStartMethod(info.start_method));
        EXPECT_EQ(info.start_params_len, 12u);
        EXPECT_EQ(info.start_params[0], 0xAAu);
        EXPECT_EQ(info.start_params[11], 0x55u);
        EXPECT_TRUE(info.has_log_area);
        EXPECT_EQ(info.log_area_min_len, 0x10000u);
        EXPECT_EQ(info.log_area_start_pa, 0x7F000000ULL);
    }

    // Valid FIFO MMIO (6, discrete TPM 2.0 / QEMU tpm-tis with PA=0), legacy AcpiStart (2), and ARM SMC (11).
    {
        crb::AcpiTpm2Info info{};
        std::vector<u8> fifo = BuildAcpiTpm2Table(52u, 0u, 0ULL, static_cast<u32>(crb::AcpiStartMethod::FifoMmio));
        EXPECT_TRUE(crb::ParseAcpiTpm2Table(fifo.data(), fifo.size(), &info).has_value());
        EXPECT_EQ(info.start_method, crb::AcpiStartMethod::FifoMmio);
        EXPECT_EQ(info.raw_start_method, 6u);
        EXPECT_FALSE(crb::IsCrbStartMethod(info.start_method));
        EXPECT_FALSE(crb::UsesAcpiStartMethod(info.start_method));

        std::vector<u8> acpi = BuildAcpiTpm2Table(52u, 0u, 0ULL, static_cast<u32>(crb::AcpiStartMethod::AcpiStart));
        EXPECT_TRUE(crb::ParseAcpiTpm2Table(acpi.data(), acpi.size(), &info).has_value());
        EXPECT_EQ(info.start_method, crb::AcpiStartMethod::AcpiStart);
        EXPECT_FALSE(crb::IsCrbStartMethod(info.start_method));

        std::vector<u8> smc = BuildAcpiTpm2Table(52u, 0u, 0ULL, static_cast<u32>(crb::AcpiStartMethod::ArmSmc));
        EXPECT_TRUE(crb::ParseAcpiTpm2Table(smc.data(), smc.size(), &info).has_value());
        EXPECT_EQ(info.start_method, crb::AcpiStartMethod::ArmSmc);
        EXPECT_FALSE(crb::IsCrbStartMethod(info.start_method));
    }

    // Rejections: bad checksum, truncated, bad signature, bad class, unknown method, bad PA.
    {
        crb::AcpiTpm2Info info{};
        std::vector<u8> tbl =
            BuildAcpiTpm2Table(52u, 0u, 0xFED40040ULL, static_cast<u32>(crb::AcpiStartMethod::CrbMmio));

        // Null args.
        EXPECT_EQ(crb::ParseAcpiTpm2Table(nullptr, 52u, &info).error(), ErrorCode::InvalidArgument);
        EXPECT_EQ(crb::ParseAcpiTpm2Table(tbl.data(), tbl.size(), nullptr).error(), ErrorCode::InvalidArgument);

        // Truncated buffer (< 52).
        EXPECT_EQ(crb::ParseAcpiTpm2Table(tbl.data(), 51u, &info).error(), ErrorCode::Truncated);

        // Declared length exceeds passed buffer.
        std::vector<u8> oversize =
            BuildAcpiTpm2Table(64u, 0u, 0xFED40040ULL, static_cast<u32>(crb::AcpiStartMethod::CrbMmio));
        EXPECT_EQ(crb::ParseAcpiTpm2Table(oversize.data(), 52u, &info).error(), ErrorCode::Truncated);

        // Bad checksum.
        std::vector<u8> bad_csum = tbl;
        bad_csum[40] = static_cast<u8>(bad_csum[40] ^ 0x01u);
        EXPECT_EQ(crb::ParseAcpiTpm2Table(bad_csum.data(), bad_csum.size(), &info).error(), ErrorCode::Corrupt);

        // Wrong signature.
        std::vector<u8> bad_sig = tbl;
        bad_sig[3] = '1';
        FixAcpiChecksum(bad_sig);
        EXPECT_EQ(crb::ParseAcpiTpm2Table(bad_sig.data(), bad_sig.size(), &info).error(), ErrorCode::Corrupt);

        // Reserved platform class.
        std::vector<u8> bad_cls =
            BuildAcpiTpm2Table(52u, 2u, 0xFED40040ULL, static_cast<u32>(crb::AcpiStartMethod::CrbMmio));
        EXPECT_EQ(crb::ParseAcpiTpm2Table(bad_cls.data(), bad_cls.size(), &info).error(), ErrorCode::Corrupt);

        // Unknown start method.
        std::vector<u8> bad_sm = BuildAcpiTpm2Table(52u, 0u, 0xFED40040ULL, 99u);
        EXPECT_EQ(crb::ParseAcpiTpm2Table(bad_sm.data(), bad_sm.size(), &info).error(), ErrorCode::Unsupported);

        // CRB with zero or misaligned control_area_pa.
        std::vector<u8> zero_pa = BuildAcpiTpm2Table(52u, 0u, 0ULL, static_cast<u32>(crb::AcpiStartMethod::CrbMmio));
        EXPECT_EQ(crb::ParseAcpiTpm2Table(zero_pa.data(), zero_pa.size(), &info).error(), ErrorCode::Corrupt);

        std::vector<u8> misalign_pa =
            BuildAcpiTpm2Table(52u, 0u, 0xFED40041ULL, static_cast<u32>(crb::AcpiStartMethod::CrbMmio));
        EXPECT_EQ(crb::ParseAcpiTpm2Table(misalign_pa.data(), misalign_pa.size(), &info).error(), ErrorCode::Corrupt);
    }
}

// ---------------------------------------------------------------------------
// 2. CRB absent-chip fail-closed + buffer bounds capping tests
// ---------------------------------------------------------------------------

void TestCrbAbsentChipFailClosed()
{
    EXPECT_TRUE(crb::CrbProbeNoDeviceCheck());

    constexpr u32 kBufSize = 64u;
    u8 buf[kBufSize] = {};

    // Vendor ID 0xFFFF with non-FFFF device ID still fails closed.
    {
        crb::CrbSimulatedDevice dev{};
        dev.Init(buf, kBufSize, buf, kBufSize, 0xFFFFu, 0x1234u, 1u);
        const Result<crb::CrbDeviceInfo> r = crb::CrbProbeSimulated(dev);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::NoDevice);
    }

    // Vendor ID 0x0000 with non-zero device ID still fails closed.
    {
        crb::CrbSimulatedDevice dev{};
        dev.Init(buf, kBufSize, buf, kBufSize, 0x0000u, 0x1234u, 1u);
        const Result<crb::CrbDeviceInfo> r = crb::CrbProbeSimulated(dev);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::NoDevice);
    }

    // FIFO interface type on INTF_ID is rejected as Unsupported by CRB probe.
    {
        crb::CrbSimulatedDevice dev{};
        dev.Init(buf, kBufSize, buf, kBufSize);
        dev.intf_id = crb::MakeIntfId(0x15D1u, 0x001Bu, 1u, crb::kIntfTypeFifo);
        const Result<crb::CrbDeviceInfo> r = crb::CrbProbeSimulated(dev);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), ErrorCode::Unsupported);
    }

    // Advertised cmd_size / rsp_size > 4096 are capped strictly to 4096.
    {
        crb::CrbSimulatedDevice dev{};
        dev.Init(buf, kBufSize, buf, kBufSize);
        dev.cmd_size = 8192u;
        dev.rsp_size = 16384u;
        const Result<crb::CrbDeviceInfo> r = crb::CrbProbeSimulated(dev);
        EXPECT_TRUE(r.has_value());
        EXPECT_EQ(r.value().cmd_size, crb::kMaxCrbBufferBytes);
        EXPECT_EQ(r.value().rsp_size, crb::kMaxCrbBufferBytes);
    }

    // Zero command buffer PA or sub-header size rejected as Corrupt.
    {
        crb::CrbSimulatedDevice dev{};
        dev.Init(buf, kBufSize, buf, kBufSize);
        dev.cmd_pa = 0ULL;
        EXPECT_EQ(crb::CrbProbeSimulated(dev).error(), ErrorCode::Corrupt);

        dev.Init(buf, kBufSize, buf, kBufSize);
        dev.cmd_size = 8u;
        EXPECT_EQ(crb::CrbProbeSimulated(dev).error(), ErrorCode::Corrupt);
    }
}

// ---------------------------------------------------------------------------
// 3. CRB state machine: Locality + Idle/Ready + Start + ACPI Hook + Cancel/Reset
// ---------------------------------------------------------------------------

u32 CorruptRspHandler(void* user_ctx, const u8*, u32, u8* rsp, u32 rsp_cap)
{
    const u32 claimed = *static_cast<const u32*>(user_ctx);
    if (rsp == nullptr || rsp_cap < wire::kResponseHeaderSize)
    {
        return 0u;
    }
    rsp[0] = static_cast<u8>((wire::kStNoSessions >> 8u) & 0xFFu);
    rsp[1] = static_cast<u8>(wire::kStNoSessions & 0xFFu);
    rsp[2] = static_cast<u8>((claimed >> 24u) & 0xFFu);
    rsp[3] = static_cast<u8>((claimed >> 16u) & 0xFFu);
    rsp[4] = static_cast<u8>((claimed >> 8u) & 0xFFu);
    rsp[5] = static_cast<u8>(claimed & 0xFFu);
    rsp[6] = 0u;
    rsp[7] = 0u;
    rsp[8] = 0u;
    rsp[9] = 0u;
    return wire::kResponseHeaderSize;
}

void TestCrbStateMachineAndTransact()
{
    constexpr u32 kSimCap = 256u;
    u8 sim_buf[kSimCap] = {};
    crb::CrbSimulatedDevice dev{};
    dev.Init(sim_buf, kSimCap, sim_buf, kSimCap);
    dev.exec_delay_polls = 3u;

    const Result<crb::CrbDeviceInfo> probed = crb::CrbProbeSimulated(dev);
    EXPECT_TRUE(probed.has_value());
    const crb::CrbDeviceInfo info = probed.value();
    EXPECT_EQ(info.vendor_id, 0x15D1u);
    EXPECT_EQ(info.device_id, 0x001Bu);
    EXPECT_EQ(info.revision_id, 0x01u);

    const crb::CrbRegOps ops = dev.MakeOps();

    // Direct locality + Idle -> Ready -> Idle -> Relinquish checks.
    EXPECT_TRUE((dev.ctrl_sts & crb::kCtrlStsIdle) != 0u);
    EXPECT_TRUE(crb::CrbRequestLocality(ops).has_value());
    EXPECT_TRUE((dev.loc_state & crb::kLocStateAssigned) != 0u);
    EXPECT_TRUE((dev.loc_sts & crb::kLocStsGranted) != 0u);
    EXPECT_TRUE(crb::CrbGoReady(ops).has_value());
    EXPECT_TRUE((dev.ctrl_sts & crb::kCtrlStsIdle) == 0u);
    EXPECT_TRUE(crb::CrbGoIdle(ops).has_value());
    EXPECT_TRUE((dev.ctrl_sts & crb::kCtrlStsIdle) != 0u);
    crb::CrbRelinquishLocality(ops);
    EXPECT_TRUE((dev.loc_state & crb::kLocStateAssigned) == 0u);

    // Full CRB MMIO transaction with TPM2_GetRandom(20).
    constexpr u32 kIoCap = 64u;
    u8 cmd[kIoCap] = {};
    u8 rsp[kIoCap] = {};
    const u32 cmd_len = wire::BuildGetRandom(cmd, kIoCap, 20u);
    EXPECT_EQ(cmd_len, 12u);

    const Result<u32> tx = crb::CrbTransact(ops, info, crb::AcpiStartMethod::CrbMmio, cmd, cmd_len, rsp, kIoCap);
    EXPECT_TRUE(tx.has_value());
    EXPECT_EQ(tx.value(), 32u);
    EXPECT_TRUE((dev.ctrl_sts & crb::kCtrlStsIdle) != 0u);
    EXPECT_TRUE((dev.loc_state & crb::kLocStateAssigned) == 0u);

    u8 rnd[32] = {};
    u16 rnd_len = 0u;
    EXPECT_TRUE(wire::ParseGetRandom(rsp, tx.value(), rnd, 32u, &rnd_len));
    EXPECT_EQ(rnd_len, 20u);

    // Sealing-Only rule: banned identity commands (e.g., TPM2_Quote = 0x00000158)
    // MUST be refused with PermissionDenied BEFORE touching CRB locality or MMIO.
    {
        u8 banned_cmd[12] = {0x80u, 0x01u, 0x00u, 0x00u, 0x00u, 0x0Cu, 0x00u, 0x00u, 0x01u, 0x58u, 0x00u, 0x00u};
        const u32 last_len_before = dev.last_cmd_len;
        const Result<u32> denied =
            crb::CrbTransact(ops, info, crb::AcpiStartMethod::CrbMmio, banned_cmd, 12u, rsp, kIoCap);
        EXPECT_FALSE(denied.has_value());
        EXPECT_EQ(denied.error(), ErrorCode::PermissionDenied);
        EXPECT_EQ(dev.last_cmd_len, last_len_before);
    }

    // Non-CRB start methods (FifoMmio = 6, AcpiStart = 2) must be rejected by CrbTransact.
    EXPECT_EQ(crb::CrbTransact(ops, info, crb::AcpiStartMethod::FifoMmio, cmd, cmd_len, rsp, kIoCap).error(),
              ErrorCode::Unsupported);
    EXPECT_EQ(crb::CrbTransact(ops, info, crb::AcpiStartMethod::AcpiStart, cmd, cmd_len, rsp, kIoCap).error(),
              ErrorCode::Unsupported);

    // ACPI-Start hook path (start_method = CrbCrbAndAcpiStart = 8).
    dev.wait_for_acpi_start = true;
    const Result<u32> acpi_tx =
        crb::CrbTransact(ops, info, crb::AcpiStartMethod::CrbCrbAndAcpiStart, cmd, cmd_len, rsp, kIoCap);
    EXPECT_TRUE(acpi_tx.has_value());
    EXPECT_EQ(acpi_tx.value(), 32u);
    EXPECT_EQ(dev.acpi_start_count, 1u);

    // Missing ACPI-Start hook when CrbCrbAndAcpiStart is required fails cleanly.
    crb::CrbRegOps no_acpi_ops = ops;
    no_acpi_ops.acpi_start_hook = nullptr;
    EXPECT_EQ(crb::CrbTransact(no_acpi_ops, info, crb::AcpiStartMethod::CrbCrbAndAcpiStart, cmd, cmd_len, rsp, kIoCap)
                  .error(),
              ErrorCode::Unsupported);

    // Failing ACPI-Start hook triggers cancel + Idle + Relinquish + IoError.
    dev.fail_acpi_start = true;
    const u32 cancels_before = dev.cancel_count;
    EXPECT_EQ(crb::CrbTransact(ops, info, crb::AcpiStartMethod::CrbCrbAndAcpiStart, cmd, cmd_len, rsp, kIoCap).error(),
              ErrorCode::IoError);
    EXPECT_EQ(dev.cancel_count, cancels_before + 1u);
    EXPECT_TRUE((dev.ctrl_sts & crb::kCtrlStsIdle) != 0u);
    dev.fail_acpi_start = false;
    dev.wait_for_acpi_start = false;

    // Stuck CTRL_START -> poll timeout -> CTRL_CANCEL -> Idle.
    dev.inject_stuck_start = true;
    const Result<u32> stuck = crb::CrbTransact(ops, info, crb::AcpiStartMethod::CrbMmio, cmd, cmd_len, rsp, kIoCap, 5u);
    EXPECT_FALSE(stuck.has_value());
    EXPECT_EQ(stuck.error(), ErrorCode::Timeout);
    EXPECT_EQ(dev.ctrl_start, 0u);
    EXPECT_EQ(dev.ctrl_cancel, 0u);
    EXPECT_TRUE((dev.ctrl_sts & crb::kCtrlStsIdle) != 0u);
    dev.inject_stuck_start = false;

    // Fatal error latched during execution -> error recovery -> next tx succeeds.
    dev.inject_fatal_error = true;
    const u32 recoveries_before = dev.error_recovery_count;
    const Result<u32> fatal = crb::CrbTransact(ops, info, crb::AcpiStartMethod::CrbMmio, cmd, cmd_len, rsp, kIoCap);
    EXPECT_FALSE(fatal.has_value());
    EXPECT_EQ(fatal.error(), ErrorCode::IoError);
    EXPECT_EQ(dev.error_recovery_count, recoveries_before + 1u);
    EXPECT_TRUE((dev.ctrl_sts & crb::kCtrlStsError) == 0u);

    const Result<u32> recovered = crb::CrbTransact(ops, info, crb::AcpiStartMethod::CrbMmio, cmd, cmd_len, rsp, kIoCap);
    EXPECT_TRUE(recovered.has_value());
    EXPECT_EQ(recovered.value(), 32u);

    // Response bounds checks: Truncated (claimed > rsp_cap) and Corrupt (claimed > rsp_size / < 10).
    u32 bogus_claimed = 128u;
    dev.command_handler = &CorruptRspHandler;
    dev.handler_ctx = &bogus_claimed;
    EXPECT_EQ(crb::CrbTransact(ops, info, crb::AcpiStartMethod::CrbMmio, cmd, cmd_len, rsp, kIoCap).error(),
              ErrorCode::Truncated);

    bogus_claimed = 512u; // > info.rsp_size (256)
    EXPECT_EQ(crb::CrbTransact(ops, info, crb::AcpiStartMethod::CrbMmio, cmd, cmd_len, rsp, kIoCap).error(),
              ErrorCode::Corrupt);

    bogus_claimed = 4u; // < 10-byte response header
    EXPECT_EQ(crb::CrbTransact(ops, info, crb::AcpiStartMethod::CrbMmio, cmd, cmd_len, rsp, kIoCap).error(),
              ErrorCode::Corrupt);
    dev.command_handler = nullptr;

    // Locality rejection times out cleanly.
    dev.reject_locality = true;
    EXPECT_EQ(crb::CrbTransact(ops, info, crb::AcpiStartMethod::CrbMmio, cmd, cmd_len, rsp, kIoCap, 4u).error(),
              ErrorCode::Timeout);
    dev.reject_locality = false;
}

// ---------------------------------------------------------------------------
// 4. PCR bank + TPM2_Quote attestation body builder & verifier tests
// ---------------------------------------------------------------------------

void TestPcrBankAndQuoteVerification()
{
    crb::CrbPcrBank bank{};
    bank.Reset();
    EXPECT_EQ(bank.update_counter, 0u);

    // Extend PCR 0 manually and verify SHA256(0^32 || digest) matches.
    u8 measurement[32] = {};
    for (u32 i = 0u; i < 32u; ++i)
    {
        measurement[i] = static_cast<u8>(0x10u + i);
    }
    EXPECT_TRUE(bank.Extend(0u, measurement).has_value());
    EXPECT_EQ(bank.update_counter, 1u);

    u8 expected_pcr0[32] = {};
    {
        u8 concat[64] = {};
        std::memcpy(concat + 32u, measurement, 32u);
        crypto::Sha256Hash(concat, static_cast<u32>(sizeof(concat)), expected_pcr0);
    }
    u8 got_pcr0[32] = {};
    EXPECT_TRUE(bank.Read(0u, got_pcr0).has_value());
    EXPECT_EQ(std::memcmp(got_pcr0, expected_pcr0, 32u), 0);

    // Out-of-range PCR rejected.
    EXPECT_EQ(bank.Extend(24u, measurement).error(), ErrorCode::InvalidArgument);
    EXPECT_EQ(bank.Read(24u, got_pcr0).error(), ErrorCode::InvalidArgument);

    // Extend PCR 7 and cross-check composite & policy digest with tpm_seal.h.
    const u8 m7[6] = {'d', 'u', 'e', 't', 'o', 's'};
    EXPECT_TRUE(bank.ExtendData(7u, m7, static_cast<u32>(sizeof(m7))).has_value());
    const u32 pcr_mask = (1u << 0u) | (1u << 7u);

    u8 crb_composite[32] = {};
    u8 seal_composite[32] = {};
    u8 selected[2][32] = {};
    EXPECT_TRUE(bank.Read(0u, selected[0]).has_value());
    EXPECT_TRUE(bank.Read(7u, selected[1]).has_value());
    EXPECT_TRUE(bank.ComputeCompositeDigest(pcr_mask, crb_composite).has_value());
    EXPECT_TRUE(tpm::ComputePcrCompositeDigest(pcr_mask, selected, 2u, seal_composite));
    EXPECT_EQ(std::memcmp(crb_composite, seal_composite, 32u), 0);

    u8 crb_policy[32] = {};
    u8 seal_policy[32] = {};
    EXPECT_TRUE(bank.ComputePolicyDigest(pcr_mask, crb_policy).has_value());
    EXPECT_TRUE(tpm::ComputePcrPolicyDigest(pcr_mask, seal_composite, seal_policy));
    EXPECT_EQ(std::memcmp(crb_policy, seal_policy, 32u), 0);

    // Build and verify TPM2_Quote attestation body.
    const u8 signer[4] = {0x00u, 0x0Bu, 0xCAu, 0xFEu};
    const u8 nonce[20] = {0x01u, 0x23u, 0x45u, 0x67u, 0x89u, 0xABu, 0xCDu, 0xEFu, 0x10u, 0x20u,
                          0x30u, 0x40u, 0x50u, 0x60u, 0x70u, 0x80u, 0x90u, 0xA0u, 0xB0u, 0xC0u};
    crb::QuoteParams qp{};
    qp.pcr_mask = pcr_mask;
    qp.nonce = nonce;
    qp.nonce_len = static_cast<u16>(sizeof(nonce));
    qp.qualified_signer = signer;
    qp.qualified_signer_len = static_cast<u16>(sizeof(signer));
    qp.clock = 0x0011223344556677ULL;
    qp.reset_count = 3u;
    qp.restart_count = 1u;
    qp.safe = true;
    qp.firmware_version = 0x20261206ULL;

    u8 body[crb::kMaxQuoteBodyBytes] = {};
    // Too-small output buffer rejected.
    EXPECT_EQ(crb::BuildQuoteDigest(bank, qp, body, 16u).error(), ErrorCode::BufferTooSmall);

    const Result<crb::QuoteBuildResult> qres = crb::BuildQuoteDigest(bank, qp, body, crb::kMaxQuoteBodyBytes);
    EXPECT_TRUE(qres.has_value());
    EXPECT_EQ(ReadBe32(body + 0u), crb::kTpmGeneratedValue);
    EXPECT_EQ(ReadBe16(body + 4u), crb::kTpmStAttestQuote);

    // Valid verification passes.
    EXPECT_TRUE(crb::VerifyQuoteDigest(body, qres.value().body_len, qres.value().quote_digest, nonce,
                                       static_cast<u16>(sizeof(nonce)), pcr_mask, bank)
                    .has_value());

    // Extending an UNSELECTED PCR (PCR 12) must not break the quote.
    crb::CrbPcrBank bank_unselected = bank;
    EXPECT_TRUE(bank_unselected.ExtendData(12u, m7, static_cast<u32>(sizeof(m7))).has_value());
    EXPECT_TRUE(crb::VerifyQuoteDigest(body, qres.value().body_len, qres.value().quote_digest, nonce,
                                       static_cast<u16>(sizeof(nonce)), pcr_mask, bank_unselected)
                    .has_value());

    // Nonce mismatch rejected.
    u8 bad_nonce[20];
    std::memcpy(bad_nonce, nonce, sizeof(nonce));
    bad_nonce[19] = static_cast<u8>(bad_nonce[19] ^ 0xFFu);
    EXPECT_EQ(crb::VerifyQuoteDigest(body, qres.value().body_len, qres.value().quote_digest, bad_nonce,
                                     static_cast<u16>(sizeof(bad_nonce)), pcr_mask, bank)
                  .error(),
              ErrorCode::PermissionDenied);

    // Expected PCR mask mismatch rejected.
    EXPECT_EQ(crb::VerifyQuoteDigest(body, qres.value().body_len, qres.value().quote_digest, nonce,
                                     static_cast<u16>(sizeof(nonce)), (1u << 0u), bank)
                  .error(),
              ErrorCode::PermissionDenied);

    // Mutated selected PCR rejected.
    crb::CrbPcrBank bank_mutated = bank;
    EXPECT_TRUE(bank_mutated.ExtendData(7u, m7, static_cast<u32>(sizeof(m7))).has_value());
    EXPECT_EQ(crb::VerifyQuoteDigest(body, qres.value().body_len, qres.value().quote_digest, nonce,
                                     static_cast<u16>(sizeof(nonce)), pcr_mask, bank_mutated)
                  .error(),
              ErrorCode::PermissionDenied);

    // Tampered body without matching digest -> Corrupt.
    u8 tampered[crb::kMaxQuoteBodyBytes];
    std::memcpy(tampered, body, qres.value().body_len);
    tampered[qres.value().body_len - 1u] = static_cast<u8>(tampered[qres.value().body_len - 1u] ^ 0x01u);
    EXPECT_EQ(crb::VerifyQuoteDigest(tampered, qres.value().body_len, qres.value().quote_digest, nonce,
                                     static_cast<u16>(sizeof(nonce)), pcr_mask, bank)
                  .error(),
              ErrorCode::Corrupt);

    // Wrong TPM_GENERATED_VALUE magic (even with recomputed digest) -> Corrupt.
    std::memcpy(tampered, body, qres.value().body_len);
    tampered[0] = 0x00u;
    u8 recomputed[32] = {};
    crypto::Sha256Hash(tampered, qres.value().body_len, recomputed);
    EXPECT_EQ(crb::VerifyQuoteDigest(tampered, qres.value().body_len, recomputed, nonce,
                                     static_cast<u16>(sizeof(nonce)), pcr_mask, bank)
                  .error(),
              ErrorCode::Corrupt);

    // Wrong attest type (even with recomputed digest) -> Corrupt.
    std::memcpy(tampered, body, qres.value().body_len);
    tampered[5] = 0x17u; // TPM_ST_ATTEST_CERTIFY instead of QUOTE
    crypto::Sha256Hash(tampered, qres.value().body_len, recomputed);
    EXPECT_EQ(crb::VerifyQuoteDigest(tampered, qres.value().body_len, recomputed, nonce,
                                     static_cast<u16>(sizeof(nonce)), pcr_mask, bank)
                  .error(),
              ErrorCode::Corrupt);

    // Trailing garbage byte (even with recomputed digest) -> Corrupt.
    std::memcpy(tampered, body, qres.value().body_len);
    tampered[qres.value().body_len] = 0x00u;
    crypto::Sha256Hash(tampered, qres.value().body_len + 1u, recomputed);
    EXPECT_EQ(crb::VerifyQuoteDigest(tampered, qres.value().body_len + 1u, recomputed, nonce,
                                     static_cast<u16>(sizeof(nonce)), pcr_mask, bank)
                  .error(),
              ErrorCode::Corrupt);
}

// ---------------------------------------------------------------------------
// 5. Sealed-object envelope codec + tamper & wrong-PCR rejection tests
// ---------------------------------------------------------------------------

void TestSealedEnvelopeCodecAndSecurity()
{
    crb::CrbPcrBank bank{};
    bank.Reset();
    const u8 boot_m[8] = {'u', 'e', 'f', 'i', 'b', 'o', 'o', 't'};
    const u8 kern_m[6] = {'k', 'e', 'r', 'n', 'e', 'l'};
    EXPECT_TRUE(bank.ExtendData(0u, boot_m, static_cast<u32>(sizeof(boot_m))).has_value());
    EXPECT_TRUE(bank.ExtendData(4u, kern_m, static_cast<u32>(sizeof(kern_m))).has_value());

    u8 master_key[32] = {};
    u8 salt[16] = {};
    u8 secret[128] = {};
    for (u32 i = 0u; i < 32u; ++i)
    {
        master_key[i] = static_cast<u8>(0x40u + i);
    }
    for (u32 i = 0u; i < 16u; ++i)
    {
        salt[i] = static_cast<u8>(0xA0u + i);
    }
    for (u32 i = 0u; i < 128u; ++i)
    {
        secret[i] = static_cast<u8>(0x21u + (i % 90u));
    }

    const u32 pcr_mask = (1u << 0u) | (1u << 4u) | (1u << 7u);

    crb::CrbSealedEnvelope env{};
    EXPECT_TRUE(crb::SealEnvelope(bank, pcr_mask, master_key, salt, secret, 128u, &env).has_value());
    EXPECT_EQ(env.magic, crb::kSealedEnvelopeMagic);
    EXPECT_EQ(env.version, crb::kSealedEnvelopeVersion);
    EXPECT_EQ(env.secret_len, 128u);
    EXPECT_EQ(env.pcr_mask, pcr_mask);
    // Ciphertext must not equal plaintext.
    EXPECT_NE(std::memcmp(env.ciphertext, secret, 128u), 0);

    // Wire encode + decode round-trip.
    u8 wire_buf[crb::kEnvelopeMaxWireBytes] = {};
    const Result<u32> enc_len = crb::EncodeSealedEnvelope(env, wire_buf, crb::kEnvelopeMaxWireBytes);
    EXPECT_TRUE(enc_len.has_value());
    EXPECT_EQ(enc_len.value(), crb::kEnvelopeMaxWireBytes);

    crb::CrbSealedEnvelope decoded{};
    EXPECT_TRUE(crb::DecodeSealedEnvelope(wire_buf, enc_len.value(), &decoded).has_value());

    // Unseal with matching PCR bank succeeds.
    u8 out_secret[128] = {};
    u16 out_len = 0u;
    EXPECT_TRUE(crb::UnsealEnvelope(bank, master_key, decoded, out_secret, 128u, &out_len).has_value());
    EXPECT_EQ(out_len, 128u);
    EXPECT_EQ(std::memcmp(out_secret, secret, 128u), 0);

    // Unseal with unbound PCR 15 extended still succeeds.
    crb::CrbPcrBank bank_other = bank;
    EXPECT_TRUE(bank_other.ExtendData(15u, kern_m, static_cast<u32>(sizeof(kern_m))).has_value());
    std::memset(out_secret, 0, sizeof(out_secret));
    EXPECT_TRUE(crb::UnsealEnvelope(bank_other, master_key, decoded, out_secret, 128u, &out_len).has_value());
    EXPECT_EQ(std::memcmp(out_secret, secret, 128u), 0);

    // Buffer too small rejected cleanly.
    EXPECT_EQ(crb::UnsealEnvelope(bank, master_key, decoded, out_secret, 64u, &out_len).error(),
              ErrorCode::BufferTooSmall);

    // Tampered ciphertext rejected BEFORE writing to out_secret.
    crb::CrbSealedEnvelope tampered = decoded;
    tampered.ciphertext[17] = static_cast<u8>(tampered.ciphertext[17] ^ 0x04u);
    u8 sentinel[128];
    std::memset(sentinel, 0xCC, sizeof(sentinel));
    EXPECT_EQ(crb::UnsealEnvelope(bank, master_key, tampered, sentinel, 128u, &out_len).error(), ErrorCode::Corrupt);
    EXPECT_EQ(sentinel[0], 0xCCu);
    EXPECT_EQ(sentinel[17], 0xCCu);

    // Tampered MAC tag rejected.
    tampered = decoded;
    tampered.mac_tag[31] = static_cast<u8>(tampered.mac_tag[31] ^ 0x01u);
    EXPECT_EQ(crb::UnsealEnvelope(bank, master_key, tampered, sentinel, 128u, &out_len).error(), ErrorCode::Corrupt);

    // Tampered salt rejected.
    tampered = decoded;
    tampered.salt[3] = static_cast<u8>(tampered.salt[3] ^ 0x80u);
    EXPECT_EQ(crb::UnsealEnvelope(bank, master_key, tampered, sentinel, 128u, &out_len).error(), ErrorCode::Corrupt);

    // Wrong master key rejected.
    u8 wrong_key[32];
    std::memcpy(wrong_key, master_key, sizeof(master_key));
    wrong_key[0] = static_cast<u8>(wrong_key[0] ^ 0x01u);
    EXPECT_EQ(crb::UnsealEnvelope(bank, wrong_key, decoded, sentinel, 128u, &out_len).error(), ErrorCode::Corrupt);

    // Mutated bound PCR (PCR 4) rejected with PermissionDenied.
    crb::CrbPcrBank bank_wrong_pcr = bank;
    EXPECT_TRUE(bank_wrong_pcr.ExtendData(4u, boot_m, static_cast<u32>(sizeof(boot_m))).has_value());
    EXPECT_EQ(crb::UnsealEnvelope(bank_wrong_pcr, master_key, decoded, sentinel, 128u, &out_len).error(),
              ErrorCode::PermissionDenied);
    EXPECT_EQ(sentinel[0], 0xCCu);

    // Decode rejections: truncated, bad magic, bad version.
    EXPECT_EQ(crb::DecodeSealedEnvelope(wire_buf, enc_len.value() - 1u, &decoded).error(), ErrorCode::Truncated);
    u8 bad_wire[crb::kEnvelopeMaxWireBytes];
    std::memcpy(bad_wire, wire_buf, sizeof(bad_wire));
    bad_wire[0] = 'X';
    EXPECT_EQ(crb::DecodeSealedEnvelope(bad_wire, enc_len.value(), &decoded).error(), ErrorCode::Corrupt);

    std::memcpy(bad_wire, wire_buf, sizeof(bad_wire));
    bad_wire[5] = 2u; // version 2 unsupported
    EXPECT_EQ(crb::DecodeSealedEnvelope(bad_wire, enc_len.value(), &decoded).error(), ErrorCode::Corrupt);
}

// ---------------------------------------------------------------------------
// 6. TpmCrbSelfTest() PASS line verification in g_crypto_serial
// ---------------------------------------------------------------------------

void TestTpmCrbSelfTest()
{
    g_crypto_serial.clear();
    crb::TpmCrbSelfTest();
    EXPECT_NE(g_crypto_serial.find("[tpm-crb-selftest] PASS"), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("FAIL"), std::string::npos);
}

} // namespace

int main()
{
    TestAcpiTpm2TableParser();
    TestCrbAbsentChipFailClosed();
    TestCrbStateMachineAndTransact();
    TestPcrBankAndQuoteVerification();
    TestSealedEnvelopeCodecAndSecurity();
    TestTpmCrbSelfTest();
    return finish_main("test_tpm_crb_wave20");
}
