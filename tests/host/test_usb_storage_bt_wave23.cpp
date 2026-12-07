// DuetOS — Wave 23 Track 15 host unit tests:
//   - kernel/drivers/usb/uas.h              (UAS IU codecs, tag validation, Pipe Usage 0x24)
//   - kernel/drivers/usb/msc_scsi.cpp       (READ/WRITE(16), READ CAPACITY(16), REQUEST SENSE, BBB recovery)
//   - kernel/drivers/storage/sdhci.cpp      (rtsx_pci classification/framing, 64-bit ADMA2 V3/V4, UHS-I CMD11)
//   - kernel/drivers/storage/sdhci_blk.cpp  (SDHCI V3 64-bit ADMA2 block I/O)
//   - kernel/drivers/usb/btusb.cpp          (Intel/Realtek/MediaTek/Qualcomm table, FW envelope + patch FSM)
//   - kernel/net/bluetooth/btuart.cpp       (H:4 framing, H:5 SLIP+CRC-16, Intel/BCM/RTL baud FSM)
//   - kernel/drivers/usb/uvc.cpp            (UVC isochronous microframe payload reassembler + transport hook)
//   - kernel/drivers/usb/usb_printer.cpp    (USB Printer Bulk-Out/In + IEEE 1284 status polling framing)

#include "host_test_helper.h"

#include "core/boot_safety_policy.h"
#include "drivers/storage/sdhci.h"
#include "drivers/storage/sdhci_blk.h"
#include "drivers/usb/btusb.h"
#include "drivers/usb/msc_scsi.h"
#include "drivers/usb/uas.h"
#include "drivers/usb/usb_printer.h"
#include "drivers/usb/uvc.h"
#include "net/bluetooth/btuart.h"

#include <cstring>

namespace
{

using namespace duetos;

// ---------------------------------------------------------------------------
// 1. UAS Information Units, Tag Validation, & Pipe Usage (0x24)
// ---------------------------------------------------------------------------
void TestUasProtocol()
{
    using namespace duetos::drivers::usb::uas;

    // 16-bit stream tag validation.
    EXPECT_FALSE(UasIsValidTag(kTagReservedZero));
    EXPECT_TRUE(UasIsValidTag(kTagUntagged));
    EXPECT_TRUE(UasIsValidTag(kTagMinTagged));
    EXPECT_TRUE(UasIsValidTag(kTagMaxValid));
    EXPECT_FALSE(UasIsValidTag(kTagReservedMax));

    EXPECT_TRUE(UasIsValidStreamTag(32u, 32u));
    EXPECT_FALSE(UasIsValidStreamTag(33u, 32u));
    EXPECT_TRUE(UasIsValidStreamTag(100u, 0u)); // HS UAS without SS streams

    EXPECT_EQ(UasDecodeSimpleLun(UasEncodeSimpleLun(5u)), 5u);

    // Synthetic SuperSpeed UAS configuration descriptor with 4 pipes + SS companion + Pipe Usage (0x24).
    const u8 uas_cfg[] = {
        // Config descriptor (9 bytes): wTotalLength = 9 + 9 + 4*(7+6+4) = 86 bytes.
        9u,
        kDescTypeConfig,
        86u,
        0u,
        1u,
        1u,
        0u,
        0x80u,
        50u,
        // Interface descriptor (9 bytes): alt 1, MSC / SCSI / UAS (0x08/0x06/0x62).
        9u,
        kDescTypeInterface,
        0u,
        1u,
        4u,
        kUsbClassMsc,
        kUsbSubClassScsi,
        kUsbProtoUas,
        0u,
        // Command pipe (Bulk OUT 0x01, MPS 1024) + SS companion + Pipe Usage 0x01.
        7u,
        kDescTypeEndpoint,
        0x01u,
        0x02u,
        0x00u,
        0x04u,
        0u,
        6u,
        kDescTypeSsEpCompanion,
        15u,
        0u,
        0u,
        0u,
        4u,
        kDescTypePipeUsage,
        kPipeIdCommand,
        0u,
        // Status pipe (Bulk IN 0x81, MPS 1024) + SS companion (2^5 = 32 streams) + Pipe Usage 0x02.
        7u,
        kDescTypeEndpoint,
        0x81u,
        0x02u,
        0x00u,
        0x04u,
        0u,
        6u,
        kDescTypeSsEpCompanion,
        15u,
        5u,
        0u,
        0u,
        4u,
        kDescTypePipeUsage,
        kPipeIdStatus,
        0u,
        // Data-In pipe (Bulk IN 0x82, MPS 1024) + SS companion (32 streams) + Pipe Usage 0x03.
        7u,
        kDescTypeEndpoint,
        0x82u,
        0x02u,
        0x00u,
        0x04u,
        0u,
        6u,
        kDescTypeSsEpCompanion,
        15u,
        5u,
        0u,
        0u,
        4u,
        kDescTypePipeUsage,
        kPipeIdDataIn,
        0u,
        // Data-Out pipe (Bulk OUT 0x02, MPS 1024) + SS companion (32 streams) + Pipe Usage 0x04.
        7u,
        kDescTypeEndpoint,
        0x02u,
        0x02u,
        0x00u,
        0x04u,
        0u,
        6u,
        kDescTypeSsEpCompanion,
        15u,
        5u,
        0u,
        0u,
        4u,
        kDescTypePipeUsage,
        kPipeIdDataOut,
        0u,
    };

    UasPipeMap map{};
    EXPECT_TRUE(ParsePipeUsageConfig(uas_cfg, sizeof(uas_cfg), &map));
    EXPECT_TRUE(map.valid);
    EXPECT_TRUE(map.HasAllPipes());
    EXPECT_EQ(map.alt_setting, 1u);
    EXPECT_EQ(map.cmd_ep, 0x01u);
    EXPECT_EQ(map.cmd_mps, 1024u);
    EXPECT_EQ(map.status_ep, 0x81u);
    EXPECT_EQ(map.status_max_streams, 32u);
    EXPECT_EQ(map.data_in_ep, 0x82u);
    EXPECT_EQ(map.data_in_max_streams, 32u);
    EXPECT_EQ(map.data_out_ep, 0x02u);
    EXPECT_EQ(map.data_out_max_streams, 32u);

    // Reject BBB-only (protocol 0x50) configuration descriptor.
    u8 bbb_cfg[18] = {
        9u,           kDescTypeConfig,  18u,          0u, 1u, 1u, 0u, 0x80u, 50u, 9u, kDescTypeInterface, 0u, 0u, 2u,
        kUsbClassMsc, kUsbSubClassScsi, kUsbProtoBbb, 0u,
    };
    EXPECT_FALSE(ParsePipeUsageConfig(bbb_cfg, sizeof(bbb_cfg), &map));
    EXPECT_FALSE(map.valid);

    // CommandIU round-trip (16-byte READ(16) CDB).
    CommandIu cmd_in{};
    cmd_in.tag = 0x001Au;
    cmd_in.priority = 2u;
    cmd_in.task_attr = kTaskAttrSimple;
    cmd_in.lun = UasEncodeSimpleLun(1u);
    cmd_in.cdb_len = 16u;
    cmd_in.cdb[0] = 0x88u;
    cmd_in.cdb[9] = 0x7Fu;
    cmd_in.cdb[13] = 0x08u;

    u8 wire[64] = {};
    usize wire_len = 0u;
    EXPECT_TRUE(EncodeCommandIu(cmd_in, wire, sizeof(wire), &wire_len));
    EXPECT_EQ(wire_len, kCommandIuMinBytes);
    EXPECT_EQ(wire[0], kIuIdCommand);
    EXPECT_EQ(wire[2], 0x00u);
    EXPECT_EQ(wire[3], 0x1Au);

    CommandIu cmd_out{};
    EXPECT_TRUE(DecodeCommandIu(wire, wire_len, &cmd_out));
    EXPECT_EQ(cmd_out.tag, 0x001Au);
    EXPECT_EQ(cmd_out.priority, 2u);
    EXPECT_EQ(cmd_out.task_attr, kTaskAttrSimple);
    EXPECT_EQ(UasDecodeSimpleLun(cmd_out.lun), 1u);
    EXPECT_EQ(cmd_out.cdb[0], 0x88u);
    EXPECT_EQ(cmd_out.cdb[9], 0x7Fu);

    // Reject invalid tag (0x0000 and 0xFFFF) on encode.
    cmd_in.tag = 0x0000u;
    EXPECT_FALSE(EncodeCommandIu(cmd_in, wire, sizeof(wire), &wire_len));
    cmd_in.tag = 0xFFFFu;
    EXPECT_FALSE(EncodeCommandIu(cmd_in, wire, sizeof(wire), &wire_len));

    // SenseIU round-trip carrying 18-byte fixed sense payload.
    SenseIu sense_in{};
    sense_in.tag = 0x001Au;
    sense_in.status_qualifier = 0x0001u;
    sense_in.scsi_status = 0x02u; // CHECK CONDITION
    sense_in.sense_copied = 18u;
    sense_in.sense_data[0] = 0xF0u;
    sense_in.sense_data[2] = 0x06u; // UNIT ATTENTION
    sense_in.sense_data[12] = 0x28u;
    sense_in.sense_data[13] = 0x00u;

    EXPECT_TRUE(EncodeSenseIu(sense_in, wire, sizeof(wire), &wire_len));
    EXPECT_EQ(wire_len, kSenseIuHeaderBytes + 18u);

    SenseIu sense_out{};
    EXPECT_TRUE(DecodeSenseIu(wire, wire_len, &sense_out));
    EXPECT_EQ(sense_out.tag, 0x001Au);
    EXPECT_EQ(sense_out.scsi_status, 0x02u);
    EXPECT_EQ(sense_out.sense_len, 18u);
    EXPECT_EQ(sense_out.sense_data[2], 0x06u);
    EXPECT_EQ(sense_out.sense_data[12], 0x28u);

    // Truncated SenseIU rejected cleanly.
    EXPECT_FALSE(DecodeSenseIu(wire, kSenseIuHeaderBytes + 4u, &sense_out));

    // ResponseIU & TaskMgmtIU round-trip.
    ResponseIu rsp_in{};
    rsp_in.tag = 0x0007u;
    rsp_in.add_response_info[0] = 0xAAu;
    rsp_in.response_code = kRespTaskMgmtComplete;
    EXPECT_TRUE(EncodeResponseIu(rsp_in, wire, sizeof(wire), &wire_len));
    EXPECT_EQ(wire_len, kResponseIuBytes);
    ResponseIu rsp_out{};
    EXPECT_TRUE(DecodeResponseIu(wire, wire_len, &rsp_out));
    EXPECT_EQ(rsp_out.tag, 0x0007u);
    EXPECT_EQ(rsp_out.response_code, kRespTaskMgmtComplete);

    TaskMgmtIu tm_in{};
    tm_in.tag = 0x0008u;
    tm_in.function = kTmfAbortTask;
    tm_in.task_tag = 0x001Au;
    tm_in.lun = UasEncodeSimpleLun(0u);
    EXPECT_TRUE(EncodeTaskMgmtIu(tm_in, wire, sizeof(wire), &wire_len));
    EXPECT_EQ(wire_len, kTaskMgmtIuBytes);
    TaskMgmtIu tm_out{};
    EXPECT_TRUE(DecodeTaskMgmtIu(wire, wire_len, &tm_out));
    EXPECT_EQ(tm_out.function, kTmfAbortTask);
    EXPECT_EQ(tm_out.task_tag, 0x001Au);

    // ReadyIU round-trip.
    EXPECT_TRUE(EncodeReadyIu(kIuIdReadReady, 0x0003u, wire, sizeof(wire), &wire_len));
    ReadyIu rdy{};
    EXPECT_TRUE(DecodeReadyIu(wire, wire_len, &rdy));
    EXPECT_EQ(rdy.iu_id, kIuIdReadReady);
    EXPECT_EQ(rdy.tag, 0x0003u);
}

// ---------------------------------------------------------------------------
// 2. MSC/SCSI READ(16)/WRITE(16), READ CAPACITY(16), REQUEST SENSE, BBB Recovery
// ---------------------------------------------------------------------------
void TestMscScsiWave23()
{
    using namespace duetos::drivers::usb::msc;

    // READ(16) for >2 TiB LBA (0x00000002'12345678, 16 blocks * 512 B = 8192 B).
    u8 cbw[kCbwSize] = {};
    const u32 cbw_sz = static_cast<u32>(sizeof(cbw));
    const u64 lba_gt_2tib = 0x0000000212345678ULL;
    EXPECT_TRUE(MscBuildCbwRead16(cbw, cbw_sz, 0x1001u, 0u, lba_gt_2tib, 16u, 512u));
    EXPECT_EQ(cbw[12], kCbwFlagIn);
    EXPECT_EQ(cbw[14], 16u);
    EXPECT_EQ(cbw[15], kScsiRead16);
    // Big-endian 64-bit LBA at bytes 17..24.
    EXPECT_EQ(cbw[17], 0x00u);
    EXPECT_EQ(cbw[20], 0x02u);
    EXPECT_EQ(cbw[21], 0x12u);
    EXPECT_EQ(cbw[22], 0x34u);
    EXPECT_EQ(cbw[23], 0x56u);
    EXPECT_EQ(cbw[24], 0x78u);
    EXPECT_EQ(cbw[28], 16u);

    // WRITE(16) uses OUT direction and opcode 0x8A.
    EXPECT_TRUE(MscBuildCbwWrite16(cbw, cbw_sz, 0x1002u, 1u, lba_gt_2tib, 8u, 4096u));
    EXPECT_EQ(cbw[12], kCbwFlagOut);
    EXPECT_EQ(cbw[13], 1u);
    EXPECT_EQ(cbw[15], kScsiWrite16);

    // Overflow (> 4 GiB single CBW transfer) rejected.
    EXPECT_FALSE(MscBuildCbwRead16(cbw, cbw_sz, 1u, 0u, 0ULL, 0x01000000u, 512u));
    EXPECT_FALSE(MscBuildCbwWrite16(cbw, cbw_sz, 1u, 0u, 0ULL, 0u, 512u));

    // READ CAPACITY(16) CBW + 32-byte response parse (16 TiB 4Kn disk).
    EXPECT_TRUE(MscBuildCbwReadCapacity16(cbw, cbw_sz, 0x1003u, 0u, 32u));
    EXPECT_EQ(cbw[15], kScsiServiceActionIn16);
    EXPECT_EQ(cbw[16], kSaiReadCapacity16);
    EXPECT_EQ(cbw[28], 32u);
    EXPECT_FALSE(MscBuildCbwReadCapacity16(cbw, cbw_sz, 0x1003u, 0u, 8u));

    u8 rc16_wire[32] = {};
    // last_lba = 0x00000000FFFFFFFF (4 billion 4K blocks = 16 TiB)
    rc16_wire[4] = 0xFFu;
    rc16_wire[5] = 0xFFu;
    rc16_wire[6] = 0xFFu;
    rc16_wire[7] = 0xFFu;
    // block_size = 4096 (0x00001000)
    rc16_wire[10] = 0x10u;
    rc16_wire[12] = 0x03u; // p_type=1, prot_en=1
    rc16_wire[13] = 0x03u; // lbppbe=3
    rc16_wire[14] = 0xC0u; // lbpme=1, lbprz=1
    rc16_wire[15] = 0x08u; // lowest_aligned_lba=8
    ReadCapacity16 rc16{};
    EXPECT_TRUE(MscParseReadCapacity16(rc16_wire, static_cast<u32>(sizeof(rc16_wire)), &rc16));
    EXPECT_EQ(rc16.last_lba, 0x00000000FFFFFFFFULL);
    EXPECT_EQ(rc16.block_size, 4096u);
    EXPECT_EQ(rc16.prot_en, 1u);
    EXPECT_EQ(rc16.p_type, 1u);
    EXPECT_EQ(rc16.lbppbe, 3u);
    EXPECT_TRUE(rc16.lbpme);
    EXPECT_TRUE(rc16.lbprz);
    EXPECT_EQ(rc16.lowest_aligned_lba, 8u);

    // REQUEST SENSE CBW (fixed & descriptor) + parser.
    EXPECT_TRUE(MscBuildCbwRequestSense(cbw, cbw_sz, 0x1004u, 0u, 18u, false));
    EXPECT_EQ(cbw[15], kScsiRequestSense);
    EXPECT_EQ(cbw[16], 0x00u);
    EXPECT_EQ(cbw[19], 18u);

    EXPECT_TRUE(MscBuildCbwRequestSense(cbw, cbw_sz, 0x1005u, 0u, 32u, true));
    EXPECT_EQ(cbw[16], 0x01u);

    // Fixed sense (0x70 current, valid bit set): NOT READY / MEDIUM NOT PRESENT (0x3A / 0x00).
    u8 fixed_sense[18] = {};
    fixed_sense[0] = 0x80u | kSenseRespFixedCurrent;
    fixed_sense[2] = kSenseKeyNotReady;
    fixed_sense[3] = 0x11u;
    fixed_sense[6] = 0x22u;
    fixed_sense[7] = 10u;
    fixed_sense[12] = 0x3Au;
    fixed_sense[13] = 0x00u;
    SenseData sd{};
    EXPECT_TRUE(MscParseRequestSense(fixed_sense, static_cast<u32>(sizeof(fixed_sense)), &sd));
    EXPECT_EQ(sd.format, SenseFormat::Fixed);
    EXPECT_TRUE(sd.valid);
    EXPECT_FALSE(sd.deferred);
    EXPECT_EQ(sd.sense_key, kSenseKeyNotReady);
    EXPECT_EQ(sd.asc, 0x3Au);
    EXPECT_EQ(sd.ascq, 0x00u);
    EXPECT_EQ(sd.information, 0x11000022u);
    EXPECT_STREQ(MscSenseKeyName(sd.sense_key), "not-ready");

    // Descriptor sense (0x73 deferred): ILLEGAL REQUEST / LBA OUT OF RANGE (0x21 / 0x00).
    u8 desc_sense[8] = {kSenseRespDescDeferred, kSenseKeyIllegalRequest, 0x21u, 0x00u, 0u, 0u, 0u, 0u};
    EXPECT_TRUE(MscParseRequestSense(desc_sense, static_cast<u32>(sizeof(desc_sense)), &sd));
    EXPECT_EQ(sd.format, SenseFormat::Descriptor);
    EXPECT_TRUE(sd.deferred);
    EXPECT_EQ(sd.sense_key, kSenseKeyIllegalRequest);
    EXPECT_EQ(sd.asc, 0x21u);
    EXPECT_STREQ(MscSenseKeyName(sd.sense_key), "illegal-request");

    // Invalid response code rejected.
    u8 bad_sense[18] = {0x12u};
    EXPECT_FALSE(MscParseRequestSense(bad_sense, static_cast<u32>(sizeof(bad_sense)), &sd));

    // BBB CSW stall recovery state machine:
    //   Case A: Bulk-IN stall -> ClearFeature(IN) -> RetryCSW -> Check Condition -> RequestSense -> Recovered.
    BbbStallRecovery rec{};
    MscBbbRecoveryInit(&rec, 0x81u, 0x02u, 0xCAFEu, 2u);
    EXPECT_EQ(MscBbbRecoveryOnEvent(&rec, BbbRecoveryEvent::BulkInStall), BbbRecoveryStep::ClearFeatureBulkIn);
    EXPECT_EQ(MscBbbRecoveryOnEvent(&rec, BbbRecoveryEvent::ClearFeatureOk), BbbRecoveryStep::RetryCsw);
    Csw fail_csw{0xCAFEu, 0u, kCswStatusFail, true};
    EXPECT_EQ(MscBbbRecoveryEvaluateCsw(&rec, fail_csw), BbbRecoveryStep::RequestSense);
    EXPECT_TRUE(rec.needs_sense);
    EXPECT_EQ(MscBbbRecoveryOnEvent(&rec, BbbRecoveryEvent::SenseOk), BbbRecoveryStep::Recovered);

    //   Case B: Phase Error -> Bulk-Only Mass Storage Reset -> Clear IN -> Clear OUT -> Recovered.
    MscBbbRecoveryInit(&rec, 0x81u, 0x02u, 0xBEEFu, 2u);
    Csw phase_csw{0xBEEFu, 0u, kCswStatusPhaseError, true};
    EXPECT_EQ(MscBbbRecoveryEvaluateCsw(&rec, phase_csw), BbbRecoveryStep::BulkOnlyMassStorageReset);
    EXPECT_TRUE(rec.needs_reset);
    EXPECT_EQ(MscBbbRecoveryOnEvent(&rec, BbbRecoveryEvent::ResetOk), BbbRecoveryStep::ClearFeatureBulkInAfterReset);
    EXPECT_EQ(MscBbbRecoveryOnEvent(&rec, BbbRecoveryEvent::ClearFeatureOk),
              BbbRecoveryStep::ClearFeatureBulkOutAfterReset);
    EXPECT_EQ(MscBbbRecoveryOnEvent(&rec, BbbRecoveryEvent::ClearFeatureOk), BbbRecoveryStep::Recovered);
    EXPECT_EQ(rec.reset_count, 1u);
    EXPECT_EQ(rec.stall_clears, 2u);

    //   Case C: Tag mismatch forces Reset Recovery.
    MscBbbRecoveryInit(&rec, 0x81u, 0x02u, 0x1111u, 2u);
    Csw wrong_tag{0x2222u, 0u, kCswStatusPass, true};
    EXPECT_EQ(MscBbbRecoveryEvaluateCsw(&rec, wrong_tag), BbbRecoveryStep::BulkOnlyMassStorageReset);
}

// ---------------------------------------------------------------------------
// 3. SDHCI Real-Silicon, Realtek rtsx_pci, 64-bit ADMA2 V3/V4, & UHS-I CMD11
// ---------------------------------------------------------------------------
struct MockUhsRegFile
{
    u32 cap0 = 0u;
    u32 cap1 = 0u;
    u16 host_ver = 0u;
    u16 clk_ctrl = 0u;
    u16 host_ctrl2 = 0u;
    u16 norm_int = 0u;
    u16 err_int = 0u;
    u32 present_state = 0u;
    u32 resp0 = 0u;
    bool dat_drops_on_clk_stop = true;
    bool allow_1v8_latch = true;
    bool dat_rises_on_clk_restart = true;
    bool device_absent = false;
    u32 bipr = 0u;
};

u8 MockUhsRead8(void* ctx, u32)
{
    const auto* m = static_cast<const MockUhsRegFile*>(ctx);
    return m->device_absent ? 0xFFu : 0u;
}
u16 MockUhsRead16(void* ctx, u32 off)
{
    const auto* m = static_cast<const MockUhsRegFile*>(ctx);
    if (m->device_absent)
        return 0xFFFFu;
    using namespace duetos::drivers::storage::sdhci::reg;
    switch (off)
    {
    case kClockControl:
        return m->clk_ctrl;
    case kHostControl2:
        return m->host_ctrl2;
    case kNormalIntStatus:
        return m->norm_int;
    case kErrorIntStatus:
        return m->err_int;
    case kHostControllerVer:
        return m->host_ver;
    default:
        return 0u;
    }
}
u32 MockUhsRead32(void* ctx, u32 off)
{
    const auto* m = static_cast<const MockUhsRegFile*>(ctx);
    if (m->device_absent)
        return 0xFFFFFFFFu;
    using namespace duetos::drivers::storage::sdhci;
    if (off == rtsx::kRegBipr)
        return m->bipr;
    switch (off)
    {
    case reg::kCapabilities0:
        return m->cap0;
    case reg::kCapabilities1:
        return m->cap1;
    case reg::kPresentState:
        return m->present_state;
    case reg::kResponse0:
        return m->resp0;
    default:
        return 0u;
    }
}
void MockUhsWrite8(void*, u32, u8) {}
void MockUhsWrite16(void* ctx, u32 off, u16 val)
{
    auto* m = static_cast<MockUhsRegFile*>(ctx);
    if (m->device_absent)
        return;
    using namespace duetos::drivers::storage::sdhci;
    if (off == reg::kClockControl)
    {
        m->clk_ctrl = val;
        if ((val & clock_ctrl::kSdClkEn) == 0u)
        {
            if (m->dat_drops_on_clk_stop)
            {
                m->present_state &= ~present_state::kDat3To0LineMask;
            }
        }
        else
        {
            if (m->dat_rises_on_clk_restart)
            {
                m->present_state |= present_state::kDat3To0LineMask;
            }
        }
    }
    else if (off == reg::kHostControl2)
    {
        if (m->allow_1v8_latch)
        {
            m->host_ctrl2 = val;
        }
        else
        {
            m->host_ctrl2 = static_cast<u16>(val & static_cast<u16>(~host_ctrl2::kSignaling1v8En));
        }
    }
    else if (off == reg::kNormalIntStatus)
    {
        m->norm_int = static_cast<u16>(m->norm_int & static_cast<u16>(~val));
    }
    else if (off == reg::kErrorIntStatus)
    {
        m->err_int = static_cast<u16>(m->err_int & static_cast<u16>(~val));
    }
    else if (off == reg::kCommand)
    {
        m->resp0 = 0x00000900u;
        m->norm_int = static_cast<u16>(m->norm_int | normal_int::kCmdComplete);
    }
}
void MockUhsWrite32(void*, u32, u32) {}

void TestSdhciAndRtsxWave23()
{
    using namespace duetos::drivers::storage::sdhci;

    // All 7 Realtek rtsx_pci device IDs classify accurately.
    const u16 rtsx_ids[7] = {
        kRtsxDev5227, kRtsxDev5229, kRtsxDev522A, kRtsxDev525A, kRtsxDev5260, kRtsxDev5287, kRtsxDev5289,
    };
    for (u32 i = 0u; i < 7u; ++i)
    {
        PciSdReaderMatch match{};
        EXPECT_TRUE(ClassifyPciSdReader(kPciVendorRealtek, rtsx_ids[i], kPciClassUnassigned, 0x00u, 0x00u, &match));
        EXPECT_EQ(match.kind, SdCardReaderKind::RealtekRtsxPci);
        EXPECT_NE(match.rtsx_family, RtsxChipFamily::Unknown);
        EXPECT_TRUE((match.quirks & quirk::kRealtekRtsxCommandRing) != 0u);
        EXPECT_TRUE(match.name != nullptr);
    }

    // Standard PCI SDHCI (0x08/0x05) classification and non-SD rejection.
    PciSdReaderMatch std_match{};
    EXPECT_TRUE(ClassifyPciSdReader(0x8086u, 0x9DC4u, kPciClassBaseSystem, kPciSubClassSdhci, 0x01u, &std_match));
    EXPECT_EQ(std_match.kind, SdCardReaderKind::StandardSdhci);
    EXPECT_FALSE(ClassifyPciSdReader(0x8086u, 0x1234u, 0x02u, 0x00u, 0x00u, &std_match));

    // Realtek rtsx_pci SDMMC command framing (CMD8 SEND_IF_COND, arg=0x1AA).
    RtsxSdCommandFrame frame{};
    const u16 r7 = static_cast<u16>(cmd_reg::kResp48 | cmd_reg::kCrcCheckEn | cmd_reg::kIndexCheckEn);
    EXPECT_EQ(RtsxBuildSdCommandFrame(kCmdSendIfCond, 0x000001AAu, r7, &frame), SdhciStatus::Ok);
    EXPECT_EQ(frame.count, 8u);
    EXPECT_EQ(frame.cmds[0], rtsx::PackWriteReg(rtsx::kSdCmd0, 0xFFu, 0x48u));
    EXPECT_EQ(frame.cmds[4], rtsx::PackWriteReg(rtsx::kSdCmd4, 0xFFu, 0xAAu));
    EXPECT_EQ(frame.cmds[7], rtsx::PackCheckReg(rtsx::kSdTransfer, rtsx::kSdTransferEnd, rtsx::kSdTransferEnd));
    EXPECT_EQ(RtsxBuildSdCommandFrame(64u, 0u, 0u, &frame), SdhciStatus::InvalidArg);

    // Realtek safe probe via BIPR + fail-closed 0xFFFFFFFF absence.
    MockUhsRegFile regfile{};
    regfile.bipr = rtsx::kCardExistSd;
    const SdhciRegOps mock_ops{&regfile,       &MockUhsRead8,   &MockUhsRead16, &MockUhsRead32,
                               &MockUhsWrite8, &MockUhsWrite16, &MockUhsWrite32};
    PciSdReaderMatch rtsx_match{};
    EXPECT_TRUE(ClassifyPciSdReader(kPciVendorRealtek, kRtsxDev525A, kPciClassUnassigned, 0u, 0u, &rtsx_match));
    bool card_present = false;
    EXPECT_EQ(RtsxProbeSafe(rtsx_match, &mock_ops, &card_present), SdhciStatus::Ok);
    EXPECT_TRUE(card_present);

    SdhciController rtsx_ctrl{};
    EXPECT_EQ(SafeProbeWithQuirks(&rtsx_ctrl, &mock_ops, rtsx_match), SdhciStatus::Ok);
    EXPECT_TRUE(rtsx_ctrl.probed);

    regfile.device_absent = true;
    EXPECT_EQ(RtsxProbeSafe(rtsx_match, &mock_ops, &card_present), SdhciStatus::DeviceAbsent);
    EXPECT_FALSE(card_present);

    // 64-bit ADMA2 V3 (12-byte) & V4 (16-byte) descriptor addressing above 4 GiB.
    Capabilities v3_caps{};
    const u32 raw_v3_cap0 =
        (100u << cap0::kBaseClkShift) | cap0::kAdma2Support | cap0::kVoltage3v3 | cap0::kSysBus64BitV3;
    EXPECT_EQ(DecodeCapabilities(raw_v3_cap0, 0u, spec_ver::kV300, &v3_caps), SdhciStatus::Ok);
    EXPECT_EQ(SelectAdma2Mode(v3_caps, false), Adma2Mode::Bit64V3);

    Adma2Desc64V3 descs_v3[4] = {};
    u32 cnt_v3 = 0u;
    EXPECT_EQ(BuildAdma2Table64V3(0x0000000280000000ULL, 131072ULL, descs_v3, 4u, &cnt_v3, true), SdhciStatus::Ok);
    EXPECT_EQ(cnt_v3, 2u);
    EXPECT_EQ(descs_v3[0].length, 0u); // 0 encodes 65536 bytes
    EXPECT_EQ(descs_v3[0].addr_hi, 2u);
    EXPECT_EQ(descs_v3[1].addr_lo, 0x80010000u);
    EXPECT_TRUE((descs_v3[1].attr & kAdma2End) != 0u);
    u64 validated_bytes = 0ULL;
    EXPECT_TRUE(ValidateAdma2Chain64V3(descs_v3, cnt_v3, &validated_bytes));
    EXPECT_EQ(validated_bytes, 131072ULL);

    // Unaligned address rejected for V3 64-bit ADMA2.
    EXPECT_EQ(BuildAdma2Table64V3(0x0000000280000002ULL, 512ULL, descs_v3, 4u, &cnt_v3, true),
              SdhciStatus::InvalidAlignment);

    // V4 16-byte 64-bit ADMA2 validation (including reserved dword check).
    Adma2Desc64 descs_v4[4] = {};
    u32 cnt_v4 = 0u;
    EXPECT_EQ(BuildAdma2Table64(0x0000000400001000ULL, 70000ULL, descs_v4, 4u, &cnt_v4, true), SdhciStatus::Ok);
    EXPECT_EQ(cnt_v4, 2u);
    EXPECT_TRUE(ValidateAdma2Chain64V4(descs_v4, cnt_v4, &validated_bytes));
    EXPECT_EQ(validated_bytes, 70000ULL);
    descs_v4[0].reserved = 1u;
    EXPECT_FALSE(ValidateAdma2Chain64V4(descs_v4, cnt_v4, &validated_bytes));

    // Block-device I/O exercising SDHCI v3 64-bit ADMA2 mode end-to-end.
    static SdhciSyntheticCard synth_v3{};
    static SdhciBlockDevice blk_v3{};
    alignas(8) static u8 backing_v3[16u * kSdhciSectorSize]{};
    alignas(8) static u8 wr_sec[kSdhciSectorSize]{};
    alignas(8) static u8 rd_sec[kSdhciSectorSize]{};

    SdhciSyntheticCardInit(&synth_v3, backing_v3, 16u, /*is_sdhc=*/true, /*v4_64bit=*/false);
    synth_v3.cap0 |= cap0::kSysBus64BitV3;
    const SdhciRegOps synth_regs = SdhciSyntheticMakeRegOps(&synth_v3);
    const SdhciDmaOps synth_dma = SdhciSyntheticMakeDmaOps(&synth_v3);
    EXPECT_EQ(MountBlockDevice(&blk_v3, &synth_regs, &synth_dma, false), SdhciBlkStatus::Ok);
    std::memset(wr_sec, 0x5Au, sizeof(wr_sec));
    EXPECT_EQ(WriteSectors(&blk_v3, 2ULL, 1u, wr_sec), SdhciBlkStatus::Ok);
    EXPECT_EQ(blk_v3.last_adma_mode, Adma2Mode::Bit64V3);
    EXPECT_TRUE(blk_v3.last_adma_used_64bit);
    EXPECT_EQ(ReadSectors(&blk_v3, 2ULL, 1u, rd_sec), SdhciBlkStatus::Ok);
    EXPECT_EQ(std::memcmp(wr_sec, rd_sec, sizeof(wr_sec)), 0);

    // BootNoDiskWrite() fail-closed write gate: blocks WriteSectors & BlockOps::write
    // with zero hardware CMD24/CMD25 submissions while preserving ReadSectors.
    {
        const u32 cmd24_before = synth_v3.cmd24_count;
        const u32 cmd25_before = synth_v3.cmd25_count;
        const u32 wp_before = blk_v3.wp_refusal_count;
        duetos::core::BootSafetyPolicyInit("no-disk-write=1");
        EXPECT_TRUE(duetos::core::BootNoDiskWrite());
        EXPECT_EQ(WriteSectors(&blk_v3, 2ULL, 1u, wr_sec), SdhciBlkStatus::WriteProtected);
        EXPECT_EQ(SdhciBlockOps()->write(&blk_v3, 2ULL, 1u, wr_sec), -1);
        EXPECT_EQ(synth_v3.cmd24_count, cmd24_before);
        EXPECT_EQ(synth_v3.cmd25_count, cmd25_before);
        EXPECT_EQ(blk_v3.wp_refusal_count, wp_before + 2u);
        EXPECT_EQ(ReadSectors(&blk_v3, 2ULL, 1u, rd_sec), SdhciBlkStatus::Ok);

        // hw-safe=1 also forces read_only=true at MountBlockDevice time.
        duetos::core::BootSafetyPolicyInit("hw-safe=1");
        EXPECT_EQ(MountBlockDevice(&blk_v3, &synth_regs, &synth_dma, false), SdhciBlkStatus::Ok);
        EXPECT_TRUE(blk_v3.read_only);
        EXPECT_EQ(WriteSectors(&blk_v3, 2ULL, 1u, wr_sec), SdhciBlkStatus::WriteProtected);
        EXPECT_EQ(synth_v3.cmd24_count, cmd24_before);
        EXPECT_EQ(synth_v3.cmd25_count, cmd25_before);
        duetos::core::BootSafetyPolicyInit("");
        EXPECT_FALSE(duetos::core::BootNoDiskWrite());
    }

    // UHS-I SDR104 / DDR50 capability evaluation + CMD11 1.8V voltage switch sequence.
    Capabilities uhs_caps{};
    const u32 raw_uhs_cap0 = (200u << cap0::kBaseClkShift) | cap0::kAdma2Support | cap0::kHighSpeedSupport |
                             cap0::kVoltage3v3 | cap0::kVoltage1v8 | cap0::kSysBus64BitV4;
    const u32 raw_uhs_cap1 =
        cap1::kSdr50Support | cap1::kSdr104Support | cap1::kDdr50Support | cap1::kUseTuningForSdr50;
    EXPECT_EQ(DecodeCapabilities(raw_uhs_cap0, raw_uhs_cap1, spec_ver::kV420, &uhs_caps), SdhciStatus::Ok);
    const u32 s18a_ocr = kOcrPowerUpDone | kOcrHcsCcs | kOcrS18r | kOcrVoltage3v2To3v4;
    const UhsCapabilities eval_sdr104 = EvaluateUhsCapabilities(uhs_caps, s18a_ocr, quirk::kNone);
    EXPECT_TRUE(eval_sdr104.can_switch_1v8);
    EXPECT_TRUE(eval_sdr104.supports_sdr104);
    EXPECT_TRUE(eval_sdr104.supports_ddr50);
    EXPECT_TRUE(eval_sdr104.tuning_required_sdr50);
    EXPECT_EQ(eval_sdr104.best_mode, SdhciSpeedMode::UhsSdr104);
    EXPECT_EQ(eval_sdr104.best_clock_khz, 208000u);

    // Quirk kNo1v8Signaling forces fallback to 3.3V HighSpeed.
    const UhsCapabilities eval_no1v8 = EvaluateUhsCapabilities(uhs_caps, s18a_ocr, quirk::kNo1v8Signaling);
    EXPECT_FALSE(eval_no1v8.can_switch_1v8);
    EXPECT_EQ(eval_no1v8.best_mode, SdhciSpeedMode::HighSpeed);

    // DDR50-only controller selects UhsDdr50.
    Capabilities ddr_caps{};
    EXPECT_EQ(DecodeCapabilities(raw_uhs_cap0, cap1::kDdr50Support, spec_ver::kV420, &ddr_caps), SdhciStatus::Ok);
    const UhsCapabilities eval_ddr = EvaluateUhsCapabilities(ddr_caps, s18a_ocr, quirk::kNone);
    EXPECT_TRUE(eval_ddr.can_switch_1v8);
    EXPECT_EQ(eval_ddr.best_mode, SdhciSpeedMode::UhsDdr50);
    EXPECT_EQ(eval_ddr.best_clock_khz, 50000u);

    // Full CMD11 1.8V voltage switch success path.
    regfile = {};
    regfile.cap0 = raw_uhs_cap0;
    regfile.cap1 = raw_uhs_cap1;
    regfile.host_ver = spec_ver::kV420;
    regfile.clk_ctrl = clock_ctrl::kIntClkEn | clock_ctrl::kIntClkStable | clock_ctrl::kSdClkEn;
    regfile.present_state =
        present_state::kCardInserted | present_state::kCardStateStable | present_state::kDat3To0LineMask;

    SdhciController uhs_ctrl{};
    EXPECT_EQ(ProbeController(&uhs_ctrl, &mock_ops), SdhciStatus::Ok);
    uhs_ctrl.card.ocr = s18a_ocr;
    const UhsVoltageSwitchResult sw_ok = ExecuteUhsVoltageSwitch(&uhs_ctrl, quirk::kNone);
    EXPECT_EQ(sw_ok.status, SdhciStatus::Ok);
    EXPECT_EQ(sw_ok.reached_stage, UhsSwitchStage::Complete);
    EXPECT_TRUE(sw_ok.signaling_1v8_active);
    EXPECT_EQ(sw_ok.negotiated_mode, SdhciSpeedMode::UhsSdr104);
    EXPECT_TRUE((regfile.host_ctrl2 & host_ctrl2::kSignaling1v8En) != 0u);

    // Failure path: card refuses to pull DAT[3:0] low after CMD11.
    regfile.dat_drops_on_clk_stop = false;
    regfile.present_state = present_state::kCardInserted | present_state::kDat3To0LineMask;
    const UhsVoltageSwitchResult sw_fail = ExecuteUhsVoltageSwitch(&uhs_ctrl, quirk::kNone);
    EXPECT_EQ(sw_fail.status, SdhciStatus::VoltageMismatch);
    EXPECT_EQ(sw_fail.reached_stage, UhsSwitchStage::Failed);
}

// ---------------------------------------------------------------------------
// 4. Bluetooth btusb Vendor Patch Table & btuart H:4 / H:5 / Baud FSM
// ---------------------------------------------------------------------------
void TestBluetoothTransportsWave23()
{
    using namespace duetos::drivers::usb;
    using namespace duetos::net::bluetooth::uart;

    // btusb vendor/device classification across all 4 vendors + unknown fallback.
    EXPECT_TRUE(BtusbKnownDeviceCount() >= 20u);
    BtusbDeviceMatch m{};

    EXPECT_TRUE(BtusbClassifyDevice(kBtusbVendorIntel, 0x0033u, &m));
    EXPECT_EQ(m.family, BtusbVendorFamily::Intel);
    EXPECT_EQ(m.fw_format, BtusbFwFormat::IntelTlv);
    EXPECT_TRUE(m.requires_firmware);

    EXPECT_TRUE(BtusbClassifyDevice(kBtusbVendorRealtek, 0xB85Bu, &m));
    EXPECT_EQ(m.family, BtusbVendorFamily::Realtek);
    EXPECT_EQ(m.fw_format, BtusbFwFormat::RtlFw);

    EXPECT_TRUE(BtusbClassifyDevice(kBtusbVendorImcRealtek, 0x3557u, &m));
    EXPECT_EQ(m.family, BtusbVendorFamily::Realtek);
    EXPECT_EQ(m.fw_format, BtusbFwFormat::RtlFw);

    EXPECT_TRUE(BtusbClassifyDevice(kBtusbVendorMediaTek, 0x7922u, &m));
    EXPECT_EQ(m.family, BtusbVendorFamily::MediaTek);
    EXPECT_EQ(m.fw_format, BtusbFwFormat::MtkRomPatch);
    EXPECT_TRUE(m.uses_bulk_fw_download);

    EXPECT_TRUE(BtusbClassifyDevice(kBtusbVendorQualcomm, 0xE300u, &m));
    EXPECT_EQ(m.family, BtusbVendorFamily::Qualcomm);
    EXPECT_EQ(m.fw_format, BtusbFwFormat::QcaRampatch);

    EXPECT_FALSE(BtusbClassifyDevice(0x0A12u, 0x0001u, &m));
    EXPECT_EQ(m.family, BtusbVendorFamily::Generic);
    EXPECT_FALSE(m.requires_firmware);

    // Intel_TLV envelope parse + multi-chunk patch-step state machine.
    u8 intel_blob[300] = {};
    // Header: "ITLV" + fw_ver=0x01020304 + tlv_count=1 + hdr_bytes=16 + 1 TLV (type=1, len=2, val={0xAA, 0xBB}).
    intel_blob[0] = 'I';
    intel_blob[1] = 'T';
    intel_blob[2] = 'L';
    intel_blob[3] = 'V';
    intel_blob[4] = 0x04u;
    intel_blob[5] = 0x03u;
    intel_blob[6] = 0x02u;
    intel_blob[7] = 0x01u;
    intel_blob[8] = 1u;
    intel_blob[10] = 16u;
    intel_blob[12] = 0x01u;
    intel_blob[13] = 0x02u;
    intel_blob[14] = 0xAAu;
    intel_blob[15] = 0xBBu;
    for (u32 i = 16u; i < sizeof(intel_blob); ++i)
    {
        intel_blob[i] = static_cast<u8>(i & 0xFFu);
    }

    const u32 intel_sz = static_cast<u32>(sizeof(intel_blob));
    EXPECT_TRUE(BtusbClassifyDevice(kBtusbVendorIntel, 0x0032u, &m));
    BtusbFwPatchState st{};
    BtusbFwPatchInit(&st, m);
    EXPECT_EQ(st.phase, BtusbFwPhase::QueryVersion);
    EXPECT_TRUE(BtusbFwPatchLoadBuffer(&st, intel_blob, intel_sz));
    EXPECT_EQ(st.phase, BtusbFwPhase::StreamingChunks);
    EXPECT_EQ(st.envelope.fw_version, 0x01020304u);
    EXPECT_EQ(st.envelope.patch_count, 1u);
    EXPECT_EQ(st.total_chunks, 2u); // 284 bytes / 252 = 2 chunks

    u8 hci_cmd[260] = {};
    const u32 hci_cap = static_cast<u32>(sizeof(hci_cmd));
    const u32 c1 = BtusbFwPatchNextChunk(&st, intel_blob, intel_sz, hci_cmd, hci_cap);
    EXPECT_EQ(c1, 4u + 252u);
    EXPECT_EQ(hci_cmd[0], 0x09u);
    EXPECT_EQ(hci_cmd[1], 0xFCu);
    EXPECT_EQ(hci_cmd[3], 0x01u);
    EXPECT_TRUE(BtusbFwPatchAckChunk(&st, 0u));
    EXPECT_EQ(st.phase, BtusbFwPhase::StreamingChunks);

    const u32 c2 = BtusbFwPatchNextChunk(&st, intel_blob, intel_sz, hci_cmd, hci_cap);
    EXPECT_EQ(c2, 4u + 32u);
    EXPECT_TRUE(BtusbFwPatchAckChunk(&st, 0u));
    EXPECT_EQ(st.phase, BtusbFwPhase::WaitingReset);
    EXPECT_TRUE(BtusbFwPatchCompleteReset(&st, 0u));
    EXPECT_EQ(st.phase, BtusbFwPhase::Complete);

    // Realtek RTL_FW "Realtech" envelope + final-chunk 0x80 marker.
    u8 rtl_blob[40] = {};
    const u32 rtl_sz = static_cast<u32>(sizeof(rtl_blob));
    std::memcpy(rtl_blob, "Realtech", 8u);
    rtl_blob[8] = 0x10u;
    rtl_blob[12] = 2u; // num_patches
    EXPECT_TRUE(BtusbClassifyDevice(kBtusbVendorRealtek, 0xB85Bu, &m));
    BtusbFwPatchInit(&st, m);
    EXPECT_TRUE(BtusbFwPatchLoadBuffer(&st, rtl_blob, rtl_sz));
    const u32 rc = BtusbFwPatchNextChunk(&st, rtl_blob, rtl_sz, hci_cmd, hci_cap);
    EXPECT_EQ(rc, 4u + 26u);
    EXPECT_EQ(hci_cmd[0], 0x20u);
    EXPECT_EQ(hci_cmd[1], 0xFCu);
    EXPECT_EQ(hci_cmd[3], 0x80u); // chunk 0 with final-fragment bit 7 set

    // Corrupt envelope rejected cleanly.
    rtl_blob[0] = 'X';
    BtusbFwEnvelopeInfo bad_env{};
    EXPECT_FALSE(BtusbParseFwEnvelope(BtusbFwFormat::RtlFw, rtl_blob, rtl_sz, &bad_env));

    // btuart H:4 framing: Event + ACL packet byte-by-byte reassembly.
    static H4RxParser h4_rx{};
    static H4Packet h4_pkt{};
    H4RxReset(&h4_rx);

    const u8 evt_payload[6] = {0x0Eu, 4u, 1u, 0x03u, 0x0Cu, 0x00u}; // Command_Complete(HCI_Reset)
    u8 h4_wire[32] = {};
    const usize h4_evt_len = H4EncodeFrame(kH4Evt, evt_payload, sizeof(evt_payload), h4_wire, sizeof(h4_wire));
    EXPECT_EQ(h4_evt_len, 7u);
    H4FeedResult r4 = H4FeedResult::NeedMore;
    for (usize i = 0u; i < h4_evt_len; ++i)
    {
        r4 = H4RxFeedByte(&h4_rx, h4_wire[i], &h4_pkt);
    }
    EXPECT_EQ(r4, H4FeedResult::PacketReady);
    EXPECT_EQ(h4_pkt.type, kH4Evt);
    EXPECT_EQ(h4_pkt.length, 6u);
    EXPECT_EQ(h4_pkt.payload[0], 0x0Eu);

    // Invalid H:4 packet indicator byte rejected safely.
    EXPECT_EQ(H4RxFeedByte(&h4_rx, 0x99u, &h4_pkt), H4FeedResult::InvalidType);
    EXPECT_EQ(h4_rx.invalid_types, 1u);

    // btuart H:5 Three-Wire SLIP + CRC-16-CCITT reassembly with escaped 0xC0/0xDB bytes.
    static H5RxParser h5_rx{};
    static H5Packet h5_pkt{};
    H5RxReset(&h5_rx, false);

    H5Header h5_hdr{};
    h5_hdr.seq = 5u;
    h5_hdr.ack = 2u;
    h5_hdr.data_integrity = true;
    h5_hdr.reliable = true;
    h5_hdr.pkt_type = kH5TypeAcl;
    h5_hdr.payload_len = 8u;
    const u8 h5_body[8] = {0x40u, 0x20u, 0x04u, 0x00u, kSlipEnd, kSlipEsc, 0x11u, 0x22u};
    u8 slip_wire[64] = {};
    const usize slip_len = H5EncodeSlipFrame(h5_hdr, h5_body, sizeof(h5_body), slip_wire, sizeof(slip_wire), false);
    EXPECT_TRUE(slip_len >= 18u); // 2 delimiters + 4 hdr + 8 body + 2 escapes + 2 crc
    EXPECT_EQ(slip_wire[0], kSlipEnd);
    EXPECT_EQ(slip_wire[slip_len - 1u], kSlipEnd);

    H5FeedResult r5 = H5FeedResult::NeedMore;
    for (usize i = 0u; i < slip_len; ++i)
    {
        r5 = H5RxFeedByte(&h5_rx, slip_wire[i], &h5_pkt);
    }
    EXPECT_EQ(r5, H5FeedResult::PacketReady);
    EXPECT_EQ(h5_pkt.hdr.seq, 5u);
    EXPECT_EQ(h5_pkt.hdr.ack, 2u);
    EXPECT_TRUE(h5_pkt.hdr.data_integrity);
    EXPECT_TRUE(h5_pkt.hdr.reliable);
    EXPECT_EQ(h5_pkt.hdr.pkt_type, kH5TypeAcl);
    EXPECT_EQ(h5_pkt.hdr.payload_len, 8u);
    EXPECT_EQ(std::memcmp(h5_pkt.payload, h5_body, sizeof(h5_body)), 0);

    // Corrupt a payload byte -> CRC-16 integrity check catches it (`BadCrc`).
    u8 bad_crc_wire[64] = {};
    std::memcpy(bad_crc_wire, slip_wire, slip_len);
    bad_crc_wire[6] ^= 0x01u;
    r5 = H5FeedResult::NeedMore;
    for (usize i = 0u; i < slip_len; ++i)
    {
        r5 = H5RxFeedByte(&h5_rx, bad_crc_wire[i], &h5_pkt);
    }
    EXPECT_EQ(r5, H5FeedResult::BadCrc);
    EXPECT_EQ(h5_rx.bad_crc, 1u);

    // Corrupt header byte -> header checksum catches it (`BadHeaderChecksum`).
    u8 bad_hdr_wire[64] = {};
    std::memcpy(bad_hdr_wire, slip_wire, slip_len);
    bad_hdr_wire[1] ^= 0x01u;
    r5 = H5FeedResult::NeedMore;
    for (usize i = 0u; i < slip_len; ++i)
    {
        r5 = H5RxFeedByte(&h5_rx, bad_hdr_wire[i], &h5_pkt);
    }
    EXPECT_EQ(r5, H5FeedResult::BadHeaderChecksum);
    EXPECT_EQ(h5_rx.bad_hdr_csum, 1u);

    // H:5 Link Control SYNC frame round-trip.
    const usize sync_len = H5BuildLinkControlFrame(H5LinkControlKind::Sync, 0u, slip_wire, sizeof(slip_wire));
    EXPECT_TRUE(sync_len >= 8u);
    r5 = H5FeedResult::NeedMore;
    for (usize i = 0u; i < sync_len; ++i)
    {
        r5 = H5RxFeedByte(&h5_rx, slip_wire[i], &h5_pkt);
    }
    EXPECT_EQ(r5, H5FeedResult::PacketReady);
    EXPECT_EQ(h5_pkt.hdr.pkt_type, kH5TypeLinkControl);
    EXPECT_EQ(h5_pkt.payload[0], 0x01u);
    EXPECT_EQ(h5_pkt.payload[1], 0x7Eu);

    // Baud-rate negotiation state machine for Intel, Broadcom, and Realtek.
    BtUartBaudNegotiator neg{};
    u8 baud_cmd[16] = {};
    const u32 baud_cap = static_cast<u32>(sizeof(baud_cmd));

    BtUartBaudInit(&neg, BtUartVendor::Intel, 115200u, 3000000u);
    EXPECT_EQ(BtUartBaudStart(&neg, baud_cmd, baud_cap), 4u);
    EXPECT_EQ(baud_cmd[0], 0x06u);
    EXPECT_EQ(baud_cmd[1], 0xFCu);
    EXPECT_EQ(baud_cmd[3], 0x0Du); // 3 Mbps Intel code
    EXPECT_EQ(neg.phase, BtUartBaudPhase::WaitingAck);
    EXPECT_TRUE(BtUartBaudOnCommandComplete(&neg, kHciOpIntelSetBaud, 0x00u));
    EXPECT_EQ(neg.phase, BtUartBaudPhase::HostReconfigured);
    EXPECT_TRUE(BtUartBaudOnHostClockSwitched(&neg, true));
    EXPECT_EQ(neg.phase, BtUartBaudPhase::Complete);
    EXPECT_EQ(neg.active_baud, 3000000u);

    BtUartBaudInit(&neg, BtUartVendor::Broadcom, 115200u, 921600u);
    EXPECT_EQ(BtUartBaudStart(&neg, baud_cmd, baud_cap), 9u);
    EXPECT_EQ(baud_cmd[0], 0x18u);
    EXPECT_EQ(baud_cmd[1], 0xFCu);
    EXPECT_TRUE(BtUartBaudOnCommandComplete(&neg, kHciOpBcmUpdateBaud, 0x00u));
    EXPECT_TRUE(BtUartBaudOnHostClockSwitched(&neg, true));
    EXPECT_EQ(neg.active_baud, 921600u);

    BtUartBaudInit(&neg, BtUartVendor::Realtek, 115200u, 1500000u);
    EXPECT_EQ(BtUartBaudStart(&neg, baud_cmd, baud_cap), 7u);
    EXPECT_EQ(baud_cmd[0], 0x17u);
    EXPECT_EQ(baud_cmd[1], 0xFCu);
    EXPECT_FALSE(BtUartBaudOnCommandComplete(&neg, kHciOpRtlUpdateBaud, 0x12u)); // error status
    EXPECT_EQ(neg.phase, BtUartBaudPhase::Failed);
}

// ---------------------------------------------------------------------------
// 5. UVC Isochronous Reassembler & USB Printer Pipe Framing Hooks
// ---------------------------------------------------------------------------
struct CapturedUvcFrames
{
    u32 count = 0u;
    u32 last_len = 0u;
    u32 last_pts = 0u;
    bool last_fid = false;
    u8 last_data[128]{};
};

void OnUvcFrameCommit(void* ctx, const u8* data, u32 len, const duetos::drivers::usb::uvc::UvcCompletedFrameMeta& meta)
{
    auto* cap = static_cast<CapturedUvcFrames*>(ctx);
    ++cap->count;
    cap->last_len = len;
    cap->last_pts = meta.pts;
    cap->last_fid = meta.fid;
    const u32 copy_n = (len < sizeof(cap->last_data)) ? len : static_cast<u32>(sizeof(cap->last_data));
    std::memcpy(cap->last_data, data, copy_n);
}

struct MockPrinterBus
{
    u8 port_status_byte = 0x18u; // Selected | Not Error
    bool fail_bulk_out = false;
    u32 bulk_out_calls = 0u;
    u32 bulk_out_bytes = 0u;
    u32 soft_resets = 0u;
    u8 last_bulk_out[64]{};
};

bool MockPrinterCtrlIn(void* ctx, u8, const duetos::drivers::usb::printer::UsbPrinterControlSetup& setup, u8* out_buf,
                       usize out_cap, usize* actual_len)
{
    using namespace duetos::drivers::usb::printer;
    auto* bus = static_cast<MockPrinterBus*>(ctx);
    if (setup.b_request == kReqGetPortStatus)
    {
        if (out_cap < 1u)
            return false;
        out_buf[0] = bus->port_status_byte;
        *actual_len = 1u;
        return true;
    }
    if (setup.b_request == kReqGetDeviceId)
    {
        const char id_str[] = "MFG:DuetPrint;MDL:Laser 4000;CMD:PCL6;CLS:PRINTER;";
        const usize str_len = std::strlen(id_str);
        const usize total = 2u + str_len;
        if (out_cap < total)
            return false;
        out_buf[0] = static_cast<u8>((total >> 8u) & 0xFFu);
        out_buf[1] = static_cast<u8>(total & 0xFFu);
        std::memcpy(out_buf + 2u, id_str, str_len);
        *actual_len = total;
        return true;
    }
    return false;
}

bool MockPrinterCtrlOut(void* ctx, u8, const duetos::drivers::usb::printer::UsbPrinterControlSetup& setup)
{
    auto* bus = static_cast<MockPrinterBus*>(ctx);
    if (setup.b_request == duetos::drivers::usb::printer::kReqSoftReset)
    {
        ++bus->soft_resets;
        bus->port_status_byte = 0x18u;
        return true;
    }
    return false;
}

bool MockPrinterBulkOut(void* ctx, u8, u8, const u8* data, usize len, usize* transferred)
{
    auto* bus = static_cast<MockPrinterBus*>(ctx);
    if (bus->fail_bulk_out)
    {
        *transferred = 0u;
        return false;
    }
    ++bus->bulk_out_calls;
    bus->bulk_out_bytes += static_cast<u32>(len);
    const usize copy_n = (len < sizeof(bus->last_bulk_out)) ? len : sizeof(bus->last_bulk_out);
    std::memcpy(bus->last_bulk_out, data, copy_n);
    *transferred = len;
    return true;
}

bool MockPrinterBulkIn(void*, u8, u8, u8* out_buf, usize out_cap, usize* received)
{
    const char msg[] = "STATUS:ONLINE";
    const usize n = std::strlen(msg);
    if (out_cap < n)
        return false;
    std::memcpy(out_buf, msg, n);
    *received = n;
    return true;
}

void TestUvcAndPrinterPipeFramingWave23()
{
    using namespace duetos::drivers::usb::uvc;
    using namespace duetos::drivers::usb::printer;

    // UVC Isochronous microframe reassembler: 2 microframes + zero-length + EOF flush.
    u8 staging[64] = {};
    UvcIsoReassembler reasm{};
    CapturedUvcFrames cap{};
    IsoReassemblerInit(&reasm, staging, sizeof(staging), &OnUvcFrameCommit, &cap);

    // Microframe 1: FID=0, PTS=0x11223344, payload "ABCD" (6-byte header + 4-byte payload).
    const u8 mf1[10] = {6u, kPayloadHdrPts | kPayloadHdrEoh, 0x44u, 0x33u, 0x22u, 0x11u, 'A', 'B', 'C', 'D'};
    EXPECT_EQ(IsoReassemblerIngestMicroframe(&reasm, mf1, sizeof(mf1)), UvcIsoIngestResult::Ok);
    EXPECT_EQ(IsoReassemblerIngestMicroframe(&reasm, nullptr, 0u), UvcIsoIngestResult::ZeroLength);
    EXPECT_EQ(reasm.zero_length_microframes, 1u);

    // Microframe 2: FID=0, EOF=1, payload "EF" -> commits "ABCDEF".
    const u8 mf2[4] = {2u, kPayloadHdrEof | kPayloadHdrEoh, 'E', 'F'};
    EXPECT_EQ(IsoReassemblerIngestMicroframe(&reasm, mf2, sizeof(mf2)), UvcIsoIngestResult::FrameCommitted);
    EXPECT_EQ(cap.count, 1u);
    EXPECT_EQ(cap.last_len, 6u);
    EXPECT_EQ(cap.last_pts, 0x11223344u);
    EXPECT_FALSE(cap.last_fid);
    EXPECT_EQ(std::memcmp(cap.last_data, "ABCDEF", 6u), 0);

    // Frame 2 with ERR bit set -> dropped cleanly without committing.
    const u8 mf_err[5] = {2u, kPayloadHdrFid | kPayloadHdrErr | kPayloadHdrEof | kPayloadHdrEoh, 'X', 'Y', 'Z'};
    EXPECT_EQ(IsoReassemblerIngestMicroframe(&reasm, mf_err, sizeof(mf_err)), UvcIsoIngestResult::ErrorDropped);
    EXPECT_EQ(cap.count, 1u);
    EXPECT_EQ(reasm.frames_dropped_err, 1u);

    // Frame 3 without EOF, followed by FID toggle -> implicit flush of Frame 3 on FID toggle!
    const u8 mf3[5] = {2u, kPayloadHdrEoh, '1', '2', '3'}; // FID=0
    EXPECT_EQ(IsoReassemblerIngestMicroframe(&reasm, mf3, sizeof(mf3)), UvcIsoIngestResult::Ok);
    const u8 mf4[4] = {2u, kPayloadHdrFid | kPayloadHdrEof | kPayloadHdrEoh, '9', '8'}; // FID=1, EOF=1
    EXPECT_EQ(IsoReassemblerIngestMicroframe(&reasm, mf4, sizeof(mf4)), UvcIsoIngestResult::FrameCommitted);
    EXPECT_EQ(cap.count, 3u); // Frame 3 flushed on FID toggle + Frame 4 flushed on EOF!
    EXPECT_EQ(cap.last_len, 2u);
    EXPECT_TRUE(cap.last_fid);
    EXPECT_EQ(std::memcmp(cap.last_data, "98", 2u), 0);

    // Overflow frame (> 64 bytes) dropped cleanly.
    u8 big_mf[70] = {};
    big_mf[0] = 2u;
    big_mf[1] = kPayloadHdrEof | kPayloadHdrEoh;
    EXPECT_EQ(IsoReassemblerIngestMicroframe(&reasm, big_mf, sizeof(big_mf)), UvcIsoIngestResult::OverflowDropped);
    EXPECT_EQ(reasm.frames_dropped_overflow, 1u);

    // Decoupled isochronous transport polling hook feeds microframes directly.
    struct MockIsoFeed
    {
        u32 idx = 0u;
    } iso_feed{};
    auto poll_iso = [](void* ctx, u8 ep, u8* out_buf, usize out_cap, usize* out_len) -> bool
    {
        auto* f = static_cast<MockIsoFeed*>(ctx);
        if (ep != 0x81u || f->idx >= 1u || out_cap < 5u)
            return false;
        ++f->idx;
        out_buf[0] = 2u;
        out_buf[1] = kPayloadHdrEof | kPayloadHdrEoh;
        out_buf[2] = 'O';
        out_buf[3] = 'K';
        *out_len = 4u;
        return true;
    };
    IsoReassemblerSetTransport(&reasm, 0x81u, UvcIsoTransportOps{&iso_feed, poll_iso});
    u8 iso_scratch[16] = {};
    EXPECT_EQ(IsoReassemblerPollTransport(&reasm, iso_scratch, sizeof(iso_scratch), 4u), 1u);
    EXPECT_EQ(cap.count, 4u);
    EXPECT_EQ(std::memcmp(cap.last_data, "OK", 2u), 0);

    // USB Printer Bulk-Out/In & IEEE 1284 status polling framing hooks.
    const UsbPrinterControlSetup id_setup = BuildGetDeviceIdSetup(0u, 1u, 2u, 256u);
    EXPECT_EQ(id_setup.bm_request_type, kReqTypeClassInterfaceIn);
    EXPECT_EQ(id_setup.b_request, kReqGetDeviceId);
    EXPECT_EQ(id_setup.w_index, 0x0102u);

    UsbPrinterDescriptorInfo pdesc{};
    pdesc.valid = true;
    pdesc.config_value = 1u;
    pdesc.interface_num = 1u;
    pdesc.alt_setting = 0u;
    pdesc.protocol = kProtoBidirectional;
    pdesc.ep_bulk_out = 0x02u;
    pdesc.ep_bulk_out_mps = 64u;
    pdesc.ep_bulk_in = 0x82u;
    pdesc.ep_bulk_in_mps = 64u;

    static UsbPrinterSession psess{};
    EXPECT_TRUE(SessionAttach(&psess, 3u, pdesc));

    MockPrinterBus pbus{};
    const UsbPrinterTransportOps pops{&pbus, &MockPrinterCtrlIn, &MockPrinterCtrlOut, &MockPrinterBulkOut,
                                      &MockPrinterBulkIn};
    UsbPrinterPipeHost phost{};
    PipeHostInit(&phost, &psess, pops);

    u8 scratch[128] = {};
    EXPECT_TRUE(PipeHostFetchDeviceId(&phost, scratch, sizeof(scratch)));
    EXPECT_TRUE(psess.device_id.valid);
    EXPECT_STREQ(psess.device_id.mfg, "DuetPrint");
    EXPECT_STREQ(psess.device_id.mdl, "Laser 4000");

    // Enqueue a print job, test Paper Empty pause via GET_PORT_STATUS, then resume + backpressure retention.
    const u8 job_data[] = "HELLO-DUETOS-PRINTER";
    u32 enq = 0u;
    EXPECT_TRUE(SessionEnqueueJobData(&psess, 42u, job_data, sizeof(job_data) - 1u, true, &enq));
    EXPECT_EQ(enq, 1u);

    pbus.port_status_byte = kPortStatusPaperEmpty | kPortStatusSelected | kPortStatusNotError;
    EXPECT_TRUE(PipeHostPollPortStatus(&phost));
    EXPECT_FALSE(psess.port_status.IsReady());
    u32 sent = 0u;
    EXPECT_EQ(PipeHostPumpBulkOut(&phost, 4u, &sent), PrintDequeueResult::PrinterNotReady);
    EXPECT_EQ(sent, 0u);
    EXPECT_EQ(psess.queue_count, 1u);

    // Clear paper-empty, inject transient bulk-out failure -> chunk retained!
    pbus.port_status_byte = kPortStatusSelected | kPortStatusNotError;
    EXPECT_TRUE(PipeHostPollPortStatus(&phost));
    pbus.fail_bulk_out = true;
    EXPECT_EQ(PipeHostPumpBulkOut(&phost, 4u, &sent), PrintDequeueResult::PrinterNotReady);
    EXPECT_EQ(psess.queue_count, 1u);
    EXPECT_EQ(phost.bulk_out_err, 1u);

    // Clear bulk-out failure -> chunk transmits cleanly.
    pbus.fail_bulk_out = false;
    EXPECT_EQ(PipeHostPumpBulkOut(&phost, 4u, &sent), PrintDequeueResult::Ok);
    EXPECT_EQ(sent, 1u);
    EXPECT_EQ(psess.queue_count, 0u);
    EXPECT_EQ(pbus.bulk_out_calls, 1u);

    // Poll bidirectional Bulk-IN backchannel status + SOFT_RESET.
    EXPECT_TRUE(PipeHostPollBackchannel(&phost, scratch, sizeof(scratch)));
    EXPECT_STREQ(psess.last_backchannel, "STATUS:ONLINE");
    EXPECT_TRUE(PipeHostSoftReset(&phost));
    EXPECT_EQ(pbus.soft_resets, 1u);
}

} // namespace

int main()
{
    TestUasProtocol();
    TestMscScsiWave23();
    TestSdhciAndRtsxWave23();
    TestBluetoothTransportsWave23();
    TestUvcAndPrinterPipeFramingWave23();
    return ::duetos_host_test::finish_main("test_usb_storage_bt_wave23");
}
