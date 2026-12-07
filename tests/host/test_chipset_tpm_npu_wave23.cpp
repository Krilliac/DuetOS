// test_chipset_tpm_npu_wave23.cpp — hosted ASan+UBSan & MSVC /W4 /WX tests
// for Wave 23 Track 11:
//   1. Motherboard Chipset SMBus (Intel i801 / AMD PIIX4) & DesignWare I2C
//      classification, status decoding, hardware-safety address/write gates,
//      IC_CON/IC_TAR/IC_DATA_CMD/IC_STATUS framing, and read-only capability probe.
//   2. TPM 2.0 CRB hardened locality acquisition, Ready/Idle transition timeouts,
//      error/stuck-start recovery, sealing-only refusal, TPM2_GetCapability
//      (TPM_CAP_TPM_PROPERTIES + TPM_CAP_PCRS), and AMD fTPM / Intel PTT /
//      Infineon / Nuvoton manufacturer decoding.
//   3. 2024-2026 NPU PCI ID breadth (Intel Meteor/Arrow/Lunar/Panther Lake,
//      AMD Phoenix/Hawk Point Ryzen 7 255 & Strix/Krackan XDNA2) and
//      firmware/ring workload execution gating.
//   4. I2C-HID v1.0 30-byte HID_DESC parser, length-prefixed INPUT report
//      extraction, reset sentinel handling, command framing, and fixed/dynamic
//      TouchpadPtpDecode bridge into TouchpadTracker + CompositorGestureTranslator.
//
// Linked production kernel TUs:
//   - kernel/drivers/pci/smbus_i2c.cpp
//   - kernel/drivers/tpm/tpm.cpp
//   - kernel/drivers/tpm/tpm_crb.cpp
//   - kernel/drivers/npu/npu.cpp
//   - kernel/drivers/input/touchpad.cpp
//   - kernel/drivers/input/touchpad_hid.cpp
//   - kernel/drivers/input/touchpad_ptp.cpp
//   - kernel/crypto/sha1.cpp
//   - kernel/crypto/sha256.cpp
//   - kernel/crypto/hmac.cpp

#include "crypto_host_shims.h"
#include "host_test_helper.h"

#include "drivers/input/touchpad_ptp.h"
#include "drivers/npu/npu.h"
#include "drivers/pci/smbus_i2c.h"
#include "drivers/tpm/tpm.h"
#include "drivers/tpm/tpm_crb.h"
#include "drivers/tpm/tpm_wire.h"
#include "sync/spinlock.h"

#include <cstring>
#include <string>

namespace duetos::sync
{

IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0u};
}

void SpinLockRelease(SpinLock&, IrqFlags) {}

} // namespace duetos::sync

namespace
{

using namespace duetos_host_test;
namespace pci = duetos::drivers::pci;
namespace tpm = duetos::drivers::tpm;
namespace crb = duetos::drivers::tpm::crb;
namespace wire = duetos::drivers::tpm::wire;
namespace npu = duetos::drivers::npu;
namespace tp = duetos::drivers::input::touchpad;

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::usize;
using duetos::core::ErrorCode;
using duetos::core::Result;

// ---------------------------------------------------------------------------
// 1. SMBus & DesignWare I2C Tests
// ---------------------------------------------------------------------------

struct MockDwRegs
{
    u32 comp_type = pci::dw_i2c_reg::kCompTypeExpected;
    u32 comp_version = 0x3132312Au;
    u32 comp_param1 = 0x001F1F8Au; // 32b APB, Fast, encoded=1, RX=32, TX=32
    u32 ic_con = 0x65u;
    u32 ic_status = pci::dw_i2c_reg::kStatusTfnf | pci::dw_i2c_reg::kStatusTfe;
    u32 reads = 0u;
};

u32 MockDwRead32(void* ctx, u32 offset)
{
    auto* r = static_cast<MockDwRegs*>(ctx);
    ++r->reads;
    switch (offset)
    {
    case pci::dw_i2c_reg::kIcCompType:
        return r->comp_type;
    case pci::dw_i2c_reg::kIcCompVersion:
        return r->comp_version;
    case pci::dw_i2c_reg::kIcCompParam1:
        return r->comp_param1;
    case pci::dw_i2c_reg::kIcCon:
        return r->ic_con;
    case pci::dw_i2c_reg::kIcStatus:
        return r->ic_status;
    default:
        return 0u;
    }
}

void TestSmbusAndDesignWareI2c()
{
    // PCI controller classification
    EXPECT_EQ(pci::ClassifyBusController(pci::kSmbusVendorIntel, 0x7A23u, 0x0Cu, 0x05u, 0x00u),
              pci::BusControllerKind::IntelI801Smbus);
    EXPECT_EQ(pci::ClassifyBusController(pci::kSmbusVendorAmd, 0x790Bu, 0x0Cu, 0x05u, 0x00u),
              pci::BusControllerKind::AmdPiix4Smbus);
    EXPECT_EQ(pci::ClassifyBusController(pci::kSmbusVendorIntel, 0x7E78u, 0x0Cu, 0x80u, 0x00u),
              pci::BusControllerKind::IntelLpssDesignWareI2c);
    EXPECT_EQ(pci::ClassifyBusController(pci::kSmbusVendorAmd, 0x15E6u, 0x0Cu, 0x80u, 0x00u),
              pci::BusControllerKind::AmdDesignWareI2c);
    // Reject non-SMBus/non-I2C subclasses, unknown vendors, and PCI bridges.
    EXPECT_EQ(pci::ClassifyBusController(pci::kSmbusVendorIntel, 0x7A23u, 0x0Cu, 0x03u, 0x30u),
              pci::BusControllerKind::Unknown);
    EXPECT_EQ(pci::ClassifyBusController(0x10DEu, 0x0001u, 0x0Cu, 0x05u, 0x00u), pci::BusControllerKind::Unknown);
    EXPECT_EQ(pci::ClassifyBusController(pci::kSmbusVendorIntel, 0x7A23u, 0x0Cu, 0x05u, 0x00u, 0x01u),
              pci::BusControllerKind::Unknown);

    // SMBus HST_STS decoding & priority ordering
    const pci::SmbusStatusDecoded idle = pci::DecodeSmbusStatus(0x00u, true);
    EXPECT_EQ(idle.state, pci::SmbusTxState::Idle);
    EXPECT_FALSE(idle.error_any);

    const pci::SmbusStatusDecoded busy = pci::DecodeSmbusStatus(pci::smbus_reg::kStsHostBusy, true);
    EXPECT_EQ(busy.state, pci::SmbusTxState::Busy);

    const pci::SmbusStatusDecoded done = pci::DecodeSmbusStatus(
        pci::smbus_reg::kStsIntr | pci::smbus_reg::kStsInuse | pci::smbus_reg::kStsByteDone, true);
    EXPECT_EQ(done.state, pci::SmbusTxState::Complete);
    EXPECT_TRUE(done.inuse);
    EXPECT_TRUE(done.byte_done);

    // PIIX4 masks i801-only upper status bits.
    const pci::SmbusStatusDecoded piix_done = pci::DecodeSmbusStatus(
        pci::smbus_reg::kStsIntr | pci::smbus_reg::kStsInuse | pci::smbus_reg::kStsSmbalert, false);
    EXPECT_EQ(piix_done.state, pci::SmbusTxState::Complete);
    EXPECT_FALSE(piix_done.inuse);
    EXPECT_FALSE(piix_done.smbalert);

    const pci::SmbusStatusDecoded dev_err =
        pci::DecodeSmbusStatus(pci::smbus_reg::kStsDevErr | pci::smbus_reg::kStsHostBusy, true);
    EXPECT_EQ(dev_err.state, pci::SmbusTxState::DeviceError);
    EXPECT_TRUE(dev_err.error_any);

    const pci::SmbusStatusDecoded bus_err =
        pci::DecodeSmbusStatus(pci::smbus_reg::kStsBusErr | pci::smbus_reg::kStsDevErr, true);
    EXPECT_EQ(bus_err.state, pci::SmbusTxState::BusCollision);

    const pci::SmbusStatusDecoded failed =
        pci::DecodeSmbusStatus(pci::smbus_reg::kStsFailed | pci::smbus_reg::kStsBusErr, true);
    EXPECT_EQ(failed.state, pci::SmbusTxState::Failed);

    const pci::SmbusStatusDecoded absent = pci::DecodeSmbusStatus(0xFFu, true);
    EXPECT_EQ(absent.state, pci::SmbusTxState::Absent);
    EXPECT_TRUE(absent.error_any);

    // Hardware-safety address classification & non-destructive write refusals
    EXPECT_EQ(pci::ClassifySmbusAddress(0x00u), pci::SmbusAddrClass::ReservedInvalid);
    EXPECT_EQ(pci::ClassifySmbusAddress(0x78u), pci::SmbusAddrClass::ReservedInvalid);
    EXPECT_EQ(pci::ClassifySmbusAddress(0x50u), pci::SmbusAddrClass::SpdEepromProtected);
    EXPECT_EQ(pci::ClassifySmbusAddress(0x57u), pci::SmbusAddrClass::SpdEepromProtected);
    EXPECT_EQ(pci::ClassifySmbusAddress(0x30u), pci::SmbusAddrClass::SpdEepromProtected);
    EXPECT_EQ(pci::ClassifySmbusAddress(0x37u), pci::SmbusAddrClass::SpdEepromProtected);
    EXPECT_EQ(pci::ClassifySmbusAddress(0x08u), pci::SmbusAddrClass::PmicProtected);
    EXPECT_EQ(pci::ClassifySmbusAddress(0x48u), pci::SmbusAddrClass::PmicProtected);
    EXPECT_EQ(pci::ClassifySmbusAddress(0x2Cu), pci::SmbusAddrClass::Safe);

    u8 slva = 0u;
    EXPECT_FALSE(pci::BuildSmbusReadOnlySlva(0x00u, &slva));
    EXPECT_FALSE(pci::BuildSmbusReadOnlySlva(0x7Fu, &slva));
    EXPECT_TRUE(pci::BuildSmbusReadOnlySlva(0x50u, &slva));
    EXPECT_EQ(slva, 0xA1u);
    EXPECT_TRUE(pci::SmbusTransactionAllowedSafe(0xA1u, pci::smbus_reg::kCntProtoByteData));  // Read SPD ok
    EXPECT_FALSE(pci::SmbusTransactionAllowedSafe(0xA0u, pci::smbus_reg::kCntProtoByteData)); // Write SPD refused
    EXPECT_FALSE(pci::SmbusTransactionAllowedSafe(0x6Cu, pci::smbus_reg::kCntProtoByte));     // Write SPD WP refused
    EXPECT_FALSE(pci::SmbusTransactionAllowedSafe(0x90u, pci::smbus_reg::kCntProtoByteData)); // Write PMIC refused
    EXPECT_FALSE(pci::SmbusTransactionAllowedSafe(0x58u, pci::smbus_reg::kCntProtoQuick));    // Quick-write refused
    EXPECT_TRUE(pci::SmbusTransactionAllowedSafe(0x59u, pci::smbus_reg::kCntProtoByteData));  // Read safe ok

    // DesignWare IC_CON / IC_TAR / IC_DATA_CMD / IC_STATUS framing
    EXPECT_EQ(pci::EncodeDwIcCon(pci::DwI2cSpeed::Reserved), 0u);
    const u32 con = pci::EncodeDwIcCon(pci::DwI2cSpeed::Fast400k, true, true, true, false);
    const pci::DwIcConDecoded dec_con = pci::DecodeDwIcCon(con);
    EXPECT_TRUE(dec_con.master_mode);
    EXPECT_EQ(dec_con.speed, pci::DwI2cSpeed::Fast400k);
    EXPECT_TRUE(dec_con.restart_enabled);
    EXPECT_TRUE(dec_con.slave_disabled);
    EXPECT_FALSE(dec_con.ten_bit_master);

    u32 tar = 0u;
    EXPECT_TRUE(pci::EncodeDwIcTar(0x2Cu, false, &tar));
    EXPECT_EQ(tar, 0x2Cu);
    EXPECT_FALSE(pci::EncodeDwIcTar(0x04u, false, &tar));
    EXPECT_FALSE(pci::EncodeDwIcTar(0x7Cu, false, &tar));
    EXPECT_TRUE(pci::EncodeDwIcTar(0x2ABu, true, &tar));
    EXPECT_EQ(tar, 0x2ABu | pci::dw_i2c_reg::kTar10BitMaster);
    EXPECT_FALSE(pci::EncodeDwIcTar(0x400u, true, &tar));

    u32 cmds[8]{};
    u32 cmd_cnt = 0u;
    EXPECT_TRUE(pci::BuildDwReadOnlyFrame(0x2Cu, true, 0x05u, 3u, cmds, 8u, &cmd_cnt));
    EXPECT_EQ(cmd_cnt, 4u);
    EXPECT_EQ(cmds[0], 0x05u);
    EXPECT_EQ(cmds[1], pci::dw_i2c_reg::kDataCmdRead | pci::dw_i2c_reg::kDataCmdRestart);
    EXPECT_EQ(cmds[2], pci::dw_i2c_reg::kDataCmdRead);
    EXPECT_EQ(cmds[3], pci::dw_i2c_reg::kDataCmdRead | pci::dw_i2c_reg::kDataCmdStop);

    // Refuse register-index writes to protected SPD / PMIC addresses; pure-read allowed.
    EXPECT_FALSE(pci::BuildDwReadOnlyFrame(0x50u, true, 0x00u, 2u, cmds, 8u, &cmd_cnt));
    EXPECT_FALSE(pci::BuildDwReadOnlyFrame(0x48u, true, 0x00u, 2u, cmds, 8u, &cmd_cnt));
    EXPECT_TRUE(pci::BuildDwReadOnlyFrame(0x50u, false, 0x00u, 2u, cmds, 8u, &cmd_cnt));
    EXPECT_EQ(cmd_cnt, 2u);

    const pci::DwIcStatusDecoded dw_abs = pci::DecodeDwIcStatus(0xFFFFFFFFu);
    EXPECT_TRUE(dw_abs.absent);

    // Read-only DesignWare capability probe (native, byte-swapped, absent, non-DW)
    MockDwRegs dw_hw{};
    pci::DwI2cReadOps dw_ops{&dw_hw, &MockDwRead32};
    pci::DwI2cCaps caps{};
    EXPECT_TRUE(pci::ProbeDwI2cReadOnly(dw_ops, &caps).has_value());
    EXPECT_TRUE(caps.valid);
    EXPECT_FALSE(caps.byte_swapped);
    EXPECT_EQ(caps.apb_data_width_bits, 32u);
    EXPECT_EQ(caps.max_speed, pci::DwI2cSpeed::Fast400k);
    EXPECT_EQ(caps.rx_fifo_depth, 32u);
    EXPECT_EQ(caps.tx_fifo_depth, 32u);
    EXPECT_TRUE(caps.ic_status.tx_fifo_empty);
    EXPECT_EQ(dw_hw.reads, 5u);

    // Byte-swapped DesignWare controller detection
    MockDwRegs dw_swapped{};
    dw_swapped.comp_type = pci::dw_i2c_reg::kCompTypeByteSwapped;
    dw_swapped.comp_version = 0x2A313231u;
    dw_swapped.comp_param1 = 0x8A1F1F00u;
    dw_swapped.ic_con = 0x65000000u;
    dw_swapped.ic_status = 0x06000000u;
    pci::DwI2cReadOps swap_ops{&dw_swapped, &MockDwRead32};
    EXPECT_TRUE(pci::ProbeDwI2cReadOnly(swap_ops, &caps).has_value());
    EXPECT_TRUE(caps.valid);
    EXPECT_TRUE(caps.byte_swapped);
    EXPECT_EQ(caps.rx_fifo_depth, 32u);

    // Unbacked & non-DesignWare (e.g. LPSS SPI) rejection
    dw_hw.comp_type = 0xFFFFFFFFu;
    EXPECT_EQ(pci::ProbeDwI2cReadOnly(dw_ops, &caps).error(), ErrorCode::NoDevice);
    dw_hw.comp_type = 0x12345678u;
    EXPECT_EQ(pci::ProbeDwI2cReadOnly(dw_ops, &caps).error(), ErrorCode::Unsupported);

    g_crypto_serial.clear();
    pci::SmbusI2cSelfTest();
    EXPECT_NE(g_crypto_serial.find("[smbus-i2c-selftest] PASS"), std::string::npos);
}

// ---------------------------------------------------------------------------
// 2. TPM 2.0 CRB Hardening & Manufacturer / Capability Tests
// ---------------------------------------------------------------------------

struct MockCapContext
{
    u32 manufacturer_id = tpm::kTpmMfgIntel;
    u32 fw_ver_1 = 0x02580000u;
    u32 fw_ver_2 = 0x00000123u;
};

u32 MockTpmCapHandler(void* user_ctx, const u8* cmd, u32 cmd_len, u8* rsp, u32 rsp_cap)
{
    const auto* ctx = static_cast<const MockCapContext*>(user_ctx);
    if (ctx == nullptr || cmd == nullptr || rsp == nullptr || cmd_len < 22u)
    {
        return 0u;
    }
    const u32 cap = (static_cast<u32>(cmd[10]) << 24u) | (static_cast<u32>(cmd[11]) << 16u) |
                    (static_cast<u32>(cmd[12]) << 8u) | static_cast<u32>(cmd[13]);

    wire::Writer w(rsp, rsp_cap);
    w.U16(wire::kStNoSessions);
    w.U32(0u);
    w.U32(wire::kRcSuccess);
    w.U8(0u); // moreData = 0
    w.U32(cap);
    if (cap == tpm::kTpmCapTpmProperties)
    {
        w.U32(3u);
        w.U32(tpm::kTpmPtManufacturer);
        w.U32(ctx->manufacturer_id);
        w.U32(tpm::kTpmPtFirmwareVersion1);
        w.U32(ctx->fw_ver_1);
        w.U32(tpm::kTpmPtFirmwareVersion2);
        w.U32(ctx->fw_ver_2);
    }
    else if (cap == tpm::kTpmCapPcrs)
    {
        w.U32(3u);
        // SHA-1 unallocated (all-zero mask -> ignored as inactive)
        w.U16(tpm::kTpmAlgSha1);
        w.U8(3u);
        w.U8(0x00u);
        w.U8(0x00u);
        w.U8(0x00u);
        // SHA-256 active (PCR 0..23)
        w.U16(tpm::kTpmAlgSha256);
        w.U8(3u);
        w.U8(0xFFu);
        w.U8(0xFFu);
        w.U8(0xFFu);
        // SHA-384 active (PCR 0..7)
        w.U16(tpm::kTpmAlgSha384);
        w.U8(3u);
        w.U8(0xFFu);
        w.U8(0x00u);
        w.U8(0x00u);
    }
    else
    {
        w.U32(0u);
    }
    return wire::FinishCommand(w);
}

struct StubbornCrbRegs
{
    u32 loc_state = crb::kLocStateValid | crb::kLocStateAssigned;
    u32 loc_sts = crb::kLocStsGranted;
    u32 ctrl_req = 0u;
    u32 ctrl_sts = crb::kCtrlStsIdle;
    u32 ctrl_start = 0u;
    u32 loc_ctrl_writes = 0u;
    bool stick_ready = false;
    bool stick_idle = false;
    bool vanish_bus = false;
};

u32 StubbornRead32(void* ctx, u32 off)
{
    const auto* r = static_cast<const StubbornCrbRegs*>(ctx);
    if (r->vanish_bus)
    {
        return 0xFFFFFFFFu;
    }
    switch (off)
    {
    case crb::kRegLocState:
        return r->loc_state;
    case crb::kRegLocSts:
        return r->loc_sts;
    case crb::kRegCtrlReq:
        return r->ctrl_req;
    case crb::kRegCtrlSts:
        return r->ctrl_sts;
    case crb::kRegCtrlStart:
        return r->ctrl_start;
    default:
        return 0u;
    }
}

void StubbornWrite32(void* ctx, u32 off, u32 val)
{
    auto* r = static_cast<StubbornCrbRegs*>(ctx);
    if (off == crb::kRegLocCtrl)
    {
        ++r->loc_ctrl_writes;
    }
    else if (off == crb::kRegCtrlReq)
    {
        if ((val & crb::kCtrlReqCmdReady) != 0u)
        {
            if (r->stick_ready)
            {
                r->ctrl_req |= crb::kCtrlReqCmdReady;
            }
            else
            {
                r->ctrl_req &= ~crb::kCtrlReqCmdReady;
                r->ctrl_sts &= ~(crb::kCtrlStsIdle | crb::kCtrlStsError);
            }
        }
        else if ((val & crb::kCtrlReqGoIdle) != 0u)
        {
            if (r->stick_idle)
            {
                r->ctrl_req |= crb::kCtrlReqGoIdle;
            }
            else
            {
                r->ctrl_req &= ~crb::kCtrlReqGoIdle;
                r->ctrl_sts |= crb::kCtrlStsIdle;
            }
        }
    }
    else if (off == crb::kRegCtrlCancel && val == crb::kCtrlCancelSet)
    {
        r->ctrl_start = 0u;
    }
}

u64 StubbornRead64(void* ctx, u32 off)
{
    return static_cast<u64>(StubbornRead32(ctx, off)) | (static_cast<u64>(StubbornRead32(ctx, off + 4u)) << 32u);
}

void TestTpmCrbAndCapabilities()
{
    // Control state classifier
    EXPECT_EQ(tpm::TpmCrbClassifyControlState(crb::kCtrlStsIdle, 0u), tpm::CrbControlState::Idle);
    EXPECT_EQ(tpm::TpmCrbClassifyControlState(0u, 0u), tpm::CrbControlState::Ready);
    EXPECT_EQ(tpm::TpmCrbClassifyControlState(0u, crb::kCtrlStartBit), tpm::CrbControlState::Executing);
    EXPECT_EQ(tpm::TpmCrbClassifyControlState(crb::kCtrlStsError, 0u), tpm::CrbControlState::Error);
    EXPECT_EQ(tpm::TpmCrbClassifyControlState(0xFFFFFFFFu, 0u), tpm::CrbControlState::Absent);

    // Manufacturer ID decoding: AMD fTPM, Intel PTT, Infineon, Nuvoton, STMicro, SWTPM, MSFT
    EXPECT_EQ(tpm::TpmDecodeManufacturer(tpm::kTpmMfgAmdSpace), tpm::TpmVendorFamily::AmdFtpm);
    EXPECT_EQ(tpm::TpmDecodeManufacturer(tpm::kTpmMfgAmdNul), tpm::TpmVendorFamily::AmdFtpm);
    EXPECT_EQ(tpm::TpmDecodeManufacturer(tpm::kTpmMfgIntel), tpm::TpmVendorFamily::IntelPtt);
    EXPECT_EQ(tpm::TpmDecodeManufacturer(tpm::kTpmMfgInfineonSpace), tpm::TpmVendorFamily::Infineon);
    EXPECT_EQ(tpm::TpmDecodeManufacturer(tpm::kTpmMfgInfineonNul), tpm::TpmVendorFamily::Infineon);
    EXPECT_EQ(tpm::TpmDecodeManufacturer(tpm::kTpmMfgNuvotonSpace), tpm::TpmVendorFamily::Nuvoton);
    EXPECT_EQ(tpm::TpmDecodeManufacturer(tpm::kTpmMfgNuvotonNul), tpm::TpmVendorFamily::Nuvoton);
    EXPECT_EQ(tpm::TpmDecodeManufacturer(tpm::kTpmMfgStMicroSpace), tpm::TpmVendorFamily::StMicro);
    EXPECT_EQ(tpm::TpmDecodeManufacturer(tpm::kTpmMfgSwTpm), tpm::TpmVendorFamily::SwTpm);
    EXPECT_EQ(tpm::TpmDecodeManufacturer(tpm::kTpmMfgMicrosoft), tpm::TpmVendorFamily::MicrosoftSim);
    EXPECT_EQ(tpm::TpmDecodeManufacturer(0x01020304u), tpm::TpmVendorFamily::Unknown);

    char mfg_buf[5]{};
    tpm::TpmFormatManufacturerId(tpm::kTpmMfgIntel, mfg_buf);
    EXPECT_STREQ(mfg_buf, "INTC");
    tpm::TpmFormatManufacturerId(tpm::kTpmMfgAmdNul, mfg_buf);
    EXPECT_STREQ(mfg_buf, "AMD ");

    // Hardened locality fast-path + ready/idle timeout + stuck-start recovery + bus-absent checks
    StubbornCrbRegs stub{};
    crb::CrbRegOps stub_ops{};
    stub_ops.ctx = &stub;
    stub_ops.read32 = &StubbornRead32;
    stub_ops.write32 = &StubbornWrite32;
    stub_ops.read64 = &StubbornRead64;

    EXPECT_TRUE(tpm::TpmCrbAcquireLocalityHardened(stub_ops, 8u).has_value());
    EXPECT_EQ(stub.loc_ctrl_writes, 0u); // already granted fast path!

    tpm::CrbHardenedTimeouts short_to{
        .locality_polls = 4u, .ready_polls = 4u, .idle_polls = 4u, .start_polls = 4u, .cancel_polls = 4u};

    // Ready timeout when hardware never clears cmdReady / idle
    stub.stick_ready = true;
    EXPECT_EQ(tpm::TpmCrbEnsureReadyHardened(stub_ops, short_to).error(), ErrorCode::Timeout);

    // Clear sticky ready + inject stuck CTRL_START + latched error -> recovers cleanly!
    stub.stick_ready = false;
    stub.ctrl_req = 0u;
    stub.ctrl_start = crb::kCtrlStartBit;
    stub.ctrl_sts = crb::kCtrlStsError | crb::kCtrlStsIdle;
    EXPECT_TRUE(tpm::TpmCrbEnsureReadyHardened(stub_ops, short_to).has_value());
    EXPECT_EQ(stub.ctrl_start, 0u);
    EXPECT_EQ(stub.ctrl_sts, 0u);

    // Idle timeout when hardware refuses goIdle, unless idle_bypass == true
    stub.stick_idle = true;
    EXPECT_EQ(tpm::TpmCrbTransitionIdleHardened(stub_ops, false, short_to).error(), ErrorCode::Timeout);
    EXPECT_TRUE(tpm::TpmCrbTransitionIdleHardened(stub_ops, true, short_to).has_value());

    // Vanishing MMIO bus fails closed with NoDevice
    stub.vanish_bus = true;
    EXPECT_EQ(tpm::TpmCrbAcquireLocalityHardened(stub_ops, 4u).error(), ErrorCode::NoDevice);
    EXPECT_EQ(tpm::TpmCrbEnsureReadyHardened(stub_ops, short_to).error(), ErrorCode::NoDevice);
    EXPECT_EQ(tpm::TpmCrbTransitionIdleHardened(stub_ops, false, short_to).error(), ErrorCode::NoDevice);

    // End-to-end hardened CRB transaction with TPM2_GetCapability (Intel PTT + PCR banks)
    u8 sim_buf[128]{};
    MockCapContext cap_ctx{};
    crb::CrbSimulatedDevice dev{};
    dev.Init(sim_buf, static_cast<u32>(sizeof(sim_buf)), sim_buf, static_cast<u32>(sizeof(sim_buf)), 0x8086u, 0x0001u,
             0x01u);
    dev.exec_delay_polls = 2u;
    dev.command_handler = &MockTpmCapHandler;
    dev.handler_ctx = &cap_ctx;

    const Result<crb::CrbDeviceInfo> probed = crb::CrbProbeSimulated(dev);
    EXPECT_TRUE(probed.has_value());

    u8 cmd[32]{};
    u8 rsp[128]{};
    const u32 cmd_len = tpm::TpmBuildGetCapability(cmd, static_cast<u32>(sizeof(cmd)), tpm::kTpmCapTpmProperties,
                                                   tpm::kTpmPtManufacturer, 4u);
    EXPECT_EQ(cmd_len, 22u);

    const crb::CrbRegOps ops = dev.MakeOps();
    const Result<u32> tx1 =
        tpm::TpmCrbTransactHardened(ops, probed.value(), cmd, cmd_len, rsp, static_cast<u32>(sizeof(rsp)));
    EXPECT_TRUE(tx1.has_value());

    tpm::TpmCapabilityProperties props{};
    bool more = true;
    EXPECT_TRUE(tpm::TpmParseGetCapabilityProperties(rsp, tx1.value(), &props, &more));
    EXPECT_FALSE(more);
    EXPECT_TRUE(props.has_manufacturer);
    EXPECT_EQ(props.manufacturer_id, tpm::kTpmMfgIntel);
    EXPECT_EQ(props.vendor_family, tpm::TpmVendorFamily::IntelPtt);
    EXPECT_TRUE(props.has_firmware_version);
    EXPECT_EQ(props.firmware_version_1, 0x02580000u);
    EXPECT_EQ(props.firmware_version_2, 0x00000123u);

    // PCR banks capability round-trip (SHA-1 inactive, SHA-256 + SHA-384 active)
    const u32 pcr_cmd_len = tpm::TpmBuildGetCapability(cmd, static_cast<u32>(sizeof(cmd)), tpm::kTpmCapPcrs, 0u, 8u);
    const Result<u32> tx2 =
        tpm::TpmCrbTransactHardened(ops, probed.value(), cmd, pcr_cmd_len, rsp, static_cast<u32>(sizeof(rsp)));
    EXPECT_TRUE(tx2.has_value());

    tpm::TpmCapabilityPcrs pcrs{};
    EXPECT_TRUE(tpm::TpmParseGetCapabilityPcrs(rsp, tx2.value(), &pcrs, &more));
    EXPECT_TRUE(pcrs.has_sha256_bank);
    EXPECT_EQ(pcrs.bank_count, 2u);
    EXPECT_EQ(pcrs.bank_mask, tpm::kTpmPcrBankSha256 | tpm::kTpmPcrBankSha384);
    EXPECT_EQ(pcrs.banks[0].active_pcr_mask, 0x00FFFFFFu);
    EXPECT_EQ(pcrs.banks[1].active_pcr_mask, 0x000000FFu);

    // Sealing-only refusal: TPM2_Quote MUST be rejected before touching CRB MMIO.
    u8 quote_cmd[10] = {0x80u, 0x01u, 0x00u, 0x00u, 0x00u, 0x0Au, 0x00u, 0x00u, 0x01u, 0x58u};
    const u32 before_exec = dev.commands_executed;
    const Result<u32> denied =
        tpm::TpmCrbTransactHardened(ops, probed.value(), quote_cmd, 10u, rsp, static_cast<u32>(sizeof(rsp)));
    EXPECT_EQ(denied.error(), ErrorCode::PermissionDenied);
    EXPECT_EQ(dev.commands_executed, before_exec);

    // Timeout -> CTRL_CANCEL path on hardened CRB transact
    dev.inject_stuck_start = true;
    const Result<u32> stuck = tpm::TpmCrbTransactHardened(ops, probed.value(), cmd, pcr_cmd_len, rsp,
                                                          static_cast<u32>(sizeof(rsp)), short_to);
    EXPECT_EQ(stuck.error(), ErrorCode::Timeout);
    EXPECT_NE(dev.cancel_count, 0u);
    dev.inject_stuck_start = false;

    // Hostile/DoS GetCapability response (prop_count = 0xFFFFFFFF) fails closed
    const u8 hostile_cap[] = {
        0x80u, 0x01u, 0x00u, 0x00u, 0x00u, 0x13u, 0x00u, 0x00u, 0x00u, 0x00u,
        0x00u, 0x00u, 0x00u, 0x00u, 0x06u, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
    };
    EXPECT_FALSE(tpm::TpmParseGetCapabilityProperties(hostile_cap, static_cast<u32>(sizeof(hostile_cap)), &props));
    EXPECT_FALSE(tpm::TpmParseGetCapabilityPcrs(hostile_cap, static_cast<u32>(sizeof(hostile_cap)), &pcrs));

    g_crypto_serial.clear();
    tpm::TpmSelfTest();
    EXPECT_NE(g_crypto_serial.find("[tpm-selftest] PASS"), std::string::npos);
}

// ---------------------------------------------------------------------------
// 3. 2024-2026 NPU PCI ID Breadth & Workload Gate Tests
// ---------------------------------------------------------------------------

void TestNpuPciIdsAndSafetyGate()
{
    // Intel Meteor Lake, Arrow Lake, Lunar Lake, Panther Lake
    EXPECT_EQ(npu::NpuClassifyDevice(npu::kVendorIntel, 0x7D1Du), npu::NpuKind::IntelNpu37);
    EXPECT_EQ(npu::NpuClassifyDevice(npu::kVendorIntel, 0xAD1Du), npu::NpuKind::IntelNpu37);
    EXPECT_EQ(npu::NpuClassifyDevice(npu::kVendorIntel, 0x643Eu), npu::NpuKind::IntelNpu40);
    EXPECT_EQ(npu::NpuClassifyDevice(npu::kVendorIntel, 0xB03Eu), npu::NpuKind::IntelNpu50);

    // AMD Phoenix/Hawk Point (Ryzen 7 255) & Strix Point / Krackan Point XDNA2
    EXPECT_EQ(npu::NpuClassifyDevice(npu::kVendorAmd, 0x1502u), npu::NpuKind::AmdXdna1);
    EXPECT_EQ(npu::NpuClassifyDevice(npu::kVendorAmd, 0x17F0u), npu::NpuKind::AmdXdna2);

    // Honest Unknown fallbacks
    EXPECT_EQ(npu::NpuClassifyDevice(npu::kVendorIntel, 0xFFFFu), npu::NpuKind::Unknown);
    EXPECT_EQ(npu::NpuClassifyDevice(npu::kVendorAmd, 0x9999u), npu::NpuKind::Unknown);
    EXPECT_EQ(npu::NpuClassifyDevice(0x10DEu, 0x7D1Du), npu::NpuKind::Unknown);

    // Tags and codenames
    EXPECT_STREQ(npu::NpuKindTag(npu::NpuKind::IntelNpu37), "intel-npu37");
    EXPECT_STREQ(npu::NpuKindTag(npu::NpuKind::IntelNpu40), "intel-npu40");
    EXPECT_STREQ(npu::NpuKindTag(npu::NpuKind::IntelNpu50), "intel-npu50");
    EXPECT_STREQ(npu::NpuKindTag(npu::NpuKind::AmdXdna1), "amd-xdna1");
    EXPECT_STREQ(npu::NpuKindTag(npu::NpuKind::AmdXdna2), "amd-xdna2");
    EXPECT_STREQ(npu::NpuKindTag(npu::NpuKind::Unknown), "?");
    EXPECT_STREQ(npu::NpuDeviceCodename(npu::kVendorIntel, 0xB03Eu), "Panther Lake");
    EXPECT_STREQ(npu::NpuDeviceCodename(npu::kVendorAmd, 0x17F0u), "Strix/Krackan Point");
    EXPECT_STREQ(npu::NpuDeviceCodename(0x1234u, 0x5678u), "unknown");

    // PCI probe gates (class 0x12 primary + Intel/AMD secondary ID gates)
    EXPECT_TRUE(npu::NpuIsIntelNpuDeviceId(0x7D1Du));
    EXPECT_TRUE(npu::NpuIsIntelNpuDeviceId(0xAD1Du));
    EXPECT_TRUE(npu::NpuIsIntelNpuDeviceId(0x643Eu));
    EXPECT_TRUE(npu::NpuIsIntelNpuDeviceId(0xB03Eu));
    EXPECT_FALSE(npu::NpuIsIntelNpuDeviceId(0x1502u));
    EXPECT_TRUE(npu::NpuIsAmdXdnaDeviceId(0x1502u));
    EXPECT_TRUE(npu::NpuIsAmdXdnaDeviceId(0x17F0u));
    EXPECT_FALSE(npu::NpuIsAmdXdnaDeviceId(0xB03Eu));

    EXPECT_TRUE(npu::NpuShouldProbePciDevice(npu::kVendorIntel, 0xB03Eu, 0x04u)); // Multimedia class fallback
    EXPECT_TRUE(npu::NpuShouldProbePciDevice(npu::kVendorAmd, 0x17F0u, 0x12u));   // Standards class 0x12
    EXPECT_TRUE(npu::NpuShouldProbePciDevice(0x9999u, 0x0001u, 0x12u));           // Future class 0x12 accel
    EXPECT_FALSE(npu::NpuShouldProbePciDevice(npu::kVendorIntel, 0x1234u, 0x04u));

    // Workload execution safety gate
    npu::NpuDeviceInfo dev{};
    EXPECT_EQ(npu::NpuCheckWorkloadGate(dev).error(), ErrorCode::NoDevice);

    dev.live = true;
    dev.kind = npu::NpuKind::Unknown;
    EXPECT_EQ(npu::NpuCheckWorkloadGate(dev).error(), ErrorCode::Unsupported);

    dev.kind = npu::NpuKind::AmdXdna2;
    EXPECT_EQ(npu::NpuCheckWorkloadGate(dev).error(), ErrorCode::NotReady);
    dev.mmio_virt = &dev;
    EXPECT_EQ(npu::NpuCheckWorkloadGate(dev).error(), ErrorCode::NotReady);
    dev.fw_verified = true;
    EXPECT_EQ(npu::NpuCheckWorkloadGate(dev).error(), ErrorCode::NotReady);
    dev.ring_ready = true;
    EXPECT_TRUE(npu::NpuCheckWorkloadGate(dev).has_value());
    EXPECT_TRUE(npu::NpuWorkloadSubmitAllowed(dev));

    g_crypto_serial.clear();
    npu::NpuSelfTest();
    EXPECT_NE(g_crypto_serial.find("[npu] selftest pass"), std::string::npos);
}

// ---------------------------------------------------------------------------
// 4. I2C-HID v1.0 Precision Touchpad Bridge Tests
// ---------------------------------------------------------------------------

constexpr u8 kDynamicPtpDescriptor[] = {
    0x05u, 0x0Du,                                    // Usage Page (Digitizers)
    0x09u, 0x05u,                                    // Usage (Touch Pad)
    0xA1u, 0x01u,                                    // Collection (Application)
    0x85u, 0x04u,                                    //   Report ID (4)
    0x09u, 0x22u,                                    //   Usage (Finger)
    0xA1u, 0x02u,                                    //   Collection (Logical)
    0x09u, 0x42u,                                    //     Usage (Tip Switch)
    0x09u, 0x47u,                                    //     Usage (Confidence)
    0x15u, 0x00u,                                    //     Logical Minimum (0)
    0x25u, 0x01u,                                    //     Logical Maximum (1)
    0x75u, 0x01u,                                    //     Report Size (1)
    0x95u, 0x02u,                                    //     Report Count (2)
    0x81u, 0x02u,                                    //     Input (Data, Var, Abs)
    0x09u, 0x51u,                                    //     Usage (Contact Identifier)
    0x25u, 0x3Fu,                                    //     Logical Maximum (63)
    0x75u, 0x06u,                                    //     Report Size (6)
    0x95u, 0x01u,                                    //     Report Count (1)
    0x81u, 0x02u,                                    //     Input (Data, Var, Abs)
    0x05u, 0x01u,                                    //     Usage Page (Generic Desktop)
    0x09u, 0x30u,                                    //     Usage (X)
    0x26u, 0x00u, 0x08u,                             // Logical Maximum (2048)
    0x75u, 0x0Cu,                                    //     Report Size (12)
    0x95u, 0x01u,                                    //     Report Count (1)
    0x81u, 0x02u,                                    //     Input (Data, Var, Abs)
    0x09u, 0x31u,                                    //     Usage (Y)
    0x26u, 0x00u, 0x05u,                             // Logical Maximum (1280)
    0x75u, 0x0Cu,                                    //     Report Size (12)
    0x95u, 0x01u,                                    //     Report Count (1)
    0x81u, 0x02u,                                    //     Input (Data, Var, Abs)
    0xC0u,                                           //   End Collection (Finger)
    0x05u, 0x0Du,                                    //   Usage Page (Digitizers)
    0x09u, 0x56u,                                    //   Usage (Scan Time)
    0x15u, 0x00u,                                    //   Logical Minimum (0)
    0x27u, 0xFFu, 0xFFu, 0x00u, 0x00u, 0x75u, 0x10u, //   Report Size (16)
    0x95u, 0x01u,                                    //   Report Count (1)
    0x81u, 0x02u,                                    //   Input (Data, Var, Abs)
    0x09u, 0x54u,                                    //   Usage (Contact Count)
    0x25u, 0x05u,                                    //   Logical Maximum (5)
    0x75u, 0x04u,                                    //   Report Size (4)
    0x95u, 0x01u,                                    //   Report Count (1)
    0x81u, 0x02u,                                    //   Input (Data, Var, Abs)
    0x05u, 0x09u,                                    //   Usage Page (Button)
    0x09u, 0x01u,                                    //   Usage (Button 1)
    0x25u, 0x01u,                                    //   Logical Maximum (1)
    0x75u, 0x01u,                                    //   Report Size (1)
    0x95u, 0x01u,                                    //   Report Count (1)
    0x81u, 0x02u,                                    //   Input (Data, Var, Abs)
    0x75u, 0x03u,                                    //   Report Size (3)
    0x95u, 0x01u,                                    //   Report Count (1)
    0x81u, 0x03u,                                    //   Input (Const, Var, Abs)
    0xC0u,                                           // End Collection
};

void PackBitsLE(u8* payload, usize payload_len, u32 bit_offset, u8 bit_size, u32 value)
{
    for (u32 i = 0u; i < static_cast<u32>(bit_size); ++i)
    {
        const u32 abs_bit = bit_offset + i;
        const usize byte_idx = static_cast<usize>(abs_bit >> 3u);
        if (byte_idx >= payload_len)
        {
            return;
        }
        const u8 mask = static_cast<u8>(1u << (abs_bit & 7u));
        if (((value >> i) & 1u) != 0u)
        {
            payload[byte_idx] = static_cast<u8>(payload[byte_idx] | mask);
        }
        else
        {
            payload[byte_idx] = static_cast<u8>(payload[byte_idx] & static_cast<u8>(~mask));
        }
    }
}

void TestI2cHidTouchpadBridge()
{
    // 1. 30-byte HID_DESC encode/decode + strict validation errors
    tp::I2cHidDescriptor desc{};
    desc.hid_desc_length = static_cast<u16>(tp::kI2cHidDescBytes);
    desc.bcd_version = tp::kI2cHidBcdVersion10;
    desc.report_desc_length = static_cast<u16>(sizeof(kDynamicPtpDescriptor));
    desc.report_desc_register = 0x0002u;
    desc.input_register = 0x0003u;
    desc.max_input_length = 64u;
    desc.output_register = 0x0004u;
    desc.max_output_length = 16u;
    desc.command_register = 0x0005u;
    desc.data_register = 0x0006u;
    desc.vendor_id = 0x04F3u;
    desc.product_id = 0x3195u;
    desc.version_id = 0x0002u;
    desc.reserved = 0u;

    u8 raw_desc[tp::kI2cHidDescBytes]{};
    EXPECT_TRUE(tp::EncodeI2cHidDescriptor(desc, raw_desc, sizeof(raw_desc)));

    tp::I2cHidDescriptor parsed{};
    EXPECT_EQ(tp::ParseI2cHidDescriptor(raw_desc, sizeof(raw_desc), &parsed), tp::I2cHidStatus::Ok);
    EXPECT_EQ(parsed.vendor_id, 0x04F3u);
    EXPECT_EQ(parsed.product_id, 0x3195u);
    EXPECT_EQ(parsed.max_input_length, 64u);

    // Negative descriptor tests
    EXPECT_EQ(tp::ParseI2cHidDescriptor(raw_desc, 29u, &parsed), tp::I2cHidStatus::Truncated);
    raw_desc[0] = 28u;
    EXPECT_EQ(tp::ParseI2cHidDescriptor(raw_desc, sizeof(raw_desc), &parsed), tp::I2cHidStatus::InvalidDescLength);
    raw_desc[0] = 30u;
    raw_desc[2] = 0x01u; // bcdVersion = 0x0101
    EXPECT_EQ(tp::ParseI2cHidDescriptor(raw_desc, sizeof(raw_desc), &parsed), tp::I2cHidStatus::UnsupportedVersion);
    raw_desc[2] = 0x00u;
    raw_desc[4] = 0u;
    raw_desc[5] = 0u;
    EXPECT_EQ(tp::ParseI2cHidDescriptor(raw_desc, sizeof(raw_desc), &parsed),
              tp::I2cHidStatus::InvalidReportDescLength);
    EXPECT_TRUE(tp::EncodeI2cHidDescriptor(desc, raw_desc, sizeof(raw_desc)));
    raw_desc[10] = 1u;
    raw_desc[11] = 0u;
    EXPECT_EQ(tp::ParseI2cHidDescriptor(raw_desc, sizeof(raw_desc), &parsed), tp::I2cHidStatus::InvalidMaxInputLength);
    EXPECT_TRUE(tp::EncodeI2cHidDescriptor(desc, raw_desc, sizeof(raw_desc)));
    raw_desc[26] = 0xAAu;
    EXPECT_EQ(tp::ParseI2cHidDescriptor(raw_desc, sizeof(raw_desc), &parsed), tp::I2cHidStatus::NonZeroReserved);
    EXPECT_TRUE(tp::EncodeI2cHidDescriptor(desc, raw_desc, sizeof(raw_desc)));

    // 2. INPUT packet extraction edge cases
    tp::I2cHidInputSlice slice{};
    const u8 reset_pkt[2] = {0x00u, 0x00u};
    EXPECT_EQ(tp::ExtractI2cHidInputReport(desc, reset_pkt, sizeof(reset_pkt), &slice),
              tp::I2cHidStatus::ResetSentinel);

    const u8 len1_pkt[2] = {0x01u, 0x00u};
    EXPECT_EQ(tp::ExtractI2cHidInputReport(desc, len1_pkt, sizeof(len1_pkt), &slice),
              tp::I2cHidStatus::MalformedInputLength);

    const u8 empty_pkt[2] = {0x02u, 0x00u};
    EXPECT_EQ(tp::ExtractI2cHidInputReport(desc, empty_pkt, sizeof(empty_pkt), &slice), tp::I2cHidStatus::EmptyReport);

    const u8 over_max_pkt[4] = {0x41u, 0x00u, 0x01u, 0x02u}; // 65 > max_input_length(64)
    EXPECT_EQ(tp::ExtractI2cHidInputReport(desc, over_max_pkt, sizeof(over_max_pkt), &slice),
              tp::I2cHidStatus::MalformedInputLength);

    const u8 trunc_pkt[4] = {0x08u, 0x00u, 0x01u, 0x02u}; // claims 8, only 4 available
    EXPECT_EQ(tp::ExtractI2cHidInputReport(desc, trunc_pkt, sizeof(trunc_pkt), &slice),
              tp::I2cHidStatus::MalformedInputLength);

    // 3. Command framing
    u8 cmd_buf[4]{};
    usize cmd_len = 0u;
    EXPECT_TRUE(
        tp::EncodeI2cHidCommand(tp::kI2cHidOpSetPower, tp::kI2cHidPowerSleep, 0u, cmd_buf, sizeof(cmd_buf), &cmd_len));
    EXPECT_EQ(cmd_len, 2u);
    EXPECT_EQ(cmd_buf[0], tp::kI2cHidPowerSleep);
    EXPECT_EQ(cmd_buf[1], tp::kI2cHidOpSetPower);
    EXPECT_FALSE(tp::EncodeI2cHidCommand(tp::kI2cHidOpSetPower, 0x03u, 0u, cmd_buf, sizeof(cmd_buf), &cmd_len));

    EXPECT_TRUE(tp::EncodeI2cHidCommand(tp::kI2cHidOpGetReport, tp::kI2cHidReportTypeInput, 0x04u, cmd_buf,
                                        sizeof(cmd_buf), &cmd_len));
    EXPECT_EQ(cmd_len, 2u);
    EXPECT_EQ(cmd_buf[0], 0x14u);
    EXPECT_EQ(cmd_buf[1], tp::kI2cHidOpGetReport);

    // 4. Dynamic HID PTP descriptor bridge (length-prefixed INPUT -> TouchpadPtpDecode -> TapClick -> ClickLeft)
    tp::I2cHidTouchpadBridge dyn_bridge{};
    tp::PtpParseStatus parse_st = tp::PtpParseStatus::InvalidArg;
    EXPECT_EQ(dyn_bridge.InitDynamicHidPtp(raw_desc, sizeof(raw_desc), kDynamicPtpDescriptor,
                                           sizeof(kDynamicPtpDescriptor), tp::TouchpadConfig{},
                                           tp::CompositorGestureConfig{}, &parse_st),
              tp::I2cHidStatus::Ok);
    EXPECT_EQ(parse_st, tp::PtpParseStatus::Ok);
    EXPECT_TRUE(dyn_bridge.Initialized());
    EXPECT_TRUE(dyn_bridge.UsesDynamicLayout());

    const tp::PtpDescriptorLayout& layout = dyn_bridge.Layout();
    u8 hid_rep[32]{};
    u8 i2c_pkt[40]{};
    usize pkt_len = 0u;

    // Frame 1: finger down at (1024, 640) at scan_time=1000
    hid_rep[0] = layout.report_id;
    PackBitsLE(hid_rep + 1u, sizeof(hid_rep) - 1u, layout.contacts[0].tip_switch.bit_offset,
               layout.contacts[0].tip_switch.bit_size, 1u);
    PackBitsLE(hid_rep + 1u, sizeof(hid_rep) - 1u, layout.contacts[0].confidence.bit_offset,
               layout.contacts[0].confidence.bit_size, 1u);
    PackBitsLE(hid_rep + 1u, sizeof(hid_rep) - 1u, layout.contacts[0].contact_id.bit_offset,
               layout.contacts[0].contact_id.bit_size, 2u);
    PackBitsLE(hid_rep + 1u, sizeof(hid_rep) - 1u, layout.contacts[0].x.bit_offset, layout.contacts[0].x.bit_size,
               1024u);
    PackBitsLE(hid_rep + 1u, sizeof(hid_rep) - 1u, layout.contacts[0].y.bit_offset, layout.contacts[0].y.bit_size,
               640u);
    PackBitsLE(hid_rep + 1u, sizeof(hid_rep) - 1u, layout.scan_time.bit_offset, layout.scan_time.bit_size, 1000u);
    PackBitsLE(hid_rep + 1u, sizeof(hid_rep) - 1u, layout.contact_count.bit_offset, layout.contact_count.bit_size, 1u);

    EXPECT_TRUE(tp::EncodeI2cHidInputPacket(hid_rep, layout.report_bytes, i2c_pkt, sizeof(i2c_pkt), &pkt_len));

    tp::TouchpadEvent ev{};
    tp::CompositorGestureAction action{};
    EXPECT_EQ(dyn_bridge.IngestInputPacket(i2c_pkt, pkt_len, &ev, &action), tp::I2cHidStatus::Ok);
    EXPECT_EQ(ev.kind, tp::TouchpadEventKind::None);

    // Frame 2: finger liftoff 50 ms later (scan_time=1500) -> 1F TapClick -> ClickLeft
    std::memset(hid_rep, 0, sizeof(hid_rep));
    hid_rep[0] = layout.report_id;
    PackBitsLE(hid_rep + 1u, sizeof(hid_rep) - 1u, layout.scan_time.bit_offset, layout.scan_time.bit_size, 1500u);
    PackBitsLE(hid_rep + 1u, sizeof(hid_rep) - 1u, layout.contact_count.bit_offset, layout.contact_count.bit_size, 0u);
    EXPECT_TRUE(tp::EncodeI2cHidInputPacket(hid_rep, layout.report_bytes, i2c_pkt, sizeof(i2c_pkt), &pkt_len));

    EXPECT_EQ(dyn_bridge.IngestInputPacket(i2c_pkt, pkt_len, &ev, &action), tp::I2cHidStatus::Ok);
    EXPECT_EQ(ev.kind, tp::TouchpadEventKind::TapClick);
    EXPECT_EQ(ev.fingers, 1u);
    EXPECT_EQ(action.kind, tp::CompositorActionKind::ClickLeft);
    EXPECT_EQ(dyn_bridge.Stats().frames_decoded, 2u);

    // Self-test PASS line check
    g_crypto_serial.clear();
    tp::TouchpadPtpSelfTest();
    EXPECT_NE(g_crypto_serial.find("[touchpad-ptp-selftest] PASS"), std::string::npos);
}

} // namespace

int main()
{
    TestSmbusAndDesignWareI2c();
    TestTpmCrbAndCapabilities();
    TestNpuPciIdsAndSafetyGate();
    TestI2cHidTouchpadBridge();
    return finish_main("chipset_tpm_npu_wave23");
}
