// Host unit tests for Wave 20 Track 11:
//   - kernel/drivers/storage/sdhci.{h,cpp} (SDHCI v3/v4 probe, fail-closed
//     0xFFFFFFFF absence handling, SD/SDHC/SDXC init FSM, CSD v1/v2 capacity
//     decode, 32-bit & 64-bit ADMA2 descriptor table builder)
//   - kernel/drivers/usb/usb4.{h,cpp}      (USB4 Route String encoding/traversal,
//     Router Config Space & DROM CRC/bounds parser, Usb4ConnMgr bidirectional
//     PCIe/DP/USB3 tunnel HopID planner, bandwidth enforcement, hot-unplug)
//   - duetos::drivers::SdhciUsb4SelfTest() serial verdict verification.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/storage/sdhci.h"
#include "drivers/usb/usb4.h"

#include <cstring>
#include <memory>
#include <string>

namespace
{

using namespace duetos;
using namespace duetos::drivers::storage::sdhci;
using namespace duetos::drivers::usb::usb4;

// ===========================================================================
// Synthetic SDHCI Register Mock (zero hardware MMIO)
// ===========================================================================
struct FakeSdhci
{
    u32 cap0 = 0u;
    u32 cap1 = 0u;
    u16 host_ver = 0u;
    u32 present_state = 0u;
    u32 argument = 0u;
    u32 resp[4] = {};
    u16 clock_ctrl = 0u;
    u16 normal_int = 0u;
    u16 error_int = 0u;
    u16 host_ctrl2 = 0u;
    u8 host_ctrl1 = 0u;
    u8 power_ctrl = 0u;

    bool absent = false;
    bool vanish_on_cmd7 = false;
    bool fail_cmd8_timeout = false;
    bool bad_cmd8_pattern = false;
    bool zero_rca = false;
    bool card_is_sdhc = true;
    bool card_accepts_1v8 = true;
    u32 acmd41_busy_polls = 2u;
    u32 csd_resp[4] = {};
    u16 card_rca = 0x1234u;

    bool app_cmd_pending = false;
    u32 cmd_log_len = 0u;
    u8 cmd_log[32] = {};
    bool cmd_log_is_app[32] = {};
    u32 last_cmd6_arg = 0u;

    // CMD6 switch-status data phase (PIO through the Buffer Data Port).
    u16 block_size = 0u;
    u16 transfer_mode = 0u;
    u16 last_cmd6_flags = 0u;
    u16 last_cmd6_block_size = 0u;
    u16 last_cmd6_xfer_mode = 0u;
    bool sending_data = false;
    u32 data_port_reads = 0u;
    u8 cmd6_fg1_result_override = 0u; // 0 = echo the requested function; 0xF = switch failed
};

u8 FakeRead8(void* ctx, u32 off)
{
    const auto* f = static_cast<const FakeSdhci*>(ctx);
    if (f->absent)
    {
        return 0xFFu;
    }
    if (off == reg::kHostControl1)
    {
        return f->host_ctrl1;
    }
    if (off == reg::kPowerControl)
    {
        return f->power_ctrl;
    }
    return 0u;
}

u16 FakeRead16(void* ctx, u32 off)
{
    const auto* f = static_cast<const FakeSdhci*>(ctx);
    if (f->absent)
    {
        return 0xFFFFu;
    }
    switch (off)
    {
    case reg::kClockControl:
        return f->clock_ctrl;
    case reg::kNormalIntStatus:
        return f->normal_int;
    case reg::kErrorIntStatus:
        return f->error_int;
    case reg::kHostControl2:
        return f->host_ctrl2;
    case reg::kHostControllerVer:
        return f->host_ver;
    default:
        return 0u;
    }
}

u32 FakeRead32(void* ctx, u32 off)
{
    auto* f = static_cast<FakeSdhci*>(ctx);
    if (f->absent)
    {
        return 0xFFFFFFFFu;
    }
    if (off == reg::kBufferDataPort)
    {
        // 64-byte switch status, all zero except byte 16 (function group 1 result).
        if (!f->sending_data || f->data_port_reads >= kSdSwitchStatusBytes / 4u)
        {
            return 0u;
        }
        const u32 word = f->data_port_reads++;
        u32 v = 0u;
        if (word == kSdSwitchStatusFg1Byte / 4u)
        {
            const u32 result =
                (f->cmd6_fg1_result_override != 0u) ? f->cmd6_fg1_result_override : (f->last_cmd6_arg & 0x0Fu);
            v = result << (8u * (kSdSwitchStatusFg1Byte % 4u));
        }
        if (f->data_port_reads == kSdSwitchStatusBytes / 4u)
        {
            f->sending_data = false;
            f->normal_int = static_cast<u16>(f->normal_int | normal_int::kTransferComplete);
        }
        return v;
    }
    switch (off)
    {
    case reg::kCapabilities0:
        return f->cap0;
    case reg::kCapabilities1:
        return f->cap1;
    case reg::kPresentState:
        return f->present_state;
    case reg::kResponse0:
        return f->resp[0];
    case reg::kResponse1:
        return f->resp[1];
    case reg::kResponse2:
        return f->resp[2];
    case reg::kResponse3:
        return f->resp[3];
    default:
        return 0u;
    }
}

void FakeWrite8(void* ctx, u32 off, u8 val)
{
    auto* f = static_cast<FakeSdhci*>(ctx);
    if (off == reg::kHostControl1)
    {
        f->host_ctrl1 = val;
    }
    else if (off == reg::kPowerControl)
    {
        f->power_ctrl = val;
    }
}

void FakeWrite16(void* ctx, u32 off, u16 val)
{
    auto* f = static_cast<FakeSdhci*>(ctx);
    if (off == reg::kClockControl)
    {
        f->clock_ctrl = val;
        if ((val & clock_ctrl::kIntClkEn) != 0u)
        {
            f->clock_ctrl = static_cast<u16>(f->clock_ctrl | clock_ctrl::kIntClkStable);
        }
        return;
    }
    if (off == reg::kHostControl2)
    {
        f->host_ctrl2 = val;
        return;
    }
    if (off == reg::kBlockSize)
    {
        f->block_size = val;
        return;
    }
    if (off == reg::kTransferMode)
    {
        f->transfer_mode = val;
        return;
    }
    if (off == reg::kNormalIntStatus)
    {
        f->normal_int = static_cast<u16>(f->normal_int & static_cast<u16>(~val));
        return;
    }
    if (off == reg::kErrorIntStatus)
    {
        f->error_int = static_cast<u16>(f->error_int & static_cast<u16>(~val));
        return;
    }
    if (off != reg::kCommand)
    {
        return;
    }

    const u8 idx = static_cast<u8>((val >> 8u) & 0x3Fu);
    const bool is_app = f->app_cmd_pending;
    if (f->cmd_log_len < 32u)
    {
        f->cmd_log[f->cmd_log_len] = idx;
        f->cmd_log_is_app[f->cmd_log_len] = is_app;
        ++f->cmd_log_len;
    }

    f->resp[0] = 0u;
    f->resp[1] = 0u;
    f->resp[2] = 0u;
    f->resp[3] = 0u;

    if (is_app)
    {
        f->app_cmd_pending = false;
        if (idx == kAcmdSdSendOpCond)
        {
            u32 ocr = kOcrVoltage3v2To3v4;
            if (f->acmd41_busy_polls > 0u)
            {
                --f->acmd41_busy_polls;
            }
            else
            {
                ocr |= kOcrPowerUpDone;
                if (f->card_is_sdhc && (f->argument & kOcrHcsCcs) != 0u)
                {
                    ocr |= kOcrHcsCcs;
                }
                if (f->card_accepts_1v8 && (f->argument & kOcrS18r) != 0u)
                {
                    ocr |= kOcrS18r;
                }
            }
            f->resp[0] = ocr;
            f->normal_int = normal_int::kCmdComplete;
            return;
        }
        if (idx == kAcmdSetBusWidth)
        {
            f->resp[0] = 0x00000900u;
            f->normal_int = normal_int::kCmdComplete;
            return;
        }
    }

    if (idx == kCmdSendIfCond)
    {
        if (f->fail_cmd8_timeout)
        {
            f->error_int = error_int::kCmdTimeout;
            f->normal_int = normal_int::kErrorInterrupt;
            return;
        }
        f->resp[0] = f->bad_cmd8_pattern ? 0x00000155u : (f->argument & 0x00000FFFu);
    }
    else if (idx == kCmdAppCmd)
    {
        f->app_cmd_pending = true;
        f->resp[0] = 0x00000020u;
    }
    else if (idx == kCmdAllSendCid)
    {
        f->resp[0] = 0xAABBCCDDu;
        f->resp[1] = 0x11223344u;
        f->resp[2] = 0x55667788u;
        f->resp[3] = 0x00990011u;
    }
    else if (idx == kCmdSendRelativeAddr)
    {
        f->resp[0] = f->zero_rca ? 0x00000500u : ((static_cast<u32>(f->card_rca) << 16u) | 0x0500u);
    }
    else if (idx == kCmdSendCsd)
    {
        for (u32 i = 0u; i < 4u; ++i)
        {
            f->resp[i] = f->csd_resp[i];
        }
    }
    else if (idx == kCmdSelectCard)
    {
        if (f->vanish_on_cmd7)
        {
            f->absent = true;
            return;
        }
        f->resp[0] = 0x00000900u;
    }
    else if (idx == kCmdSwitchFunc)
    {
        f->last_cmd6_arg = f->argument;
        f->last_cmd6_flags = static_cast<u16>(val & 0x00FFu);
        f->last_cmd6_block_size = f->block_size;
        f->last_cmd6_xfer_mode = f->transfer_mode;
        f->sending_data = true;
        f->data_port_reads = 0u;
        f->resp[0] = 0x00000900u;
    }

    f->normal_int = normal_int::kCmdComplete;
    if (!is_app && idx == kCmdSwitchFunc && (val & cmd_reg::kDataPresent) != 0u)
    {
        f->normal_int = static_cast<u16>(f->normal_int | normal_int::kBufferReadReady);
    }
}

void FakeWrite32(void* ctx, u32 off, u32 val)
{
    auto* f = static_cast<FakeSdhci*>(ctx);
    if (off == reg::kArgument)
    {
        f->argument = val;
    }
}

SdhciRegOps MakeFakeOps(FakeSdhci* f)
{
    return SdhciRegOps{f, &FakeRead8, &FakeRead16, &FakeRead32, &FakeWrite8, &FakeWrite16, &FakeWrite32};
}

void PackCsdV2(u32 c_size, u32 out_resp[4])
{
    out_resp[0] = 0u;
    out_resp[1] = (c_size & 0x3FFFFFu) << 8u; // CSD bits [69:48] -> shifted [61:40] -> resp[1][29:8]
    out_resp[2] = 0u;
    out_resp[3] = (1u << 22u); // CSD_STRUCTURE = 1 at bits [127:126] -> resp[3][23:22]
}

void PackCsdV1(u32 c_size, u8 c_size_mult, u8 read_bl_len, u32 out_resp[4])
{
    out_resp[0] = 0u;
    out_resp[1] = 0u;
    out_resp[2] = 0u;
    out_resp[3] = 0u;
    auto set_bits = [&](u32 lo_bit, u32 width, u32 val)
    {
        for (u32 i = 0u; i < width; ++i)
        {
            if (((val >> i) & 1u) != 0u)
            {
                const u32 pos = (lo_bit + i) - 8u;
                out_resp[pos / 32u] |= (1u << (pos % 32u));
            }
        }
    };
    set_bits(126u, 2u, 0u);         // CSD_STRUCTURE = 0
    set_bits(80u, 4u, read_bl_len); // READ_BL_LEN [83:80]
    set_bits(62u, 12u, c_size);     // C_SIZE [73:62]
    set_bits(47u, 3u, c_size_mult); // C_SIZE_MULT [49:47]
}

// ===========================================================================
// 1. SDHCI Absent 0xFFFFFFFF Probe & Error Rejection
// ===========================================================================
void TestSdhciAbsentProbeAndErrors()
{
    FakeSdhci f{};
    f.absent = true;
    const SdhciRegOps ops = MakeFakeOps(&f);
    SdhciController ctrl{};

    // Absent 0xFFFFFFFF MMIO decode must fail closed.
    EXPECT_EQ(ProbeController(&ctrl, &ops), SdhciStatus::DeviceAbsent);
    EXPECT_FALSE(ctrl.probed);
    EXPECT_FALSE(ctrl.online);

    // Null / incomplete ops rejected cleanly.
    EXPECT_EQ(ProbeController(nullptr, &ops), SdhciStatus::InvalidArg);
    EXPECT_EQ(ProbeController(&ctrl, nullptr), SdhciStatus::InvalidArg);
    SdhciRegOps bad_ops = ops;
    bad_ops.read32 = nullptr;
    EXPECT_EQ(ProbeController(&ctrl, &bad_ops), SdhciStatus::InvalidArg);

    // All-zero capabilities, invalid spec version, invalid max block len, or 0 base clock fail closed.
    Capabilities caps{};
    EXPECT_EQ(DecodeCapabilities(0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFu, &caps), SdhciStatus::DeviceAbsent);
    EXPECT_EQ(DecodeCapabilities(0u, 0u, spec_ver::kV300, &caps), SdhciStatus::DeviceAbsent);
    EXPECT_EQ(DecodeCapabilities(200u << cap0::kBaseClkShift, 0u, 9u, &caps), SdhciStatus::DeviceAbsent);
    EXPECT_EQ(
        DecodeCapabilities((200u << cap0::kBaseClkShift) | (3u << cap0::kMaxBlkLenShift), 0u, spec_ver::kV400, &caps),
        SdhciStatus::DeviceAbsent);
    EXPECT_EQ(DecodeCapabilities(cap0::kAdma2Support, 0u, spec_ver::kV400, &caps), SdhciStatus::DeviceAbsent);

    // Surprise removal mid-init (0xFFFFFFFF on CMD7) marks controller offline.
    f = {};
    f.cap0 = (200u << cap0::kBaseClkShift) | cap0::kAdma2Support | cap0::kVoltage3v3;
    f.host_ver = spec_ver::kV300;
    f.present_state = present_state::kCardInserted | present_state::kCardStateStable;
    f.vanish_on_cmd7 = true;
    PackCsdV2(8191u, f.csd_resp);
    EXPECT_EQ(ProbeController(&ctrl, &ops), SdhciStatus::Ok);
    EXPECT_EQ(InitCard(&ctrl), SdhciStatus::DeviceAbsent);
    EXPECT_FALSE(ctrl.online);
    EXPECT_EQ(ctrl.state, SdhciCardState::Faulted);

    // Missing card insertion bit returns NoCard.
    f = {};
    f.cap0 = (200u << cap0::kBaseClkShift) | cap0::kVoltage3v3;
    f.host_ver = spec_ver::kV300;
    f.present_state = present_state::kCardStateStable;
    EXPECT_EQ(ProbeController(&ctrl, &ops), SdhciStatus::Ok);
    EXPECT_EQ(InitCard(&ctrl), SdhciStatus::NoCard);
}

// ===========================================================================
// 2. SDHCI SDHC/SDXC CSD v1/v2 Decode & Full Init FSM
// ===========================================================================
void TestSdhciInitFsmAndCsdDecode()
{
    // Pure CSD v2 & v1 unit tests.
    {
        u32 csd[4] = {};
        SdhciCsdInfo info{};

        // Reject all-zero, all-ones, unknown version, bad READ_BL_LEN.
        EXPECT_EQ(DecodeCsdCapacity(csd, &info), SdhciStatus::InvalidCsd);
        csd[0] = csd[1] = csd[2] = csd[3] = 0xFFFFFFFFu;
        EXPECT_EQ(DecodeCsdCapacity(csd, &info), SdhciStatus::InvalidCsd);
        csd[0] = csd[1] = csd[2] = 0u;
        csd[3] = (2u << 22u);
        EXPECT_EQ(DecodeCsdCapacity(csd, &info), SdhciStatus::InvalidCsd);

        // 4 GiB SDHC (CSD v2: C_SIZE = 8191 -> 8,388,608 blocks of 512B).
        PackCsdV2(8191u, csd);
        EXPECT_EQ(DecodeCsdCapacity(csd, &info), SdhciStatus::Ok);
        EXPECT_EQ(info.csd_structure, 1u);
        EXPECT_EQ(info.c_size, 8191u);
        EXPECT_EQ(info.capacity_blocks_512, 8388608ULL);

        // 1 TiB SDXC (CSD v2: C_SIZE = 2097151 -> 2,147,483,648 blocks of 512B).
        PackCsdV2(2097151u, csd);
        EXPECT_EQ(DecodeCsdCapacity(csd, &info), SdhciStatus::Ok);
        EXPECT_EQ(info.capacity_blocks_512, 2147483648ULL);

        // 1 GiB SDSC (CSD v1: READ_BL_LEN=10 (1024B), C_SIZE=4095, C_SIZE_MULT=6 -> 2,097,152 blocks).
        PackCsdV1(4095u, 6u, 10u, csd);
        EXPECT_EQ(DecodeCsdCapacity(csd, &info), SdhciStatus::Ok);
        EXPECT_EQ(info.csd_structure, 0u);
        EXPECT_EQ(info.c_size, 4095u);
        EXPECT_EQ(info.c_size_mult, 6u);
        EXPECT_EQ(info.read_bl_len, 10u);
        EXPECT_EQ(info.capacity_blocks_512, 2097152ULL);

        // Invalid READ_BL_LEN = 12 -> InvalidCsd.
        PackCsdV1(100u, 3u, 12u, csd);
        EXPECT_EQ(DecodeCsdCapacity(csd, &info), SdhciStatus::InvalidCsd);
    }

    // Full SDHCI v4 + 64 GiB SDXC UHS-I SDR104 initialization sequence.
    {
        FakeSdhci f{};
        f.cap0 = (200u << cap0::kBaseClkShift) | (2u << cap0::kMaxBlkLenShift) | cap0::kAdma2Support |
                 cap0::kHighSpeedSupport | cap0::kVoltage3v3 | cap0::kVoltage1v8 | cap0::kSysBus64BitV4;
        f.cap1 = cap1::kSdr50Support | cap1::kSdr104Support | cap1::kDdr50Support;
        f.host_ver = spec_ver::kV420;
        f.present_state = present_state::kCardInserted | present_state::kCardStateStable;
        f.card_rca = 0x5A5Au;
        f.acmd41_busy_polls = 2u;
        PackCsdV2(131071u, f.csd_resp); // 64 GiB SDXC

        const SdhciRegOps ops = MakeFakeOps(&f);
        SdhciController ctrl{};
        EXPECT_EQ(ProbeController(&ctrl, &ops), SdhciStatus::Ok);
        EXPECT_TRUE(ctrl.host_caps.v4_capable);
        EXPECT_TRUE(ctrl.host_caps.supports_64bit_adma);
        EXPECT_EQ(ctrl.host_caps.max_block_len, 2048u);
        EXPECT_EQ(ctrl.host_caps.base_clock_mhz, 200u);

        EXPECT_EQ(InitCard(&ctrl), SdhciStatus::Ok);
        EXPECT_EQ(ctrl.state, SdhciCardState::Ready);
        EXPECT_TRUE(ctrl.v4_enabled);
        EXPECT_TRUE(ctrl.addr64_enabled);
        EXPECT_EQ(ctrl.card.kind, SdhciCardKind::Sdxc);
        EXPECT_TRUE(ctrl.card.is_sdhc);
        EXPECT_TRUE(ctrl.card.uhs_1v8_accepted);
        EXPECT_EQ(ctrl.card.rca, 0x5A5Au);
        EXPECT_EQ(ctrl.card.bus_width, 4u);
        EXPECT_EQ(ctrl.card.speed_mode, SdhciSpeedMode::UhsSdr104);
        EXPECT_EQ(ctrl.card.capacity_blocks_512, 134217728ULL);
        EXPECT_TRUE((f.host_ctrl1 & host_ctrl1::kDataWidth4Bit) != 0u);
        EXPECT_TRUE((f.host_ctrl1 & host_ctrl1::kHighSpeedEn) != 0u);
        EXPECT_TRUE((f.host_ctrl2 & host_ctrl2::kHostVer4En) != 0u);
        EXPECT_TRUE((f.host_ctrl2 & host_ctrl2::kAddr64BitEn) != 0u);
        EXPECT_TRUE((f.host_ctrl2 & host_ctrl2::kSignaling1v8En) != 0u);
        EXPECT_EQ(static_cast<u16>(f.host_ctrl2 & host_ctrl2::kUhsModeMask), host_ctrl2::kUhsSdr104);
        EXPECT_EQ(f.last_cmd6_arg, 0x80FFFFF3u);
        // CMD6 is a data command: the 64-byte switch status is read by PIO,
        // so the card leaves its sending-data state.
        EXPECT_TRUE((f.last_cmd6_flags & cmd_reg::kDataPresent) != 0u);
        EXPECT_EQ(f.last_cmd6_block_size, static_cast<u16>(kSdSwitchStatusBytes));
        EXPECT_EQ(f.last_cmd6_xfer_mode, xfer_mode::kDataRead);
        EXPECT_EQ(f.data_port_reads, kSdSwitchStatusBytes / 4u);
        EXPECT_FALSE(f.sending_data);

        // Verify exact FSM command order: CMD0, CMD8, 3x(CMD55+ACMD41), CMD2, CMD3, CMD9, CMD7, CMD55+ACMD6, CMD6.
        EXPECT_EQ(f.cmd_log_len, 15u);
        if (f.cmd_log_len == 15u)
        {
            EXPECT_EQ(f.cmd_log[0], kCmdGoIdleState);
            EXPECT_EQ(f.cmd_log[1], kCmdSendIfCond);
            EXPECT_EQ(f.cmd_log[2], kCmdAppCmd);
            EXPECT_EQ(f.cmd_log[3], kAcmdSdSendOpCond);
            EXPECT_TRUE(f.cmd_log_is_app[3]);
            EXPECT_EQ(f.cmd_log[8], kCmdAllSendCid);
            EXPECT_EQ(f.cmd_log[9], kCmdSendRelativeAddr);
            EXPECT_EQ(f.cmd_log[10], kCmdSendCsd);
            EXPECT_EQ(f.cmd_log[11], kCmdSelectCard);
            EXPECT_EQ(f.cmd_log[12], kCmdAppCmd);
            EXPECT_EQ(f.cmd_log[13], kAcmdSetBusWidth);
            EXPECT_TRUE(f.cmd_log_is_app[13]);
            EXPECT_EQ(f.cmd_log[14], kCmdSwitchFunc);
            EXPECT_FALSE(f.cmd_log_is_app[14]);
        }
    }

    // SDHCI v3 + 32 GiB SDHC HighSpeed (3.3V, no 1.8V).
    {
        FakeSdhci f{};
        f.cap0 = (100u << cap0::kBaseClkShift) | cap0::kAdma2Support | cap0::kHighSpeedSupport | cap0::kVoltage3v3;
        f.host_ver = spec_ver::kV300;
        f.present_state = present_state::kCardInserted | present_state::kCardStateStable;
        f.card_accepts_1v8 = false;
        f.acmd41_busy_polls = 0u;
        PackCsdV2(65535u, f.csd_resp); // 32 GiB SDHC boundary

        const SdhciRegOps ops = MakeFakeOps(&f);
        SdhciController ctrl{};
        EXPECT_EQ(ProbeController(&ctrl, &ops), SdhciStatus::Ok);
        EXPECT_FALSE(ctrl.host_caps.v4_capable);
        EXPECT_EQ(InitCard(&ctrl), SdhciStatus::Ok);
        EXPECT_EQ(ctrl.card.kind, SdhciCardKind::Sdhc);
        EXPECT_EQ(ctrl.card.speed_mode, SdhciSpeedMode::HighSpeed);
        EXPECT_EQ(ctrl.card.capacity_blocks_512, kSdhcMaxBlocks512);
        EXPECT_EQ(ctrl.active_clock_khz, 50000u);
        EXPECT_FALSE(f.sending_data);
    }

    // The card's switch status says function group 1 failed (0xF): no
    // high-speed timing, clock stays at the 25 MHz default.
    {
        FakeSdhci f{};
        f.cap0 = (100u << cap0::kBaseClkShift) | cap0::kAdma2Support | cap0::kHighSpeedSupport | cap0::kVoltage3v3;
        f.host_ver = spec_ver::kV300;
        f.present_state = present_state::kCardInserted | present_state::kCardStateStable;
        f.card_accepts_1v8 = false;
        f.acmd41_busy_polls = 0u;
        f.cmd6_fg1_result_override = 0x0Fu;
        PackCsdV2(65535u, f.csd_resp);

        const SdhciRegOps ops = MakeFakeOps(&f);
        SdhciController ctrl{};
        EXPECT_EQ(ProbeController(&ctrl, &ops), SdhciStatus::Ok);
        EXPECT_EQ(InitCard(&ctrl), SdhciStatus::Ok);
        EXPECT_EQ(f.last_cmd6_arg, 0x80FFFFF1u);
        EXPECT_EQ(ctrl.card.speed_mode, SdhciSpeedMode::DefaultSpeed);
        EXPECT_TRUE((f.host_ctrl1 & host_ctrl1::kHighSpeedEn) == 0u);
        EXPECT_EQ(ctrl.active_clock_khz, 25000u);
        EXPECT_FALSE(f.sending_data);
    }

    // SD v1.x SDSC fallback when CMD8 times out, plus error paths (bad CMD8 pattern, RCA=0).
    {
        FakeSdhci f{};
        f.cap0 = (50u << cap0::kBaseClkShift) | cap0::kVoltage3v3;
        f.host_ver = spec_ver::kV300;
        f.present_state = present_state::kCardInserted | present_state::kCardStateStable;
        f.fail_cmd8_timeout = true;
        f.card_is_sdhc = false;
        f.card_accepts_1v8 = false;
        f.acmd41_busy_polls = 0u;
        PackCsdV1(2047u, 5u, 9u, f.csd_resp); // (2048) << (5 + 2 + 0) = 262,144 blocks (128 MiB)

        const SdhciRegOps ops = MakeFakeOps(&f);
        SdhciController ctrl{};
        EXPECT_EQ(ProbeController(&ctrl, &ops), SdhciStatus::Ok);
        EXPECT_EQ(InitCard(&ctrl), SdhciStatus::Ok);
        EXPECT_EQ(ctrl.card.kind, SdhciCardKind::Sdsc);
        EXPECT_FALSE(ctrl.card.v2_if_cond);
        EXPECT_FALSE(ctrl.card.is_sdhc);
        EXPECT_EQ(ctrl.card.speed_mode, SdhciSpeedMode::DefaultSpeed);
        EXPECT_EQ(ctrl.card.capacity_blocks_512, 262144ULL);

        // Bad CMD8 check pattern -> VoltageMismatch.
        f.fail_cmd8_timeout = false;
        f.bad_cmd8_pattern = true;
        EXPECT_EQ(InitCard(&ctrl), SdhciStatus::VoltageMismatch);

        // Zero RCA -> InvalidResponse.
        f.bad_cmd8_pattern = false;
        f.zero_rca = true;
        EXPECT_EQ(InitCard(&ctrl), SdhciStatus::InvalidResponse);
    }
}

// ===========================================================================
// 3. ADMA2 32-bit & 64-bit Multi-Chunk Descriptor Builder & Bounds
// ===========================================================================
void TestAdma2Descriptors()
{
    // Exact 64 KiB chunk encodes length == 0 (meaning 65536 bytes).
    {
        Adma2Desc32 descs[4] = {};
        u32 count = 0u;
        EXPECT_EQ(BuildAdma2Table32(0x00100000ULL, 65536ULL, descs, 4u, &count), SdhciStatus::Ok);
        EXPECT_EQ(count, 1u);
        EXPECT_EQ(descs[0].length, 0u);
        EXPECT_EQ(Adma2DecodeLength16(descs[0].length), 65536u);
        EXPECT_EQ(descs[0].addr, 0x00100000u);
        EXPECT_EQ(descs[0].attr, static_cast<u16>(kAdma2Valid | kAdma2ActTran | kAdma2End | kAdma2Int));
        EXPECT_EQ(Adma2TotalBytes32(descs, count), 65536ULL);
    }

    // Multi-segment 32-bit scatter-gather with > 64 KiB split.
    {
        const Adma2ScatterSegment segs[2] = {
            {0x00200000ULL, 131072u + 512u}, // 2x 64 KiB + 512 B = 3 descriptors
            {0x00400000ULL, 65536u},         // 1x 64 KiB = 1 descriptor
        };
        Adma2Desc32 descs[6] = {};
        u32 count = 0u;
        EXPECT_EQ(BuildAdma2Descriptors32(segs, 2u, descs, 6u, &count, false), SdhciStatus::Ok);
        EXPECT_EQ(count, 4u);
        EXPECT_EQ(descs[0].addr, 0x00200000u);
        EXPECT_EQ(descs[0].length, 0u);
        EXPECT_EQ(descs[0].attr, static_cast<u16>(kAdma2Valid | kAdma2ActTran));
        EXPECT_EQ(descs[1].addr, 0x00210000u);
        EXPECT_EQ(descs[1].length, 0u);
        EXPECT_EQ(descs[2].addr, 0x00220000u);
        EXPECT_EQ(descs[2].length, 512u);
        EXPECT_EQ(descs[3].addr, 0x00400000u);
        EXPECT_EQ(descs[3].length, 0u);
        EXPECT_EQ(descs[3].attr, static_cast<u16>(kAdma2Valid | kAdma2ActTran | kAdma2End));
        EXPECT_EQ(Adma2TotalBytes32(descs, count), 197120ULL);

        // Overflow max_descs = 3 -> DescriptorOverflow and count == 0.
        u32 bad_count = 99u;
        EXPECT_EQ(BuildAdma2Descriptors32(segs, 2u, descs, 3u, &bad_count), SdhciStatus::DescriptorOverflow);
        EXPECT_EQ(bad_count, 0u);
    }

    // 64-bit ADMA2 crossing a 4 GiB boundary.
    {
        Adma2Desc64 descs[4] = {};
        u32 count = 0u;
        const u64 start = 0x00000002FFFF0000ULL;
        const u64 total = 65536ULL + 65536ULL + 4096ULL;
        EXPECT_EQ(BuildAdma2Table64(start, total, descs, 4u, &count), SdhciStatus::Ok);
        EXPECT_EQ(count, 3u);
        EXPECT_EQ(descs[0].addr_lo, 0xFFFF0000u);
        EXPECT_EQ(descs[0].addr_hi, 0x00000002u);
        EXPECT_EQ(descs[0].length, 0u);
        EXPECT_EQ(descs[1].addr_lo, 0x00000000u);
        EXPECT_EQ(descs[1].addr_hi, 0x00000003u);
        EXPECT_EQ(descs[1].length, 0u);
        EXPECT_EQ(descs[2].addr_lo, 0x00010000u);
        EXPECT_EQ(descs[2].addr_hi, 0x00000003u);
        EXPECT_EQ(descs[2].length, 4096u);
        EXPECT_EQ(descs[2].attr, static_cast<u16>(kAdma2Valid | kAdma2ActTran | kAdma2End | kAdma2Int));
        EXPECT_EQ(Adma2TotalBytes64(descs, count), total);
    }

    // Address overflow, alignment, and invalid arg checks.
    {
        Adma2Desc32 d32[4] = {};
        Adma2Desc64 d64[4] = {};
        u32 count = 0u;
        EXPECT_EQ(BuildAdma2Table32(0x100000000ULL, 4096ULL, d32, 4u, &count), SdhciStatus::AddressOverflow);
        EXPECT_EQ(BuildAdma2Table32(0xFFFFF000ULL, 8192ULL, d32, 4u, &count), SdhciStatus::AddressOverflow);
        EXPECT_EQ(BuildAdma2Table32(0x00100002ULL, 4096ULL, d32, 4u, &count), SdhciStatus::InvalidAlignment);
        EXPECT_EQ(BuildAdma2Table32(0x00100000ULL, 0ULL, d32, 4u, &count), SdhciStatus::InvalidArg);
        EXPECT_EQ(BuildAdma2Table64(0xFFFFFFFFFFFFF000ULL, 8192ULL, d64, 4u, &count), SdhciStatus::AddressOverflow);
        EXPECT_EQ(BuildAdma2Table64(0x0000000100000001ULL, 4096ULL, d64, 4u, &count), SdhciStatus::InvalidAlignment);
    }
}

// ===========================================================================
// 4. USB4 Route String Encoding & Traversal
// ===========================================================================
void TestUsb4RouteStrings()
{
    EXPECT_TRUE(RouteStringIsValid(0ULL));
    EXPECT_EQ(RouteStringDepth(0ULL), 0u);
    EXPECT_EQ(RouteStringLeafPort(0ULL), 0u);

    u64 cur = 0ULL;
    const u8 ports[6] = {1u, 3u, 5u, 7u, 9u, 11u};
    for (u32 d = 0u; d < 6u; ++d)
    {
        u64 next = 0ULL;
        EXPECT_TRUE(RouteStringAppend(cur, ports[d], &next));
        EXPECT_TRUE(RouteStringIsValid(next));
        EXPECT_EQ(RouteStringDepth(next), d + 1u);
        EXPECT_EQ(RouteStringPortAtDepth(next, d), ports[d]);
        EXPECT_EQ(RouteStringLeafPort(next), ports[d]);
        EXPECT_TRUE(RouteStringIsAncestor(cur, next));
        u64 parent = 99ULL;
        EXPECT_TRUE(RouteStringParent(next, &parent));
        EXPECT_EQ(parent, cur);
        cur = next;
    }

    // Exact encoded layout: 8 bits per depth level.
    EXPECT_EQ(cur, 0x00000B0907050301ULL);

    // Depth 7 append must fail.
    u64 too_deep = 0ULL;
    EXPECT_FALSE(RouteStringAppend(cur, 1u, &too_deep));

    // Traverse returns all 7 routers from Host Router down to depth-6 leaf.
    u64 hops[kMaxTopologyDepth + 1u] = {};
    u32 hop_count = 0u;
    EXPECT_TRUE(RouteStringTraverse(cur, hops, &hop_count));
    EXPECT_EQ(hop_count, 7u);
    EXPECT_EQ(hops[0], 0ULL);
    EXPECT_EQ(hops[1], 0x01ULL);
    EXPECT_EQ(hops[2], 0x0301ULL);
    EXPECT_EQ(hops[6], cur);

    // Invalid route strings: upper bits set, gap byte, port > 63, port 0 append.
    EXPECT_FALSE(RouteStringIsValid(0x0001000000000000ULL));
    EXPECT_FALSE(RouteStringIsValid(0x0000000000000200ULL));
    EXPECT_FALSE(RouteStringIsValid(0x0000000000000040ULL));
    EXPECT_EQ(RouteStringDepth(0x0000000000000200ULL), kInvalidDepth);
    EXPECT_FALSE(RouteStringAppend(0ULL, 0u, &too_deep));
    EXPECT_FALSE(RouteStringAppend(0ULL, 64u, &too_deep));
    EXPECT_FALSE(RouteStringParent(0ULL, &too_deep));
    EXPECT_FALSE(RouteStringIsAncestor(0x02ULL, 0x0301ULL));
}

// ===========================================================================
// 5. Router Config Space & DROM CRC / Bounds Rejection
// ===========================================================================
void TestUsb4RouterCsAndDrom()
{
    // Router Config Space valid + malformed cases.
    {
        u32 cs[kRouterCsMinDwords] = {};
        cs[kRouterCs0VendorDevice] = (0x2421u << 16u) | 0x1B21u;
        cs[kRouterCs1AdapterInfo] = 1u | (12u << 8u) | (2u << 16u);
        cs[kRouterCs2TopologyLow] = 0x00000301u;
        cs[kRouterCs3TopologyHigh] = (2u << 24u);
        cs[kRouterCs4Version] = 0x20u;
        cs[kRouterCs5Flags] = 0x1u;
        cs[kRouterCs6Uuid0] = 0x04030201u;
        cs[kRouterCs7Uuid1] = 0x08070605u;
        cs[kRouterCs8Uuid2] = 0x0C0B0A09u;
        cs[kRouterCs9Uuid3] = 0x100F0E0Du;

        RouterConfigSpace parsed{};
        EXPECT_EQ(ParseRouterConfigSpace(cs, kRouterCsMinDwords, &parsed), Usb4Status::Ok);
        EXPECT_EQ(parsed.vendor_id, 0x1B21u);
        EXPECT_EQ(parsed.device_id, 0x2421u);
        EXPECT_EQ(parsed.upstream_adapter, 1u);
        EXPECT_EQ(parsed.max_adapter, 12u);
        EXPECT_EQ(parsed.depth, 2u);
        EXPECT_EQ(parsed.route_string, 0x0301ULL);
        EXPECT_TRUE(parsed.tmu_enabled);
        EXPECT_EQ(parsed.uuid[0], 0x01u);
        EXPECT_EQ(parsed.uuid[15], 0x10u);

        // Mismatched depth rejected.
        cs[kRouterCs3TopologyHigh] = (3u << 24u);
        EXPECT_EQ(ParseRouterConfigSpace(cs, kRouterCsMinDwords, &parsed), Usb4Status::MalformedConfigSpace);
        // Short buffer rejected.
        EXPECT_EQ(ParseRouterConfigSpace(cs, 4u, &parsed), Usb4Status::MalformedConfigSpace);
    }

    // DROM valid image + comprehensive CRC & bounds rejection.
    u8 drom[128] = {};
    for (u32 i = 0u; i < 16u; ++i)
    {
        drom[i] = static_cast<u8>(0xA0u + i);
    }
    drom[17] = kDromVersion2;
    drom[20] = 0x86u;
    drom[21] = 0x80u; // Vendor 0x8086
    drom[22] = 0x1Bu;
    drom[23] = 0x9Au; // Device 0x9A1B
    const u32 cap_flags = kDromCapGen2 | kDromCapGen3 | kDromCapDualLane | kDromCapPcieTunnel | kDromCapDpTunnel;
    drom[28] = static_cast<u8>(cap_flags & 0xFFu);

    u32 pos = kDromHeaderBytes;
    // Entry 1: Adapter 1 Lane 40G dual-lane paired with 2.
    drom[pos++] = 4u;
    drom[pos++] = 1u;
    drom[pos++] = static_cast<u8>(AdapterType::Lane);
    drom[pos++] = static_cast<u8>(0x01u | (3u << 1u) | (2u << 4u));
    // Entry 2: Adapter 5 PCIe Up.
    drom[pos++] = 4u;
    drom[pos++] = 5u;
    drom[pos++] = static_cast<u8>(AdapterType::PcieUp);
    drom[pos++] = 0u;
    // Entry 3: Generic Vendor Name "DuetOS".
    drom[pos++] = 8u;
    drom[pos++] = static_cast<u8>(0x80u | kDromGenericVendorName);
    std::memcpy(drom + pos, "DuetOS", 6u);
    pos += 6u;
    // Entry 4: Generic DP preferred adapter hint = 6.
    drom[pos++] = 3u;
    drom[pos++] = static_cast<u8>(0x80u | kDromGenericDpHint);
    drom[pos++] = 6u;

    EXPECT_TRUE(FinalizeDromHeader(drom, pos));

    DromInfo info{};
    EXPECT_EQ(ParseDrom(drom, pos, &info), Usb4Status::Ok);
    EXPECT_EQ(info.vendor_id, 0x8086u);
    EXPECT_EQ(info.device_id, 0x9A1Bu);
    EXPECT_EQ(info.drom_version, kDromVersion2);
    EXPECT_EQ(info.adapter_entry_count, 2u);
    EXPECT_EQ(info.adapters[0].adapter_num, 1u);
    EXPECT_EQ(info.adapters[0].type, AdapterType::Lane);
    EXPECT_TRUE(info.adapters[0].dual_lane_bonded);
    EXPECT_EQ(info.adapters[0].paired_lane, 2u);
    EXPECT_EQ(info.adapters[0].max_link_bw_mbps, kLinkBw40GbpsMbps);
    EXPECT_EQ(info.adapters[1].adapter_num, 5u);
    EXPECT_EQ(info.adapters[1].type, AdapterType::PcieUp);
    EXPECT_STREQ(info.vendor_name, "DuetOS");
    EXPECT_EQ(info.dp_preferred_adapter, 6u);

    // Rejections: too small, too large, bad version, bad declared length, bad CRC-8, bad CRC-32.
    EXPECT_EQ(ParseDrom(drom, kDromHeaderBytes - 1u, &info), Usb4Status::DromTooSmall);
    EXPECT_EQ(ParseDrom(drom, kDromMaxBytes + 1u, &info), Usb4Status::DromTooLarge);

    {
        u8 bad[128] = {};
        std::memcpy(bad, drom, pos);
        bad[17] = 9u;
        EXPECT_EQ(ParseDrom(bad, pos, &info), Usb4Status::DromBadVersion);
    }
    {
        u8 bad[128] = {};
        std::memcpy(bad, drom, pos);
        bad[18] = static_cast<u8>((pos + 10u) & 0xFFu);
        bad[19] = 0u;
        EXPECT_EQ(ParseDrom(bad, pos, &info), Usb4Status::DromBadLength);
    }
    {
        u8 bad[128] = {};
        std::memcpy(bad, drom, pos);
        bad[0] ^= 0x01u;
        EXPECT_EQ(ParseDrom(bad, pos, &info), Usb4Status::DromBadCrc8);
    }
    {
        u8 bad[128] = {};
        std::memcpy(bad, drom, pos);
        bad[34] ^= 0x01u;
        EXPECT_EQ(ParseDrom(bad, pos, &info), Usb4Status::DromBadCrc32);
    }
    // Truncated TLV entry (entry_len overruns declared_length) with valid CRCs -> DromBadEntry.
    {
        u8 bad[128] = {};
        std::memcpy(bad, drom, kDromHeaderBytes);
        bad[kDromHeaderBytes] = 10u; // claims 10 bytes when only 4 remain
        bad[kDromHeaderBytes + 1u] = 1u;
        bad[kDromHeaderBytes + 2u] = static_cast<u8>(AdapterType::Lane);
        bad[kDromHeaderBytes + 3u] = 0x05u;
        EXPECT_TRUE(FinalizeDromHeader(bad, kDromHeaderBytes + 4u));
        EXPECT_EQ(ParseDrom(bad, kDromHeaderBytes + 4u, &info), Usb4Status::DromBadEntry);
    }
    // Duplicate adapter entry with valid CRCs -> DromDuplicateAdapter.
    {
        u8 bad[128] = {};
        std::memcpy(bad, drom, kDromHeaderBytes);
        u32 p = kDromHeaderBytes;
        for (u32 k = 0u; k < 2u; ++k)
        {
            bad[p++] = 4u;
            bad[p++] = 3u;
            bad[p++] = static_cast<u8>(AdapterType::Lane);
            bad[p++] = 0x05u;
        }
        EXPECT_TRUE(FinalizeDromHeader(bad, p));
        EXPECT_EQ(ParseDrom(bad, p, &info), Usb4Status::DromDuplicateAdapter);
    }
}

// ===========================================================================
// 6. Usb4ConnMgr Tunnel HopID Planner, BW Budget & Hot-Unplug Teardown
// ===========================================================================
void TestUsb4ConnMgrTunnelsAndHotUnplug()
{
    auto mgr = std::make_unique<Usb4ConnMgr>();
    mgr->Reset();

    // Topology:
    //   Host (0x0) --[port 1, 40G]--> Switch (0x01)
    //     Switch --[port 2, 20G]--> Dock A (0x0201)
    //     Switch --[port 3, 40G]--> Storage B (0x0301)
    EXPECT_EQ(mgr->AddHostRouter(0x8086u, 0x9A1Bu), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(0ULL, 1u, AdapterType::Lane, kLinkBw40GbpsMbps, true), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(0ULL, 5u, AdapterType::PcieDown), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(0ULL, 6u, AdapterType::PcieDown), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(0ULL, 7u, AdapterType::DpIn), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(0ULL, 8u, AdapterType::Usb3Down), Usb4Status::Ok);

    const u64 sw_route = 0x01ULL;
    EXPECT_EQ(mgr->AddDeviceRouter(sw_route, 0x8086u, 0x1136u, 1u, kLinkBw40GbpsMbps, true), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(sw_route, 2u, AdapterType::Lane, kLinkBw20GbpsMbps, false), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(sw_route, 3u, AdapterType::Lane, kLinkBw40GbpsMbps, true), Usb4Status::Ok);

    u64 dock_route = 0ULL;
    u64 stor_route = 0ULL;
    EXPECT_TRUE(RouteStringAppend(sw_route, 2u, &dock_route));
    EXPECT_TRUE(RouteStringAppend(sw_route, 3u, &stor_route));
    EXPECT_EQ(dock_route, 0x0201ULL);
    EXPECT_EQ(stor_route, 0x0301ULL);

    EXPECT_EQ(mgr->AddDeviceRouter(dock_route, 0x1B21u, 0x2421u, 1u, kLinkBw20GbpsMbps, false), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(dock_route, 5u, AdapterType::PcieUp), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(dock_route, 7u, AdapterType::DpOut), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(dock_route, 8u, AdapterType::Usb3Up), Usb4Status::Ok);

    EXPECT_EQ(mgr->AddDeviceRouter(stor_route, 0x1B21u, 0x2422u, 1u, kLinkBw40GbpsMbps, true), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(stor_route, 6u, AdapterType::PcieUp), Usb4Status::Ok);
    EXPECT_EQ(mgr->ActiveRouterCount(), 4u);

    // Mismatched adapter type rejected cleanly.
    u32 bad_id = 0u;
    EXPECT_EQ(mgr->CreateTunnel(TunnelType::DisplayPort, dock_route, 5u, 7u, 10000u, 100u, &bad_id),
              Usb4Status::AdapterMismatch);

    // Create 3-hop PCIe tunnel to Dock A (12 Gbps) + DisplayPort tunnel (6 Gbps) -> fits inside 20G bottleneck.
    u32 pcie_a = 0u;
    u32 dp_a = 0u;
    EXPECT_EQ(mgr->CreateTunnel(TunnelType::Pcie, dock_route, 5u, 5u, 12000u, 12000u, &pcie_a), Usb4Status::Ok);
    EXPECT_EQ(mgr->CreateTunnel(TunnelType::DisplayPort, dock_route, 7u, 7u, 6000u, 500u, &dp_a), Usb4Status::Ok);

    // Verify 3-hop HopID chaining invariance: hop[i].out_hop_id == hop[i+1].in_hop_id in both directions.
    const Usb4TunnelPath* p_info = mgr->FindPath(pcie_a);
    EXPECT_TRUE(p_info != nullptr);
    if (p_info != nullptr)
    {
        EXPECT_EQ(p_info->hop_count, 3u);
        EXPECT_TRUE(p_info->down_hops[0].in_hop_id >= kMinDynamicHopId);
        EXPECT_EQ(p_info->down_hops[0].out_hop_id, p_info->down_hops[1].in_hop_id);
        EXPECT_EQ(p_info->down_hops[1].out_hop_id, p_info->down_hops[2].in_hop_id);
        EXPECT_EQ(p_info->up_hops[0].out_hop_id, p_info->up_hops[1].in_hop_id);
        EXPECT_EQ(p_info->up_hops[1].out_hop_id, p_info->up_hops[2].in_hop_id);
    }

    // Busy adapter rejected cleanly.
    EXPECT_EQ(mgr->CreateTunnel(TunnelType::Pcie, dock_route, 5u, 5u, 1000u, 1000u, &bad_id), Usb4Status::AdapterBusy);

    // Bandwidth overcommit on Dock A's 20G bottleneck (12 + 6 + 5 = 23G > 20G) must fail atomically!
    const u32 hops_before = mgr->TotalAllocatedHopIds();
    u32 usb3_a = 0u;
    EXPECT_EQ(mgr->CreateTunnel(TunnelType::Usb3, dock_route, 8u, 8u, 5000u, 5000u, &usb3_a),
              Usb4Status::BandwidthExceeded);
    EXPECT_EQ(usb3_a, 0u);
    EXPECT_EQ(mgr->TotalAllocatedHopIds(), hops_before); // zero leaked HopIDs!

    // A 20G PCIe tunnel to Storage B (40G branch) fits inside Host->Switch 40G (18G + 20G = 38G <= 40G).
    u32 pcie_b = 0u;
    EXPECT_EQ(mgr->CreateTunnel(TunnelType::Pcie, stor_route, 6u, 6u, 20000u, 20000u, &pcie_b), Usb4Status::Ok);
    EXPECT_EQ(mgr->ActivePathCount(), 3u);

    // Verify Host Router port 1 bandwidth = 12000 + 6000 + 20000 = 38000 Mbps down, 32500 Mbps up.
    const Usb4Router* host = mgr->FindRouter(0ULL);
    EXPECT_TRUE(host != nullptr);
    if (host == nullptr)
    {
        return;
    }
    EXPECT_EQ(host->adapters[0].used_down_bw_mbps, 38000u);
    EXPECT_EQ(host->adapters[0].used_up_bw_mbps, 32500u);

    // Manual teardown of dp_a releases exact bandwidth & HopIDs.
    EXPECT_EQ(mgr->TeardownTunnel(dp_a), Usb4Status::Ok);
    EXPECT_EQ(mgr->TeardownTunnel(dp_a), Usb4Status::PathNotFound);
    EXPECT_EQ(mgr->ActivePathCount(), 2u);
    EXPECT_EQ(host->adapters[0].used_down_bw_mbps, 32000u);
    EXPECT_EQ(host->adapters[0].used_up_bw_mbps, 32000u);

    // Hot-unplug intermediate Switch (0x01): must tear down BOTH remaining tunnels (pcie_a + pcie_b),
    // remove Switch + Dock A + Storage B (3 routers), and leave Host Router with 0 HopIDs & 0 BW!
    u32 paths_torn = 0u;
    const u32 removed = mgr->HotUnplugRouter(sw_route, &paths_torn);
    EXPECT_EQ(removed, 3u);
    EXPECT_EQ(paths_torn, 2u);
    EXPECT_EQ(mgr->ActiveRouterCount(), 1u);
    EXPECT_EQ(mgr->ActivePathCount(), 0u);
    EXPECT_EQ(mgr->TotalAllocatedHopIds(), 0u);
    EXPECT_EQ(host->adapters[0].used_down_bw_mbps, 0u);
    EXPECT_EQ(host->adapters[0].used_up_bw_mbps, 0u);
    EXPECT_EQ(host->adapters[0].tx_hop_bitmap, 0ULL);
    EXPECT_EQ(host->adapters[0].rx_hop_bitmap, 0ULL);

    // Host Router itself cannot be hot-unplugged.
    EXPECT_EQ(mgr->HotUnplugRouter(0ULL), 0u);

    // Re-plugging a fresh router at 0x01 succeeds cleanly with full 40 Gbps budget.
    EXPECT_EQ(mgr->AddDeviceRouter(sw_route, 0x8086u, 0x1136u, 1u, kLinkBw40GbpsMbps, true), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(sw_route, 5u, AdapterType::PcieUp), Usb4Status::Ok);
    u32 replug_id = 0u;
    EXPECT_EQ(mgr->CreateTunnel(TunnelType::Pcie, sw_route, 5u, 5u, 40000u, 40000u, &replug_id), Usb4Status::Ok);
    EXPECT_EQ(mgr->ActivePathCount(), 1u);
}

// ===========================================================================
// 7. Boot Self-Test `SdhciUsb4SelfTest()` Serial Verdict
// ===========================================================================
void TestBootSelfTest()
{
    g_crypto_serial.clear();
    duetos::drivers::SdhciUsb4SelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[sdhci-usb4-selftest] PASS (sdhci-absent-probe)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[sdhci-usb4-selftest] PASS (sdhci-init-csd-adma2)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[sdhci-usb4-selftest] PASS (usb4-route-drom)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[sdhci-usb4-selftest] PASS (usb4-tunnels-hotunplug)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[sdhci-usb4-selftest] PASS (all)") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
}

} // namespace

int main()
{
    TestSdhciAbsentProbeAndErrors();
    TestSdhciInitFsmAndCsdDecode();
    TestAdma2Descriptors();
    TestUsb4RouteStrings();
    TestUsb4RouterCsAndDrom();
    TestUsb4ConnMgrTunnelsAndHotUnplug();
    TestBootSelfTest();
    return duetos_host_test::finish_main("test_sdhci_usb4_wave20");
}
