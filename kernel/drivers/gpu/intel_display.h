#pragma once

#include "drivers/gpu/edid.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/intel_forcewake.h"
#include "util/types.h"

/*
 * DuetOS — Intel iGPU display detect (Gen9–Xe2/Battlemage).
 *
 * Read-only panel EDID discovery across both Intel display transports:
 *   1. PCH GMBUS (I2C-over-DDC, `0xC5100..0xC510C`) for HDMI/DVI/VGA.
 *   2. DisplayPort AUX channel (I2C-over-AUX, `DP_AUX_CH_CTL` / `DP_AUX_CH_DATA`
 *      `0x64010..0x64410`, DDI-A..E) for eDP and external DisplayPort panels.
 *
 * Both command-word encoders and reply decoders are pure `constexpr` helpers
 * proven at compile time (static_assert), by boot self-test, and by host unit
 * tests. Live MMIO transactions (`GmbusReadEdid`, `DpAuxReadEdid`,
 * `IntelDisplayProbe`) are strictly gated on live Intel BAR0 + verified gen.
 */

namespace duetos::drivers::gpu::intel
{

// GMBUS registers (Gen9 PCH-split; base PCH_DISPLAY_BASE 0xC0000 + 0x5100).
inline constexpr u64 kGmbus0 = 0xC5100; // clock + port select
inline constexpr u64 kGmbus1 = 0xC5104; // command / status
inline constexpr u64 kGmbus2 = 0xC5108; // status
inline constexpr u64 kGmbus3 = 0xC510C; // data buffer (4 bytes/word)

inline constexpr u32 kGmbusSwRdy = 1u << 30;
inline constexpr u32 kGmbusCycleWait = 1u << 25;
inline constexpr u32 kGmbusCycleStop = 4u << 25;
inline constexpr u32 kGmbusByteCountShift = 16;
inline constexpr u32 kGmbusSlaveAddrShift = 1;
inline constexpr u32 kGmbusSlaveRead = 1u << 0;
inline constexpr u32 kGmbusHwRdy = 1u << 11;
inline constexpr u32 kGmbusSatoer = 1u << 10; // NAK / slave-timeout error
inline constexpr u32 kEdidDdcSlave = 0x50;    // 7-bit DDC EDID address

// DisplayPort AUX channel registers (Gen9–Xe2, DDI-A..E: 0x64010..0x64410).
inline constexpr u32 kDpAuxPortCount = 5u; // DDI-A (0) .. DDI-E (4)
inline constexpr u32 kDpAuxDataWords = 5u; // DP_AUX_CH_DATA1..5 (20 bytes max)
inline constexpr u32 kDpAuxMaxBytes = 20u;
inline constexpr u32 kDpAuxMaxI2cPayload = 16u;
inline constexpr u64 kDpAuxChCtlBase = 0x64010u;
inline constexpr u64 kDpAuxChStride = 0x100u;

// DP_AUX_CH_CTL bitfields (Intel PRM Gen9+ / SKL..Xe2).
inline constexpr u32 kDpAuxCtlSendBusy = 1u << 31;
inline constexpr u32 kDpAuxCtlDone = 1u << 30;
inline constexpr u32 kDpAuxCtlInterrupt = 1u << 29;
inline constexpr u32 kDpAuxCtlTimeoutError = 1u << 28;
inline constexpr u32 kDpAuxCtlTimeoutMax = 3u << 26;
inline constexpr u32 kDpAuxCtlReceiveError = 1u << 25;
inline constexpr u32 kDpAuxCtlMsgSizeShift = 20u;
inline constexpr u32 kDpAuxCtlMsgSizeMask = 0x1Fu << 20;
inline constexpr u32 kDpAuxCtlFwSyncPulse32 = 31u << 5; // FW_SYNC_PULSE_SKL(32)
inline constexpr u32 kDpAuxCtlSyncPulse32 = 31u << 0;   // SYNC_PULSE_SKL(32)

// DisplayPort 1.4 I2C-over-AUX & Native command nibbles.
inline constexpr u8 kDpAuxI2cWrite = 0x0u;
inline constexpr u8 kDpAuxI2cRead = 0x1u;
inline constexpr u8 kDpAuxI2cMot = 0x4u; // Middle-Of-Transaction bit
inline constexpr u8 kDpAuxNativeWrite = 0x8u;
inline constexpr u8 kDpAuxNativeRead = 0x9u;

// DisplayPort AUX reply codes in reply byte 0 high nibble (bits 31:28 of DATA1).
inline constexpr u8 kDpAuxReplyAck = 0x0u;
inline constexpr u8 kDpAuxReplyNativeNack = 0x1u;
inline constexpr u8 kDpAuxReplyNativeDefer = 0x2u;
inline constexpr u8 kDpAuxReplyI2cNack = 0x4u;
inline constexpr u8 kDpAuxReplyI2cDefer = 0x8u;

struct DpAuxMessage
{
    u32 ctl = 0u;
    u32 data[kDpAuxDataWords]{};
    u32 tx_bytes = 0u;
};

// BAR0 register offsets for DDI-A..E (`ddi_port` in 0..4). Returns 0 on OOB.
constexpr u64 DpAuxChCtlReg(u32 ddi_port)
{
    if (ddi_port >= kDpAuxPortCount)
        return 0u;
    return kDpAuxChCtlBase + static_cast<u64>(ddi_port) * kDpAuxChStride;
}

constexpr u64 DpAuxChDataReg(u32 ddi_port, u32 word_idx)
{
    if (ddi_port >= kDpAuxPortCount || word_idx >= kDpAuxDataWords)
        return 0u;
    return DpAuxChCtlReg(ddi_port) + 4u + static_cast<u64>(word_idx) * 4u;
}

// Encode `DP_AUX_CH_CTL` send word for `tx_bytes` (1..20). Returns 0 if invalid.
constexpr u32 EncodeDpAuxCtl(u32 tx_bytes)
{
    if (tx_bytes == 0u || tx_bytes > kDpAuxMaxBytes)
        return 0u;
    return kDpAuxCtlSendBusy | kDpAuxCtlDone | kDpAuxCtlTimeoutError | kDpAuxCtlTimeoutMax | kDpAuxCtlReceiveError |
           ((tx_bytes & 0x1Fu) << kDpAuxCtlMsgSizeShift) | kDpAuxCtlFwSyncPulse32 | kDpAuxCtlSyncPulse32;
}

namespace detail
{

constexpr void DpAuxPackByte(u32 (&words)[kDpAuxDataWords], u32 byte_idx, u8 val)
{
    if (byte_idx >= kDpAuxMaxBytes)
        return;
    const u32 word = byte_idx / 4u;
    const u32 shift = (3u - (byte_idx % 4u)) * 8u;
    words[word] |= static_cast<u32>(val) << shift;
}

} // namespace detail

// Encode an I2C-over-AUX write (or 3-byte address-only MOT/STOP when `len == 0`)
// targeting 7-bit I2C slave `slave7` (e.g. 0x50 for EDID DDC).
constexpr DpAuxMessage EncodeDpAuxI2cWrite(u8 slave7, const u8* payload, u32 len, bool mot)
{
    DpAuxMessage msg{};
    if (len > kDpAuxMaxI2cPayload || (len > 0u && payload == nullptr))
        return msg;
    const u8 cmd = static_cast<u8>(kDpAuxI2cWrite | (mot ? kDpAuxI2cMot : 0u));
    detail::DpAuxPackByte(msg.data, 0u, static_cast<u8>(cmd << 4u));
    detail::DpAuxPackByte(msg.data, 1u, 0u);
    detail::DpAuxPackByte(msg.data, 2u, static_cast<u8>(slave7 & 0x7Fu));
    if (len == 0u)
    {
        msg.tx_bytes = 3u;
    }
    else
    {
        detail::DpAuxPackByte(msg.data, 3u, static_cast<u8>(len - 1u));
        for (u32 i = 0u; i < len; ++i)
            detail::DpAuxPackByte(msg.data, 4u + i, payload[i]);
        msg.tx_bytes = 4u + len;
    }
    msg.ctl = EncodeDpAuxCtl(msg.tx_bytes);
    return msg;
}

// Encode an I2C-over-AUX read (1..16 bytes, or 3-byte address-only when `read_len == 0`)
// targeting 7-bit I2C slave `slave7` (0x50 for EDID).
constexpr DpAuxMessage EncodeDpAuxI2cRead(u8 slave7, u32 read_len, bool mot)
{
    DpAuxMessage msg{};
    if (read_len > kDpAuxMaxI2cPayload)
        return msg;
    const u8 cmd = static_cast<u8>(kDpAuxI2cRead | (mot ? kDpAuxI2cMot : 0u));
    detail::DpAuxPackByte(msg.data, 0u, static_cast<u8>(cmd << 4u));
    detail::DpAuxPackByte(msg.data, 1u, 0u);
    detail::DpAuxPackByte(msg.data, 2u, static_cast<u8>(slave7 & 0x7Fu));
    if (read_len == 0u)
    {
        msg.tx_bytes = 3u;
    }
    else
    {
        detail::DpAuxPackByte(msg.data, 3u, static_cast<u8>(read_len - 1u));
        msg.tx_bytes = 4u;
    }
    msg.ctl = EncodeDpAuxCtl(msg.tx_bytes);
    return msg;
}

constexpr u8 DpAuxReplyCode(u32 data0)
{
    return static_cast<u8>((data0 >> 28u) & 0x0Fu);
}

constexpr u32 DpAuxRxByteCount(u32 ctl)
{
    return (ctl & kDpAuxCtlMsgSizeMask) >> kDpAuxCtlMsgSizeShift;
}

// Unpack payload bytes (skipping reply header byte 0) from big-endian
// `DP_AUX_CH_DATA1..5` reply words into `out[0..out_cap)`. Returns payload
// bytes copied (0 if `rx_bytes <= 1` or `out == nullptr`).
constexpr u32 DpAuxUnpackReplyData(const u32 (&words)[kDpAuxDataWords], u32 rx_bytes, u8* out, u32 out_cap)
{
    if (out == nullptr || out_cap == 0u || rx_bytes <= 1u)
        return 0u;
    const u32 capped_rx = (rx_bytes > kDpAuxMaxBytes) ? kDpAuxMaxBytes : rx_bytes;
    const u32 avail = capped_rx - 1u;
    const u32 count = (avail < out_cap) ? avail : out_cap;
    for (u32 i = 0u; i < count; ++i)
    {
        const u32 byte_idx = i + 1u;
        const u32 word = byte_idx / 4u;
        const u32 shift = (3u - (byte_idx % 4u)) * 8u;
        out[i] = static_cast<u8>((words[word] >> shift) & 0xFFu);
    }
    return count;
}

// GMBUS1 read-cycle command word: SW_RDY | CYCLE_WAIT | byte_count |
// (7-bit slave << 1) | READ. Pure — self-tested.
constexpr u32 EncodeGmbus1Read(u32 slave7, u32 byte_count)
{
    return kGmbusSwRdy | kGmbusCycleWait | ((byte_count & 0x1FFu) << kGmbusByteCountShift) |
           ((slave7 & 0x7Fu) << kGmbusSlaveAddrShift) | kGmbusSlaveRead;
}

// ---- DisplayPort 1.4 Native DPCD AUX Encoders ---------------------

constexpr DpAuxMessage EncodeDpAuxNativeRead(u32 dpcd_addr, u32 read_len)
{
    DpAuxMessage msg{};
    if (dpcd_addr > 0xFFFFFu || read_len == 0u || read_len > kDpAuxMaxI2cPayload)
        return msg;
    detail::DpAuxPackByte(msg.data, 0u,
                          static_cast<u8>((static_cast<u32>(kDpAuxNativeRead) << 4u) | ((dpcd_addr >> 16u) & 0x0Fu)));
    detail::DpAuxPackByte(msg.data, 1u, static_cast<u8>((dpcd_addr >> 8u) & 0xFFu));
    detail::DpAuxPackByte(msg.data, 2u, static_cast<u8>(dpcd_addr & 0xFFu));
    detail::DpAuxPackByte(msg.data, 3u, static_cast<u8>(read_len - 1u));
    msg.tx_bytes = 4u;
    msg.ctl = EncodeDpAuxCtl(msg.tx_bytes);
    return msg;
}

constexpr DpAuxMessage EncodeDpAuxNativeWrite(u32 dpcd_addr, const u8* payload, u32 len)
{
    DpAuxMessage msg{};
    if (dpcd_addr > 0xFFFFFu || len == 0u || len > kDpAuxMaxI2cPayload || payload == nullptr)
        return msg;
    detail::DpAuxPackByte(msg.data, 0u,
                          static_cast<u8>((static_cast<u32>(kDpAuxNativeWrite) << 4u) | ((dpcd_addr >> 16u) & 0x0Fu)));
    detail::DpAuxPackByte(msg.data, 1u, static_cast<u8>((dpcd_addr >> 8u) & 0xFFu));
    detail::DpAuxPackByte(msg.data, 2u, static_cast<u8>(dpcd_addr & 0xFFu));
    detail::DpAuxPackByte(msg.data, 3u, static_cast<u8>(len - 1u));
    for (u32 i = 0u; i < len; ++i)
        detail::DpAuxPackByte(msg.data, 4u + i, payload[i]);
    msg.tx_bytes = 4u + len;
    msg.ctl = EncodeDpAuxCtl(msg.tx_bytes);
    return msg;
}

// ---- DisplayPort 1.4 DPCD Link-Training State Machine -------------

inline constexpr u32 kDpcdLinkBwSet = 0x00100u;
inline constexpr u32 kDpcdLaneCountSet = 0x00101u;
inline constexpr u32 kDpcdTrainingPatternSet = 0x00102u;
inline constexpr u32 kDpcdTrainingLane0Set = 0x00103u;
inline constexpr u32 kDpcdLane01Status = 0x00202u;
inline constexpr u32 kDpcdLane23Status = 0x00203u;
inline constexpr u32 kDpcdLaneAlignStatusUpdated = 0x00204u;
inline constexpr u32 kDpcdAdjustRequestLane01 = 0x00206u;
inline constexpr u32 kDpcdAdjustRequestLane23 = 0x00207u;

inline constexpr u8 kDpLaneCrDone = 1u << 0u;
inline constexpr u8 kDpLaneChannelEqDone = 1u << 1u;
inline constexpr u8 kDpLaneSymbolLocked = 1u << 2u;
inline constexpr u8 kDpLaneEqAllBits = static_cast<u8>(
    static_cast<u32>(kDpLaneCrDone) | static_cast<u32>(kDpLaneChannelEqDone) | static_cast<u32>(kDpLaneSymbolLocked));
inline constexpr u8 kDpInterlaneAlignDone = 1u << 0u;
inline constexpr u8 kDpLaneCountEnhancedFrame = 1u << 7u;
inline constexpr u8 kDpMaxSwing = 3u;
inline constexpr u8 kDpMaxPreEmphasis = 3u;

enum class DpLinkRate : u8
{
    Rbr = 0x06u,  // 1.62 Gbps/lane (162 MHz symbol clock)
    Hbr = 0x0Au,  // 2.70 Gbps/lane (270 MHz symbol clock)
    Hbr2 = 0x14u, // 5.40 Gbps/lane (540 MHz symbol clock)
    Hbr3 = 0x1Eu, // 8.10 Gbps/lane (810 MHz symbol clock)
};

enum class DpTrainingPattern : u8
{
    Disabled = 0u,
    Tps1 = 1u, // Clock Recovery (D10.2)
    Tps2 = 2u, // Channel EQ (RBR/HBR)
    Tps3 = 3u, // Channel EQ (HBR2)
    Tps4 = 7u, // Channel EQ (HBR3)
};

enum class DpTrainingPhase : u8
{
    Idle = 0u,
    ClockRecovery,
    ChannelEqualization,
    Trained,
    Failed,
};

constexpr u32 DpLinkRateSymbolClockKhz(DpLinkRate rate)
{
    switch (rate)
    {
    case DpLinkRate::Rbr:
        return 162000u;
    case DpLinkRate::Hbr:
        return 270000u;
    case DpLinkRate::Hbr2:
        return 540000u;
    case DpLinkRate::Hbr3:
        return 810000u;
    }
    return 0u;
}

constexpr bool DpLaneCountValid(u8 lanes)
{
    return lanes == 1u || lanes == 2u || lanes == 4u;
}

constexpr bool DpLinkRateStepDown(DpLinkRate rate, DpLinkRate* next_out)
{
    if (next_out == nullptr)
        return false;
    switch (rate)
    {
    case DpLinkRate::Hbr3:
        *next_out = DpLinkRate::Hbr2;
        return true;
    case DpLinkRate::Hbr2:
        *next_out = DpLinkRate::Hbr;
        return true;
    case DpLinkRate::Hbr:
        *next_out = DpLinkRate::Rbr;
        return true;
    case DpLinkRate::Rbr:
        break;
    }
    return false;
}

// Encode DPCD TRAINING_LANE_SET (0x103..0x106):
//   [1:0] voltage swing (0..3), [2] max swing reached,
//   [4:3] pre-emphasis (0..3),  [5] max pre-emphasis reached.
constexpr u8 DpEncodeTrainingLaneSet(u8 voltage_swing, u8 pre_emphasis)
{
    const u8 sw = (voltage_swing > kDpMaxSwing) ? kDpMaxSwing : voltage_swing;
    const u8 max_pre = static_cast<u8>(kDpMaxPreEmphasis - sw);
    const u8 pe = (pre_emphasis > max_pre) ? max_pre : pre_emphasis;
    u32 val = (static_cast<u32>(sw) & 0x3u) | ((static_cast<u32>(pe) & 0x3u) << 3u);
    if (sw == kDpMaxSwing)
        val |= (1u << 2u);
    if (pe == max_pre || pe == kDpMaxPreEmphasis)
        val |= (1u << 5u);
    return static_cast<u8>(val);
}

constexpr u8 DpLaneStatusNibble(u8 lane, u8 lane01_status, u8 lane23_status)
{
    const u32 byte = static_cast<u32>((lane < 2u) ? lane01_status : lane23_status);
    const u32 shift = (static_cast<u32>(lane) & 1u) * 4u;
    return static_cast<u8>((byte >> shift) & 0x0Fu);
}

constexpr bool DpClockRecoveryDone(u8 lane_count, u8 lane01_status, u8 lane23_status)
{
    if (!DpLaneCountValid(lane_count))
        return false;
    for (u8 lane = 0u; lane < lane_count; ++lane)
    {
        if ((static_cast<u32>(DpLaneStatusNibble(lane, lane01_status, lane23_status)) &
             static_cast<u32>(kDpLaneCrDone)) == 0u)
        {
            return false;
        }
    }
    return true;
}

constexpr bool DpChannelEqDone(u8 lane_count, u8 lane01_status, u8 lane23_status, u8 lane_align_status)
{
    if (!DpLaneCountValid(lane_count))
        return false;
    if ((static_cast<u32>(lane_align_status) & static_cast<u32>(kDpInterlaneAlignDone)) == 0u)
        return false;
    for (u8 lane = 0u; lane < lane_count; ++lane)
    {
        if ((static_cast<u32>(DpLaneStatusNibble(lane, lane01_status, lane23_status)) &
             static_cast<u32>(kDpLaneEqAllBits)) != static_cast<u32>(kDpLaneEqAllBits))
        {
            return false;
        }
    }
    return true;
}

struct DpLinkTrainingConfig
{
    DpLinkRate max_rate = DpLinkRate::Hbr2;
    u8 max_lanes = 4u;
    u8 cr_max_same_voltage_tries = 5u;
    u8 eq_max_tries = 5u;
    bool allow_fallback = true;
    bool supports_tps3 = true;
    bool supports_tps4 = true;
    bool enhanced_framing = true;
};

struct DpLinkTrainingStatusInput
{
    u8 lane01_status = 0u;
    u8 lane23_status = 0u;
    u8 lane_align_status = 0u;
    u8 adjust_lane01 = 0u;
    u8 adjust_lane23 = 0u;
    bool aux_ok = true;
};

struct DpLinkTrainingState
{
    DpTrainingPhase phase = DpTrainingPhase::Idle;
    DpLinkRate current_rate = DpLinkRate::Rbr;
    u8 current_lanes = 0u;
    DpTrainingPattern active_pattern = DpTrainingPattern::Disabled;
    u8 voltage_swing[4]{};
    u8 pre_emphasis[4]{};
    u8 lane_set_bytes[4]{};
    u8 cr_same_voltage_count = 0u;
    u8 cr_total_tries = 0u;
    u8 eq_tries = 0u;
    u8 fallback_count = 0u;
};

namespace detail
{

constexpr void DpResetLaneLevels(DpLinkTrainingState& st)
{
    for (u8 i = 0u; i < 4u; ++i)
    {
        st.voltage_swing[i] = 0u;
        st.pre_emphasis[i] = 0u;
        st.lane_set_bytes[i] = DpEncodeTrainingLaneSet(0u, 0u);
    }
}

constexpr DpTrainingPattern DpSelectEqPattern(const DpLinkTrainingConfig& cfg, DpLinkRate rate)
{
    if (rate == DpLinkRate::Hbr3 && cfg.supports_tps4)
        return DpTrainingPattern::Tps4;
    if ((rate == DpLinkRate::Hbr2 || rate == DpLinkRate::Hbr3) && cfg.supports_tps3)
        return DpTrainingPattern::Tps3;
    return DpTrainingPattern::Tps2;
}

constexpr bool DpApplyFallback(const DpLinkTrainingConfig& cfg, DpLinkTrainingState& st)
{
    if (!cfg.allow_fallback)
        return false;
    DpLinkRate lower_rate = DpLinkRate::Rbr;
    if (DpLinkRateStepDown(st.current_rate, &lower_rate))
    {
        st.current_rate = lower_rate;
    }
    else if (st.current_lanes == 4u)
    {
        st.current_lanes = 2u;
    }
    else if (st.current_lanes == 2u)
    {
        st.current_lanes = 1u;
    }
    else
    {
        return false;
    }

    DpResetLaneLevels(st);
    st.phase = DpTrainingPhase::ClockRecovery;
    st.active_pattern = DpTrainingPattern::Tps1;
    st.cr_same_voltage_count = 0u;
    st.cr_total_tries = 0u;
    st.eq_tries = 0u;
    ++st.fallback_count;
    return true;
}

constexpr bool DpApplyAdjustRequests(DpLinkTrainingState& st, u8 adj01, u8 adj23)
{
    bool voltage_changed = false;
    for (u8 lane = 0u; lane < st.current_lanes && lane < 4u; ++lane)
    {
        const u32 nib = static_cast<u32>(DpLaneStatusNibble(lane, adj01, adj23));
        const u8 req_sw = static_cast<u8>(nib & 0x3u);
        const u8 req_pe = static_cast<u8>((nib >> 2u) & 0x3u);
        const u8 clamped_sw = (req_sw > kDpMaxSwing) ? kDpMaxSwing : req_sw;
        const u8 max_pe = static_cast<u8>(kDpMaxPreEmphasis - clamped_sw);
        const u8 clamped_pe = (req_pe > max_pe) ? max_pe : req_pe;
        if (clamped_sw != st.voltage_swing[lane])
            voltage_changed = true;
        st.voltage_swing[lane] = clamped_sw;
        st.pre_emphasis[lane] = clamped_pe;
        st.lane_set_bytes[lane] = DpEncodeTrainingLaneSet(clamped_sw, clamped_pe);
    }
    return voltage_changed;
}

} // namespace detail

constexpr DpLinkTrainingState DpLinkTrainingInit(const DpLinkTrainingConfig& cfg)
{
    DpLinkTrainingState st{};
    if (DpLinkRateSymbolClockKhz(cfg.max_rate) == 0u || !DpLaneCountValid(cfg.max_lanes) ||
        cfg.cr_max_same_voltage_tries == 0u || cfg.eq_max_tries == 0u)
    {
        st.phase = DpTrainingPhase::Failed;
        return st;
    }
    st.phase = DpTrainingPhase::ClockRecovery;
    st.current_rate = cfg.max_rate;
    st.current_lanes = cfg.max_lanes;
    st.active_pattern = DpTrainingPattern::Tps1;
    detail::DpResetLaneLevels(st);
    return st;
}

constexpr DpTrainingPhase DpLinkTrainingStep(const DpLinkTrainingConfig& cfg, DpLinkTrainingState* state,
                                             const DpLinkTrainingStatusInput& in)
{
    if (state == nullptr)
        return DpTrainingPhase::Failed;
    if (state->phase == DpTrainingPhase::Trained || state->phase == DpTrainingPhase::Failed ||
        state->phase == DpTrainingPhase::Idle)
    {
        return state->phase;
    }

    if (!in.aux_ok)
    {
        if (!detail::DpApplyFallback(cfg, *state))
        {
            state->phase = DpTrainingPhase::Failed;
            state->active_pattern = DpTrainingPattern::Disabled;
        }
        return state->phase;
    }

    if (state->phase == DpTrainingPhase::ClockRecovery)
    {
        if (DpClockRecoveryDone(state->current_lanes, in.lane01_status, in.lane23_status))
        {
            state->phase = DpTrainingPhase::ChannelEqualization;
            state->active_pattern = detail::DpSelectEqPattern(cfg, state->current_rate);
            state->eq_tries = 0u;
            return state->phase;
        }

        bool all_max_swing = true;
        for (u8 lane = 0u; lane < state->current_lanes && lane < 4u; ++lane)
        {
            if (state->voltage_swing[lane] < kDpMaxSwing)
                all_max_swing = false;
        }

        ++state->cr_total_tries;
        const bool voltage_changed = detail::DpApplyAdjustRequests(*state, in.adjust_lane01, in.adjust_lane23);
        if (voltage_changed)
            state->cr_same_voltage_count = 1u;
        else
            ++state->cr_same_voltage_count;

        if (all_max_swing || state->cr_same_voltage_count >= cfg.cr_max_same_voltage_tries ||
            state->cr_total_tries >= 10u)
        {
            if (!detail::DpApplyFallback(cfg, *state))
            {
                state->phase = DpTrainingPhase::Failed;
                state->active_pattern = DpTrainingPattern::Disabled;
            }
        }
        return state->phase;
    }

    if (state->phase == DpTrainingPhase::ChannelEqualization)
    {
        if (!DpClockRecoveryDone(state->current_lanes, in.lane01_status, in.lane23_status))
        {
            if (!detail::DpApplyFallback(cfg, *state))
            {
                state->phase = DpTrainingPhase::Failed;
                state->active_pattern = DpTrainingPattern::Disabled;
            }
            return state->phase;
        }
        if (DpChannelEqDone(state->current_lanes, in.lane01_status, in.lane23_status, in.lane_align_status))
        {
            state->phase = DpTrainingPhase::Trained;
            state->active_pattern = DpTrainingPattern::Disabled;
            return state->phase;
        }

        ++state->eq_tries;
        if (state->eq_tries >= cfg.eq_max_tries)
        {
            if (!detail::DpApplyFallback(cfg, *state))
            {
                state->phase = DpTrainingPhase::Failed;
                state->active_pattern = DpTrainingPattern::Disabled;
            }
            return state->phase;
        }
        (void)detail::DpApplyAdjustRequests(*state, in.adjust_lane01, in.adjust_lane23);
        return state->phase;
    }

    state->phase = DpTrainingPhase::Failed;
    return state->phase;
}

// ---- Intel Pipe / Transcoder Timing Planner (Gen9–Xe2, DDI A..E) --

inline constexpr u32 kIntelMaxPipes = 4u; // Pipes A..D (Gen9/11: A..C, Gen12+: A..D)
inline constexpr u64 kIntelTransBase = 0x60000u;
inline constexpr u64 kIntelTransStride = 0x1000u;
inline constexpr u64 kIntelDdiBufCtlBase = 0x64000u;
inline constexpr u64 kIntelDdiBufCtlStride = 0x100u;
inline constexpr u32 kIntelDpDataNDefault = 0x800000u; // 2^23
inline constexpr u32 kIntelDpLinkNDefault = 0x80000u;  // 2^19
inline constexpr u32 kIntelDpTuSizeShift = 25u;
inline constexpr u32 kIntelHdmi14MaxTmdsKhz = 340000u;
inline constexpr u32 kIntelHdmi20MaxTmdsKhz = 600000u;
inline constexpr u32 kIntelHdmiMinPixelClockKhz = 25000u;

enum class IntelPipe : u8
{
    PipeA = 0u,
    PipeB = 1u,
    PipeC = 2u,
    PipeD = 3u,
};

constexpr u32 IntelPipeCountForGen(IntelGpuGen gen)
{
    switch (gen)
    {
    case IntelGpuGen::Gen9:
    case IntelGpuGen::Gen11:
        return 3u;
    case IntelGpuGen::Gen12XeLp:
    case IntelGpuGen::XeHpgAlchemist:
    case IntelGpuGen::XeLpgMeteorLake:
    case IntelGpuGen::Xe2Battlemage:
        return 4u;
    case IntelGpuGen::Unknown:
        break;
    }
    return 0u;
}

constexpr u64 IntelTransRegOffset(IntelPipe pipe, u64 reg_within_pipe)
{
    const u32 idx = static_cast<u32>(pipe);
    if (idx >= kIntelMaxPipes)
        return 0u;
    return kIntelTransBase + static_cast<u64>(idx) * kIntelTransStride + reg_within_pipe;
}

constexpr u64 IntelTransHTotalReg(IntelPipe pipe)
{
    return IntelTransRegOffset(pipe, 0x00u);
}
constexpr u64 IntelTransHBlankReg(IntelPipe pipe)
{
    return IntelTransRegOffset(pipe, 0x04u);
}
constexpr u64 IntelTransHSyncReg(IntelPipe pipe)
{
    return IntelTransRegOffset(pipe, 0x08u);
}
constexpr u64 IntelTransVTotalReg(IntelPipe pipe)
{
    return IntelTransRegOffset(pipe, 0x0Cu);
}
constexpr u64 IntelTransVBlankReg(IntelPipe pipe)
{
    return IntelTransRegOffset(pipe, 0x10u);
}
constexpr u64 IntelTransVSyncReg(IntelPipe pipe)
{
    return IntelTransRegOffset(pipe, 0x14u);
}
constexpr u64 IntelPipeSrcReg(IntelPipe pipe)
{
    return IntelTransRegOffset(pipe, 0x1Cu);
}
constexpr u64 IntelTransDataM1Reg(IntelPipe pipe)
{
    return IntelTransRegOffset(pipe, 0x30u);
}
constexpr u64 IntelTransDataN1Reg(IntelPipe pipe)
{
    return IntelTransRegOffset(pipe, 0x34u);
}
constexpr u64 IntelTransLinkM1Reg(IntelPipe pipe)
{
    return IntelTransRegOffset(pipe, 0x40u);
}
constexpr u64 IntelTransLinkN1Reg(IntelPipe pipe)
{
    return IntelTransRegOffset(pipe, 0x44u);
}

constexpr u64 IntelDdiBufCtlReg(u32 ddi_port)
{
    if (ddi_port >= kDpAuxPortCount)
        return 0u;
    return kIntelDdiBufCtlBase + static_cast<u64>(ddi_port) * kIntelDdiBufCtlStride;
}

struct IntelDpLinkMN
{
    bool valid = false;
    u32 data_m = 0u;
    u32 data_n = 0u;
    u32 link_m = 0u;
    u32 link_n = 0u;
    u32 trans_datam1_reg = 0u; // ((tu-1) << 25) | data_m
    u8 tu_size = 64u;
};

constexpr IntelDpLinkMN ComputeIntelDpLinkMN(u32 pixel_clock_khz, u8 bpc, DpLinkRate rate, u8 lane_count)
{
    IntelDpLinkMN out{};
    const u32 sym_khz = DpLinkRateSymbolClockKhz(rate);
    if (pixel_clock_khz == 0u || sym_khz == 0u || !DpLaneCountValid(lane_count))
        return out;
    if (bpc != 6u && bpc != 8u && bpc != 10u && bpc != 12u)
        return out;

    const u64 bpp = static_cast<u64>(bpc) * 3ull;
    const u64 req_kbps = static_cast<u64>(pixel_clock_khz) * bpp;
    const u64 cap_kbps = static_cast<u64>(sym_khz) * static_cast<u64>(lane_count) * 8ull;
    if (req_kbps > cap_kbps)
        return out;

    u64 data_n = kIntelDpDataNDefault;
    u64 data_m = (req_kbps * data_n) / cap_kbps;
    if (data_m == 0u)
        data_m = 1u;
    while (data_m > 0xFFFFFFull && data_n > 1u)
    {
        data_m >>= 1u;
        data_n >>= 1u;
    }

    u64 link_n = kIntelDpLinkNDefault;
    u64 link_m = (static_cast<u64>(pixel_clock_khz) * link_n) / static_cast<u64>(sym_khz);
    if (link_m == 0u)
        link_m = 1u;
    while (link_m > 0xFFFFFFull && link_n > 1u)
    {
        link_m >>= 1u;
        link_n >>= 1u;
    }

    out.valid = true;
    out.data_m = static_cast<u32>(data_m);
    out.data_n = static_cast<u32>(data_n);
    out.link_m = static_cast<u32>(link_m);
    out.link_n = static_cast<u32>(link_n);
    out.tu_size = 64u;
    out.trans_datam1_reg = ((static_cast<u32>(out.tu_size - 1u)) << kIntelDpTuSizeShift) | (out.data_m & 0xFFFFFFu);
    return out;
}

namespace detail
{

struct DpLinkCandidate
{
    DpLinkRate rate;
    u8 lanes;
};

constexpr u32 DpLinkRateRank(DpLinkRate rate)
{
    switch (rate)
    {
    case DpLinkRate::Rbr:
        return 1u;
    case DpLinkRate::Hbr:
        return 2u;
    case DpLinkRate::Hbr2:
        return 3u;
    case DpLinkRate::Hbr3:
        return 4u;
    }
    return 0u;
}

} // namespace detail

struct IntelDpLinkPlan
{
    bool valid = false;
    DpLinkRate link_rate = DpLinkRate::Rbr;
    u8 lane_count = 0u;
    u8 bpc = 8u;
    DpTrainingPattern eq_pattern = DpTrainingPattern::Tps2;
    IntelDpLinkMN link_mn{};
    DpLinkTrainingConfig training_cfg{};
    DpLinkTrainingState initial_training_state{};
};

// Select the lowest-bandwidth valid DisplayPort (rate, lane_count) configuration
// within `(max_rate, max_lanes)` that carries `timing` at `bpc` bits/channel,
// populate its M/N ratios, and build the initial CR+EQ link-training state.
constexpr IntelDpLinkPlan PlanIntelDpLinkForTiming(const EdidDtd& timing, u8 bpc = 8u,
                                                   DpLinkRate max_rate = DpLinkRate::Hbr3, u8 max_lanes = 4u)
{
    IntelDpLinkPlan plan{};
    if (timing.pixel_clock_khz == 0u || timing.h_active == 0u || timing.v_active == 0u)
        return plan;
    if (!DpLaneCountValid(max_lanes) || detail::DpLinkRateRank(max_rate) == 0u)
        return plan;

    constexpr detail::DpLinkCandidate kCandidates[] = {
        {DpLinkRate::Rbr, 1u},  {DpLinkRate::Hbr, 1u},  {DpLinkRate::Rbr, 2u},  {DpLinkRate::Hbr, 2u},
        {DpLinkRate::Hbr2, 1u}, {DpLinkRate::Rbr, 4u},  {DpLinkRate::Hbr3, 1u}, {DpLinkRate::Hbr, 4u},
        {DpLinkRate::Hbr2, 2u}, {DpLinkRate::Hbr2, 4u}, {DpLinkRate::Hbr3, 2u}, {DpLinkRate::Hbr3, 4u},
    };

    const u32 max_rank = detail::DpLinkRateRank(max_rate);
    for (u32 i = 0u; i < static_cast<u32>(sizeof(kCandidates) / sizeof(kCandidates[0])); ++i)
    {
        const detail::DpLinkCandidate& cand = kCandidates[i];
        if (detail::DpLinkRateRank(cand.rate) > max_rank || cand.lanes > max_lanes)
            continue;
        const IntelDpLinkMN mn = ComputeIntelDpLinkMN(timing.pixel_clock_khz, bpc, cand.rate, cand.lanes);
        if (!mn.valid)
            continue;

        DpLinkTrainingConfig cfg{};
        cfg.max_rate = cand.rate;
        cfg.max_lanes = cand.lanes;
        cfg.cr_max_same_voltage_tries = 5u;
        cfg.eq_max_tries = 5u;
        cfg.allow_fallback = true;
        cfg.supports_tps3 = (max_rank >= detail::DpLinkRateRank(DpLinkRate::Hbr2));
        cfg.supports_tps4 = (max_rank >= detail::DpLinkRateRank(DpLinkRate::Hbr3));
        cfg.enhanced_framing = true;

        plan.valid = true;
        plan.link_rate = cand.rate;
        plan.lane_count = cand.lanes;
        plan.bpc = bpc;
        plan.eq_pattern = detail::DpSelectEqPattern(cfg, cand.rate);
        plan.link_mn = mn;
        plan.training_cfg = cfg;
        plan.initial_training_state = DpLinkTrainingInit(cfg);
        return plan;
    }
    return plan;
}

struct IntelHdmiTmdsPlan
{
    bool valid = false;
    u32 tmds_clock_khz = 0u;
    bool scrambling_required = false; // > 340 MHz (HDMI 2.0 1/40 bit clock ratio)
    u8 bpc = 8u;
};

constexpr IntelHdmiTmdsPlan ComputeIntelHdmiTmdsClock(u32 pixel_clock_khz, u8 bpc,
                                                      u32 max_tmds_khz = kIntelHdmi20MaxTmdsKhz)
{
    IntelHdmiTmdsPlan out{};
    if (pixel_clock_khz < kIntelHdmiMinPixelClockKhz)
        return out;
    u64 tmds = 0ull;
    if (bpc == 8u)
        tmds = pixel_clock_khz;
    else if (bpc == 10u)
        tmds = (static_cast<u64>(pixel_clock_khz) * 5ull) / 4ull;
    else if (bpc == 12u)
        tmds = (static_cast<u64>(pixel_clock_khz) * 3ull) / 2ull;
    else
        return out;

    if (tmds == 0ull || tmds > max_tmds_khz)
        return out;

    out.valid = true;
    out.tmds_clock_khz = static_cast<u32>(tmds);
    out.scrambling_required = (out.tmds_clock_khz > kIntelHdmi14MaxTmdsKhz);
    out.bpc = bpc;
    return out;
}

// CTA-861-G HDMI AVI InfoFrame (3-byte header + 14-byte payload including checksum).
inline constexpr u8 kHdmiAviInfoFrameType = 0x82u;
inline constexpr u8 kHdmiAviInfoFrameVersion = 0x02u;
inline constexpr u8 kHdmiAviInfoFrameLength = 13u;
inline constexpr u32 kHdmiAviPacketBytes = 17u;

enum class HdmiColorSpace : u8
{
    Rgb = 0u,
    Ycbcr422 = 1u,
    Ycbcr444 = 2u,
    Ycbcr420 = 3u,
};

enum class HdmiRgbQuantRange : u8
{
    Default = 0u,
    Limited = 1u,
    Full = 2u,
};

struct HdmiAviInfoFrameConfig
{
    HdmiColorSpace color_space = HdmiColorSpace::Rgb;
    HdmiRgbQuantRange rgb_quant = HdmiRgbQuantRange::Full;
    u8 vic = 0u;
    u8 picture_aspect = 2u; // 1 = 4:3, 2 = 16:9
    u8 active_aspect = 8u;  // 8 = same as picture aspect
    u8 scan_info = 2u;      // 2 = underscanned (IT/PC)
    u8 colorimetry = 0u;    // 0 = no data, 1 = SMPTE 170M, 2 = ITU-R BT.709
    bool it_content = true;
};

struct HdmiAviInfoFrame
{
    u8 bytes[kHdmiAviPacketBytes]{}; // HB0..HB2, PB0 (checksum), PB1..PB13
    u32 dip_dw[5]{};                 // Intel VIDEO_DIP_DATA little-endian dwords
};

constexpr HdmiAviInfoFrame EncodeHdmiAviInfoFrame(const HdmiAviInfoFrameConfig& cfg)
{
    HdmiAviInfoFrame frame{};
    frame.bytes[0] = kHdmiAviInfoFrameType;
    frame.bytes[1] = kHdmiAviInfoFrameVersion;
    frame.bytes[2] = kHdmiAviInfoFrameLength;
    frame.bytes[3] = 0u; // checksum slot (PB0)
    frame.bytes[4] = static_cast<u8>(((static_cast<u32>(cfg.color_space) & 0x3u) << 5u) | (1u << 4u) |
                                     (static_cast<u32>(cfg.scan_info) & 0x3u));
    frame.bytes[5] = static_cast<u8>(((static_cast<u32>(cfg.colorimetry) & 0x3u) << 6u) |
                                     ((static_cast<u32>(cfg.picture_aspect) & 0x3u) << 4u) |
                                     (static_cast<u32>(cfg.active_aspect) & 0x0Fu));
    frame.bytes[6] =
        static_cast<u8>((cfg.it_content ? (1u << 7u) : 0u) | ((static_cast<u32>(cfg.rgb_quant) & 0x3u) << 2u));
    frame.bytes[7] = static_cast<u8>(static_cast<u32>(cfg.vic) & 0x7Fu);
    frame.bytes[8] = 0u;

    u32 sum = 0u;
    for (u32 i = 0u; i < kHdmiAviPacketBytes; ++i)
        sum += frame.bytes[i];
    frame.bytes[3] = static_cast<u8>((256u - (sum & 0xFFu)) & 0xFFu);

    for (u32 w = 0u; w < 5u; ++w)
    {
        u32 dw = 0u;
        for (u32 b = 0u; b < 4u; ++b)
        {
            const u32 idx = w * 4u + b;
            if (idx < kHdmiAviPacketBytes)
                dw |= static_cast<u32>(frame.bytes[idx]) << (b * 8u);
        }
        frame.dip_dw[w] = dw;
    }
    return frame;
}

constexpr bool VerifyHdmiAviInfoFrameChecksum(const HdmiAviInfoFrame& frame)
{
    if (frame.bytes[0] != kHdmiAviInfoFrameType || frame.bytes[1] != kHdmiAviInfoFrameVersion ||
        frame.bytes[2] != kHdmiAviInfoFrameLength)
    {
        return false;
    }
    u32 sum = 0u;
    for (u32 i = 0u; i < kHdmiAviPacketBytes; ++i)
        sum += frame.bytes[i];
    return (sum & 0xFFu) == 0u;
}

// Derive CTA-861-G AVI InfoFrame configuration (VIC, picture aspect ratio,
// colorimetry, RGB full-range IT content) from a progressive timing DTD.
constexpr HdmiAviInfoFrameConfig PlanIntelHdmiAviConfigForTiming(const EdidDtd& timing)
{
    HdmiAviInfoFrameConfig cfg{};
    cfg.color_space = HdmiColorSpace::Rgb;
    cfg.rgb_quant = HdmiRgbQuantRange::Full;
    cfg.active_aspect = 8u; // same as picture aspect
    cfg.scan_info = 2u;     // underscanned (IT/PC)
    cfg.it_content = true;

    const u32 w = static_cast<u32>(timing.h_active);
    const u32 h = static_cast<u32>(timing.v_active);
    if (w == 0u || h == 0u)
    {
        cfg.picture_aspect = 0u;
        cfg.colorimetry = 0u;
        cfg.vic = 0u;
        return cfg;
    }

    if (w * 3u == h * 4u)
        cfg.picture_aspect = 1u; // 4:3
    else if (w * 9u == h * 16u)
        cfg.picture_aspect = 2u; // 16:9
    else
        cfg.picture_aspect = 0u; // non-CTA aspect (e.g. 16:10, 5:4, 21:9)

    cfg.colorimetry = (h >= 720u) ? 2u : 1u; // ITU-R BT.709 for HD+, SMPTE 170M for SD

    u32 refresh_mhz = timing.refresh_mhz;
    if (refresh_mhz == 0u && timing.pixel_clock_khz > 0u)
    {
        const u64 ht = static_cast<u64>(timing.h_active) + static_cast<u64>(timing.h_blanking);
        const u64 vt = static_cast<u64>(timing.v_active) + static_cast<u64>(timing.v_blanking);
        if (ht > 0ull && vt > 0ull)
            refresh_mhz = static_cast<u32>((static_cast<u64>(timing.pixel_clock_khz) * 1000000ull) / (ht * vt));
    }

    const bool is_60hz = (refresh_mhz >= 58500u && refresh_mhz <= 61500u);
    const bool is_50hz = (refresh_mhz >= 48500u && refresh_mhz <= 51500u);
    const bool is_30hz = (refresh_mhz >= 29000u && refresh_mhz <= 31000u);

    cfg.vic = 0u;
    if (!timing.interlaced)
    {
        if (w == 640u && h == 480u && is_60hz)
            cfg.vic = 1u;
        else if (w == 1280u && h == 720u && is_60hz)
            cfg.vic = 4u;
        else if (w == 1280u && h == 720u && is_50hz)
            cfg.vic = 19u;
        else if (w == 1920u && h == 1080u && is_60hz)
            cfg.vic = 16u;
        else if (w == 1920u && h == 1080u && is_50hz)
            cfg.vic = 31u;
        else if (w == 1920u && h == 1080u && is_30hz)
            cfg.vic = 34u;
        else if (w == 3840u && h == 2160u && is_30hz)
            cfg.vic = 95u;
        else if (w == 3840u && h == 2160u && is_60hz)
            cfg.vic = 97u;
    }
    return cfg;
}

struct IntelPipeTimingRegs
{
    bool valid = false;
    IntelPipe pipe = IntelPipe::PipeA;
    u32 ddi_port = 0u;
    u32 htotal = 0u;
    u32 hblank = 0u;
    u32 hsync = 0u;
    u32 vtotal = 0u;
    u32 vblank = 0u;
    u32 vsync = 0u;
    u32 pipesrc = 0u;
    u32 pixel_clock_khz = 0u;
    bool h_sync_positive = false;
    bool v_sync_positive = false;
};

constexpr IntelPipeTimingRegs PlanIntelPipeTimingRegs(u16 device_id, IntelPipe pipe, u32 ddi_port,
                                                      const EdidDtd& timing)
{
    IntelPipeTimingRegs regs{};
    const IntelGpuGen gen = IntelClassifyGen(device_id);
    const u32 pipe_count = IntelPipeCountForGen(gen);
    if (pipe_count == 0u || static_cast<u32>(pipe) >= pipe_count || ddi_port >= kDpAuxPortCount)
        return regs;
    if (timing.pixel_clock_khz == 0u || timing.h_active == 0u || timing.h_blanking == 0u || timing.v_active == 0u ||
        timing.v_blanking == 0u || timing.h_sync_pulse == 0u || timing.v_sync_pulse == 0u)
    {
        return regs;
    }

    const u32 h_total = static_cast<u32>(timing.h_active) + static_cast<u32>(timing.h_blanking);
    const u32 h_sync_start = static_cast<u32>(timing.h_active) + static_cast<u32>(timing.h_sync_offset);
    const u32 h_sync_end = h_sync_start + static_cast<u32>(timing.h_sync_pulse);
    const u32 v_total = static_cast<u32>(timing.v_active) + static_cast<u32>(timing.v_blanking);
    const u32 v_sync_start = static_cast<u32>(timing.v_active) + static_cast<u32>(timing.v_sync_offset);
    const u32 v_sync_end = v_sync_start + static_cast<u32>(timing.v_sync_pulse);

    if (h_sync_end > h_total || v_sync_end > v_total || h_total > 0xFFFFu || v_total > 0xFFFFu)
        return regs;

    regs.valid = true;
    regs.pipe = pipe;
    regs.ddi_port = ddi_port;
    regs.htotal = ((h_total - 1u) << 16u) | (static_cast<u32>(timing.h_active) - 1u);
    regs.hblank = ((h_total - 1u) << 16u) | (static_cast<u32>(timing.h_active) - 1u);
    regs.hsync = ((h_sync_end - 1u) << 16u) | (h_sync_start - 1u);
    regs.vtotal = ((v_total - 1u) << 16u) | (static_cast<u32>(timing.v_active) - 1u);
    regs.vblank = ((v_total - 1u) << 16u) | (static_cast<u32>(timing.v_active) - 1u);
    regs.vsync = ((v_sync_end - 1u) << 16u) | (v_sync_start - 1u);
    regs.pipesrc = ((static_cast<u32>(timing.h_active) - 1u) << 16u) | (static_cast<u32>(timing.v_active) - 1u);
    regs.pixel_clock_khz = timing.pixel_clock_khz;
    regs.h_sync_positive = timing.h_sync_positive;
    regs.v_sync_positive = timing.v_sync_positive;
    return regs;
}

// Read up to `len` EDID bytes from DDC pin `pin` into `buf` via GMBUS.
// Returns the number of bytes read (0 on failure / NAK). MMIO, gated.
u32 GmbusReadEdid(const GpuInfo& g, u32 pin, u8* buf, u32 len);

// Read-only DisplayPort AUX channel EDID probe over DDI-A..E (`ddi_port` 0..4).
// Issues I2C-over-AUX offset 0 + chunked 16-byte reads from slave 0x50 + STOP.
// Strictly gated on live Intel BAR0 + verified generation. Returns bytes read.
u32 DpAuxReadEdid(const GpuInfo& g, u32 ddi_port, u8* buf, u32 len);

// Native AUX DPCD read of `len` (1..16) bytes at `dpcd_addr` (20-bit) on DDI
// port `ddi_port` (0..4). True iff the sink ACKed and returned exactly `len`
// bytes. Same gate as DpAuxReadEdid (live Intel BAR0 + verified generation);
// retries AUX DEFER. Process context (bounded MMIO polling).
bool DpAuxNativeReadDpcd(const GpuInfo& g, u32 ddi_port, u32 dpcd_addr, u8* buf, u32 len);

// Native AUX DPCD write of `len` (1..16) bytes. True iff the sink ACKed.
// Same gate and context as DpAuxNativeReadDpcd; callers that must honour
// intel_safe check IntelSafeModeEnabled() themselves.
bool DpAuxNativeWriteDpcd(const GpuInfo& g, u32 ddi_port, u32 dpcd_addr, const u8* buf, u32 len);

// Gated probe: walk common PCH GMBUS DDC pins and DP-AUX DDI-A..E ports,
// read 128 EDID bytes from each, and log valid EDID hits. Real-HW only.
void IntelDisplayProbe(const GpuInfo& g);

// Pure boot self-test of the GMBUS and DP-AUX encoders. Device-independent;
// PASSes under QEMU. Emits `[gpu/intel/disp] selftest PASS`.
void IntelDisplaySelfTest();

} // namespace duetos::drivers::gpu::intel
