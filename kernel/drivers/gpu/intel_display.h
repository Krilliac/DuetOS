#pragma once

#include "drivers/gpu/gpu.h"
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

// Read up to `len` EDID bytes from DDC pin `pin` into `buf` via GMBUS.
// Returns the number of bytes read (0 on failure / NAK). MMIO, gated.
u32 GmbusReadEdid(const GpuInfo& g, u32 pin, u8* buf, u32 len);

// Read-only DisplayPort AUX channel EDID probe over DDI-A..E (`ddi_port` 0..4).
// Issues I2C-over-AUX offset 0 + chunked 16-byte reads from slave 0x50 + STOP.
// Strictly gated on live Intel BAR0 + verified generation. Returns bytes read.
u32 DpAuxReadEdid(const GpuInfo& g, u32 ddi_port, u8* buf, u32 len);

// Gated probe: walk common PCH GMBUS DDC pins and DP-AUX DDI-A..E ports,
// read 128 EDID bytes from each, and log valid EDID hits. Real-HW only.
void IntelDisplayProbe(const GpuInfo& g);

// Pure boot self-test of the GMBUS and DP-AUX encoders. Device-independent;
// PASSes under QEMU. Emits `[gpu/intel/disp] selftest PASS`.
void IntelDisplaySelfTest();

} // namespace duetos::drivers::gpu::intel
