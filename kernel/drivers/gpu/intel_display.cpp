/*
 * DuetOS — Intel iGPU display detect. See intel_display.h.
 *
 * EncodeGmbus1Read is proven at COMPILE time (static_assert). The GMBUS
 * read sequence (GmbusReadEdid / IntelDisplayProbe) is gated on a live
 * Intel device and unverified on silicon (no Intel model in QEMU).
 */

#include "drivers/gpu/intel_display.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/gpu/display_connector.h"
#include "drivers/gpu/intel_forcewake.h"
#include "drivers/gpu/intel_gpu.h"
#include "time/timekeeper.h"

namespace duetos::drivers::gpu::intel
{

static_assert(kGmbusSwRdy == 0x40000000u, "GMBUS_SW_RDY");
static_assert(kGmbusCycleWait == 0x02000000u, "GMBUS_CYCLE_WAIT");
static_assert(kGmbusCycleStop == 0x08000000u, "GMBUS_CYCLE_STOP");
static_assert(EncodeGmbus1Read(0x50u, 128u) == 0x428000A1u, "GMBUS1 read cmd (slave 0x50, 128 bytes)");

static_assert(DpAuxChCtlReg(0u) == 0x64010u, "DP_AUX_CH_CTL DDI-A");
static_assert(DpAuxChCtlReg(4u) == 0x64410u, "DP_AUX_CH_CTL DDI-E");
static_assert(DpAuxChCtlReg(5u) == 0u, "DP_AUX_CH_CTL OOB");
static_assert(DpAuxChDataReg(0u, 0u) == 0x64014u, "DP_AUX_CH_DATA1 DDI-A");
static_assert(DpAuxChDataReg(4u, 4u) == 0x64424u, "DP_AUX_CH_DATA5 DDI-E");
static_assert(EncodeDpAuxCtl(4u) == 0xDE4003FFu, "DP_AUX_CH_CTL 4-byte send");
static_assert(EncodeDpAuxCtl(5u) == 0xDE5003FFu, "DP_AUX_CH_CTL 5-byte send");
static_assert(EncodeDpAuxI2cRead(0x50u, 16u, true).data[0] == 0x5000500Fu, "DP-AUX EDID 16B MOT read");
static_assert(EncodeDpAuxI2cRead(0x50u, 16u, true).tx_bytes == 4u, "DP-AUX EDID read tx_bytes");
static_assert(EncodeDpAuxI2cWrite(0x50u, nullptr, 0u, false).data[0] == 0x00005000u, "DP-AUX I2C STOP");
static_assert(EncodeDpAuxI2cWrite(0x50u, nullptr, 0u, false).tx_bytes == 3u, "DP-AUX I2C STOP tx_bytes");

// DPCD native AUX, link training, Intel Pipe timing, DP M/N, and HDMI AVI InfoFrame checks.
static_assert(EncodeDpAuxNativeRead(kDpcdLane01Status, 6u).tx_bytes == 4u, "DP-AUX native read tx_bytes");
static_assert(EncodeDpAuxNativeRead(kDpcdLane01Status, 6u).data[0] == 0x90020205u, "DP-AUX native read 0x202 len 6");
static_assert(DpEncodeTrainingLaneSet(0u, 0u) == 0x00u, "DP lane set sw=0 pe=0");
static_assert(DpEncodeTrainingLaneSet(3u, 0u) == 0x27u, "DP lane set sw=3 max-swing + max-pre");
static_assert(IntelTransHTotalReg(IntelPipe::PipeA) == 0x60000u, "TRANS_HTOTAL_A");
static_assert(IntelTransVSyncReg(IntelPipe::PipeD) == 0x63014u, "TRANS_VSYNC_D");
static_assert(IntelPipeSrcReg(IntelPipe::PipeB) == 0x6101Cu, "PIPESRC_B");
static_assert(IntelDdiBufCtlReg(4u) == 0x64400u, "DDI_BUF_CTL_E");
static_assert(IntelPipeCountForGen(IntelGpuGen::Gen9) == 3u, "Gen9 has 3 pipes");
static_assert(IntelPipeCountForGen(IntelGpuGen::Xe2Battlemage) == 4u, "Xe2 has 4 pipes");
static_assert(ComputeIntelDpLinkMN(148500u, 8u, DpLinkRate::Hbr2, 4u).valid, "1080p60 fits on HBR2 x4");
static_assert(!ComputeIntelDpLinkMN(594000u, 8u, DpLinkRate::Rbr, 1u).valid, "4K60 exceeds RBR x1");
static_assert(ComputeIntelHdmiTmdsClock(594000u, 8u).scrambling_required, "4K60 HDMI requires scrambling");
static_assert(VerifyHdmiAviInfoFrameChecksum(EncodeHdmiAviInfoFrame(HdmiAviInfoFrameConfig{})),
              "HDMI AVI InfoFrame checksum valid");
static_assert(PlanIntelDpLinkForTiming(EdidDtd{148500u, 1920u, 280u, 1080u, 45u, 88u, 44u, 4u, 5u, 0u, 0u, false, true,
                                               true, 3u, 60000u})
                  .valid,
              "DP link planner resolves 1080p60");
static_assert(PlanIntelHdmiAviConfigForTiming(EdidDtd{148500u, 1920u, 280u, 1080u, 45u, 88u, 44u, 4u, 5u, 0u, 0u, false,
                                                      true, true, 3u, 60000u})
                      .vic == 16u,
              "HDMI AVI planner selects VIC 16 for 1080p60");

namespace
{

bool IsDisplayMmioAllowed(const GpuInfo& g)
{
    return g.vendor_id == kVendorIntel && g.mmio_virt != nullptr && g.mmio_live &&
           IntelForcewakeProfile(g.device_id).verified_gen;
}

// Poll GMBUS2: +1 = HW_RDY (a word is available), -1 = SATOER (NAK /
// no device on this pin), 0 = timeout. 50 ms cap (the GMBUS timeout).
int PollGmbusReady(const GpuInfo& g)
{
    constexpr u64 kTimeoutNs = 50ull * 1000ull * 1000ull;
    constexpr u32 kIterCap = 1u << 20;
    const u64 start_ns = ::duetos::time::MonotonicNs();
    for (u32 iter = 0; iter < kIterCap; ++iter)
    {
        const u32 s = IntelReg32(g, kGmbus2);
        if (s & kGmbusSatoer)
            return -1;
        if (s & kGmbusHwRdy)
            return 1;
        asm volatile("pause" ::: "memory");
        if (start_ns != 0)
        {
            const u64 now = ::duetos::time::MonotonicNs();
            if (now > start_ns && (now - start_ns) > kTimeoutNs)
                break;
        }
    }
    return 0;
}

// Issue one DisplayPort AUX transaction on `ddi_port` and capture reply words.
// Returns true iff the channel completed with DONE and no timeout/RX error.
bool DpAuxXfer(const GpuInfo& g, u32 ddi_port, const DpAuxMessage& req, u32 (&reply_words)[kDpAuxDataWords],
               u32* rx_bytes_out)
{
    if (req.tx_bytes == 0u || req.ctl == 0u || rx_bytes_out == nullptr)
        return false;
    const u64 ctl_reg = DpAuxChCtlReg(ddi_port);
    if (ctl_reg == 0u)
        return false;

    // Wait briefly if another AUX transfer is still busy.
    constexpr u64 kTimeoutNs = 10ull * 1000ull * 1000ull;
    constexpr u32 kIterCap = 1u << 18;
    const u64 wait_start = ::duetos::time::MonotonicNs();
    bool idle = false;
    for (u32 iter = 0u; iter < kIterCap; ++iter)
    {
        if ((IntelReg32(g, ctl_reg) & kDpAuxCtlSendBusy) == 0u)
        {
            idle = true;
            break;
        }
        asm volatile("pause" ::: "memory");
        if (wait_start != 0u)
        {
            const u64 now = ::duetos::time::MonotonicNs();
            if (now > wait_start && (now - wait_start) > kTimeoutNs)
                break;
        }
    }
    if (!idle)
        return false;

    const u32 tx_words = (req.tx_bytes + 3u) / 4u;
    for (u32 w = 0u; w < tx_words && w < kDpAuxDataWords; ++w)
        IntelReg32Write(g, DpAuxChDataReg(ddi_port, w), req.data[w]);

    // Trigger transaction (also RW1C-clears sticky DONE / TIMEOUT / RX_ERR).
    IntelReg32Write(g, ctl_reg, req.ctl);

    const u64 poll_start = ::duetos::time::MonotonicNs();
    u32 status = 0u;
    bool finished = false;
    for (u32 iter = 0u; iter < kIterCap; ++iter)
    {
        status = IntelReg32(g, ctl_reg);
        if ((status & kDpAuxCtlSendBusy) == 0u)
        {
            finished = true;
            break;
        }
        asm volatile("pause" ::: "memory");
        if (poll_start != 0u)
        {
            const u64 now = ::duetos::time::MonotonicNs();
            if (now > poll_start && (now - poll_start) > kTimeoutNs)
                break;
        }
    }
    if (!finished)
        return false;

    // Clear sticky status bits after capturing `status`.
    IntelReg32Write(g, ctl_reg, status & (kDpAuxCtlDone | kDpAuxCtlTimeoutError | kDpAuxCtlReceiveError));
    if ((status & kDpAuxCtlDone) == 0u || (status & (kDpAuxCtlTimeoutError | kDpAuxCtlReceiveError)) != 0u)
        return false;

    const u32 rx_bytes = DpAuxRxByteCount(status);
    if (rx_bytes == 0u || rx_bytes > kDpAuxMaxBytes)
        return false;

    const u32 rx_words = (rx_bytes + 3u) / 4u;
    for (u32 w = 0u; w < kDpAuxDataWords; ++w)
        reply_words[w] = (w < rx_words) ? IntelReg32(g, DpAuxChDataReg(ddi_port, w)) : 0u;
    *rx_bytes_out = rx_bytes;
    return true;
}

bool DpAuxXferWithDeferRetry(const GpuInfo& g, u32 ddi_port, const DpAuxMessage& req,
                             u32 (&reply_words)[kDpAuxDataWords], u32* rx_bytes_out)
{
    constexpr u32 kMaxRetries = 8u;
    for (u32 attempt = 0u; attempt < kMaxRetries; ++attempt)
    {
        if (!DpAuxXfer(g, ddi_port, req, reply_words, rx_bytes_out))
            return false;
        const u8 code = DpAuxReplyCode(reply_words[0]);
        if (code == kDpAuxReplyAck)
            return true;
        if (code != kDpAuxReplyNativeDefer && code != kDpAuxReplyI2cDefer)
            return false;
        for (u32 p = 0u; p < 1024u; ++p)
            asm volatile("pause" ::: "memory");
    }
    return false;
}

} // namespace

u32 GmbusReadEdid(const GpuInfo& g, u32 pin, u8* buf, u32 len)
{
    if (!IsDisplayMmioAllowed(g) || buf == nullptr || len == 0)
        return 0;
    IntelReg32Write(g, kGmbus0, pin & 0x7u); // rate = 100 KHz (0), port = pin
    IntelReg32Write(g, kGmbus1, EncodeGmbus1Read(kEdidDdcSlave, len));

    u32 got = 0;
    while (got < len)
    {
        if (PollGmbusReady(g) != 1)
            break; // NAK or timeout — no panel on this pin
        const u32 word = IntelReg32(g, kGmbus3);
        for (u32 b = 0; b < 4 && got < len; ++b)
            buf[got++] = static_cast<u8>((word >> (b * 8)) & 0xFFu);
    }

    IntelReg32Write(g, kGmbus1, kGmbusCycleStop | kGmbusSwRdy);
    IntelReg32Write(g, kGmbus0, 0);
    return got;
}

u32 DpAuxReadEdid(const GpuInfo& g, u32 ddi_port, u8* buf, u32 len)
{
    if (!IsDisplayMmioAllowed(g) || ddi_port >= kDpAuxPortCount || buf == nullptr || len == 0u)
        return 0u;

    u32 reply[kDpAuxDataWords]{};
    u32 rx_bytes = 0u;

    // 1. Set EDID read offset = 0x00 at DDC slave 0x50 with MOT=true.
    const u8 offset0 = 0u;
    const DpAuxMessage set_off = EncodeDpAuxI2cWrite(static_cast<u8>(kEdidDdcSlave), &offset0, 1u, /*mot=*/true);
    if (!DpAuxXferWithDeferRetry(g, ddi_port, set_off, reply, &rx_bytes))
        return 0u;

    // 2. Read EDID in up-to-16-byte I2C-over-AUX chunks.
    u32 got = 0u;
    while (got < len)
    {
        const u32 rem = len - got;
        const u32 chunk = (rem > kDpAuxMaxI2cPayload) ? kDpAuxMaxI2cPayload : rem;
        const DpAuxMessage rd = EncodeDpAuxI2cRead(static_cast<u8>(kEdidDdcSlave), chunk, /*mot=*/true);
        if (!DpAuxXferWithDeferRetry(g, ddi_port, rd, reply, &rx_bytes))
            break;
        const u32 copied = DpAuxUnpackReplyData(reply, rx_bytes, buf + got, rem);
        if (copied == 0u)
            break;
        got += copied;
    }

    // 3. Always close the I2C-over-AUX transaction with an address-only STOP.
    const DpAuxMessage stop = EncodeDpAuxI2cWrite(static_cast<u8>(kEdidDdcSlave), nullptr, 0u, /*mot=*/false);
    (void)DpAuxXfer(g, ddi_port, stop, reply, &rx_bytes);
    return got;
}

bool DpAuxNativeReadDpcd(const GpuInfo& g, u32 ddi_port, u32 dpcd_addr, u8* buf, u32 len)
{
    if (!IsDisplayMmioAllowed(g) || ddi_port >= kDpAuxPortCount || buf == nullptr || len == 0u ||
        len > kDpAuxMaxI2cPayload)
        return false;
    const DpAuxMessage req = EncodeDpAuxNativeRead(dpcd_addr, len);
    if (req.tx_bytes == 0u)
        return false;
    u32 reply[kDpAuxDataWords]{};
    u32 rx_bytes = 0u;
    if (!DpAuxXferWithDeferRetry(g, ddi_port, req, reply, &rx_bytes))
        return false;
    return DpAuxUnpackReplyData(reply, rx_bytes, buf, len) == len;
}

bool DpAuxNativeWriteDpcd(const GpuInfo& g, u32 ddi_port, u32 dpcd_addr, const u8* buf, u32 len)
{
    if (!IsDisplayMmioAllowed(g) || ddi_port >= kDpAuxPortCount || buf == nullptr || len == 0u ||
        len > kDpAuxMaxI2cPayload)
        return false;
    const DpAuxMessage req = EncodeDpAuxNativeWrite(dpcd_addr, buf, len);
    if (req.tx_bytes == 0u)
        return false;
    u32 reply[kDpAuxDataWords]{};
    u32 rx_bytes = 0u;
    return DpAuxXferWithDeferRetry(g, ddi_port, req, reply, &rx_bytes);
}

void IntelDisplayProbe(const GpuInfo& g)
{
    if (!IsDisplayMmioAllowed(g))
        return;
    static const u8 kEdidMagic[8] = {0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00};
    u8 edid[128];
    bool any_gmbus = false;
    for (u32 pin = 1; pin <= 6; ++pin)
    {
        for (u32 i = 0; i < 128; ++i)
            edid[i] = 0;
        const u32 n = GmbusReadEdid(g, pin, edid, 128);
        if (n < 8)
            continue;
        bool magic = true;
        for (u32 i = 0; i < 8; ++i)
            magic &= (edid[i] == kEdidMagic[i]);
        if (magic)
        {
            any_gmbus = true;
            arch::SerialWrite("[gpu/intel/disp] EDID detected on GMBUS pin=");
            arch::SerialWriteHex(pin);
            arch::SerialWrite("\n");
        }
    }
    if (!any_gmbus)
        arch::SerialWrite("[gpu/intel/disp] no EDID on GMBUS pins 1..6\n");

    // DisplayPort AUX channel probe across DDI-A..E (0x64010..0x64410).
    static constexpr const char* kDdiNames[kDpAuxPortCount] = {"DDI-A", "DDI-B", "DDI-C", "DDI-D", "DDI-E"};
    bool any_dpaux = false;
    for (u32 port = 0u; port < kDpAuxPortCount; ++port)
    {
        for (u32 i = 0u; i < 128u; ++i)
            edid[i] = 0u;
        const u32 n = DpAuxReadEdid(g, port, edid, 128u);
        if (n < 8u)
            continue;
        bool magic = true;
        for (u32 i = 0u; i < 8u; ++i)
            magic &= (edid[i] == kEdidMagic[i]);
        if (magic)
        {
            any_dpaux = true;
            arch::SerialWrite("[gpu/intel/disp] EDID detected on DP-AUX ");
            arch::SerialWrite(kDdiNames[port]);
            arch::SerialWrite("\n");
        }
    }
    if (!any_dpaux)
        arch::SerialWrite("[gpu/intel/disp] no EDID on DP-AUX DDI-A..E\n");
}

void IntelDisplaySelfTest()
{
    const u8 off0 = 0u;
    const DpAuxMessage wr = EncodeDpAuxI2cWrite(static_cast<u8>(kEdidDdcSlave), &off0, 1u, true);
    const DpAuxMessage rd = EncodeDpAuxI2cRead(static_cast<u8>(kEdidDdcSlave), 16u, true);
    const u32 fake_reply[kDpAuxDataWords] = {0x0000FFFFu, 0xFFFFFFFFu, 0x00123456u, 0u, 0u};
    u8 unpacked[8]{};
    const u32 got = DpAuxUnpackReplyData(fake_reply, 9u, unpacked, 8u);

    const DpLinkTrainingConfig lt_cfg{};
    DpLinkTrainingState lt = DpLinkTrainingInit(lt_cfg);
    const DpLinkTrainingStatusInput cr_ok{0x11u, 0x11u, 0x00u, 0x00u, 0x00u, true};
    const DpLinkTrainingStatusInput eq_ok{0x77u, 0x77u, kDpInterlaneAlignDone, 0x00u, 0x00u, true};
    const bool lt_ok = (DpLinkTrainingStep(lt_cfg, &lt, cr_ok) == DpTrainingPhase::ChannelEqualization) &&
                       (DpLinkTrainingStep(lt_cfg, &lt, eq_ok) == DpTrainingPhase::Trained);

    EdidDtd mode1080p{};
    mode1080p.pixel_clock_khz = 148500u;
    mode1080p.h_active = 1920u;
    mode1080p.h_blanking = 280u;
    mode1080p.h_sync_offset = 88u;
    mode1080p.h_sync_pulse = 44u;
    mode1080p.v_active = 1080u;
    mode1080p.v_blanking = 45u;
    mode1080p.v_sync_offset = 4u;
    mode1080p.v_sync_pulse = 5u;
    const IntelPipeTimingRegs pipe_regs = PlanIntelPipeTimingRegs(0xE20Bu, IntelPipe::PipeA, 0u, mode1080p);
    const HdmiAviInfoFrame avi = EncodeHdmiAviInfoFrame(HdmiAviInfoFrameConfig{});

    const bool ok = EncodeGmbus1Read(0x50u, 128u) == 0x428000A1u && kGmbusSatoer == 0x400u && kGmbusHwRdy == 0x800u &&
                    wr.tx_bytes == 5u && wr.data[0] == 0x40005000u && rd.tx_bytes == 4u && rd.data[0] == 0x5000500Fu &&
                    DpAuxReplyCode(fake_reply[0]) == kDpAuxReplyAck && got == 8u && unpacked[0] == 0x00u &&
                    unpacked[1] == 0xFFu && unpacked[7] == 0x00u && lt_ok && pipe_regs.valid &&
                    VerifyHdmiAviInfoFrameChecksum(avi);
    if (ok)
    {
        arch::SerialWrite("[gpu/intel/disp] selftest PASS (GMBUS + DP-AUX EDID encoders compile-verified)\n");
        DisplayConnectorSelfTest();
        return;
    }
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x4453u /* 'DS' */);
    arch::SerialWrite("[gpu/intel/disp] selftest FAIL (GMBUS/DP-AUX encoder)\n");
}

} // namespace duetos::drivers::gpu::intel
