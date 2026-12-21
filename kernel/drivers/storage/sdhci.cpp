#include "drivers/storage/sdhci.h"

#if !defined(DUETOS_HOST_TEST)
#include "time/timekeeper.h"
#endif

namespace duetos::drivers::storage::sdhci
{

namespace
{

// Bounded polling budget: wall-clock timekeeper deadline + CPU pause on kernel
// builds; fixed `kDefaultPollCap` iterations under `DUETOS_HOST_TEST` so
// synthetic timeout tests finish deterministically in microseconds.
struct SdhciPollBudget
{
#if !defined(DUETOS_HOST_TEST)
    duetos::time::SpinDeadline deadline;
    explicit SdhciPollBudget(u64 timeout_ns) : deadline(duetos::time::SpinDeadlineAfterNs(timeout_ns)) {}
    bool Expired() const { return duetos::time::SpinDeadlineExpired(deadline); }
    void Pause()
    {
#if defined(__x86_64__)
        asm volatile("pause" ::: "memory");
#elif defined(__aarch64__)
        asm volatile("yield" ::: "memory");
#endif
    }
#else
    u32 remaining;
    explicit SdhciPollBudget(u64) : remaining(kDefaultPollCap) {}
    bool Expired() const { return remaining == 0u; }
    void Pause()
    {
        if (remaining > 0u)
            --remaining;
    }
#endif
};

bool ValidOps(const SdhciRegOps* ops)
{
    return ops != nullptr && ops->read8 != nullptr && ops->read16 != nullptr && ops->read32 != nullptr &&
           ops->write8 != nullptr && ops->write16 != nullptr && ops->write32 != nullptr;
}

u8 Read8(const SdhciController* ctrl, u32 offset)
{
    return ctrl->ops->read8(ctrl->ops->ctx, offset);
}

u16 Read16(const SdhciController* ctrl, u32 offset)
{
    return ctrl->ops->read16(ctrl->ops->ctx, offset);
}

u32 Read32(const SdhciController* ctrl, u32 offset)
{
    return ctrl->ops->read32(ctrl->ops->ctx, offset);
}

void Write8(const SdhciController* ctrl, u32 offset, u8 value)
{
    ctrl->ops->write8(ctrl->ops->ctx, offset, value);
}

void Write16(const SdhciController* ctrl, u32 offset, u16 value)
{
    ctrl->ops->write16(ctrl->ops->ctx, offset, value);
}

void Write32(const SdhciController* ctrl, u32 offset, u32 value)
{
    ctrl->ops->write32(ctrl->ops->ctx, offset, value);
}

u32 ExtractCsdBits(const u32 resp[4], u32 hi_bit, u32 lo_bit)
{
    u32 out = 0u;
    for (u32 b = lo_bit; b <= hi_bit; ++b)
    {
        // SDHCI strips bits [7:0] (CRC7 + stop) from 128-bit R2 responses,
        // placing CSD bit `b` (for b in [8..127]) at bit position (b - 8).
        const u32 pos = b - 8u;
        const u32 word = pos / 32u;
        const u32 shift = pos % 32u;
        const u32 bit_val = (resp[word] >> shift) & 1u;
        out |= (bit_val << (b - lo_bit));
    }
    return out;
}

SdhciStatus SoftwareReset(SdhciController* ctrl, u8 mask)
{
    Write8(ctrl, reg::kSoftwareReset, mask);
    SdhciPollBudget budget(kSdhciResetTimeoutNs);
    for (;;)
    {
        const u8 v = Read8(ctrl, reg::kSoftwareReset);
        if (v == 0xFFu)
        {
            ctrl->online = false;
            ctrl->state = SdhciCardState::Faulted;
            return SdhciStatus::DeviceAbsent;
        }
        if ((v & mask) == 0u)
        {
            return SdhciStatus::Ok;
        }
        if (budget.Expired())
        {
            break;
        }
        budget.Pause();
    }
    ctrl->state = SdhciCardState::Faulted;
    return SdhciStatus::ResetTimeout;
}

SdhciStatus ConfigureClock(SdhciController* ctrl, u32 target_khz)
{
    if (target_khz == 0u || ctrl->host_caps.base_clock_mhz == 0u)
    {
        return SdhciStatus::InvalidArg;
    }

    // Stop SD clock before changing divider.
    Write16(ctrl, reg::kClockControl, 0u);

    const u32 base_khz = ctrl->host_caps.base_clock_mhz * 1000u;
    u32 div = 0u;
    if (base_khz > target_khz)
    {
        // SDHCI v3 10-bit divided clock: actual = base_khz / (2 * div).
        div = (base_khz + (2u * target_khz) - 1u) / (2u * target_khz);
        if (div == 0u)
        {
            div = 1u;
        }
        if (div > 0x3FFu)
        {
            div = 0x3FFu;
        }
    }

    const u16 div_lo = static_cast<u16>((div & 0xFFu) << 8u);
    const u16 div_hi = static_cast<u16>(((div >> 8u) & 0x03u) << 6u);
    const u16 clk_val = static_cast<u16>(div_lo | div_hi | clock_ctrl::kIntClkEn);
    Write16(ctrl, reg::kClockControl, clk_val);

    bool stable = false;
    SdhciPollBudget clk_budget(kSdhciResetTimeoutNs);
    for (;;)
    {
        const u16 cur = Read16(ctrl, reg::kClockControl);
        if (cur == 0xFFFFu)
        {
            ctrl->online = false;
            ctrl->state = SdhciCardState::Faulted;
            return SdhciStatus::DeviceAbsent;
        }
        if ((cur & clock_ctrl::kIntClkStable) != 0u)
        {
            stable = true;
            break;
        }
        if (clk_budget.Expired())
        {
            break;
        }
        clk_budget.Pause();
    }
    if (!stable)
    {
        ctrl->state = SdhciCardState::Faulted;
        return SdhciStatus::ClockTimeout;
    }

    Write16(ctrl, reg::kClockControl, static_cast<u16>(clk_val | clock_ctrl::kSdClkEn));
    ctrl->active_clock_khz = (div == 0u) ? base_khz : (base_khz / (2u * div));
    return SdhciStatus::Ok;
}

SdhciStatus SendAppCommand(SdhciController* ctrl, u16 rca, u8 acmd_index, u32 arg, u16 flags, u32 out_resp[4])
{
    u32 r55[4] = {};
    const u16 cmd55_flags = static_cast<u16>(cmd_reg::kResp48 | cmd_reg::kCrcCheckEn | cmd_reg::kIndexCheckEn);
    const SdhciStatus st55 = SendCommand(ctrl, kCmdAppCmd, static_cast<u32>(rca) << 16u, cmd55_flags, r55);
    if (st55 != SdhciStatus::Ok)
    {
        return st55;
    }
    return SendCommand(ctrl, acmd_index, arg, flags, out_resp);
}

// CMD6 SWITCH_FUNC answers with R1 and then a 64-byte switch-status block on
// DAT (SD Physical Layer spec 4.3.10). The block must be read: a card whose
// status is never clocked out stays in the sending-data state and rejects the
// next data command (QEMU's sd-card does exactly that). Read it by PIO through
// the Buffer Data Port (DMA Enable clear, so no DMA buffer is needed during
// init). `*switched` is true only when the status reports that function
// group 1 took the requested function (bits 379:376, byte 16 low nibble);
// 0xF there means the switch failed and the card stays at its current speed.
// A status that never arrives counts as not switched, and the CMD/DAT lines
// are reset so the card and host return to the transfer state.
SdhciStatus SwitchFunction(SdhciController* ctrl, u32 arg, bool* switched)
{
    *switched = false;
    Write16(ctrl, reg::kBlockSize, static_cast<u16>(kSdSwitchStatusBytes));
    Write16(ctrl, reg::kBlockCount, 1u);
    Write16(ctrl, reg::kTransferMode, xfer_mode::kDataRead);
    const u16 flags =
        static_cast<u16>(cmd_reg::kResp48 | cmd_reg::kCrcCheckEn | cmd_reg::kIndexCheckEn | cmd_reg::kDataPresent);
    u32 resp[4] = {};
    const SdhciStatus st = SendCommand(ctrl, kCmdSwitchFunc, arg, flags, resp);
    if (st != SdhciStatus::Ok)
    {
        if (st != SdhciStatus::DeviceAbsent)
        {
            (void)SoftwareReset(ctrl, static_cast<u8>(sw_reset::kResetCmd | sw_reset::kResetDat));
        }
        return st;
    }

    // Wait for Buffer Read Ready, read the block, then wait for Transfer Complete.
    u8 status[kSdSwitchStatusBytes] = {};
    bool have_block = false;
    bool complete = false;
    SdhciPollBudget sw_budget(kSdhciCmdTimeoutNs);
    while (!complete)
    {
        const u16 nist = Read16(ctrl, reg::kNormalIntStatus);
        if (nist == 0xFFFFu)
        {
            ctrl->online = false;
            ctrl->state = SdhciCardState::Faulted;
            return SdhciStatus::DeviceAbsent;
        }
        if ((nist & normal_int::kErrorInterrupt) != 0u)
        {
            const u16 eist = Read16(ctrl, reg::kErrorIntStatus);
            ctrl->last_error_int = eist;
            Write16(ctrl, reg::kErrorIntStatus, eist);
            Write16(ctrl, reg::kNormalIntStatus, nist);
            break;
        }
        if (!have_block && (nist & normal_int::kBufferReadReady) != 0u)
        {
            Write16(ctrl, reg::kNormalIntStatus, normal_int::kBufferReadReady);
            for (u32 w = 0u; w < kSdSwitchStatusBytes / 4u; ++w)
            {
                const u32 v = Read32(ctrl, reg::kBufferDataPort);
                status[w * 4u + 0u] = static_cast<u8>(v & 0xFFu);
                status[w * 4u + 1u] = static_cast<u8>((v >> 8u) & 0xFFu);
                status[w * 4u + 2u] = static_cast<u8>((v >> 16u) & 0xFFu);
                status[w * 4u + 3u] = static_cast<u8>((v >> 24u) & 0xFFu);
            }
            have_block = true;
            continue;
        }
        if (have_block && (nist & normal_int::kTransferComplete) != 0u)
        {
            Write16(ctrl, reg::kNormalIntStatus, normal_int::kTransferComplete);
            complete = true;
            break;
        }
        if (sw_budget.Expired())
        {
            break;
        }
        sw_budget.Pause();
    }
    if (!complete)
    {
        const SdhciStatus rst = SoftwareReset(ctrl, static_cast<u8>(sw_reset::kResetCmd | sw_reset::kResetDat));
        return (rst == SdhciStatus::DeviceAbsent) ? rst : SdhciStatus::Ok;
    }
    *switched = (status[kSdSwitchStatusFg1Byte] & 0x0Fu) == (arg & 0x0Fu);
    return SdhciStatus::Ok;
}

} // namespace

void ResetController(SdhciController* ctrl)
{
    if (ctrl == nullptr)
    {
        return;
    }
    *ctrl = {};
}

SdhciStatus DecodeCapabilities(u32 raw_cap0, u32 raw_cap1, u16 raw_host_ver, Capabilities* out)
{
    if (out == nullptr)
    {
        return SdhciStatus::InvalidArg;
    }
    *out = {};

    // Fail closed on absent PCI/MMIO decode (all-ones or unimplemented zero caps).
    if (raw_cap0 == 0xFFFFFFFFu || raw_host_ver == 0xFFFFu || (raw_cap0 == 0u && raw_cap1 == 0u))
    {
        return SdhciStatus::DeviceAbsent;
    }

    const u8 spec_v = static_cast<u8>(raw_host_ver & 0xFFu);
    if (spec_v > spec_ver::kV420)
    {
        return SdhciStatus::DeviceAbsent;
    }

    const u32 clk_mask = (spec_v >= spec_ver::kV300) ? cap0::kBaseClkMaskV3 : cap0::kBaseClkMaskV1;
    const u32 base_mhz = (raw_cap0 >> cap0::kBaseClkShift) & clk_mask;
    const u32 max_blk_code = (raw_cap0 >> cap0::kMaxBlkLenShift) & cap0::kMaxBlkLenMask;
    if (base_mhz == 0u || max_blk_code == 3u)
    {
        return SdhciStatus::DeviceAbsent;
    }

    out->raw_cap0 = raw_cap0;
    out->raw_cap1 = raw_cap1;
    out->raw_host_ver = raw_host_ver;
    out->spec_version = spec_v;
    out->clock_multiplier = static_cast<u8>((raw_cap1 >> cap1::kClockMultShift) & cap1::kClockMultMask);
    out->max_block_len = static_cast<u16>(512u << max_blk_code);
    out->base_clock_mhz = base_mhz;
    out->v4_capable = (spec_v >= spec_ver::kV400);
    out->supports_adma2 = (raw_cap0 & cap0::kAdma2Support) != 0u;
    out->supports_adma3 = (raw_cap1 & cap1::kAdma3Support) != 0u;
    out->supports_high_speed = (raw_cap0 & cap0::kHighSpeedSupport) != 0u;
    out->supports_sdma = (raw_cap0 & cap0::kSdmaSupport) != 0u;
    out->supports_3v3 = (raw_cap0 & cap0::kVoltage3v3) != 0u;
    out->supports_3v0 = (raw_cap0 & cap0::kVoltage3v0) != 0u;
    out->supports_1v8 = (raw_cap0 & cap0::kVoltage1v8) != 0u;
    out->supports_64bit_v3 = (raw_cap0 & cap0::kSysBus64BitV3) != 0u;
    out->supports_64bit_v4 = (raw_cap0 & cap0::kSysBus64BitV4) != 0u;
    out->supports_64bit_adma = (out->v4_capable && out->supports_64bit_v4) || out->supports_64bit_v3;
    out->supports_sdr50 = (raw_cap1 & cap1::kSdr50Support) != 0u;
    out->supports_sdr104 = (raw_cap1 & cap1::kSdr104Support) != 0u;
    out->supports_ddr50 = (raw_cap1 & cap1::kDdr50Support) != 0u;
    return SdhciStatus::Ok;
}

SdhciStatus ProbeController(SdhciController* ctrl, const SdhciRegOps* ops)
{
    if (ctrl == nullptr || !ValidOps(ops))
    {
        return SdhciStatus::InvalidArg;
    }
    ResetController(ctrl);

    const u32 pstate = ops->read32(ops->ctx, reg::kPresentState);
    if (pstate == 0xFFFFFFFFu)
    {
        return SdhciStatus::DeviceAbsent;
    }

    const u32 c0 = ops->read32(ops->ctx, reg::kCapabilities0);
    const u32 c1 = ops->read32(ops->ctx, reg::kCapabilities1);
    const u16 ver = ops->read16(ops->ctx, reg::kHostControllerVer);

    Capabilities decoded{};
    const SdhciStatus st = DecodeCapabilities(c0, c1, ver, &decoded);
    if (st != SdhciStatus::Ok)
    {
        return st;
    }

    ctrl->ops = ops;
    ctrl->host_caps = decoded;
    ctrl->probed = true;
    ctrl->online = true;
    ctrl->state = SdhciCardState::Probed;
    return SdhciStatus::Ok;
}

SdhciStatus SendCommand(SdhciController* ctrl, u8 cmd_index, u32 arg, u16 cmd_flags, u32 out_resp[4])
{
    if (ctrl == nullptr || !ctrl->probed || !ctrl->online || !ValidOps(ctrl->ops))
    {
        return SdhciStatus::NotProbed;
    }
    if (cmd_index > 63u)
    {
        return SdhciStatus::InvalidArg;
    }

    const bool needs_dat =
        ((cmd_flags & 0x0003u) == cmd_reg::kResp48Busy) || ((cmd_flags & cmd_reg::kDataPresent) != 0u);
    const u32 inhibit_mask =
        needs_dat ? (present_state::kCmdInhibitCmd | present_state::kCmdInhibitDat) : present_state::kCmdInhibitCmd;

    bool ready = false;
    SdhciPollBudget inh_budget(kSdhciCmdTimeoutNs);
    for (;;)
    {
        const u32 ps = Read32(ctrl, reg::kPresentState);
        if (ps == 0xFFFFFFFFu)
        {
            ctrl->online = false;
            ctrl->state = SdhciCardState::Faulted;
            return SdhciStatus::DeviceAbsent;
        }
        if ((ps & inhibit_mask) == 0u)
        {
            ready = true;
            break;
        }
        if (inh_budget.Expired())
        {
            break;
        }
        inh_budget.Pause();
    }
    if (!ready)
    {
        return SdhciStatus::CmdTimeout;
    }

    // Clear latched interrupt status bits before issuing command.
    Write16(ctrl, reg::kNormalIntStatus, 0xFFFFu);
    Write16(ctrl, reg::kErrorIntStatus, 0xFFFFu);
    ctrl->last_error_int = 0u;

    Write32(ctrl, reg::kArgument, arg);
    Write16(ctrl, reg::kCommand, cmd_reg::Make(cmd_index, cmd_flags));

    SdhciPollBudget cmd_budget(kSdhciCmdTimeoutNs);
    for (;;)
    {
        const u16 nist = Read16(ctrl, reg::kNormalIntStatus);
        if (nist == 0xFFFFu)
        {
            ctrl->online = false;
            ctrl->state = SdhciCardState::Faulted;
            return SdhciStatus::DeviceAbsent;
        }
        if ((nist & normal_int::kErrorInterrupt) != 0u)
        {
            const u16 eist = Read16(ctrl, reg::kErrorIntStatus);
            if (eist == 0xFFFFu)
            {
                ctrl->online = false;
                ctrl->state = SdhciCardState::Faulted;
                return SdhciStatus::DeviceAbsent;
            }
            ctrl->last_error_int = eist;
            Write16(ctrl, reg::kErrorIntStatus, eist);
            Write16(ctrl, reg::kNormalIntStatus, nist);
            return ((eist & error_int::kCmdTimeout) != 0u) ? SdhciStatus::CmdTimeout : SdhciStatus::CmdError;
        }
        if ((nist & normal_int::kCmdComplete) != 0u)
        {
            Write16(ctrl, reg::kNormalIntStatus, normal_int::kCmdComplete);
            if (out_resp != nullptr)
            {
                out_resp[0] = Read32(ctrl, reg::kResponse0);
                if ((cmd_flags & 0x0003u) == cmd_reg::kResp136)
                {
                    out_resp[1] = Read32(ctrl, reg::kResponse1);
                    out_resp[2] = Read32(ctrl, reg::kResponse2);
                    out_resp[3] = Read32(ctrl, reg::kResponse3);
                }
                else
                {
                    out_resp[1] = 0u;
                    out_resp[2] = 0u;
                    out_resp[3] = 0u;
                }
            }
            if ((cmd_flags & 0x0003u) == cmd_reg::kResp48Busy)
            {
                bool busy_cleared = false;
                SdhciPollBudget busy_budget(kSdhciCmdTimeoutNs);
                for (;;)
                {
                    const u32 ps = Read32(ctrl, reg::kPresentState);
                    if (ps == 0xFFFFFFFFu)
                    {
                        ctrl->online = false;
                        ctrl->state = SdhciCardState::Faulted;
                        return SdhciStatus::DeviceAbsent;
                    }
                    if ((ps & present_state::kCmdInhibitDat) == 0u)
                    {
                        busy_cleared = true;
                        break;
                    }
                    if (busy_budget.Expired())
                    {
                        break;
                    }
                    busy_budget.Pause();
                }
                if (!busy_cleared)
                {
                    return SdhciStatus::CmdTimeout;
                }
            }
            return SdhciStatus::Ok;
        }
        if (cmd_budget.Expired())
        {
            break;
        }
        cmd_budget.Pause();
    }

    return SdhciStatus::CmdTimeout;
}

SdhciStatus DecodeCsdCapacity(const u32 resp[4], SdhciCsdInfo* out)
{
    if (resp == nullptr || out == nullptr)
    {
        return SdhciStatus::InvalidArg;
    }
    *out = {};

    const bool all_zero = (resp[0] == 0u && resp[1] == 0u && resp[2] == 0u && resp[3] == 0u);
    const bool all_ones =
        (resp[0] == 0xFFFFFFFFu && resp[1] == 0xFFFFFFFFu && resp[2] == 0xFFFFFFFFu && resp[3] == 0xFFFFFFFFu);
    if (all_zero || all_ones)
    {
        return SdhciStatus::InvalidCsd;
    }

    const u8 csd_ver = static_cast<u8>(ExtractCsdBits(resp, 127u, 126u));
    out->csd_structure = csd_ver;

    if (csd_ver == 1u)
    {
        // CSD Version 2.0 (SDHC / SDXC): C_SIZE is bits [69:48] (22 bits).
        // Capacity = (C_SIZE + 1) * 512 KiB = (C_SIZE + 1) * 1024 blocks of 512 B.
        const u32 c_size = ExtractCsdBits(resp, 69u, 48u);
        out->read_bl_len = 9u;
        out->c_size_mult = 0u;
        out->c_size = c_size;
        out->capacity_blocks_512 = (static_cast<u64>(c_size) + 1ULL) * 1024ULL;
        return SdhciStatus::Ok;
    }

    if (csd_ver == 0u)
    {
        // CSD Version 1.0 (SDSC):
        // READ_BL_LEN = [83:80] (9..11), C_SIZE = [73:62], C_SIZE_MULT = [49:47] (0..7).
        const u8 read_bl_len = static_cast<u8>(ExtractCsdBits(resp, 83u, 80u));
        const u32 c_size = ExtractCsdBits(resp, 73u, 62u);
        const u8 c_size_mult = static_cast<u8>(ExtractCsdBits(resp, 49u, 47u));
        if (read_bl_len < 9u || read_bl_len > 11u || c_size_mult > 7u)
        {
            return SdhciStatus::InvalidCsd;
        }
        const u32 shift = static_cast<u32>(c_size_mult) + 2u + static_cast<u32>(read_bl_len - 9u);
        out->read_bl_len = read_bl_len;
        out->c_size_mult = c_size_mult;
        out->c_size = c_size;
        out->capacity_blocks_512 = (static_cast<u64>(c_size) + 1ULL) << shift;
        return SdhciStatus::Ok;
    }

    return SdhciStatus::InvalidCsd;
}

SdhciStatus InitCard(SdhciController* ctrl)
{
    if (ctrl == nullptr || !ctrl->probed || !ctrl->online || !ValidOps(ctrl->ops))
    {
        return SdhciStatus::NotProbed;
    }

    ctrl->card = {};
    ctrl->v4_enabled = false;
    ctrl->addr64_enabled = false;

    const u32 pstate = Read32(ctrl, reg::kPresentState);
    if (pstate == 0xFFFFFFFFu)
    {
        ctrl->online = false;
        ctrl->state = SdhciCardState::Faulted;
        return SdhciStatus::DeviceAbsent;
    }
    if ((pstate & present_state::kCardInserted) == 0u)
    {
        return SdhciStatus::NoCard;
    }

    SdhciStatus st = SoftwareReset(ctrl, sw_reset::kResetAll);
    if (st != SdhciStatus::Ok)
    {
        return st;
    }

    // Enable Host Controller Version 4 & 64-bit addressing if supported.
    if (ctrl->host_caps.v4_capable)
    {
        u16 hc2 = host_ctrl2::kHostVer4En;
        if (ctrl->host_caps.supports_64bit_v4)
        {
            hc2 = static_cast<u16>(hc2 | host_ctrl2::kAddr64BitEn);
            ctrl->addr64_enabled = true;
        }
        Write16(ctrl, reg::kHostControl2, hc2);
        ctrl->v4_enabled = true;
    }

    // Select ADMA2 mode in HostControl1 if available.
    u8 hc1 = 0u;
    if (ctrl->host_caps.supports_adma2)
    {
        hc1 = ctrl->host_caps.supports_64bit_adma ? host_ctrl1::kDmaSelectAdma2_64 : host_ctrl1::kDmaSelectAdma2_32;
    }
    Write8(ctrl, reg::kHostControl1, hc1);

    // Select bus voltage and power on the SD bus.
    u8 pwr = 0u;
    if (ctrl->host_caps.supports_3v3)
    {
        pwr = static_cast<u8>(power_ctrl::kVoltage3v3 | power_ctrl::kBusPowerOn);
    }
    else if (ctrl->host_caps.supports_3v0)
    {
        pwr = static_cast<u8>(power_ctrl::kVoltage3v0 | power_ctrl::kBusPowerOn);
    }
    else
    {
        return SdhciStatus::VoltageMismatch;
    }
    Write8(ctrl, reg::kPowerControl, pwr);
    Write8(ctrl, reg::kTimeoutControl, 0x0Eu);
    Write16(ctrl, reg::kNormalIntStatusEn, 0x01FFu);
    Write16(ctrl, reg::kErrorIntStatusEn, 0x03FFu);

    // 400 kHz card identification clock.
    st = ConfigureClock(ctrl, 400u);
    if (st != SdhciStatus::Ok)
    {
        return st;
    }

    // Step 1: CMD0 (GO_IDLE_STATE).
    st = SendCommand(ctrl, kCmdGoIdleState, 0u, cmd_reg::kRespNone, nullptr);
    if (st != SdhciStatus::Ok)
    {
        ctrl->state = SdhciCardState::Faulted;
        return st;
    }
    ctrl->state = SdhciCardState::Idle;

    // Step 2: CMD8 (SEND_IF_COND) — VHS=0x1 (2.7-3.6V), check pattern=0xAA.
    u32 resp[4] = {};
    const u16 r7_flags = static_cast<u16>(cmd_reg::kResp48 | cmd_reg::kCrcCheckEn | cmd_reg::kIndexCheckEn);
    st = SendCommand(ctrl, kCmdSendIfCond, 0x000001AAu, r7_flags, resp);
    if (st == SdhciStatus::Ok)
    {
        if ((resp[0] & 0x00000FFFu) != 0x000001AAu)
        {
            ctrl->state = SdhciCardState::Faulted;
            return SdhciStatus::VoltageMismatch;
        }
        ctrl->card.v2_if_cond = true;
    }
    else if (st == SdhciStatus::CmdTimeout)
    {
        // SD v1.x cards do not respond to CMD8; continue without HCS.
        ctrl->card.v2_if_cond = false;
    }
    else
    {
        ctrl->state = SdhciCardState::Faulted;
        return st;
    }
    ctrl->state = SdhciCardState::IfCondChecked;

    // Step 3: ACMD41 (SD_SEND_OP_COND) — poll OCR until power-up bit 31 is set.
    const bool want_uhs =
        ctrl->card.v2_if_cond && ctrl->host_caps.supports_1v8 &&
        (ctrl->host_caps.supports_sdr50 || ctrl->host_caps.supports_sdr104 || ctrl->host_caps.supports_ddr50);
    u32 acmd41_arg = kOcrVoltage3v2To3v4;
    if (ctrl->card.v2_if_cond)
    {
        acmd41_arg |= kOcrHcsCcs;
    }
    if (want_uhs)
    {
        acmd41_arg |= kOcrS18r;
    }

    bool ocr_ready = false;
    u32 ocr = 0u;
    for (u32 attempt = 0u; attempt < kMaxAcmd41Retries; ++attempt)
    {
        st = SendAppCommand(ctrl, 0u, kAcmdSdSendOpCond, acmd41_arg, cmd_reg::kResp48, resp);
        if (st != SdhciStatus::Ok)
        {
            ctrl->state = SdhciCardState::Faulted;
            return st;
        }
        ocr = resp[0];
        if ((ocr & kOcrPowerUpDone) != 0u)
        {
            ocr_ready = true;
            break;
        }
    }
    if (!ocr_ready)
    {
        ctrl->state = SdhciCardState::Faulted;
        return SdhciStatus::CmdTimeout;
    }
    if ((ocr & kOcrVoltageWindow) == 0u)
    {
        ctrl->state = SdhciCardState::Faulted;
        return SdhciStatus::VoltageMismatch;
    }
    ctrl->card.ocr = ocr;
    ctrl->card.is_sdhc = ctrl->card.v2_if_cond && ((ocr & kOcrHcsCcs) != 0u);
    ctrl->card.uhs_1v8_accepted = ctrl->card.is_sdhc && want_uhs && ((ocr & kOcrS18r) != 0u);
    ctrl->state = SdhciCardState::OcrReady;

    // Step 4: CMD2 (ALL_SEND_CID).
    const u16 r2_flags = static_cast<u16>(cmd_reg::kResp136 | cmd_reg::kCrcCheckEn);
    st = SendCommand(ctrl, kCmdAllSendCid, 0u, r2_flags, ctrl->card.cid);
    if (st != SdhciStatus::Ok)
    {
        ctrl->state = SdhciCardState::Faulted;
        return st;
    }
    ctrl->state = SdhciCardState::Identified;

    // Step 5: CMD3 (SEND_RELATIVE_ADDR) -> extract 16-bit RCA.
    const u16 r6_flags = static_cast<u16>(cmd_reg::kResp48 | cmd_reg::kCrcCheckEn | cmd_reg::kIndexCheckEn);
    st = SendCommand(ctrl, kCmdSendRelativeAddr, 0u, r6_flags, resp);
    if (st != SdhciStatus::Ok)
    {
        ctrl->state = SdhciCardState::Faulted;
        return st;
    }
    const u16 rca = static_cast<u16>((resp[0] >> 16u) & 0xFFFFu);
    if (rca == 0u)
    {
        ctrl->state = SdhciCardState::Faulted;
        return SdhciStatus::InvalidResponse;
    }
    ctrl->card.rca = rca;
    ctrl->state = SdhciCardState::Standby;

    // Step 6: CMD9 (SEND_CSD) -> decode CSD v1/v2 capacity in 512-byte blocks.
    st = SendCommand(ctrl, kCmdSendCsd, static_cast<u32>(rca) << 16u, r2_flags, ctrl->card.csd);
    if (st != SdhciStatus::Ok)
    {
        ctrl->state = SdhciCardState::Faulted;
        return st;
    }
    SdhciCsdInfo csd_info{};
    st = DecodeCsdCapacity(ctrl->card.csd, &csd_info);
    if (st != SdhciStatus::Ok)
    {
        ctrl->state = SdhciCardState::Faulted;
        return st;
    }
    ctrl->card.capacity_blocks_512 = csd_info.capacity_blocks_512;
    if (ctrl->card.is_sdhc)
    {
        ctrl->card.kind =
            (csd_info.capacity_blocks_512 > kSdhcMaxBlocks512) ? SdhciCardKind::Sdxc : SdhciCardKind::Sdhc;
    }
    else
    {
        ctrl->card.kind = SdhciCardKind::Sdsc;
    }

    // Step 7: CMD7 (SELECT_CARD) -> transition card to Transfer state.
    const u16 r1b_flags = static_cast<u16>(cmd_reg::kResp48Busy | cmd_reg::kCrcCheckEn | cmd_reg::kIndexCheckEn);
    st = SendCommand(ctrl, kCmdSelectCard, static_cast<u32>(rca) << 16u, r1b_flags, resp);
    if (st != SdhciStatus::Ok)
    {
        ctrl->state = SdhciCardState::Faulted;
        return st;
    }
    ctrl->state = SdhciCardState::Transfer;

    // Step 8: ACMD6 (SET_BUS_WIDTH = 2 -> 4-bit mode).
    const u16 r1_flags = static_cast<u16>(cmd_reg::kResp48 | cmd_reg::kCrcCheckEn | cmd_reg::kIndexCheckEn);
    st = SendAppCommand(ctrl, rca, kAcmdSetBusWidth, 2u, r1_flags, resp);
    if (st != SdhciStatus::Ok)
    {
        ctrl->state = SdhciCardState::Faulted;
        return st;
    }
    hc1 = static_cast<u8>(Read8(ctrl, reg::kHostControl1) | host_ctrl1::kDataWidth4Bit);
    Write8(ctrl, reg::kHostControl1, hc1);
    ctrl->card.bus_width = 4u;
    ctrl->state = SdhciCardState::BusWidth4Bit;

    // Step 9: UHS-I / High Speed switch (CMD6 SWITCH_FUNC + HostControl1/2 + clock raise).
    u32 target_khz = 25000u;
    ctrl->card.speed_mode = SdhciSpeedMode::DefaultSpeed;

    if (ctrl->card.uhs_1v8_accepted)
    {
        u32 func_code = 1u; // SDR25
        u16 uhs_bits = host_ctrl2::kUhsSdr25;
        SdhciSpeedMode target_mode = SdhciSpeedMode::UhsSdr25;
        u32 uhs_khz = 50000u;

        if (ctrl->host_caps.supports_sdr104)
        {
            func_code = 3u;
            uhs_bits = host_ctrl2::kUhsSdr104;
            target_mode = SdhciSpeedMode::UhsSdr104;
            uhs_khz = 208000u;
        }
        else if (ctrl->host_caps.supports_sdr50)
        {
            func_code = 2u;
            uhs_bits = host_ctrl2::kUhsSdr50;
            target_mode = SdhciSpeedMode::UhsSdr50;
            uhs_khz = 100000u;
        }
        else if (ctrl->host_caps.supports_ddr50)
        {
            func_code = 4u;
            uhs_bits = host_ctrl2::kUhsDdr50;
            target_mode = SdhciSpeedMode::UhsDdr50;
            uhs_khz = 50000u;
        }

        const u32 cmd6_arg = 0x80FFFFF0u | func_code;
        bool switched = false;
        st = SwitchFunction(ctrl, cmd6_arg, &switched);
        if (st == SdhciStatus::DeviceAbsent)
        {
            return st;
        }
        if (switched)
        {
            u16 hc2 = Read16(ctrl, reg::kHostControl2);
            hc2 = static_cast<u16>((hc2 & static_cast<u16>(~host_ctrl2::kUhsModeMask)) | uhs_bits |
                                   host_ctrl2::kSignaling1v8En);
            Write16(ctrl, reg::kHostControl2, hc2);
            hc1 = static_cast<u8>(Read8(ctrl, reg::kHostControl1) | host_ctrl1::kHighSpeedEn);
            Write8(ctrl, reg::kHostControl1, hc1);
            ctrl->card.speed_mode = target_mode;
            target_khz = uhs_khz;
        }
    }
    else if (ctrl->host_caps.supports_high_speed)
    {
        bool switched = false;
        st = SwitchFunction(ctrl, 0x80FFFFF1u, &switched);
        if (st == SdhciStatus::DeviceAbsent)
        {
            return st;
        }
        if (switched)
        {
            hc1 = static_cast<u8>(Read8(ctrl, reg::kHostControl1) | host_ctrl1::kHighSpeedEn);
            Write8(ctrl, reg::kHostControl1, hc1);
            ctrl->card.speed_mode = SdhciSpeedMode::HighSpeed;
            target_khz = 50000u;
        }
    }

    st = ConfigureClock(ctrl, target_khz);
    if (st != SdhciStatus::Ok)
    {
        return st;
    }

    ctrl->state = SdhciCardState::Ready;
    return SdhciStatus::Ok;
}

SdhciStatus BuildAdma2Descriptors32(const Adma2ScatterSegment* segs, u32 seg_count, Adma2Desc32* out_descs,
                                    u32 max_descs, u32* out_count, bool interrupt_on_end)
{
    if (out_count != nullptr)
    {
        *out_count = 0u;
    }
    if (segs == nullptr || seg_count == 0u || out_descs == nullptr || max_descs == 0u || out_count == nullptr)
    {
        return SdhciStatus::InvalidArg;
    }

    u32 written = 0u;
    for (u32 s = 0u; s < seg_count; ++s)
    {
        u64 cur = segs[s].phys_addr;
        u32 rem = segs[s].length;
        if (rem == 0u)
        {
            return SdhciStatus::InvalidArg;
        }
        if ((cur & 3ULL) != 0ULL)
        {
            return SdhciStatus::InvalidAlignment;
        }
        if (cur > 0xFFFFFFFFULL || static_cast<u64>(rem) > (0x100000000ULL - cur))
        {
            return SdhciStatus::AddressOverflow;
        }

        while (rem > 0u)
        {
            if (written >= max_descs)
            {
                return SdhciStatus::DescriptorOverflow;
            }
            const u32 chunk = (rem > kAdma2MaxChunkBytes) ? kAdma2MaxChunkBytes : rem;
            out_descs[written].attr = static_cast<u16>(kAdma2Valid | kAdma2ActTran);
            out_descs[written].length = Adma2EncodeLength16(chunk);
            out_descs[written].addr = static_cast<u32>(cur);
            ++written;
            cur += static_cast<u64>(chunk);
            rem -= chunk;
        }
    }

    u16 end_flags = kAdma2End;
    if (interrupt_on_end)
    {
        end_flags = static_cast<u16>(end_flags | kAdma2Int);
    }
    out_descs[written - 1u].attr = static_cast<u16>(out_descs[written - 1u].attr | end_flags);
    *out_count = written;
    return SdhciStatus::Ok;
}

SdhciStatus BuildAdma2Descriptors64(const Adma2ScatterSegment* segs, u32 seg_count, Adma2Desc64* out_descs,
                                    u32 max_descs, u32* out_count, bool interrupt_on_end)
{
    if (out_count != nullptr)
    {
        *out_count = 0u;
    }
    if (segs == nullptr || seg_count == 0u || out_descs == nullptr || max_descs == 0u || out_count == nullptr)
    {
        return SdhciStatus::InvalidArg;
    }

    u32 written = 0u;
    for (u32 s = 0u; s < seg_count; ++s)
    {
        u64 cur = segs[s].phys_addr;
        u32 rem = segs[s].length;
        if (rem == 0u)
        {
            return SdhciStatus::InvalidArg;
        }
        if ((cur & 3ULL) != 0ULL)
        {
            return SdhciStatus::InvalidAlignment;
        }
        if (cur > (0xFFFFFFFFFFFFFFFFULL - static_cast<u64>(rem - 1u)))
        {
            return SdhciStatus::AddressOverflow;
        }

        while (rem > 0u)
        {
            if (written >= max_descs)
            {
                return SdhciStatus::DescriptorOverflow;
            }
            const u32 chunk = (rem > kAdma2MaxChunkBytes) ? kAdma2MaxChunkBytes : rem;
            out_descs[written].attr = static_cast<u16>(kAdma2Valid | kAdma2ActTran);
            out_descs[written].length = Adma2EncodeLength16(chunk);
            out_descs[written].addr_lo = static_cast<u32>(cur & 0xFFFFFFFFULL);
            out_descs[written].addr_hi = static_cast<u32>(cur >> 32u);
            out_descs[written].reserved = 0u;
            ++written;
            cur += static_cast<u64>(chunk);
            rem -= chunk;
        }
    }

    u16 end_flags = kAdma2End;
    if (interrupt_on_end)
    {
        end_flags = static_cast<u16>(end_flags | kAdma2Int);
    }
    out_descs[written - 1u].attr = static_cast<u16>(out_descs[written - 1u].attr | end_flags);
    *out_count = written;
    return SdhciStatus::Ok;
}

SdhciStatus BuildAdma2Table32(u64 phys_addr, u64 total_bytes, Adma2Desc32* out_descs, u32 max_descs, u32* out_count,
                              bool interrupt_on_end)
{
    if (out_count != nullptr)
    {
        *out_count = 0u;
    }
    if (total_bytes == 0ULL || out_descs == nullptr || max_descs == 0u || out_count == nullptr)
    {
        return SdhciStatus::InvalidArg;
    }
    if ((phys_addr & 3ULL) != 0ULL)
    {
        return SdhciStatus::InvalidAlignment;
    }
    if (phys_addr > 0xFFFFFFFFULL || total_bytes > (0x100000000ULL - phys_addr))
    {
        return SdhciStatus::AddressOverflow;
    }

    u64 cur = phys_addr;
    u64 rem = total_bytes;
    u32 written = 0u;
    while (rem > 0ULL)
    {
        if (written >= max_descs)
        {
            return SdhciStatus::DescriptorOverflow;
        }
        const u32 chunk = (rem > static_cast<u64>(kAdma2MaxChunkBytes)) ? kAdma2MaxChunkBytes : static_cast<u32>(rem);
        out_descs[written].attr = static_cast<u16>(kAdma2Valid | kAdma2ActTran);
        out_descs[written].length = Adma2EncodeLength16(chunk);
        out_descs[written].addr = static_cast<u32>(cur);
        ++written;
        cur += static_cast<u64>(chunk);
        rem -= static_cast<u64>(chunk);
    }

    u16 end_flags = kAdma2End;
    if (interrupt_on_end)
    {
        end_flags = static_cast<u16>(end_flags | kAdma2Int);
    }
    out_descs[written - 1u].attr = static_cast<u16>(out_descs[written - 1u].attr | end_flags);
    *out_count = written;
    return SdhciStatus::Ok;
}

SdhciStatus BuildAdma2Table64(u64 phys_addr, u64 total_bytes, Adma2Desc64* out_descs, u32 max_descs, u32* out_count,
                              bool interrupt_on_end)
{
    if (out_count != nullptr)
    {
        *out_count = 0u;
    }
    if (total_bytes == 0ULL || out_descs == nullptr || max_descs == 0u || out_count == nullptr)
    {
        return SdhciStatus::InvalidArg;
    }
    if ((phys_addr & 3ULL) != 0ULL)
    {
        return SdhciStatus::InvalidAlignment;
    }
    if (phys_addr > (0xFFFFFFFFFFFFFFFFULL - (total_bytes - 1ULL)))
    {
        return SdhciStatus::AddressOverflow;
    }

    u64 cur = phys_addr;
    u64 rem = total_bytes;
    u32 written = 0u;
    while (rem > 0ULL)
    {
        if (written >= max_descs)
        {
            return SdhciStatus::DescriptorOverflow;
        }
        const u32 chunk = (rem > static_cast<u64>(kAdma2MaxChunkBytes)) ? kAdma2MaxChunkBytes : static_cast<u32>(rem);
        out_descs[written].attr = static_cast<u16>(kAdma2Valid | kAdma2ActTran);
        out_descs[written].length = Adma2EncodeLength16(chunk);
        out_descs[written].addr_lo = static_cast<u32>(cur & 0xFFFFFFFFULL);
        out_descs[written].addr_hi = static_cast<u32>(cur >> 32u);
        out_descs[written].reserved = 0u;
        ++written;
        cur += static_cast<u64>(chunk);
        rem -= static_cast<u64>(chunk);
    }

    u16 end_flags = kAdma2End;
    if (interrupt_on_end)
    {
        end_flags = static_cast<u16>(end_flags | kAdma2Int);
    }
    out_descs[written - 1u].attr = static_cast<u16>(out_descs[written - 1u].attr | end_flags);
    *out_count = written;
    return SdhciStatus::Ok;
}

u64 Adma2TotalBytes32(const Adma2Desc32* descs, u32 count)
{
    if (descs == nullptr || count == 0u)
    {
        return 0ULL;
    }
    u64 total = 0ULL;
    for (u32 i = 0u; i < count; ++i)
    {
        if ((descs[i].attr & kAdma2Valid) == 0u)
        {
            return 0ULL;
        }
        if ((descs[i].attr & 0x0030u) == kAdma2ActTran)
        {
            total += static_cast<u64>(Adma2DecodeLength16(descs[i].length));
        }
        if ((descs[i].attr & kAdma2End) != 0u)
        {
            break;
        }
    }
    return total;
}

u64 Adma2TotalBytes64(const Adma2Desc64* descs, u32 count)
{
    if (descs == nullptr || count == 0u)
    {
        return 0ULL;
    }
    u64 total = 0ULL;
    for (u32 i = 0u; i < count; ++i)
    {
        if ((descs[i].attr & kAdma2Valid) == 0u)
        {
            return 0ULL;
        }
        if ((descs[i].attr & 0x0030u) == kAdma2ActTran)
        {
            total += static_cast<u64>(Adma2DecodeLength16(descs[i].length));
        }
        if ((descs[i].attr & kAdma2End) != 0u)
        {
            break;
        }
    }
    return total;
}

Adma2Mode SelectAdma2Mode(const Capabilities& caps, bool v4_enabled)
{
    if (!caps.supports_adma2)
    {
        return Adma2Mode::None;
    }
    if (v4_enabled && caps.v4_capable && caps.supports_64bit_v4)
    {
        return Adma2Mode::Bit64V4;
    }
    if (caps.supports_64bit_v3)
    {
        return Adma2Mode::Bit64V3;
    }
    return Adma2Mode::Bit32;
}

SdhciStatus BuildAdma2Descriptors64V3(const Adma2ScatterSegment* segs, u32 seg_count, Adma2Desc64V3* out_descs,
                                      u32 max_descs, u32* out_count, bool interrupt_on_end)
{
    if (out_count != nullptr)
    {
        *out_count = 0u;
    }
    if (segs == nullptr || seg_count == 0u || out_descs == nullptr || max_descs == 0u || out_count == nullptr)
    {
        return SdhciStatus::InvalidArg;
    }

    u32 written = 0u;
    for (u32 s = 0u; s < seg_count; ++s)
    {
        u64 cur = segs[s].phys_addr;
        u32 rem = segs[s].length;
        if (rem == 0u)
        {
            return SdhciStatus::InvalidArg;
        }
        if ((cur & 3ULL) != 0ULL)
        {
            return SdhciStatus::InvalidAlignment;
        }
        if (cur > (0xFFFFFFFFFFFFFFFFULL - static_cast<u64>(rem - 1u)))
        {
            return SdhciStatus::AddressOverflow;
        }

        while (rem > 0u)
        {
            if (written >= max_descs)
            {
                return SdhciStatus::DescriptorOverflow;
            }
            const u32 chunk = (rem > kAdma2MaxChunkBytes) ? kAdma2MaxChunkBytes : rem;
            out_descs[written].attr = static_cast<u16>(kAdma2Valid | kAdma2ActTran);
            out_descs[written].length = Adma2EncodeLength16(chunk);
            out_descs[written].addr_lo = static_cast<u32>(cur & 0xFFFFFFFFULL);
            out_descs[written].addr_hi = static_cast<u32>(cur >> 32u);
            ++written;
            cur += static_cast<u64>(chunk);
            rem -= chunk;
        }
    }

    u16 end_flags = kAdma2End;
    if (interrupt_on_end)
    {
        end_flags = static_cast<u16>(end_flags | kAdma2Int);
    }
    out_descs[written - 1u].attr = static_cast<u16>(out_descs[written - 1u].attr | end_flags);
    *out_count = written;
    return SdhciStatus::Ok;
}

SdhciStatus BuildAdma2Table64V3(u64 phys_addr, u64 total_bytes, Adma2Desc64V3* out_descs, u32 max_descs, u32* out_count,
                                bool interrupt_on_end)
{
    if (out_count != nullptr)
    {
        *out_count = 0u;
    }
    if (total_bytes == 0ULL || out_descs == nullptr || max_descs == 0u || out_count == nullptr)
    {
        return SdhciStatus::InvalidArg;
    }
    if ((phys_addr & 3ULL) != 0ULL)
    {
        return SdhciStatus::InvalidAlignment;
    }
    if (phys_addr > (0xFFFFFFFFFFFFFFFFULL - (total_bytes - 1ULL)))
    {
        return SdhciStatus::AddressOverflow;
    }

    u64 cur = phys_addr;
    u64 rem = total_bytes;
    u32 written = 0u;
    while (rem > 0ULL)
    {
        if (written >= max_descs)
        {
            return SdhciStatus::DescriptorOverflow;
        }
        const u32 chunk = (rem > static_cast<u64>(kAdma2MaxChunkBytes)) ? kAdma2MaxChunkBytes : static_cast<u32>(rem);
        out_descs[written].attr = static_cast<u16>(kAdma2Valid | kAdma2ActTran);
        out_descs[written].length = Adma2EncodeLength16(chunk);
        out_descs[written].addr_lo = static_cast<u32>(cur & 0xFFFFFFFFULL);
        out_descs[written].addr_hi = static_cast<u32>(cur >> 32u);
        ++written;
        cur += static_cast<u64>(chunk);
        rem -= static_cast<u64>(chunk);
    }

    u16 end_flags = kAdma2End;
    if (interrupt_on_end)
    {
        end_flags = static_cast<u16>(end_flags | kAdma2Int);
    }
    out_descs[written - 1u].attr = static_cast<u16>(out_descs[written - 1u].attr | end_flags);
    *out_count = written;
    return SdhciStatus::Ok;
}

u64 Adma2TotalBytes64V3(const Adma2Desc64V3* descs, u32 count)
{
    if (descs == nullptr || count == 0u)
    {
        return 0ULL;
    }
    u64 total = 0ULL;
    for (u32 i = 0u; i < count; ++i)
    {
        if ((descs[i].attr & kAdma2Valid) == 0u)
        {
            return 0ULL;
        }
        if ((descs[i].attr & 0x0030u) == kAdma2ActTran)
        {
            total += static_cast<u64>(Adma2DecodeLength16(descs[i].length));
        }
        if ((descs[i].attr & kAdma2End) != 0u)
        {
            break;
        }
    }
    return total;
}

bool ValidateAdma2Chain64V3(const Adma2Desc64V3* descs, u32 count, u64* out_total_bytes)
{
    if (out_total_bytes != nullptr)
    {
        *out_total_bytes = 0ULL;
    }
    if (descs == nullptr || count == 0u)
    {
        return false;
    }
    u64 total = 0ULL;
    bool saw_end = false;
    for (u32 i = 0u; i < count; ++i)
    {
        if ((descs[i].attr & kAdma2Valid) == 0u)
        {
            return false;
        }
        const u64 addr = static_cast<u64>(descs[i].addr_lo) | (static_cast<u64>(descs[i].addr_hi) << 32u);
        if ((addr & 3ULL) != 0ULL)
        {
            return false;
        }
        if ((descs[i].attr & 0x0030u) == kAdma2ActTran)
        {
            total += static_cast<u64>(Adma2DecodeLength16(descs[i].length));
        }
        if ((descs[i].attr & kAdma2End) != 0u)
        {
            saw_end = true;
            if (i + 1u != count)
            {
                return false;
            }
            break;
        }
    }
    if (!saw_end || total == 0ULL)
    {
        return false;
    }
    if (out_total_bytes != nullptr)
    {
        *out_total_bytes = total;
    }
    return true;
}

bool ValidateAdma2Chain64V4(const Adma2Desc64* descs, u32 count, u64* out_total_bytes)
{
    if (out_total_bytes != nullptr)
    {
        *out_total_bytes = 0ULL;
    }
    if (descs == nullptr || count == 0u)
    {
        return false;
    }
    u64 total = 0ULL;
    bool saw_end = false;
    for (u32 i = 0u; i < count; ++i)
    {
        if ((descs[i].attr & kAdma2Valid) == 0u || descs[i].reserved != 0u)
        {
            return false;
        }
        const u64 addr = static_cast<u64>(descs[i].addr_lo) | (static_cast<u64>(descs[i].addr_hi) << 32u);
        if ((addr & 3ULL) != 0ULL)
        {
            return false;
        }
        if ((descs[i].attr & 0x0030u) == kAdma2ActTran)
        {
            total += static_cast<u64>(Adma2DecodeLength16(descs[i].length));
        }
        if ((descs[i].attr & kAdma2End) != 0u)
        {
            saw_end = true;
            if (i + 1u != count)
            {
                return false;
            }
            break;
        }
    }
    if (!saw_end || total == 0ULL)
    {
        return false;
    }
    if (out_total_bytes != nullptr)
    {
        *out_total_bytes = total;
    }
    return true;
}

bool ClassifyPciSdReader(u16 vendor_id, u16 device_id, u8 pci_class, u8 pci_subclass, u8 pci_prog_if,
                         PciSdReaderMatch* out)
{
    if (out == nullptr)
    {
        return false;
    }
    *out = {};
    out->vendor_id = vendor_id;
    out->device_id = device_id;
    out->pci_class = pci_class;
    out->pci_subclass = pci_subclass;
    out->pci_prog_if = pci_prog_if;

    if (vendor_id == kPciVendorRealtek)
    {
        RtsxChipFamily fam = RtsxChipFamily::Unknown;
        const char* label = nullptr;
        u32 q = quirk::kRealtekRtsxCommandRing | quirk::kSupportsUhsSdr104 | quirk::kSupportsUhsDdr50;
        switch (device_id)
        {
        case kRtsxDev5227:
            fam = RtsxChipFamily::Rts5227;
            label = "Realtek RTS5227 PCIe Card Reader";
            break;
        case kRtsxDev5229:
            fam = RtsxChipFamily::Rts5229;
            label = "Realtek RTS5229 PCIe Card Reader";
            q |= quirk::kNeedsClockDelay;
            break;
        case kRtsxDev522A:
            fam = RtsxChipFamily::Rts522A;
            label = "Realtek RTS522A PCIe Card Reader";
            q |= quirk::kNeedsL1SubstateDisable;
            break;
        case kRtsxDev525A:
            fam = RtsxChipFamily::Rts525A;
            label = "Realtek RTS525A PCIe Card Reader";
            q |= quirk::kNeedsL1SubstateDisable;
            break;
        case kRtsxDev5260:
            fam = RtsxChipFamily::Rts5260;
            label = "Realtek RTS5260 PCIe Card Reader";
            q |= quirk::kNeedsL1SubstateDisable;
            break;
        case kRtsxDev5287:
            fam = RtsxChipFamily::Rts5287;
            label = "Realtek RTS5287 PCIe Card Reader";
            break;
        case kRtsxDev5289:
            fam = RtsxChipFamily::Rts5289;
            label = "Realtek RTS5289 PCIe Card Reader";
            q |= quirk::kNeedsClockDelay;
            break;
        default:
            break;
        }
        if (fam != RtsxChipFamily::Unknown)
        {
            out->kind = SdCardReaderKind::RealtekRtsxPci;
            out->rtsx_family = fam;
            out->quirks = q;
            out->name = label;
            return true;
        }
    }

    if (pci_class == kPciClassBaseSystem && pci_subclass == kPciSubClassSdhci)
    {
        out->kind = SdCardReaderKind::StandardSdhci;
        out->rtsx_family = RtsxChipFamily::Unknown;
        out->quirks = quirk::kNone;
        out->name = (pci_prog_if == 0x01u) ? "Standard PCI SDHCI (DMA)" : "Standard PCI SDHCI";
        return true;
    }

    return false;
}

SdhciStatus RtsxBuildSdCommandFrame(u8 cmd_index, u32 arg, u16 sdhci_cmd_flags, RtsxSdCommandFrame* out)
{
    if (out == nullptr || cmd_index > 63u)
    {
        return SdhciStatus::InvalidArg;
    }
    *out = {};

    u8 rsp_bits = rtsx::kSdRspTypeR0;
    const u16 resp_kind = static_cast<u16>(sdhci_cmd_flags & 0x0003u);
    if (resp_kind == cmd_reg::kResp136)
    {
        rsp_bits = rtsx::kSdRspTypeR2;
    }
    else if (resp_kind == cmd_reg::kResp48Busy)
    {
        rsp_bits = rtsx::kSdRspTypeR1b;
    }
    else if (resp_kind == cmd_reg::kResp48)
    {
        rsp_bits = ((sdhci_cmd_flags & cmd_reg::kCrcCheckEn) != 0u) ? rtsx::kSdRspTypeR1 : rtsx::kSdRspTypeR3;
    }

    u8 cfg2 = static_cast<u8>(rsp_bits | rtsx::kSdCalculateCrc7);
    if ((sdhci_cmd_flags & cmd_reg::kCrcCheckEn) == 0u)
    {
        cfg2 = static_cast<u8>(cfg2 | rtsx::kSdRspNoCheckCrc7);
    }

    u32 n = 0u;
    out->cmds[n++] = rtsx::PackWriteReg(rtsx::kSdCmd0, 0xFFu, static_cast<u8>(0x40u | (cmd_index & 0x3Fu)));
    out->cmds[n++] = rtsx::PackWriteReg(rtsx::kSdCmd1, 0xFFu, static_cast<u8>((arg >> 24u) & 0xFFu));
    out->cmds[n++] = rtsx::PackWriteReg(rtsx::kSdCmd2, 0xFFu, static_cast<u8>((arg >> 16u) & 0xFFu));
    out->cmds[n++] = rtsx::PackWriteReg(rtsx::kSdCmd3, 0xFFu, static_cast<u8>((arg >> 8u) & 0xFFu));
    out->cmds[n++] = rtsx::PackWriteReg(rtsx::kSdCmd4, 0xFFu, static_cast<u8>(arg & 0xFFu));
    out->cmds[n++] = rtsx::PackWriteReg(rtsx::kSdCfg2, 0xFFu, cfg2);
    out->cmds[n++] =
        rtsx::PackWriteReg(rtsx::kSdTransfer, 0xFFu, static_cast<u8>(rtsx::kSdTransferStart | rtsx::kSdTmCmdRsp));
    out->cmds[n++] = rtsx::PackCheckReg(rtsx::kSdTransfer, rtsx::kSdTransferEnd, rtsx::kSdTransferEnd);

    out->count = n;
    out->sd_cmd_index = cmd_index;
    out->sd_arg = arg;
    out->rsp_type = rsp_bits;
    return SdhciStatus::Ok;
}

SdhciStatus RtsxProbeSafe(const PciSdReaderMatch& match, const SdhciRegOps* ops, bool* out_card_present)
{
    if (out_card_present != nullptr)
    {
        *out_card_present = false;
    }
    if (match.kind != SdCardReaderKind::RealtekRtsxPci || !ValidOps(ops))
    {
        return SdhciStatus::InvalidArg;
    }

    const u32 bipr = ops->read32(ops->ctx, rtsx::kRegBipr);
    if (bipr == 0xFFFFFFFFu)
    {
        return SdhciStatus::DeviceAbsent;
    }
    if (out_card_present != nullptr)
    {
        *out_card_present = (bipr & rtsx::kCardExistSd) != 0u;
    }
    return SdhciStatus::Ok;
}

UhsCapabilities EvaluateUhsCapabilities(const Capabilities& caps, u32 card_ocr, u32 quirks)
{
    UhsCapabilities out{};
    const bool quirk_no_1v8 = (quirks & quirk::kNo1v8Signaling) != 0u;
    const bool card_s18a = ((card_ocr & kOcrHcsCcs) != 0u) && ((card_ocr & kOcrS18r) != 0u);

    out.supports_sdr50 = !quirk_no_1v8 && caps.supports_1v8 && caps.supports_sdr50;
    out.supports_ddr50 = !quirk_no_1v8 && caps.supports_1v8 && caps.supports_ddr50;
    out.supports_sdr104 = !quirk_no_1v8 && caps.supports_1v8 && caps.supports_sdr104;
    out.tuning_required_sdr50 = (caps.raw_cap1 & cap1::kUseTuningForSdr50) != 0u;
    out.can_switch_1v8 = card_s18a && !quirk_no_1v8 && caps.supports_1v8 &&
                         (out.supports_sdr104 || out.supports_ddr50 || out.supports_sdr50);

    if (out.can_switch_1v8)
    {
        if (out.supports_sdr104)
        {
            out.best_mode = SdhciSpeedMode::UhsSdr104;
            out.best_clock_khz = 208000u;
        }
        else if (out.supports_sdr50)
        {
            out.best_mode = SdhciSpeedMode::UhsSdr50;
            out.best_clock_khz = 100000u;
        }
        else if (out.supports_ddr50)
        {
            out.best_mode = SdhciSpeedMode::UhsDdr50;
            out.best_clock_khz = 50000u;
        }
        else
        {
            out.best_mode = SdhciSpeedMode::UhsSdr25;
            out.best_clock_khz = 50000u;
        }
    }
    else if (caps.supports_high_speed)
    {
        out.best_mode = SdhciSpeedMode::HighSpeed;
        out.best_clock_khz = 50000u;
    }
    else
    {
        out.best_mode = SdhciSpeedMode::DefaultSpeed;
        out.best_clock_khz = 25000u;
    }

    return out;
}

UhsVoltageSwitchResult ExecuteUhsVoltageSwitch(SdhciController* ctrl, u32 quirks)
{
    UhsVoltageSwitchResult res{};
    res.status = SdhciStatus::InvalidArg;
    res.reached_stage = UhsSwitchStage::NotStarted;
    res.negotiated_mode = SdhciSpeedMode::DefaultSpeed;
    res.negotiated_clock_khz = 25000u;

    if (ctrl == nullptr || !ctrl->probed || !ctrl->online || !ValidOps(ctrl->ops))
    {
        res.status = SdhciStatus::NotProbed;
        res.reached_stage = UhsSwitchStage::Failed;
        return res;
    }

    const UhsCapabilities uhs = EvaluateUhsCapabilities(ctrl->host_caps, ctrl->card.ocr, quirks);
    if (!uhs.can_switch_1v8)
    {
        res.status = SdhciStatus::VoltageMismatch;
        res.reached_stage = UhsSwitchStage::Failed;
        return res;
    }

    // Step 1: Issue CMD11 (VOLTAGE_SWITCH) with R1 response.
    u32 resp[4] = {};
    const u16 r1_flags = static_cast<u16>(cmd_reg::kResp48 | cmd_reg::kCrcCheckEn | cmd_reg::kIndexCheckEn);
    const SdhciStatus cmd11_st = SendCommand(ctrl, kCmdVoltageSwitch, 0u, r1_flags, resp);
    if (cmd11_st != SdhciStatus::Ok)
    {
        res.status = cmd11_st;
        res.reached_stage = UhsSwitchStage::Failed;
        return res;
    }
    res.reached_stage = UhsSwitchStage::Cmd11Sent;

    // Step 2: Stop SD clock (keep internal clock enabled).
    const u16 clk_before = Read16(ctrl, reg::kClockControl);
    if (clk_before == 0xFFFFu)
    {
        ctrl->online = false;
        ctrl->state = SdhciCardState::Faulted;
        res.status = SdhciStatus::DeviceAbsent;
        res.reached_stage = UhsSwitchStage::Failed;
        return res;
    }
    Write16(ctrl, reg::kClockControl, static_cast<u16>(clk_before & static_cast<u16>(~clock_ctrl::kSdClkEn)));
    res.reached_stage = UhsSwitchStage::ClockStopped;

    // Step 3: Verify DAT[3:0] lines are driven LOW by the card.
    const u32 ps_low = Read32(ctrl, reg::kPresentState);
    if (ps_low == 0xFFFFFFFFu)
    {
        ctrl->online = false;
        ctrl->state = SdhciCardState::Faulted;
        res.status = SdhciStatus::DeviceAbsent;
        res.reached_stage = UhsSwitchStage::Failed;
        return res;
    }
    if ((ps_low & present_state::kDat3To0LineMask) != 0u)
    {
        res.status = SdhciStatus::VoltageMismatch;
        res.reached_stage = UhsSwitchStage::Failed;
        return res;
    }
    res.reached_stage = UhsSwitchStage::DatLowConfirmed;

    // Step 4: Latch 1.8V signaling enable in HostControl2 and verify readback.
    const u16 hc2_cur = Read16(ctrl, reg::kHostControl2);
    if (hc2_cur == 0xFFFFu)
    {
        ctrl->online = false;
        ctrl->state = SdhciCardState::Faulted;
        res.status = SdhciStatus::DeviceAbsent;
        res.reached_stage = UhsSwitchStage::Failed;
        return res;
    }
    u16 uhs_mode_bits = host_ctrl2::kUhsSdr25;
    if (uhs.best_mode == SdhciSpeedMode::UhsSdr104)
    {
        uhs_mode_bits = host_ctrl2::kUhsSdr104;
    }
    else if (uhs.best_mode == SdhciSpeedMode::UhsSdr50)
    {
        uhs_mode_bits = host_ctrl2::kUhsSdr50;
    }
    else if (uhs.best_mode == SdhciSpeedMode::UhsDdr50)
    {
        uhs_mode_bits = host_ctrl2::kUhsDdr50;
    }
    const u16 hc2_new = static_cast<u16>((hc2_cur & static_cast<u16>(~host_ctrl2::kUhsModeMask)) | uhs_mode_bits |
                                         host_ctrl2::kSignaling1v8En);
    Write16(ctrl, reg::kHostControl2, hc2_new);

    const u16 hc2_rb = Read16(ctrl, reg::kHostControl2);
    if (hc2_rb == 0xFFFFu)
    {
        ctrl->online = false;
        ctrl->state = SdhciCardState::Faulted;
        res.status = SdhciStatus::DeviceAbsent;
        res.reached_stage = UhsSwitchStage::Failed;
        return res;
    }
    if ((hc2_rb & host_ctrl2::kSignaling1v8En) == 0u)
    {
        res.status = SdhciStatus::VoltageMismatch;
        res.reached_stage = UhsSwitchStage::Failed;
        return res;
    }
    res.reached_stage = UhsSwitchStage::Signaling1v8Latched;

    // Step 5: Re-enable SD clock.
    Write16(ctrl, reg::kClockControl, static_cast<u16>(clk_before | clock_ctrl::kIntClkEn | clock_ctrl::kSdClkEn));
    res.reached_stage = UhsSwitchStage::ClockRestarted;

    // Step 6: Poll DAT[3:0] until card releases lines HIGH.
    bool dat_high = false;
    SdhciPollBudget dat_budget(kSdhciResetTimeoutNs);
    for (;;)
    {
        const u32 ps_hi = Read32(ctrl, reg::kPresentState);
        if (ps_hi == 0xFFFFFFFFu)
        {
            ctrl->online = false;
            ctrl->state = SdhciCardState::Faulted;
            res.status = SdhciStatus::DeviceAbsent;
            res.reached_stage = UhsSwitchStage::Failed;
            return res;
        }
        if ((ps_hi & present_state::kDat3To0LineMask) == present_state::kDat3To0LineMask)
        {
            dat_high = true;
            break;
        }
        if (dat_budget.Expired())
        {
            break;
        }
        dat_budget.Pause();
    }
    if (!dat_high)
    {
        res.status = SdhciStatus::VoltageMismatch;
        res.reached_stage = UhsSwitchStage::Failed;
        return res;
    }
    res.reached_stage = UhsSwitchStage::DatHighConfirmed;

    ctrl->card.uhs_1v8_accepted = true;
    ctrl->card.speed_mode = uhs.best_mode;
    res.status = SdhciStatus::Ok;
    res.reached_stage = UhsSwitchStage::Complete;
    res.negotiated_mode = uhs.best_mode;
    res.negotiated_clock_khz = uhs.best_clock_khz;
    res.signaling_1v8_active = true;
    return res;
}

SdhciStatus SafeProbeWithQuirks(SdhciController* ctrl, const SdhciRegOps* ops, const PciSdReaderMatch& pci_match)
{
    if (ctrl == nullptr || !ValidOps(ops))
    {
        return SdhciStatus::InvalidArg;
    }
    if (pci_match.kind == SdCardReaderKind::None)
    {
        return SdhciStatus::DeviceAbsent;
    }
    if (pci_match.kind == SdCardReaderKind::RealtekRtsxPci)
    {
        // Realtek rtsx_pci BARs are NOT standard SDHCI MMIO registers;
        // verify device reachability via BIPR without writing SDHCI offsets.
        ResetController(ctrl);
        bool card_present = false;
        const SdhciStatus st = RtsxProbeSafe(pci_match, ops, &card_present);
        if (st != SdhciStatus::Ok)
        {
            return st;
        }
        ctrl->ops = ops;
        ctrl->probed = true;
        ctrl->online = true;
        ctrl->state = card_present ? SdhciCardState::Probed : SdhciCardState::Uninitialized;
        return SdhciStatus::Ok;
    }

    const SdhciStatus st = ProbeController(ctrl, ops);
    if (st != SdhciStatus::Ok)
    {
        return st;
    }
    if ((pci_match.quirks & quirk::kBroken64BitDma) != 0u)
    {
        ctrl->host_caps.supports_64bit_v3 = false;
        ctrl->host_caps.supports_64bit_v4 = false;
        ctrl->host_caps.supports_64bit_adma = false;
    }
    if ((pci_match.quirks & quirk::kNo1v8Signaling) != 0u)
    {
        ctrl->host_caps.supports_1v8 = false;
        ctrl->host_caps.supports_sdr50 = false;
        ctrl->host_caps.supports_sdr104 = false;
        ctrl->host_caps.supports_ddr50 = false;
    }
    return SdhciStatus::Ok;
}

} // namespace duetos::drivers::storage::sdhci
