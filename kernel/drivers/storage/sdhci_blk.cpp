#include "drivers/storage/sdhci_blk.h"

#include "core/boot_safety_policy.h"

#if !defined(DUETOS_HOST_TEST)
#include "time/timekeeper.h"
#endif

namespace duetos::drivers::storage::sdhci
{

namespace
{

struct SdhciBlkPollBudget
{
#if !defined(DUETOS_HOST_TEST)
    duetos::time::SpinDeadline deadline;
    explicit SdhciBlkPollBudget(u64 timeout_ns) : deadline(duetos::time::SpinDeadlineAfterNs(timeout_ns)) {}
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
    explicit SdhciBlkPollBudget(u64) : remaining(kDefaultPollCap) {}
    bool Expired() const { return remaining == 0u; }
    void Pause()
    {
        if (remaining > 0u)
            --remaining;
    }
#endif
};

void CopyBytes(u8* dst, const u8* src, u64 count)
{
    for (u64 i = 0ULL; i < count; ++i)
    {
        dst[i] = src[i];
    }
}

void ZeroBytes(u8* dst, u64 count)
{
    for (u64 i = 0ULL; i < count; ++i)
    {
        dst[i] = 0u;
    }
}

bool ValidRegOps(const SdhciRegOps* ops)
{
    return ops != nullptr && ops->read8 != nullptr && ops->read16 != nullptr && ops->read32 != nullptr &&
           ops->write8 != nullptr && ops->write16 != nullptr && ops->write32 != nullptr;
}

bool TranslateVirt(const SdhciDmaOps* dma_ops, const void* virt, u64 bytes, u64* out_phys)
{
    if (virt == nullptr || out_phys == nullptr)
    {
        return false;
    }
    if (dma_ops != nullptr && dma_ops->virt_to_phys != nullptr)
    {
        return dma_ops->virt_to_phys(dma_ops->ctx, virt, bytes, out_phys);
    }
    *out_phys = static_cast<u64>(reinterpret_cast<uptr>(virt));
    return true;
}

void DetachOnFault(SdhciBlockDevice* dev, bool controller_absent)
{
    if (dev == nullptr)
    {
        return;
    }
    if (controller_absent)
    {
        dev->ctrl.online = false;
    }
    dev->ctrl.state = SdhciCardState::Faulted;
    dev->media_present = false;
    dev->mounted = false;
    if (dev->registered && dev->block_handle != kBlockHandleInvalid)
    {
#if !defined(DUETOS_HOST_TEST)
        BlockDeviceUnregister(dev->block_handle);
#endif
        dev->last_block_handle = dev->block_handle;
        dev->block_handle = kBlockHandleInvalid;
        dev->registered = false;
    }
    dev->detached = true;
}

// Issue CMD+DAT software reset (SDHCI 3.0 sec 3.10) to abort any active ADMA2
// transfer before releasing the caller or reusing a shared bounce window.
// Returns true iff the reset bits self-cleared cleanly; on timeout or 0xFF
// decode latches `dma_unquiesced = true` and detaches the device fail-closed.
bool AbortDataTransfer(SdhciBlockDevice* dev)
{
    if (dev == nullptr || !ValidRegOps(dev->ctrl.ops))
    {
        return false;
    }
    const SdhciRegOps* ops = dev->ctrl.ops;
    constexpr u8 kAbortMask = static_cast<u8>(sw_reset::kResetCmd | sw_reset::kResetDat);
    ops->write8(ops->ctx, reg::kSoftwareReset, kAbortMask);
    ++dev->abort_reset_count;

    SdhciBlkPollBudget budget(kSdhciResetTimeoutNs);
    for (;;)
    {
        const u8 v = ops->read8(ops->ctx, reg::kSoftwareReset);
        if (v == 0xFFu)
        {
            dev->dma_unquiesced = true;
            DetachOnFault(dev, true);
            return false;
        }
        if ((v & kAbortMask) == 0u)
        {
            return true;
        }
        if (budget.Expired())
        {
            break;
        }
        budget.Pause();
    }
    dev->dma_unquiesced = true;
    DetachOnFault(dev, false);
    return false;
}

SdhciBlkStatus PollTransferComplete(SdhciBlockDevice* dev)
{
    const SdhciRegOps* ops = dev->ctrl.ops;
    SdhciBlkPollBudget budget(kSdhciXferTimeoutNs);
    for (;;)
    {
        const u16 nist = ops->read16(ops->ctx, reg::kNormalIntStatus);
        if (nist == 0xFFFFu)
        {
            dev->dma_unquiesced = true;
            DetachOnFault(dev, true);
            dev->last_sdhci_status = SdhciStatus::DeviceAbsent;
            dev->last_blk_status = SdhciBlkStatus::DeviceAbsent;
            return SdhciBlkStatus::DeviceAbsent;
        }
        if ((nist & normal_int::kErrorInterrupt) != 0u)
        {
            const u16 eist = ops->read16(ops->ctx, reg::kErrorIntStatus);
            if (eist == 0xFFFFu)
            {
                dev->dma_unquiesced = true;
                DetachOnFault(dev, true);
                dev->last_sdhci_status = SdhciStatus::DeviceAbsent;
                dev->last_blk_status = SdhciBlkStatus::DeviceAbsent;
                return SdhciBlkStatus::DeviceAbsent;
            }
            dev->ctrl.last_error_int = eist;
            ops->write16(ops->ctx, reg::kErrorIntStatus, eist);
            ops->write16(ops->ctx, reg::kNormalIntStatus, nist);
            const SdhciBlkStatus err =
                ((eist & error_int::kAdmaError) != 0u) ? SdhciBlkStatus::DmaError : SdhciBlkStatus::TransferError;
            dev->last_blk_status = err;
            return err;
        }
        if ((nist & normal_int::kTransferComplete) != 0u)
        {
            const u16 clear_mask = static_cast<u16>(normal_int::kTransferComplete | normal_int::kDmaInterrupt);
            ops->write16(ops->ctx, reg::kNormalIntStatus, static_cast<u16>(nist & clear_mask));
            return SdhciBlkStatus::Ok;
        }
        if (budget.Expired())
        {
            break;
        }
        budget.Pause();
    }
    dev->last_blk_status = SdhciBlkStatus::TransferTimeout;
    return SdhciBlkStatus::TransferTimeout;
}

SdhciBlkStatus ExecuteSectorTransfer(SdhciBlockDevice* dev, bool is_write, u64 lba, u32 count, void* read_buf,
                                     const void* write_buf)
{
    if (dev == nullptr || count == 0u || (is_write ? (write_buf == nullptr) : (read_buf == nullptr)))
    {
        if (dev != nullptr)
        {
            dev->last_blk_status = SdhciBlkStatus::InvalidArg;
        }
        return SdhciBlkStatus::InvalidArg;
    }
    // Fail closed immediately on any block-mutating path when boot safety
    // policy enforces read-only storage (`no-disk-write` / `hw-safe=1`),
    // before touching controller registers or issuing any SD write command.
    if (is_write && duetos::core::BootNoDiskWrite())
    {
        ++dev->wp_refusal_count;
        dev->last_blk_status = SdhciBlkStatus::WriteProtected;
        return SdhciBlkStatus::WriteProtected;
    }
    if (dev->dma_unquiesced)
    {
        dev->last_blk_status = SdhciBlkStatus::DmaError;
        return SdhciBlkStatus::DmaError;
    }
    if (!dev->mounted || dev->detached || !dev->ctrl.probed || !dev->ctrl.online ||
        dev->ctrl.state != SdhciCardState::Ready || !ValidRegOps(dev->ctrl.ops))
    {
        dev->last_blk_status = dev->detached ? SdhciBlkStatus::CardEjected : SdhciBlkStatus::NotMounted;
        return dev->last_blk_status;
    }

    // Check live media insertion and controller reachability before every transfer.
    const SdhciBlkStatus presence = PollMediaPresence(dev);
    if (presence != SdhciBlkStatus::Ok)
    {
        return presence;
    }

    // Enforce mounted read-only flag, boot no-disk-write policy, and live WP pin.
    if (is_write && (dev->read_only || duetos::core::BootNoDiskWrite()))
    {
        ++dev->wp_refusal_count;
        dev->last_blk_status = SdhciBlkStatus::WriteProtected;
        return SdhciBlkStatus::WriteProtected;
    }

    // Overflow-safe LBA + count bounds validation.
    if (lba > dev->sector_count || static_cast<u64>(count) > (dev->sector_count - lba))
    {
        dev->last_blk_status = SdhciBlkStatus::OutOfRange;
        return SdhciBlkStatus::OutOfRange;
    }

    const SdhciRegOps* ops = dev->ctrl.ops;
    const bool use_64bit_pref = dev->ctrl.addr64_enabled || dev->ctrl.host_caps.supports_64bit_adma;

    u64 cur_lba = lba;
    u32 rem_sectors = count;
    u64 byte_offset = 0ULL;

    while (rem_sectors > 0u)
    {
        const u32 chunk_sectors = (rem_sectors > kSdhciMaxTransferSectors) ? kSdhciMaxTransferSectors : rem_sectors;
        const u64 chunk_bytes = static_cast<u64>(chunk_sectors) * static_cast<u64>(kSdhciSectorSize);

        // Compute SD command argument: block address (SDHC/SDXC) vs byte address (SDSC).
        u32 cmd_arg = 0u;
        if (dev->ctrl.card.is_sdhc)
        {
            if (cur_lba > 0xFFFFFFFFULL)
            {
                dev->last_blk_status = SdhciBlkStatus::Overflow;
                return SdhciBlkStatus::Overflow;
            }
            cmd_arg = static_cast<u32>(cur_lba);
        }
        else
        {
            const u64 max_sdsc_lba = 0xFFFFFFFFULL / static_cast<u64>(kSdhciSectorSize);
            if (cur_lba > max_sdsc_lba || (static_cast<u64>(chunk_sectors) - 1ULL) > (max_sdsc_lba - cur_lba))
            {
                dev->last_blk_status = SdhciBlkStatus::Overflow;
                return SdhciBlkStatus::Overflow;
            }
            cmd_arg = static_cast<u32>(cur_lba * static_cast<u64>(kSdhciSectorSize));
        }

        const void* user_const_ptr = is_write
                                         ? static_cast<const void*>(static_cast<const u8*>(write_buf) + byte_offset)
                                         : static_cast<const void*>(static_cast<u8*>(read_buf) + byte_offset);
        void* user_mut_ptr = is_write ? nullptr : static_cast<void*>(static_cast<u8*>(read_buf) + byte_offset);

        u64 xfer_phys = 0ULL;
        if (!TranslateVirt(dev->dma_ops, user_const_ptr, chunk_bytes, &xfer_phys))
        {
            dev->last_sdhci_status = SdhciStatus::AddressOverflow;
            dev->last_blk_status = SdhciBlkStatus::DmaError;
            return SdhciBlkStatus::DmaError;
        }

        void* xfer_host_ptr = is_write ? const_cast<void*>(user_const_ptr) : user_mut_ptr;
        bool used_bounce = false;
        const bool unaligned = (xfer_phys & 3ULL) != 0ULL;
        const bool exceeds_32bit =
            !use_64bit_pref && (xfer_phys > 0xFFFFFFFFULL || chunk_bytes > (0x100000000ULL - xfer_phys));

        if ((unaligned || exceeds_32bit) && dev->dma_ops != nullptr && dev->dma_ops->get_bounce_buf != nullptr)
        {
            u64 bounce_phys = 0ULL;
            void* bounce = dev->dma_ops->get_bounce_buf(dev->dma_ops->ctx, static_cast<u32>(chunk_bytes), &bounce_phys);
            if (bounce != nullptr)
            {
                if (is_write)
                {
                    CopyBytes(static_cast<u8*>(bounce), static_cast<const u8*>(user_const_ptr), chunk_bytes);
                }
                xfer_host_ptr = bounce;
                xfer_phys = bounce_phys;
                used_bounce = true;
            }
        }

        u32 desc_count = 0u;
        bool adma_is_64bit = false;
        const SdhciStatus adma_st = PrepareAdma2Transfer(dev, xfer_phys, chunk_bytes, &desc_count, &adma_is_64bit);
        if (adma_st != SdhciStatus::Ok)
        {
            dev->last_sdhci_status = adma_st;
            dev->last_blk_status = SdhciBlkStatus::DmaError;
            return SdhciBlkStatus::DmaError;
        }

        const void* table_virt = static_cast<const void*>(dev->adma32);
        usize desc_size = sizeof(Adma2Desc32);
        if (dev->last_adma_mode == Adma2Mode::Bit64V4)
        {
            table_virt = static_cast<const void*>(dev->adma64);
            desc_size = sizeof(Adma2Desc64);
        }
        else if (dev->last_adma_mode == Adma2Mode::Bit64V3)
        {
            table_virt = static_cast<const void*>(dev->adma64_v3);
            desc_size = sizeof(Adma2Desc64V3);
        }
        const u64 table_bytes = static_cast<u64>(desc_count) * static_cast<u64>(desc_size);
        u64 table_phys = 0ULL;
        if (!TranslateVirt(dev->dma_ops, table_virt, table_bytes, &table_phys) || (table_phys & 3ULL) != 0ULL ||
            (!adma_is_64bit && table_phys > 0xFFFFFFFFULL))
        {
            dev->last_sdhci_status =
                ((table_phys & 3ULL) != 0ULL) ? SdhciStatus::InvalidAlignment : SdhciStatus::AddressOverflow;
            dev->last_blk_status = SdhciBlkStatus::DmaError;
            return SdhciBlkStatus::DmaError;
        }

        // Program ADMA2 table pointer, block geometry, and transfer mode.
        ops->write32(ops->ctx, reg::kAdmaSysAddrLow, static_cast<u32>(table_phys & 0xFFFFFFFFULL));
        if (adma_is_64bit)
        {
            ops->write32(ops->ctx, reg::kAdmaSysAddrHigh, static_cast<u32>(table_phys >> 32u));
        }
        ops->write16(ops->ctx, reg::kBlockSize, static_cast<u16>(kSdhciSectorSize));
        ops->write16(ops->ctx, reg::kBlockCount, static_cast<u16>(chunk_sectors));

        const bool multi = chunk_sectors > 1u;
        u16 mode = xfer_mode::kDmaEn;
        if (!is_write)
        {
            mode = static_cast<u16>(mode | xfer_mode::kDataRead);
        }
        if (multi)
        {
            mode = static_cast<u16>(mode | xfer_mode::kMultiBlock | xfer_mode::kBlockCountEn | xfer_mode::kAutoCmd12);
        }
        ops->write16(ops->ctx, reg::kTransferMode, mode);

        const u8 cmd_idx = is_write ? (multi ? kCmdWriteMultipleBlock : kCmdWriteBlock)
                                    : (multi ? kCmdReadMultipleBlock : kCmdReadSingleBlock);
        const u16 cmd_flags =
            static_cast<u16>(cmd_reg::kResp48 | cmd_reg::kCrcCheckEn | cmd_reg::kIndexCheckEn | cmd_reg::kDataPresent);

        dev->last_cmd_index = cmd_idx;
        dev->last_cmd_arg = cmd_arg;

        u32 resp[4] = {};
        const SdhciStatus cmd_st = SendCommand(&dev->ctrl, cmd_idx, cmd_arg, cmd_flags, resp);
        dev->last_sdhci_status = cmd_st;
        if (cmd_st != SdhciStatus::Ok)
        {
            if (cmd_st == SdhciStatus::DeviceAbsent)
            {
                dev->dma_unquiesced = true;
                DetachOnFault(dev, true);
                dev->last_blk_status = SdhciBlkStatus::DeviceAbsent;
                return SdhciBlkStatus::DeviceAbsent;
            }
            (void)AbortDataTransfer(dev);
            dev->last_blk_status = SdhciBlkStatus::ControllerError;
            return SdhciBlkStatus::ControllerError;
        }

        if (dev->dma_ops != nullptr && dev->dma_ops->complete_dma != nullptr)
        {
            const SdhciStatus dma_st = dev->dma_ops->complete_dma(dev->dma_ops->ctx, is_write, cur_lba, chunk_sectors,
                                                                  xfer_host_ptr, desc_count, adma_is_64bit);
            dev->last_sdhci_status = dma_st;
            if (dma_st != SdhciStatus::Ok)
            {
                if (dma_st == SdhciStatus::DeviceAbsent)
                {
                    dev->dma_unquiesced = true;
                    DetachOnFault(dev, true);
                    dev->last_blk_status = SdhciBlkStatus::DeviceAbsent;
                    return SdhciBlkStatus::DeviceAbsent;
                }
                (void)AbortDataTransfer(dev);
                dev->last_blk_status = SdhciBlkStatus::TransferError;
                return SdhciBlkStatus::TransferError;
            }
        }

        const SdhciBlkStatus xfer_st = PollTransferComplete(dev);
        if (xfer_st != SdhciBlkStatus::Ok)
        {
            if (xfer_st != SdhciBlkStatus::DeviceAbsent)
            {
                (void)AbortDataTransfer(dev);
            }
            dev->last_blk_status = xfer_st;
            return xfer_st;
        }

        if (used_bounce)
        {
            ++dev->bounce_io_count;
            if (!is_write)
            {
                CopyBytes(static_cast<u8*>(user_mut_ptr), static_cast<const u8*>(xfer_host_ptr), chunk_bytes);
            }
        }

        cur_lba += static_cast<u64>(chunk_sectors);
        rem_sectors -= chunk_sectors;
        byte_offset += chunk_bytes;
    }

    if (is_write)
    {
        dev->sectors_written += static_cast<u64>(count);
    }
    else
    {
        dev->sectors_read += static_cast<u64>(count);
    }
    ++dev->io_ops_completed;
    dev->last_blk_status = SdhciBlkStatus::Ok;
    return SdhciBlkStatus::Ok;
}

i32 SdhciBlockReadCb(void* cookie, u64 lba, u32 count, void* buf)
{
    auto* dev = static_cast<SdhciBlockDevice*>(cookie);
    return (ReadSectors(dev, lba, count, buf) == SdhciBlkStatus::Ok) ? 0 : -1;
}

i32 SdhciBlockWriteCb(void* cookie, u64 lba, u32 count, const void* buf)
{
    auto* dev = static_cast<SdhciBlockDevice*>(cookie);
    if (duetos::core::BootNoDiskWrite())
    {
        if (dev != nullptr)
        {
            ++dev->wp_refusal_count;
            dev->last_blk_status = SdhciBlkStatus::WriteProtected;
        }
        return -1;
    }
    return (WriteSectors(dev, lba, count, buf) == SdhciBlkStatus::Ok) ? 0 : -1;
}

i32 SdhciBlockFlushCb(void* cookie)
{
    auto* dev = static_cast<SdhciBlockDevice*>(cookie);
    return (FlushDevice(dev) == SdhciBlkStatus::Ok) ? 0 : -1;
}

constinit const BlockOps kSdhciBlockOpsVtable = {
    &SdhciBlockReadCb, &SdhciBlockWriteCb, &SdhciBlockFlushCb,
    nullptr, // SD cards do not advertise TRIM/discard through this v0 adapter.
};

// ---------------------------------------------------------------------------
// Synthetic RAM-Card Backend Helpers
// ---------------------------------------------------------------------------
void PackSyntheticCsdV2(u32 c_size, u32 out_resp[4])
{
    out_resp[0] = 0u;
    out_resp[1] = (c_size & 0x3FFFFFu) << 8u;
    out_resp[2] = 0u;
    out_resp[3] = (1u << 22u); // CSD_STRUCTURE = 1 (CSD v2.0)
}

void PackSyntheticCsdV1(u32 c_size, u8 c_size_mult, u8 read_bl_len, u32 out_resp[4])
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
    set_bits(126u, 2u, 0u); // CSD_STRUCTURE = 0 (CSD v1.0)
    set_bits(80u, 4u, static_cast<u32>(read_bl_len));
    set_bits(62u, 12u, c_size);
    set_bits(47u, 3u, static_cast<u32>(c_size_mult));
}

u8 SynthRead8(void* ctx, u32 off)
{
    const auto* c = static_cast<const SdhciSyntheticCard*>(ctx);
    if (c == nullptr || c->device_absent)
    {
        return 0xFFu;
    }
    if (off == reg::kHostControl1)
    {
        return c->host_ctrl1;
    }
    if (off == reg::kPowerControl)
    {
        return c->power_ctrl;
    }
    return 0u;
}

u16 SynthRead16(void* ctx, u32 off)
{
    const auto* c = static_cast<const SdhciSyntheticCard*>(ctx);
    if (c == nullptr || c->device_absent)
    {
        return 0xFFFFu;
    }
    switch (off)
    {
    case reg::kBlockSize:
        return c->block_size;
    case reg::kBlockCount:
        return c->block_count;
    case reg::kTransferMode:
        return c->transfer_mode;
    case reg::kClockControl:
        return c->clock_ctrl;
    case reg::kNormalIntStatus:
        return c->normal_int;
    case reg::kErrorIntStatus:
        return c->error_int;
    case reg::kHostControl2:
        return c->host_ctrl2;
    case reg::kHostControllerVer:
        return c->host_ver;
    default:
        return 0u;
    }
}

u32 SynthRead32(void* ctx, u32 off)
{
    auto* c = static_cast<SdhciSyntheticCard*>(ctx);
    if (c == nullptr || c->device_absent)
    {
        return 0xFFFFFFFFu;
    }
    if (off == reg::kBufferDataPort)
    {
        // CMD6 switch status: all zero except byte 16 (function group 1 result).
        if (!c->sending_data || c->data_port_reads >= kSdSwitchStatusBytes / 4u)
        {
            return 0u;
        }
        const u32 word = c->data_port_reads++;
        u32 v = 0u;
        if (word == kSdSwitchStatusFg1Byte / 4u)
        {
            const u32 result =
                (c->cmd6_fg1_result_override != 0u) ? c->cmd6_fg1_result_override : (c->cmd6_arg & 0x0Fu);
            v = result << (8u * (kSdSwitchStatusFg1Byte % 4u));
        }
        if (c->data_port_reads == kSdSwitchStatusBytes / 4u)
        {
            c->sending_data = false;
            c->normal_int = static_cast<u16>(c->normal_int | normal_int::kTransferComplete);
        }
        return v;
    }
    switch (off)
    {
    case reg::kCapabilities0:
        return c->cap0;
    case reg::kCapabilities1:
        return c->cap1;
    case reg::kPresentState:
    {
        u32 ps = present_state::kCardStateStable | present_state::kDat0LineLevel;
        if (c->card_inserted)
        {
            ps |= (present_state::kCardInserted | present_state::kCardDetectPin);
        }
        if (!c->write_protected)
        {
            // SDHCI §2.2.9: bit 19 == 1 indicates write-enabled, 0 indicates write-protected.
            ps |= present_state::kWriteProtectPin;
        }
        return ps;
    }
    case reg::kResponse0:
        return c->resp[0];
    case reg::kResponse1:
        return c->resp[1];
    case reg::kResponse2:
        return c->resp[2];
    case reg::kResponse3:
        return c->resp[3];
    case reg::kAdmaSysAddrLow:
        return c->adma_sys_addr_lo;
    case reg::kAdmaSysAddrHigh:
        return c->adma_sys_addr_hi;
    default:
        return 0u;
    }
}

void SynthWrite8(void* ctx, u32 off, u8 val)
{
    auto* c = static_cast<SdhciSyntheticCard*>(ctx);
    if (c == nullptr || c->device_absent)
    {
        return;
    }
    if (off == reg::kHostControl1)
    {
        c->host_ctrl1 = val;
    }
    else if (off == reg::kPowerControl)
    {
        c->power_ctrl = val;
    }
    else if (off == reg::kSoftwareReset)
    {
        if ((val & sw_reset::kResetAll) != 0u)
        {
            c->normal_int = 0u;
            c->error_int = 0u;
            c->app_cmd_pending = false;
        }
    }
}

void SynthWrite16(void* ctx, u32 off, u16 val)
{
    auto* c = static_cast<SdhciSyntheticCard*>(ctx);
    if (c == nullptr || c->device_absent)
    {
        return;
    }
    if (off == reg::kBlockSize)
    {
        c->block_size = val;
        return;
    }
    if (off == reg::kBlockCount)
    {
        c->block_count = val;
        return;
    }
    if (off == reg::kTransferMode)
    {
        c->transfer_mode = val;
        return;
    }
    if (off == reg::kClockControl)
    {
        c->clock_ctrl = val;
        if ((val & clock_ctrl::kIntClkEn) != 0u)
        {
            c->clock_ctrl = static_cast<u16>(c->clock_ctrl | clock_ctrl::kIntClkStable);
        }
        return;
    }
    if (off == reg::kHostControl2)
    {
        c->host_ctrl2 = val;
        return;
    }
    if (off == reg::kNormalIntStatus)
    {
        c->normal_int = static_cast<u16>(c->normal_int & static_cast<u16>(~val));
        return;
    }
    if (off == reg::kErrorIntStatus)
    {
        c->error_int = static_cast<u16>(c->error_int & static_cast<u16>(~val));
        return;
    }
    if (off != reg::kCommand)
    {
        return;
    }

    const u8 idx = static_cast<u8>((val >> 8u) & 0x3Fu);
    c->resp[0] = 0u;
    c->resp[1] = 0u;
    c->resp[2] = 0u;
    c->resp[3] = 0u;

    if (c->app_cmd_pending)
    {
        c->app_cmd_pending = false;
        if (idx == kAcmdSdSendOpCond)
        {
            u32 ocr = kOcrPowerUpDone | kOcrVoltage3v2To3v4;
            if (c->is_sdhc && (c->argument & kOcrHcsCcs) != 0u)
            {
                ocr |= kOcrHcsCcs;
            }
            if (c->is_sdhc && c->v4_64bit && (c->argument & kOcrS18r) != 0u)
            {
                ocr |= kOcrS18r;
            }
            c->resp[0] = ocr;
        }
        else if (idx == kAcmdSetBusWidth)
        {
            c->resp[0] = 0x00000900u;
        }
        c->normal_int = static_cast<u16>(c->normal_int | normal_int::kCmdComplete);
        return;
    }

    const bool is_data_cmd = idx == kCmdReadSingleBlock || idx == kCmdReadMultipleBlock || idx == kCmdWriteBlock ||
                             idx == kCmdWriteMultipleBlock;
    if (c->sending_data && is_data_cmd)
    {
        // The card still owes the CMD6 status block: illegal in this state.
        ++c->illegal_cmd_count;
        c->error_int = error_int::kCmdTimeout;
        c->normal_int = normal_int::kErrorInterrupt;
        return;
    }

    switch (idx)
    {
    case kCmdGoIdleState:
        c->sending_data = false;
        break;
    case kCmdSendIfCond:
        if (!c->is_sdhc)
        {
            c->error_int = error_int::kCmdTimeout;
            c->normal_int = normal_int::kErrorInterrupt;
            return;
        }
        c->resp[0] = c->argument & 0x00000FFFu;
        break;
    case kCmdAppCmd:
        c->app_cmd_pending = true;
        c->resp[0] = 0x00000020u;
        break;
    case kCmdAllSendCid:
        c->resp[0] = 0x11223344u;
        c->resp[1] = 0x55667788u;
        c->resp[2] = 0x99AABBCCu;
        c->resp[3] = 0x00D0E701u;
        break;
    case kCmdSendRelativeAddr:
        c->resp[0] = (static_cast<u32>(c->card_rca) << 16u) | 0x0500u;
        break;
    case kCmdSendCsd:
        for (u32 i = 0u; i < 4u; ++i)
        {
            c->resp[i] = c->csd_resp[i];
        }
        break;
    case kCmdSwitchFunc:
        ++c->cmd6_count;
        c->cmd6_arg = c->argument;
        c->sending_data = true;
        c->data_port_reads = 0u;
        c->resp[0] = 0x00000900u;
        if ((val & cmd_reg::kDataPresent) != 0u)
        {
            c->normal_int = static_cast<u16>(c->normal_int | normal_int::kBufferReadReady);
        }
        break;
    case kCmdStopTransmission:
        c->sending_data = false;
        c->resp[0] = 0x00000900u;
        break;
    case kCmdSelectCard:
    case kCmdSetBlockLen:
        c->resp[0] = 0x00000900u;
        break;
    case kCmdSendStatus:
        ++c->cmd13_count;
        c->resp[0] = 0x00000900u; // Transfer state + READY_FOR_DATA
        break;
    case kCmdReadSingleBlock:
        ++c->cmd17_count;
        c->last_data_cmd = idx;
        c->last_data_arg = c->argument;
        c->resp[0] = 0x00000900u;
        break;
    case kCmdReadMultipleBlock:
        ++c->cmd18_count;
        c->last_data_cmd = idx;
        c->last_data_arg = c->argument;
        c->resp[0] = 0x00000900u;
        break;
    case kCmdWriteBlock:
        ++c->cmd24_count;
        c->last_data_cmd = idx;
        c->last_data_arg = c->argument;
        c->resp[0] = 0x00000900u;
        break;
    case kCmdWriteMultipleBlock:
        ++c->cmd25_count;
        c->last_data_cmd = idx;
        c->last_data_arg = c->argument;
        c->resp[0] = 0x00000900u;
        break;
    default:
        c->resp[0] = 0x00000900u;
        break;
    }

    c->normal_int = static_cast<u16>(c->normal_int | normal_int::kCmdComplete);
}

void SynthWrite32(void* ctx, u32 off, u32 val)
{
    auto* c = static_cast<SdhciSyntheticCard*>(ctx);
    if (c == nullptr || c->device_absent)
    {
        return;
    }
    if (off == reg::kArgument)
    {
        c->argument = val;
    }
    else if (off == reg::kAdmaSysAddrLow)
    {
        c->adma_sys_addr_lo = val;
    }
    else if (off == reg::kAdmaSysAddrHigh)
    {
        c->adma_sys_addr_hi = val;
    }
}

bool SynthVirtToPhys(void* ctx, const void* virt, u64 bytes, u64* out_phys)
{
    const auto* c = static_cast<const SdhciSyntheticCard*>(ctx);
    if (c == nullptr || virt == nullptr || out_phys == nullptr)
    {
        return false;
    }
    const u64 raw = static_cast<u64>(reinterpret_cast<uptr>(virt));

    if (c->bounce_storage != nullptr && virt == static_cast<const void*>(c->bounce_storage))
    {
        *out_phys =
            (c->bounce_phys_override != 0ULL) ? c->bounce_phys_override : (0x00200000ULL | (raw & 0x000FFFFFULL));
        return true;
    }

    if (c->use_phys_override)
    {
        if (bytes < static_cast<u64>(kSdhciSectorSize) && c->table_phys_override != 0ULL)
        {
            *out_phys = c->table_phys_override;
            return true;
        }
        if (bytes >= static_cast<u64>(kSdhciSectorSize))
        {
            *out_phys = c->data_phys_override;
            return true;
        }
    }

    // Preserve low-bit alignment while mapping host 64-bit pointers into a
    // deterministic physical window suited to v4/v3 64-bit or v3 32-bit DMA.
    const bool allow_64 = c->v4_64bit || ((c->cap0 & cap0::kSysBus64BitV3) != 0u);
    const u64 base = allow_64 ? 0x0000000100000000ULL : 0x00100000ULL;
    *out_phys = base | (raw & 0x0FFFFFFFULL);
    return true;
}

void* SynthGetBounceBuf(void* ctx, u32 bytes, u64* out_phys)
{
    auto* c = static_cast<SdhciSyntheticCard*>(ctx);
    if (c == nullptr || c->bounce_storage == nullptr || bytes == 0u || bytes > c->bounce_capacity_bytes ||
        out_phys == nullptr)
    {
        return nullptr;
    }
    const u64 raw = static_cast<u64>(reinterpret_cast<uptr>(c->bounce_storage));
    *out_phys = (c->bounce_phys_override != 0ULL) ? c->bounce_phys_override : (0x00200000ULL | (raw & 0x000FFFFFULL));
    return c->bounce_storage;
}

SdhciStatus SynthCompleteDma(void* ctx, bool is_write, u64 sector_lba, u32 sector_count, void* host_buf,
                             u32 adma_desc_count, bool use_64bit_adma)
{
    auto* c = static_cast<SdhciSyntheticCard*>(ctx);
    if (c == nullptr || host_buf == nullptr || sector_count == 0u)
    {
        return SdhciStatus::InvalidArg;
    }
    if (c->vanish_on_dma || c->device_absent)
    {
        c->device_absent = true;
        return SdhciStatus::DeviceAbsent;
    }
    c->last_dma_desc_count = adma_desc_count;
    c->last_dma_64bit = use_64bit_adma;

    if (c->inject_data_error)
    {
        c->error_int = error_int::kDataCrc;
        c->normal_int = static_cast<u16>(c->normal_int | normal_int::kErrorInterrupt);
        return SdhciStatus::Ok; // Let PollTransferComplete observe and classify error interrupt.
    }

    if (c->backing_storage == nullptr || sector_lba > static_cast<u64>(c->backing_sectors) ||
        static_cast<u64>(sector_count) > (static_cast<u64>(c->backing_sectors) - sector_lba))
    {
        c->error_int = error_int::kAdmaError;
        c->normal_int = static_cast<u16>(c->normal_int | normal_int::kErrorInterrupt);
        return SdhciStatus::AddressOverflow;
    }

    const u64 offset = sector_lba * static_cast<u64>(kSdhciSectorSize);
    const u64 nbytes = static_cast<u64>(sector_count) * static_cast<u64>(kSdhciSectorSize);
    if (is_write)
    {
        CopyBytes(c->backing_storage + offset, static_cast<const u8*>(host_buf), nbytes);
    }
    else
    {
        CopyBytes(static_cast<u8*>(host_buf), c->backing_storage + offset, nbytes);
    }
    c->normal_int = static_cast<u16>(c->normal_int | normal_int::kTransferComplete);
    return SdhciStatus::Ok;
}

} // namespace

void ResetBlockDevice(SdhciBlockDevice* dev)
{
    if (dev == nullptr)
    {
        return;
    }
    *dev = {};
    dev->block_handle = kBlockHandleInvalid;
    dev->last_block_handle = kBlockHandleInvalid;
}

SdhciBlkStatus MountBlockDevice(SdhciBlockDevice* dev, const SdhciRegOps* reg_ops, const SdhciDmaOps* dma_ops,
                                bool force_read_only)
{
    if (dev == nullptr || !ValidRegOps(reg_ops))
    {
        return SdhciBlkStatus::InvalidArg;
    }

    ResetBlockDevice(dev);
    dev->dma_ops = dma_ops;
    dev->force_read_only = force_read_only;

    const SdhciStatus probe_st = ProbeController(&dev->ctrl, reg_ops);
    dev->last_sdhci_status = probe_st;
    if (probe_st != SdhciStatus::Ok)
    {
        dev->last_blk_status =
            (probe_st == SdhciStatus::DeviceAbsent) ? SdhciBlkStatus::DeviceAbsent : SdhciBlkStatus::ControllerError;
        return dev->last_blk_status;
    }

    const SdhciStatus init_st = InitCard(&dev->ctrl);
    dev->last_sdhci_status = init_st;
    if (init_st != SdhciStatus::Ok)
    {
        if (init_st == SdhciStatus::DeviceAbsent)
        {
            dev->last_blk_status = SdhciBlkStatus::DeviceAbsent;
        }
        else if (init_st == SdhciStatus::NoCard)
        {
            dev->last_blk_status = SdhciBlkStatus::CardEjected;
        }
        else
        {
            dev->last_blk_status = SdhciBlkStatus::ControllerError;
        }
        return dev->last_blk_status;
    }

    const u32 pstate = reg_ops->read32(reg_ops->ctx, reg::kPresentState);
    if (pstate == 0xFFFFFFFFu)
    {
        DetachOnFault(dev, true);
        dev->last_sdhci_status = SdhciStatus::DeviceAbsent;
        dev->last_blk_status = SdhciBlkStatus::DeviceAbsent;
        return SdhciBlkStatus::DeviceAbsent;
    }
    if ((pstate & present_state::kCardInserted) == 0u)
    {
        DetachOnFault(dev, false);
        dev->last_blk_status = SdhciBlkStatus::CardEjected;
        return SdhciBlkStatus::CardEjected;
    }

    dev->sector_size = kSdhciSectorSize;
    dev->sector_count = dev->ctrl.card.capacity_blocks_512;
    dev->media_present = true;
    dev->read_only =
        force_read_only || duetos::core::BootNoDiskWrite() || ((pstate & present_state::kWriteProtectPin) == 0u);
    dev->mounted = (dev->sector_count > 0ULL);
    dev->detached = !dev->mounted;
    dev->last_blk_status = dev->mounted ? SdhciBlkStatus::Ok : SdhciBlkStatus::ControllerError;
    return dev->last_blk_status;
}

SdhciStatus PrepareAdma2Transfer(SdhciBlockDevice* dev, u64 buf_phys, u64 total_bytes, u32* out_desc_count,
                                 bool* out_use_64bit)
{
    if (out_desc_count != nullptr)
    {
        *out_desc_count = 0u;
    }
    if (out_use_64bit != nullptr)
    {
        *out_use_64bit = false;
    }
    if (dev == nullptr || !dev->ctrl.probed || total_bytes == 0ULL || out_desc_count == nullptr)
    {
        return SdhciStatus::InvalidArg;
    }

    const bool use_v3_64bit =
        !dev->ctrl.v4_enabled && !dev->ctrl.addr64_enabled && dev->ctrl.host_caps.supports_64bit_v3;
    const bool use_v4_64bit = !use_v3_64bit && (dev->ctrl.addr64_enabled || dev->ctrl.host_caps.supports_64bit_adma);
    const bool use_64bit = use_v3_64bit || use_v4_64bit;
    u32 count = 0u;
    SdhciStatus st = SdhciStatus::InvalidArg;
    Adma2Mode selected_mode = Adma2Mode::Bit32;
    if (use_v4_64bit)
    {
        selected_mode = Adma2Mode::Bit64V4;
        st = BuildAdma2Table64(buf_phys, total_bytes, dev->adma64, kSdhciMaxAdma2Descs, &count, true);
    }
    else if (use_v3_64bit)
    {
        selected_mode = Adma2Mode::Bit64V3;
        st = BuildAdma2Table64V3(buf_phys, total_bytes, dev->adma64_v3, kSdhciMaxAdma2Descs, &count, true);
    }
    else
    {
        selected_mode = Adma2Mode::Bit32;
        st = BuildAdma2Table32(buf_phys, total_bytes, dev->adma32, kSdhciMaxAdma2Descs, &count, true);
    }

    dev->last_sdhci_status = st;
    if (st != SdhciStatus::Ok)
    {
        dev->last_adma_desc_count = 0u;
        dev->last_adma_mode = Adma2Mode::None;
        return st;
    }

    dev->last_adma_desc_count = count;
    dev->last_adma_used_64bit = use_64bit;
    dev->last_adma_mode = selected_mode;
    *out_desc_count = count;
    if (out_use_64bit != nullptr)
    {
        *out_use_64bit = use_64bit;
    }
    return SdhciStatus::Ok;
}

SdhciBlkStatus PollMediaPresence(SdhciBlockDevice* dev)
{
    if (dev == nullptr || !ValidRegOps(dev->ctrl.ops))
    {
        return SdhciBlkStatus::InvalidArg;
    }

    const u32 pstate = dev->ctrl.ops->read32(dev->ctrl.ops->ctx, reg::kPresentState);
    if (pstate == 0xFFFFFFFFu)
    {
        if (dev->mounted || dev->media_present || dev->ctrl.online)
        {
            ++dev->eject_count;
        }
        DetachOnFault(dev, true);
        dev->last_sdhci_status = SdhciStatus::DeviceAbsent;
        dev->last_blk_status = SdhciBlkStatus::DeviceAbsent;
        return SdhciBlkStatus::DeviceAbsent;
    }

    if ((pstate & present_state::kCardInserted) == 0u)
    {
        if (dev->mounted || dev->media_present || dev->registered)
        {
            ++dev->eject_count;
            DetachOnFault(dev, false);
        }
        else
        {
            dev->ctrl.state = SdhciCardState::Faulted;
            dev->media_present = false;
            dev->detached = true;
        }
        dev->last_blk_status = SdhciBlkStatus::CardEjected;
        return SdhciBlkStatus::CardEjected;
    }

    dev->media_present = true;
    dev->read_only =
        dev->force_read_only || duetos::core::BootNoDiskWrite() || ((pstate & present_state::kWriteProtectPin) == 0u);

    if (!dev->mounted || dev->detached || dev->ctrl.state != SdhciCardState::Ready)
    {
        dev->last_blk_status = SdhciBlkStatus::NotMounted;
        return SdhciBlkStatus::NotMounted;
    }

    dev->last_blk_status = SdhciBlkStatus::Ok;
    return SdhciBlkStatus::Ok;
}

SdhciBlkStatus HotReattach(SdhciBlockDevice* dev, const char* name)
{
    if (dev == nullptr || !ValidRegOps(dev->ctrl.ops))
    {
        return SdhciBlkStatus::InvalidArg;
    }
    if (dev->dma_unquiesced)
    {
        dev->last_blk_status = SdhciBlkStatus::DmaError;
        return SdhciBlkStatus::DmaError;
    }

    const SdhciRegOps* reg_ops = dev->ctrl.ops;
    if (!dev->ctrl.probed || !dev->ctrl.online)
    {
        const SdhciStatus probe_st = ProbeController(&dev->ctrl, reg_ops);
        dev->last_sdhci_status = probe_st;
        if (probe_st != SdhciStatus::Ok)
        {
            // Keep reg_ops attached so a subsequent retry after bus recovery can re-probe.
            dev->ctrl.ops = reg_ops;
            dev->last_blk_status = (probe_st == SdhciStatus::DeviceAbsent) ? SdhciBlkStatus::DeviceAbsent
                                                                           : SdhciBlkStatus::ControllerError;
            return dev->last_blk_status;
        }
    }

    const SdhciStatus init_st = InitCard(&dev->ctrl);
    dev->last_sdhci_status = init_st;
    if (init_st != SdhciStatus::Ok)
    {
        if (init_st == SdhciStatus::DeviceAbsent)
        {
            DetachOnFault(dev, true);
            dev->last_blk_status = SdhciBlkStatus::DeviceAbsent;
        }
        else if (init_st == SdhciStatus::NoCard)
        {
            DetachOnFault(dev, false);
            dev->last_blk_status = SdhciBlkStatus::CardEjected;
        }
        else
        {
            dev->last_blk_status = SdhciBlkStatus::ControllerError;
        }
        return dev->last_blk_status;
    }

    const u32 pstate = reg_ops->read32(reg_ops->ctx, reg::kPresentState);
    if (pstate == 0xFFFFFFFFu)
    {
        DetachOnFault(dev, true);
        dev->last_blk_status = SdhciBlkStatus::DeviceAbsent;
        return SdhciBlkStatus::DeviceAbsent;
    }
    if ((pstate & present_state::kCardInserted) == 0u)
    {
        DetachOnFault(dev, false);
        dev->last_blk_status = SdhciBlkStatus::CardEjected;
        return SdhciBlkStatus::CardEjected;
    }

    dev->sector_size = kSdhciSectorSize;
    dev->sector_count = dev->ctrl.card.capacity_blocks_512;
    dev->media_present = true;
    dev->read_only =
        dev->force_read_only || duetos::core::BootNoDiskWrite() || ((pstate & present_state::kWriteProtectPin) == 0u);
    dev->mounted = (dev->sector_count > 0ULL);
    dev->detached = !dev->mounted;
    if (!dev->mounted)
    {
        dev->last_blk_status = SdhciBlkStatus::ControllerError;
        return SdhciBlkStatus::ControllerError;
    }

    ++dev->reattach_count;

    if (name != nullptr && name[0] != '\0')
    {
        BlockDesc desc{};
        if (SdhciMakeBlockDesc(dev, name, &desc))
        {
#if !defined(DUETOS_HOST_TEST)
            const u32 handle = (dev->last_block_handle != kBlockHandleInvalid)
                                   ? BlockDeviceReattach(dev->last_block_handle, desc)
                                   : BlockDeviceRegister(desc);
            if (handle != kBlockHandleInvalid)
            {
                dev->block_handle = handle;
                dev->last_block_handle = handle;
                dev->registered = true;
            }
#else
            const u32 handle = (dev->last_block_handle != kBlockHandleInvalid) ? dev->last_block_handle : 0u;
            dev->block_handle = handle;
            dev->last_block_handle = handle;
            dev->registered = true;
#endif
        }
    }

    dev->last_blk_status = SdhciBlkStatus::Ok;
    return SdhciBlkStatus::Ok;
}

SdhciBlkStatus ReadSectors(SdhciBlockDevice* dev, u64 lba, u32 count, void* buf)
{
    return ExecuteSectorTransfer(dev, false, lba, count, buf, nullptr);
}

SdhciBlkStatus WriteSectors(SdhciBlockDevice* dev, u64 lba, u32 count, const void* buf)
{
    return ExecuteSectorTransfer(dev, true, lba, count, nullptr, buf);
}

SdhciBlkStatus FlushDevice(SdhciBlockDevice* dev)
{
    if (dev == nullptr)
    {
        return SdhciBlkStatus::InvalidArg;
    }
    if (dev->dma_unquiesced)
    {
        dev->last_blk_status = SdhciBlkStatus::DmaError;
        return SdhciBlkStatus::DmaError;
    }
    const SdhciBlkStatus presence = PollMediaPresence(dev);
    if (presence != SdhciBlkStatus::Ok)
    {
        return presence;
    }

    const u16 r1_flags = static_cast<u16>(cmd_reg::kResp48 | cmd_reg::kCrcCheckEn | cmd_reg::kIndexCheckEn);
    const u32 arg = static_cast<u32>(dev->ctrl.card.rca) << 16u;
    dev->last_cmd_index = kCmdSendStatus;
    dev->last_cmd_arg = arg;

    u32 resp[4] = {};
    const SdhciStatus cmd_st = SendCommand(&dev->ctrl, kCmdSendStatus, arg, r1_flags, resp);
    dev->last_sdhci_status = cmd_st;
    if (cmd_st != SdhciStatus::Ok)
    {
        if (cmd_st == SdhciStatus::DeviceAbsent)
        {
            DetachOnFault(dev, true);
            dev->last_blk_status = SdhciBlkStatus::DeviceAbsent;
            return SdhciBlkStatus::DeviceAbsent;
        }
        dev->last_blk_status = SdhciBlkStatus::ControllerError;
        return SdhciBlkStatus::ControllerError;
    }

    if ((resp[0] & kCardStatusReadyForData) == 0u)
    {
        dev->last_blk_status = SdhciBlkStatus::TransferTimeout;
        return SdhciBlkStatus::TransferTimeout;
    }

    // Verify DAT line is idle and controller did not vanish.
    const SdhciRegOps* ops = dev->ctrl.ops;
    bool dat_idle = false;
    SdhciBlkPollBudget dat_budget(kSdhciXferTimeoutNs);
    for (;;)
    {
        const u32 ps = ops->read32(ops->ctx, reg::kPresentState);
        if (ps == 0xFFFFFFFFu)
        {
            DetachOnFault(dev, true);
            dev->last_sdhci_status = SdhciStatus::DeviceAbsent;
            dev->last_blk_status = SdhciBlkStatus::DeviceAbsent;
            return SdhciBlkStatus::DeviceAbsent;
        }
        if ((ps & (present_state::kDatLineActive | present_state::kCmdInhibitDat)) == 0u)
        {
            dat_idle = true;
            break;
        }
        if (dat_budget.Expired())
        {
            break;
        }
        dat_budget.Pause();
    }
    if (!dat_idle)
    {
        dev->last_blk_status = SdhciBlkStatus::TransferTimeout;
        return SdhciBlkStatus::TransferTimeout;
    }

    ++dev->flush_count;
    dev->last_blk_status = SdhciBlkStatus::Ok;
    return SdhciBlkStatus::Ok;
}

bool SdhciMakeBlockDesc(SdhciBlockDevice* dev, const char* name, BlockDesc* out)
{
    if (dev == nullptr || name == nullptr || name[0] == '\0' || out == nullptr)
    {
        return false;
    }
    if (!dev->mounted || dev->detached || dev->sector_size != kSdhciSectorSize || dev->sector_count == 0ULL)
    {
        return false;
    }
    out->name = name;
    out->ops = &kSdhciBlockOpsVtable;
    out->cookie = dev;
    out->sector_size = dev->sector_size;
    out->sector_count = dev->sector_count;
    return true;
}

const BlockOps* SdhciBlockOps()
{
    return &kSdhciBlockOpsVtable;
}

bool RegisterBlockDevice(SdhciBlockDevice* dev, const char* name)
{
    BlockDesc desc{};
    if (!SdhciMakeBlockDesc(dev, name, &desc))
    {
        return false;
    }
    if (dev->registered && dev->block_handle != kBlockHandleInvalid)
    {
        return true;
    }
#if !defined(DUETOS_HOST_TEST)
    const u32 handle = BlockDeviceRegister(desc);
    if (handle == kBlockHandleInvalid)
    {
        return false;
    }
    dev->block_handle = handle;
    dev->last_block_handle = handle;
    dev->registered = true;
    return true;
#else
    const u32 handle = (dev->last_block_handle != kBlockHandleInvalid) ? dev->last_block_handle : 0u;
    dev->block_handle = handle;
    dev->last_block_handle = handle;
    dev->registered = true;
    return true;
#endif
}

bool UnregisterBlockDevice(SdhciBlockDevice* dev)
{
    if (dev == nullptr || !dev->registered || dev->block_handle == kBlockHandleInvalid)
    {
        return false;
    }
#if !defined(DUETOS_HOST_TEST)
    const bool ok = BlockDeviceUnregister(dev->block_handle);
#else
    const bool ok = true;
#endif
    dev->last_block_handle = dev->block_handle;
    dev->block_handle = kBlockHandleInvalid;
    dev->registered = false;
    dev->detached = true;
    return ok;
}

// ---------------------------------------------------------------------------
// Synthetic RAM-Card Backend Initialization
// ---------------------------------------------------------------------------

void SdhciSyntheticCardInit(SdhciSyntheticCard* card, u8* backing_storage, u32 backing_sectors, bool is_sdhc,
                            bool v4_64bit)
{
    if (card == nullptr)
    {
        return;
    }
    *card = {};
    card->backing_storage = backing_storage;
    card->backing_sectors = backing_sectors;
    card->is_sdhc = is_sdhc;
    card->v4_64bit = v4_64bit;
    card->card_inserted = true;
    card->write_protected = false;
    card->device_absent = false;
    card->card_rca = 0x4242u;

    if (backing_storage != nullptr && backing_sectors > 0u)
    {
        ZeroBytes(backing_storage, static_cast<u64>(backing_sectors) * static_cast<u64>(kSdhciSectorSize));
    }

    if (v4_64bit)
    {
        card->cap0 = (200u << cap0::kBaseClkShift) | cap0::kAdma2Support | cap0::kHighSpeedSupport | cap0::kVoltage3v3 |
                     cap0::kVoltage1v8 | cap0::kSysBus64BitV4;
        card->cap1 = cap1::kSdr50Support | cap1::kSdr104Support;
        card->host_ver = spec_ver::kV420;
    }
    else
    {
        card->cap0 = (100u << cap0::kBaseClkShift) | cap0::kAdma2Support | cap0::kHighSpeedSupport | cap0::kVoltage3v3;
        card->cap1 = 0u;
        card->host_ver = spec_ver::kV300;
    }

    if (is_sdhc)
    {
        // CSD v2.0 capacity = (C_SIZE + 1) * 1024 blocks of 512 bytes.
        const u32 c_size = (backing_sectors > 1024u) ? ((backing_sectors / 1024u) - 1u) : 0u;
        PackSyntheticCsdV2(c_size, card->csd_resp);
    }
    else
    {
        // CSD v1.0 capacity = (C_SIZE + 1) << (c_size_mult + 2) blocks (read_bl_len=9).
        u32 blocks = (backing_sectors >= 4u) ? backing_sectors : 4u;
        u32 c_size = (blocks / 4u) - 1u;
        if (c_size > 4095u)
        {
            c_size = 4095u;
        }
        PackSyntheticCsdV1(c_size, 0u, 9u, card->csd_resp);
    }
}

SdhciRegOps SdhciSyntheticMakeRegOps(SdhciSyntheticCard* card)
{
    return SdhciRegOps{card, &SynthRead8, &SynthRead16, &SynthRead32, &SynthWrite8, &SynthWrite16, &SynthWrite32};
}

SdhciDmaOps SdhciSyntheticMakeDmaOps(SdhciSyntheticCard* card)
{
    return SdhciDmaOps{card, &SynthVirtToPhys, &SynthGetBounceBuf, &SynthCompleteDma};
}

} // namespace duetos::drivers::storage::sdhci
