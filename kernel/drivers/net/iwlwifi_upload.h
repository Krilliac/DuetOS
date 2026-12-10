#pragma once

#include "drivers/net/iwlwifi_fw.h"
#include "drivers/net/iwlwifi_rings.h"
#include "drivers/net/net.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — iwlwifi microcode upload state machine & DMA TFD staging.
 *
 * Drives the per-silicon reset -> power-up -> microcode-DMA-stage ->
 * ALIVE-wait sequence. Each step writes one of the CSR (Control
 * + Status Register) bits documented by Intel and mirrors the
 * shape of Linux's `iwlwifi/pcie/trans-gen2.c::iwl_pcie_load_*`
 * paths, adapted for the freestanding DuetOS environment.
 *
 * Firmware sections are staged in software via `IwlUploadStageDmaChunks`,
 * which verifies 4-byte dword alignment, 36-bit DMA address bounds,
 * packs chunks (<= 4092 B each) into bounded multi-TB TFD descriptors,
 * copies section payload into DMA staging memory, and verifies IEEE
 * CRC-32 integrity. `IwlUploadBuildChannelPlan` builds an explicit
 * Flow Handler (FH) DMA channel programming plan (`FH_MEM_CBBC_QUEUE` ->
 * `FH_TCSR_CHNL_TX_BUF_STS_REG` -> `FH_TCSR_CHNL_TX_CONFIG_REG` kick ->
 * `FH_TCSR_TX_STATUS_REG` DMA-complete poll), and
 * `IwlUploadExecuteSectionStaged` enforces that DMA buffers are never
 * released before hardware completion or confirmed channel quiesce.
 * Live kernel silicon DMA kick remains strictly fail-closed / HW-gated
 * until verified on real Intel wireless BAR0 silicon.
 *
 * Reference register map: Linux
 * `drivers/net/wireless/intel/iwlwifi/iwl-csr.h` and `iwl-fh.h`.
 */

namespace duetos::drivers::net
{

// CSR register offsets (BAR0-relative).
inline constexpr u32 kCsrReset = 0x020;
inline constexpr u32 kCsrEepromReg = 0x02C;
inline constexpr u32 kCsrIntCoalescing = 0x004;
inline constexpr u32 kCsrInt = 0x008;
inline constexpr u32 kCsrIntMask = 0x00C;
inline constexpr u32 kCsrFhIntStatus = 0x010;
inline constexpr u32 kCsrGpioIn = 0x018;
inline constexpr u32 kCsrGpCntrlReg = 0x024;
inline constexpr u32 kCsrHwRevReg = 0x028;
inline constexpr u32 kCsrEepromGp = 0x030;
inline constexpr u32 kCsrOtpGp = 0x034;
inline constexpr u32 kCsrUcodeDrvGp1 = 0x054;
inline constexpr u32 kCsrUcodeDrvGp1Set = 0x058;
inline constexpr u32 kCsrUcodeDrvGp1Clr = 0x05C;
inline constexpr u32 kCsrLedReg = 0x094;
inline constexpr u32 kCsrDramIntTblReg = 0x0A0;
inline constexpr u32 kCsrMboxSet = 0x0AC;
inline constexpr u32 kCsrMacShadowingReg = 0x0A8;

// CSR_RESET bits.
inline constexpr u32 kCsrResetSwReset = 1u << 7;
inline constexpr u32 kCsrResetMaster = 1u << 8;
inline constexpr u32 kCsrResetStopMaster = 1u << 9;
inline constexpr u32 kCsrResetForceNmi = 1u << 11;

// CSR_GP_CNTRL bits (subset).
inline constexpr u32 kCsrGpCntrlMacAccessReq = 1u << 3;
inline constexpr u32 kCsrGpCntrlMacAccessEna = 1u << 0;
inline constexpr u32 kCsrGpCntrlMacInitDone = 1u << 2;
inline constexpr u32 kCsrGpCntrlMacClockReady = 1u << 0;
inline constexpr u32 kCsrGpCntrlInitDone = 1u << 2;
inline constexpr u32 kCsrGpCntrlMacWakeup = 1u << 3;

// Interrupt source bits.
inline constexpr u32 kCsrIntBitFhRx = 1u << 31;
inline constexpr u32 kCsrIntBitHwErr = 1u << 29;
inline constexpr u32 kCsrIntBitRxPeriodic = 1u << 28;
inline constexpr u32 kCsrIntBitFhTx = 1u << 27;
inline constexpr u32 kCsrIntBitScd = 1u << 26;
inline constexpr u32 kCsrIntBitAlive = 1u << 0;
inline constexpr u32 kCsrIntBitWakeup = 1u << 1;
inline constexpr u32 kCsrIntBitSwRx = 1u << 3;

// Driver-firmware mailbox bits in UCODE_DRV_GP1.
inline constexpr u32 kCsrUcodeDrvGp1ResetCmd = 1u << 0;
inline constexpr u32 kCsrUcodeDrvGp1AliveOk = 1u << 1;

// Firmware DMA TFD staging bounds.
// 4092 B is the largest 4-byte-aligned chunk size fitting within the 12-bit TFD TB limit (4095).
inline constexpr u32 kIwlFwChunkAlignBytes = 4;
inline constexpr u32 kIwlFwChunkMaxBytes = 4092;
inline constexpr u32 kIwlFwMaxStagedTfds = 32; // up to 32 * 20 * 4092 B (~2.6 MiB) per section

// Flow Handler (FH) firmware-load DMA channel register map (BAR0-relative).
// Mirrors Intel iwlwifi `iwl-fh.h` service-channel microcode DMA sequence.
inline constexpr u32 kIwlFwCbbcAlignBytes = 256u;
inline constexpr u32 kIwlFwDmaMaxChannels = 10u;
inline constexpr u32 kIwlFwDmaServiceChannel = 9u; // FH_SRVC_CHNL
inline constexpr u32 kIwlFwDmaRollbackQuiescePolls = 16u;

inline constexpr u32 kFhMemCbbcQueueBase = 0x19D0u; // FH_MEM_CBBC_QUEUE(chnl) = base + 4 * chnl (phys >> 8)
inline constexpr u32 kFhMemCbbcQueueStride = 0x04u;
inline constexpr u32 kFhTcsrChnlBase = 0x1D00u; // FH_TCSR_LOWER_BOUND
inline constexpr u32 kFhTcsrChnlStride = 0x20u;
inline constexpr u32 kFhTcsrChnlTxConfigOff = 0x00u; // FH_TCSR_CHNL_TX_CONFIG_REG(chnl)
inline constexpr u32 kFhTcsrChnlTxCreditOff = 0x04u; // FH_TCSR_CHNL_TX_CREDIT_REG(chnl)
inline constexpr u32 kFhTcsrChnlTxBufStsOff = 0x08u; // FH_TCSR_CHNL_TX_BUF_STS_REG(chnl)
inline constexpr u32 kFhTcsrTxStatusReg = 0x1EA0u;   // FH_TCSR_TX_STATUS_REG (channel completion/idle status)

// FH_TCSR_CHNL_TX_CONFIG_REG bits.
inline constexpr u32 kFhTcsrTxConfigDmaChnlPause = 0x00000000u;
inline constexpr u32 kFhTcsrTxConfigDmaChnlEnable = 0x80000000u;
inline constexpr u32 kFhTcsrTxConfigCirqHostEndTfd = 0x00100000u;
inline constexpr u32 kFhTcsrTxConfigDmaCreditDisable = 0x00000000u;
inline constexpr u32 kFhTcsrTxConfigKickValue =
    kFhTcsrTxConfigDmaChnlEnable | kFhTcsrTxConfigCirqHostEndTfd | kFhTcsrTxConfigDmaCreditDisable;

constexpr u32 FhMemCbbcQueueReg(u32 channel)
{
    return kFhMemCbbcQueueBase + channel * kFhMemCbbcQueueStride;
}

constexpr u32 FhTcsrChnlTxBufLenReg(u32 channel)
{
    return kFhTcsrChnlBase + channel * kFhTcsrChnlStride + kFhTcsrChnlTxBufStsOff;
}

constexpr u32 FhTcsrChnlTxConfigReg(u32 channel)
{
    return kFhTcsrChnlBase + channel * kFhTcsrChnlStride + kFhTcsrChnlTxConfigOff;
}

constexpr u32 FhTcsrTxStatusDmaCompleteBit(u32 channel)
{
    return 1u << (16u + (channel & 0xFu));
}

/// Firmware DMA channel load mode.
enum class IwlFwDmaLoadMode : u8
{
    /// Software staging only: never touches FH MMIO kick registers; safe to
    /// release staged DMA buffers immediately.
    StagedOnly = 0,
    /// Hardware-gated live silicon path: requires `ops.silicon_verified == true`
    /// before writing FH_MEM_CBBC_QUEUE / FH_TCSR_CHNL_TX_BUF_STS /
    /// FH_TCSR_CHNL_TX_CONFIG, and awaits FH_TCSR_TX_STATUS DMA-complete before
    /// releasing DMA memory.
    LiveSiliconGated = 1,
};

struct IwlFwDmaRegOp
{
    u32 reg_offset;
    u32 value;
};

inline constexpr u32 kIwlFwDmaPlanRegOpCount = 3u; // [0]=CBBC base, [1]=TX buf length, [2]=TX config kick

/// Explicit freestanding FW-load DMA channel descriptor & register programming plan.
struct IwlFwDmaChannelPlan
{
    u32 channel;
    u32 section_index;
    u64 dma_base_addr;
    u32 transfer_bytes;
    u32 tfd_count;
    u32 section_crc32;
    IwlFwDmaLoadMode mode;

    u32 cbbc_queue_reg;
    u32 cbbc_queue_val;
    u32 tx_buf_len_reg;
    u32 tx_buf_len_val;
    u32 tx_config_reg;
    u32 tx_config_kick_val;
    u32 tx_config_pause_val;
    u32 tx_status_reg;
    u32 tx_status_done_mask;

    // Ordered write sequence: [0] buffer base -> [1] length -> [2] config kick.
    IwlFwDmaRegOp write_seq[kIwlFwDmaPlanRegOpCount];
    u32 write_seq_count;
    bool valid;
};

/// Injectable MMIO, completion-poll, and DMA-release seam for host tests and
/// gated kernel section upload.
struct IwlUploadDmaOps
{
    void* ctx;
    void (*mmio_write32)(void* ctx, u32 reg_offset, u32 value);
    u32 (*mmio_read32)(void* ctx, u32 reg_offset);
    /// Optional completion-poll hook. When null, `IwlUploadExecuteSectionStaged`
    /// polls `mmio_read32` directly up to `max_polls` iterations.
    bool (*poll_mask)(void* ctx, u32 reg_offset, u32 mask, u32 expect, u32 max_polls, u32* polls_out);
    /// Releases the staged DMA buffer once safe (never kicked, DMA completed, or
    /// paused channel confirmed quiesced).
    void (*release_dma)(void* ctx);
    /// Explicit verified-silicon gate. Must be true before `LiveSiliconGated`
    /// writes any live FH kick register.
    bool silicon_verified;
};

struct IwlUploadSectionExecResult
{
    IwlFwDmaLoadMode mode;
    u32 reg_writes_issued;
    u32 status_polls;
    bool dma_kicked;
    bool dma_completed;
    bool rollback_pause_issued;
    bool rollback_quiesced;
    bool dma_released;
};

enum class IwlUploadStage : u8
{
    Idle = 0,
    PrepareCard = 1,
    SwReset = 2,
    NicInit = 3,
    SectionLoad = 4,
    AliveWait = 5,
    Complete = 6,
    Failed = 7,
};

const char* IwlUploadStageName(IwlUploadStage s);

inline constexpr u32 kIwlUploadDefaultTimeoutTicks = 200; // 2s @ 100Hz

/// Bounded DMA TFD staging plan for one firmware section.
struct IwlFwDmaPlan
{
    IwlTfd tfds[kIwlFwMaxStagedTfds];
    u32 tfd_count;
    u32 total_tb_count;
    u32 total_bytes;
    u32 section_crc32; // IEEE 802.3 CRC-32 across all staged bytes
    u64 base_dma_addr;
    bool valid;
};

struct IwlUploadResult
{
    bool ok;
    IwlUploadStage failed_at;
    u32 last_csr_int; // captured when the upload halted
    u32 last_gp_cntrl;
    u32 sections_uploaded;
    u32 bytes_uploaded;
    u32 alive_wait_polls;
    u32 tfds_staged;
    u32 last_section_crc32;
};

/// Compute standard IEEE 802.3 CRC-32 (polynomial 0xEDB88320) over `data[0..len)`.
u32 IwlUploadComputeCrc32(const u8* data, u32 len);

/// Stage one firmware section into bounded, 4-byte-aligned multi-TB DMA TFD
/// descriptors rooted at `dma_base`. If `staging_virt != nullptr`, copies the
/// section into `staging_virt` (validating `staging_cap >= sec.size`) and
/// verifies the staged copy's CRC-32 matches the source section.
/// Rejects null/empty sections, non-4-byte-aligned sizes or DMA bases,
/// 36-bit DMA address overflow, or sections exceeding `kIwlFwMaxStagedTfds`.
::duetos::core::Result<void> IwlUploadStageDmaChunks(const IwlFwSection& sec, u64 dma_base, void* staging_virt,
                                                     u64 staging_cap, IwlFwDmaPlan* out_plan);

/// Build an explicit FH firmware-load DMA channel descriptor & register
/// programming plan from a staged `IwlFwDmaPlan`.
/// Enforces valid staged plan, `channel < kIwlFwDmaMaxChannels`, 256-byte CBBC
/// base alignment (`dma_base_addr >> 8`), 4-byte-aligned non-zero byte count,
/// and 36-bit DMA address bounds. Zeroes `*out_chan_plan` on failure.
::duetos::core::Result<void> IwlUploadBuildChannelPlan(const IwlFwDmaPlan& dma_plan, u32 channel, u32 section_index,
                                                       IwlFwDmaLoadMode mode, IwlFwDmaChannelPlan* out_chan_plan);

/// Execute one firmware DMA channel plan through the injectable `ops` seam.
/// - `StagedOnly`: performs ZERO FH MMIO writes and releases DMA safely.
/// - `LiveSiliconGated`: requires `ops.silicon_verified == true` (otherwise
///   fails closed with `ErrorCode::Unsupported`, ZERO MMIO writes, and safe DMA
///   release). When verified, writes `[0] FH_MEM_CBBC_QUEUE` -> `[1] TX length`
///   -> `[2] FH_TCSR_CHNL_TX_CONFIG_REG`, polls `FH_TCSR_TX_STATUS_REG` for the
///   channel's DMA-complete bit BEFORE invoking `ops.release_dma`. On timeout,
///   writes PAUSE (`0`) and polls for channel quiesce; if hardware fails to
///   quiesce, refuses `ops.release_dma` (`dma_released == false`) to prevent
///   DMA use-after-free.
::duetos::core::Result<void> IwlUploadExecuteSectionStaged(const IwlFwDmaChannelPlan& chan_plan,
                                                           const IwlUploadDmaOps& ops, u32 max_polls,
                                                           IwlUploadSectionExecResult* out_result);

/// Returns whether the live kernel silicon DMA kick gate is enabled (strictly
/// `false` until verified on real Intel wireless silicon).
bool IwlUploadIsLiveSiliconKickEnabled();

/// Kernel section loader: allocates Dma32 coherent staging memory, stages TFD
/// chunks + CRC-32, builds the FH channel plan, and executes through the
/// fail-closed HW-gated path (never touching live FH kick registers or freeing
/// DMA memory prematurely).
::duetos::core::Result<void> IwlUploadLoadSection(NicInfo& n, const IwlFwSection& sec, u32 sec_index,
                                                  IwlUploadResult* r);

/// Drive the upload state machine. Call once per BringUp after
/// `IwlFirmwareParse` succeeds. Returns Ok if ALIVE is asserted
/// before the timeout; populates `result` either way for caller
/// diagnostics.
::duetos::core::Result<void> IwlUploadDrive(NicInfo& n, const IwlFirmwareParsed& parsed, IwlUploadResult* result);

void IwlUploadSelfTest();

} // namespace duetos::drivers::net
