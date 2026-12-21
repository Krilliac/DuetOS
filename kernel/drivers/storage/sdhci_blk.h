#pragma once

#include "drivers/storage/block.h"
#include "drivers/storage/sdhci.h"
#include "util/types.h"

/*
 * DuetOS — SDHCI Block-Device Adapter (`SdhciBlockDevice`).
 *
 * Bridges the freestanding SDHCI v3/v4 host controller core (`sdhci.h`) to the
 * uniform block storage interface (`BlockOps` / `BlockDesc` in `block.h`):
 *   - Sector I/O via CMD17 (single read), CMD18 (multi-block read), CMD24
 *     (single write), and CMD25 (multi-block write) with automatic SDSC
 *     byte-addressing (`lba * 512`) vs SDHC/SDXC block-addressing (`lba`).
 *   - Embedded 32-bit and 64-bit ADMA2 descriptor tables with alignment,
 *     address-width, and descriptor-count bounds validation plus optional
 *     bounce-buffer fallback through `SdhciDmaOps`.
 *   - Overflow-safe LBA/count validation, live SDHCI §2.2.9 write-protect pin
 *     enforcement (`present_state::kWriteProtectPin`: 1 = writable, 0 = WP),
 *     and surprise-eject / 0xFFFFFFFF absence detection with clean block-layer
 *     detach (`BlockDeviceUnregister` on kernel builds) and hot-reattach.
 *   - Built-in zero-heap synthetic RAM-card backend (`SdhciSyntheticCard`) so
 *     hosted unit tests and boot self-tests exercise the real command + ADMA2
 *     path without direct hardware MMIO.
 */

namespace duetos::drivers::storage::sdhci
{

// ---------------------------------------------------------------------------
// Additional SD Data / Status Command Indices
// ---------------------------------------------------------------------------
inline constexpr u8 kCmdStopTransmission = 12u;   // CMD12
inline constexpr u8 kCmdSendStatus = 13u;         // CMD13
inline constexpr u8 kCmdSetBlockLen = 16u;        // CMD16
inline constexpr u8 kCmdReadSingleBlock = 17u;    // CMD17
inline constexpr u8 kCmdReadMultipleBlock = 18u;  // CMD18
inline constexpr u8 kCmdWriteBlock = 24u;         // CMD24
inline constexpr u8 kCmdWriteMultipleBlock = 25u; // CMD25

// R1 card-status bit: card is ready for data transfer (programming complete).
inline constexpr u32 kCardStatusReadyForData = (1u << 8u);

// Standard 512-byte SD sector geometry and bounded ADMA2 table sizing.
inline constexpr u32 kSdhciSectorSize = 512u;
inline constexpr u32 kSdhciMaxAdma2Descs = 16u;
inline constexpr u32 kSdhciSectorsPerAdma2Desc = kAdma2MaxChunkBytes / kSdhciSectorSize;         // 128 sectors (64 KiB)
inline constexpr u32 kSdhciMaxTransferSectors = kSdhciMaxAdma2Descs * kSdhciSectorsPerAdma2Desc; // 2048 sectors (1 MiB)

// ---------------------------------------------------------------------------
// Adapter Status & DMA Operations Abstraction
// ---------------------------------------------------------------------------
enum class SdhciBlkStatus : u8
{
    Ok = 0,
    InvalidArg,
    NotMounted,
    DeviceAbsent,
    CardEjected,
    WriteProtected,
    OutOfRange,
    Overflow,
    DmaError,
    TransferTimeout,
    TransferError,
    ControllerError,
};

/// Abstract DMA translation / bounce / synthetic-completion hooks.
/// Any callback pointer may be nullptr:
///   - `virt_to_phys == nullptr`: identity cast (`reinterpret_cast<u64>(ptr)`).
///   - `get_bounce_buf == nullptr`: unaligned or >4 GiB (on 32-bit DMA) caller
///     buffers fail closed with `SdhciBlkStatus::DmaError`.
///   - `complete_dma == nullptr`: real-hardware mode; driver polls
///     `reg::kNormalIntStatus` for `normal_int::kTransferComplete`.
struct SdhciDmaOps
{
    void* ctx;
    bool (*virt_to_phys)(void* ctx, const void* virt, u64 bytes, u64* out_phys);
    void* (*get_bounce_buf)(void* ctx, u32 bytes, u64* out_phys);
    SdhciStatus (*complete_dma)(void* ctx, bool is_write, u64 sector_lba, u32 sector_count, void* host_buf,
                                u32 adma_desc_count, bool use_64bit_adma);
};

// ---------------------------------------------------------------------------
// SDHCI Block-Device Wrapper
// ---------------------------------------------------------------------------
struct SdhciBlockDevice
{
    SdhciController ctrl;
    const SdhciDmaOps* dma_ops;

    // Embedded ADMA2 descriptor tables (zero heap; caller keeps struct off-stack
    // in kernel code to respect the < 2 KiB stack budget).
    Adma2Desc32 adma32[kSdhciMaxAdma2Descs];
    Adma2Desc64V3 adma64_v3[kSdhciMaxAdma2Descs];
    Adma2Desc64 adma64[kSdhciMaxAdma2Descs];
    u32 last_adma_desc_count;
    bool last_adma_used_64bit;
    Adma2Mode last_adma_mode;

    // Block geometry & media state.
    u32 sector_size;
    u64 sector_count;
    u32 block_handle;
    u32 last_block_handle;
    bool mounted;
    bool media_present;
    bool read_only;
    bool force_read_only;
    bool registered;
    bool detached;
    // Latched true when an active ADMA2 transfer failed or timed out and
    // software reset (CMD|DAT) failed to clear or the controller vanished
    // mid-DMA: the bounce/descriptor DMA window may still be owned by hardware
    // and must never be reused or reattached until PCI teardown verifies stop.
    bool dma_unquiesced;

    // Diagnostics & telemetry counters.
    u8 last_cmd_index;
    u32 last_cmd_arg;
    SdhciStatus last_sdhci_status;
    SdhciBlkStatus last_blk_status;
    u64 sectors_read;
    u64 sectors_written;
    u32 io_ops_completed;
    u32 flush_count;
    u32 bounce_io_count;
    u32 wp_refusal_count;
    u32 eject_count;
    u32 reattach_count;
    u32 abort_reset_count;
};

// ---------------------------------------------------------------------------
// Block-Adapter Lifecycle, Sector I/O & Registration APIs
// ---------------------------------------------------------------------------

/// Reset a `SdhciBlockDevice` struct to a clean unmounted state.
void ResetBlockDevice(SdhciBlockDevice* dev);

/// Probe controller (`reg_ops`), initialize the inserted SD/SDHC/SDXC card,
/// sample `present_state::kWriteProtectPin`, and ready `dev` for block I/O.
/// SDHCI §2.2.9 polarity: `kWriteProtectPin == 0` -> write-protected (read-only);
/// `kWriteProtectPin != 0` -> writable unless `force_read_only` is true.
SdhciBlkStatus MountBlockDevice(SdhciBlockDevice* dev, const SdhciRegOps* reg_ops, const SdhciDmaOps* dma_ops,
                                bool force_read_only = false);

/// Validate and build an ADMA2 descriptor chain in `dev->adma32`, `dev->adma64_v3`,
/// or `dev->adma64` for a contiguous physical buffer `[buf_phys, buf_phys + total_bytes)`.
SdhciStatus PrepareAdma2Transfer(SdhciBlockDevice* dev, u64 buf_phys, u64 total_bytes, u32* out_desc_count,
                                 bool* out_use_64bit);

/// Poll `reg::kPresentState` for card presence and controller health.
/// On `0xFFFFFFFF` decode or cleared `present_state::kCardInserted`, transitions
/// `dev->ctrl.state` to `SdhciCardState::Faulted`, marks `dev` detached, and
/// calls `BlockDeviceUnregister` on kernel builds.
SdhciBlkStatus PollMediaPresence(SdhciBlockDevice* dev);

/// Re-initialize a previously ejected/detached slot once a card is reinserted.
/// Reclaims the prior block-layer handle via `BlockDeviceReattach` on kernel
/// builds when `name` is non-null.
SdhciBlkStatus HotReattach(SdhciBlockDevice* dev, const char* name = nullptr);

/// Read `count` 512-byte sectors starting at `lba` into `buf` (CMD17 / CMD18).
SdhciBlkStatus ReadSectors(SdhciBlockDevice* dev, u64 lba, u32 count, void* buf);

/// Write `count` 512-byte sectors starting at `lba` from `buf` (CMD24 / CMD25).
/// Enforces read-only / live `present_state::kWriteProtectPin` and LBA bounds.
SdhciBlkStatus WriteSectors(SdhciBlockDevice* dev, u64 lba, u32 count, const void* buf);

/// Flush / synchronize card status via CMD13 (`SEND_STATUS`) and DAT0 idle poll.
SdhciBlkStatus FlushDevice(SdhciBlockDevice* dev);

/// Populate a `BlockDesc` ready for `BlockDeviceRegister` / `BlockDeviceReattach`.
/// Returns false if `dev` is null/unmounted or `name`/`out` is invalid.
bool SdhciMakeBlockDesc(SdhciBlockDevice* dev, const char* name, BlockDesc* out);

/// Return the static `BlockOps` vtable for `SdhciBlockDevice` instances.
const BlockOps* SdhciBlockOps();

/// Register `dev` with the kernel block layer (`BlockDeviceRegister` on kernel
/// builds; tracks local handle/registration state under `DUETOS_HOST_TEST`).
bool RegisterBlockDevice(SdhciBlockDevice* dev, const char* name);

/// Detach `dev` from the kernel block layer (`BlockDeviceUnregister` on kernel
/// builds; updates local registration/detached state under `DUETOS_HOST_TEST`).
bool UnregisterBlockDevice(SdhciBlockDevice* dev);

// ---------------------------------------------------------------------------
// Synthetic RAM-Card Backend (Host Tests & Boot Self-Test; Zero Heap)
// ---------------------------------------------------------------------------
struct SdhciSyntheticCard
{
    u8* backing_storage;
    u32 backing_sectors;

    // Configurable hardware/media properties.
    bool is_sdhc;
    bool v4_64bit;
    bool card_inserted;
    bool write_protected;
    bool device_absent;
    bool inject_data_error;
    bool vanish_on_dma;
    u16 card_rca;

    // Optional bounce buffer exposed through `SdhciDmaOps::get_bounce_buf`.
    u8* bounce_storage;
    u32 bounce_capacity_bytes;
    u64 bounce_phys_override;

    // Optional physical-address base override for testing 32-bit overflow / alignment.
    bool use_phys_override;
    u64 data_phys_override;
    u64 table_phys_override;

    // Emulated SDHCI register state.
    u32 cap0;
    u32 cap1;
    u16 host_ver;
    u32 argument;
    u32 resp[4];
    u16 block_size;
    u16 block_count;
    u16 transfer_mode;
    u16 clock_ctrl;
    u16 normal_int;
    u16 error_int;
    u16 host_ctrl2;
    u8 host_ctrl1;
    u8 power_ctrl;
    u32 adma_sys_addr_lo;
    u32 adma_sys_addr_hi;
    u32 csd_resp[4];
    bool app_cmd_pending;

    // CMD6 switch-status data phase. Like a real card (and QEMU's sd-card),
    // CMD6 leaves the card owing a 64-byte status block; until the host has
    // read all of it through the Buffer Data Port (PIO), data commands are
    // illegal (no response, Command Timeout). CMD0 / CMD12 also end it.
    bool sending_data;
    u32 data_port_reads;
    u32 cmd6_arg;
    u32 cmd6_count;
    u8 cmd6_fg1_result_override; // 0 = echo the requested function; 0xF = switch failed
    u32 illegal_cmd_count;

    // Command telemetry for assertions.
    u8 last_data_cmd;
    u32 last_data_arg;
    u32 cmd13_count;
    u32 cmd17_count;
    u32 cmd18_count;
    u32 cmd24_count;
    u32 cmd25_count;
    u32 last_dma_desc_count;
    bool last_dma_64bit;
};

/// Initialize a synthetic RAM-backed SDHCI controller + card using caller-owned
/// storage (`backing_sectors * 512` bytes). Zeroes `backing_storage` if non-null.
void SdhciSyntheticCardInit(SdhciSyntheticCard* card, u8* backing_storage, u32 backing_sectors, bool is_sdhc = true,
                            bool v4_64bit = true);

/// Build `SdhciRegOps` targeting `card`.
SdhciRegOps SdhciSyntheticMakeRegOps(SdhciSyntheticCard* card);

/// Build `SdhciDmaOps` targeting `card`.
SdhciDmaOps SdhciSyntheticMakeDmaOps(SdhciSyntheticCard* card);

} // namespace duetos::drivers::storage::sdhci

namespace duetos::drivers
{

/// Wave 21 Track 11 boot self-test exercising SDHCI block-device I/O + USB4 PCIe NHI & telemetry.
void SdhciUsb4BusSelfTest();

} // namespace duetos::drivers
