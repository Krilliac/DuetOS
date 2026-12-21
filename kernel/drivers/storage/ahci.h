#pragma once

#include "power/shutdown.h"
#include "power/suspend.h"
#include "util/types.h"

/*
 * DuetOS AHCI storage driver.
 *
 * v0: discovery-only (landed earlier).
 * v1 (this commit): single-port READ DMA EXT + BlockDevice wrapper.
 *
 * Scope of v1:
 *   - Walks every AHCI controller found on the PCI bus (not just
 *     the first) and every SATA-signatured port within each.
 *   - Brings each ready SATA port online: stops the command
 *     engine, allocates per-port command list (1 KiB, 4 KiB
 *     aligned) + FIS receive area (256 B, 256 B aligned) + a
 *     single command table (256 B — CFIS + PRDT[0]), programs
 *     PxCLB / PxFB, re-enables FRE + ST, waits for the engine
 *     to report running.
 *   - Issues ATA IDENTIFY DEVICE (0xEC) to learn the drive's
 *     LBA count + sector size. Reports via the block layer.
 *   - Implements BlockDeviceRead via READ DMA EXT (ATA 0x25)
 *     on command slot 0 with a single PRD. Caps at 8 sectors
 *     per call (4 KiB at 512 B, 32 KiB at 4 KiB — well under
 *     the AHCI PRD limit, and enough for any current caller;
 *     larger transfers split in the block layer).
 *   - Polling-mode completion. Each I/O spins on PxCI until the
 *     slot's bit clears, or PxIS.TFES indicates a task-file
 *     error. No MSI, no IRQ, no NCQ.
 *
 * Not in scope for v1:
 *   - Write path. ATAPI (CD-ROM). Port multipliers. Multiple
 *     simultaneous in-flight commands. Power management.
 *   - Hotplug *re-attach* (re-enumerating a drive plugged back in).
 *     Surprise-removal *detection* IS handled: a port whose MMIO
 *     decode reads all-ones or whose SATA link drops is latched
 *     offline (fail-fast) by the I/O path + AhciHealthPoll; bringing
 *     a re-plugged drive back online is a future slice.
 *   - Sleeping-controller wake-up sequences.
 *   - MBR fallback — callers reach us through the block layer,
 *     which the GPT parser already consumes.
 *
 * Context: kernel. AhciInit runs once at boot, after
 * PciEnumerate + BlockLayerInit.
 */

namespace duetos::drivers::storage
{

/// Discover every AHCI controller + online every attached SATA
/// drive. For each drive, register it as a block device (name
/// "sata0", "sata1", ...) so higher layers (GPT parser, FAT32)
/// consume it through the same interface as NVMe / the RAM
/// backend. Idempotent: a second call without an intervening
/// `AhciTeardown` returns early without re-walking PCI.
void AhciInit();

/// Global fail-closed write lock (`no-disk-write=1` cmdline safety).
/// When enabled, refuses all AHCI block writes, discards, and panic-time
/// crash-dump writes with zero disk commands issued.
void AhciSetNoDiskWrite(bool enable);
bool AhciNoDiskWriteEnabled();

/// Free every per-port DMA scratch buffer, drop the cached port
/// table, and clear the init-once flag so a subsequent
/// `AhciInit` runs the discovery walk again. The block-device
/// handle BlockDeviceRegister handed out for each port is
/// leaked because the block layer has no Unregister yet —
/// future slice. Idempotent.
void AhciTeardown();

/// S3 suspend hooks. Prepare refuses when any port I/O is in flight; otherwise
/// closes admission, issues FLUSH CACHE EXT on every online port (a failed
/// flush refuses the suspend; skipped under no-disk-write), stops every
/// online port's command engine and clears PCI Bus Master Enable while
/// retaining mapped HBA MMIO and per-port DMA scratch regions. Resume
/// re-enables GHC.AE and re-programs PxCLB/PxFB/FRE/ST over existing buffers
/// without calling `mm::MapMmio` or allocating DMA memory.
::duetos::power::SuspendVerdict AhciSuspendPrepare();
void AhciSuspendResume();

/// Shutdown hook (power/shutdown.h, ControllerOff phase). Per online port,
/// under a bounded try-lock (never sleeps on the port mutex): mark offline,
/// FLUSH CACHE EXT (skipped under no-disk-write), STANDBY IMMEDIATE on
/// PowerOff only (not a media write, so sent under no-disk-write too), then
/// stop the port. Prints `[ahci] shutdown quiesce ports=N flushed=F
/// standby=S`. Ports stay offline afterwards. Process context.
void AhciShutdownPrepare(::duetos::power::ShutdownKind kind);

/// Boot-time self-test: if any SATA drive is registered, read
/// LBA 0 and assert the 0x55AA boot signature at offset 510/511.
/// Matches the NVMe self-test contract so boot-log grep can
/// confirm every storage backend read-path works end-to-end.
/// No-op + log "skipped" if no SATA drive is registered.
void AhciSelfTest();

/// Surprise-removal sweep: for every online SATA port, read PxSSTS
/// and latch the port offline if its MMIO decode reads all-ones
/// (controller hot-unplugged) or its SATA link is no longer
/// established (drive unplugged). Called from the kernel heartbeat
/// so a drive yanked while idle is noticed within one beat instead
/// of only at the next I/O. Silent when every port is healthy.
void AhciHealthPoll();

// -------------------------------------------------------------
// Live hot-unplug detach + re-attach recovery (Wave 19).
// -------------------------------------------------------------

enum class AhciHotplugAction : u8
{
    None = 0,
    Detach,
    Reattach,
};

/// True when a freshly read PxSSTS register indicates valid MMIO decode
/// and an established SATA PHY link (DET == 0x3).
constexpr bool AhciSstsLinkUp(u32 ssts)
{
    return ssts != 0xFFFFFFFFu && (ssts & 0xFu) == 0x3u;
}

/// True when a freshly read PxSIG register identifies a SATA disk.
constexpr bool AhciSigIsSata(u32 sig)
{
    return sig == 0x00000101u;
}

/// Pure transition classifier for AHCI hot-unplug / hot-reattach polling.
constexpr AhciHotplugAction AhciEvaluateHotplugTransition(bool was_online, u32 ssts, u32 sig)
{
    if (was_online && !AhciSstsLinkUp(ssts))
        return AhciHotplugAction::Detach;
    if (!was_online && AhciSstsLinkUp(ssts) && AhciSigIsSata(sig))
        return AhciHotplugAction::Reattach;
    return AhciHotplugAction::None;
}

/// Cleanly detach SATA port `port_idx`: halt PxCMD.ST/FRE, unregister its
/// block handle (invalidating owned-region/write-guard entries and child
/// partitions), retain per-port DMA tables for fast re-attach, and mark the
/// port offline/detached. Idempotent: returns false if not found or already
/// detached.
bool AhciHandlePortDetach(u32 port_idx);

/// Re-attach SATA port `port_idx`: verify PxSSTS link-up + SATA signature,
/// reuse or allocate per-port DMA scratch tables, program PxCLB/PxFB,
/// re-start PxCMD.FRE/ST, re-run ATA IDENTIFY, and re-register a live block
/// handle via `BlockDeviceReattach`. Safe to call while offline -> online.
bool AhciReattachPort(u32 port_idx);

/// Live hotplug poll: detaches vanished ports and re-attaches detached or
/// newly-plugged SATA ports whose link has come back up. Safe no-op during
/// S3 suspend or before `AhciInit`.
void AhciHotplugPoll();

// -------------------------------------------------------------
// Real-hardware AHCI pure freestanding helpers (Wave 23).
// -------------------------------------------------------------

inline constexpr u32 kAhciIdentifyWords = 256u;
inline constexpr u32 kAhciMinSectorBytes = 512u;
inline constexpr u32 kAhciMaxSectorBytes = 4096u;

inline constexpr u32 kAhciCapSss = 1u << 27u;  // Supports Staggered Spin-Up
inline constexpr u32 kAhciCapS64a = 1u << 31u; // Supports 64-bit Addressing
inline constexpr u32 kAhciCmdSud = 1u << 1u;   // Spin-Up Device
inline constexpr u32 kAhciCmdPod = 1u << 2u;   // Power On Device

struct AhciIdentifyGeometry
{
    u64 sector_count;
    u32 logical_sector_size;
    u32 physical_sector_size;
    bool lba48_supported;
    bool is_4kn;
    bool is_512e;
    bool valid;
};

inline constexpr u64 kAhciLba48Limit = 1ULL << 48u;

/// Overflow-safe LBA48 transfer bounds check: requires `count > 0`,
/// `sector_count` in `(0, kAhciLba48Limit]`, and `[lba, lba + count)` within
/// both `sector_count` and `[0, kAhciLba48Limit)`. Prevents 48-bit FIS
/// truncation from aliasing high LBAs onto low sectors (e.g. LBA 2^48 -> 0).
constexpr bool AhciLba48RangeValid(u64 lba, u64 count, u64 sector_count)
{
    if (count == 0u || sector_count == 0u || sector_count > kAhciLba48Limit)
        return false;
    if (lba >= kAhciLba48Limit || count > kAhciLba48Limit - lba)
        return false;
    if (lba > sector_count || count > sector_count - lba)
        return false;
    return true;
}

/// Most bytes one READ/WRITE DMA EXT carries; longer requests are split. One
/// PRDT entry can describe 4 MiB; 1 MiB already makes the per-command overhead
/// small and keeps one command far inside the 30 s command budget.
inline constexpr u32 kAhciMaxXferBytes = 1024u * 1024u;

/// Sectors per command for a drive with `sector_size`-byte logical sectors:
/// the byte cap, and never more than the 16-bit FIS count field can say
/// without reaching its "0 means 65536" encoding. 0 for a bad sector size.
constexpr u32 AhciMaxSectorsPerXfer(u32 sector_size)
{
    if (sector_size == 0u)
        return 0u;
    const u32 sectors = kAhciMaxXferBytes / sector_size;
    return (sectors > 0xFFFFu) ? 0xFFFFu : sectors;
}

// AHCI 1.3.1 sec 3.1: Generic Host Control spans 0x00..0x2B (44 bytes); port
// register banks begin at 0x100 with 0x80 stride (up to 32 ports).
inline constexpr u64 kAhciBar5MinHeaderBytes = 0x2Cu;
inline constexpr u64 kAhciBar5PortsBase = 0x100ULL;
inline constexpr u64 kAhciBar5PortStride = 0x80ULL;

/// True iff ABAR (BAR5) covers the AHCI Generic Host Control register block.
constexpr bool AhciBar5HeaderSizeValid(u64 bar5_size)
{
    return bar5_size >= kAhciBar5MinHeaderBytes;
}

/// True iff ABAR (BAR5) covers the complete 0x80-byte register bank for port
/// `port_idx` (`0..31`).
constexpr bool AhciBar5PortInRange(u64 bar5_size, u32 port_idx)
{
    if (port_idx >= 32u)
        return false;
    const u64 end = kAhciBar5PortsBase + (static_cast<u64>(port_idx) + 1ULL) * kAhciBar5PortStride;
    return bar5_size >= end;
}

// Value-encoded AHCI block cookie: `(cookie_gen << 16) | (slot_idx << 8) | 0xA5`.
// Bit 0 is always 1 (never nullptr or an aligned Port* pointer) so stale
// cookies from before detach/teardown fail closed under p.lock.
inline constexpr u64 kAhciPortCookieTag = 0xA5ULL;

constexpr u64 AhciPortCookieEncode(u32 slot_idx, u32 cookie_gen)
{
    if (slot_idx >= 32u || cookie_gen == 0u)
        return 0ULL;
    return (static_cast<u64>(cookie_gen) << 16u) | (static_cast<u64>(slot_idx) << 8u) | kAhciPortCookieTag;
}

constexpr bool AhciPortCookieDecode(u64 raw, u32* out_slot_idx, u32* out_gen)
{
    if ((raw & 0xFFULL) != kAhciPortCookieTag)
        return false;
    const u32 slot_idx = static_cast<u32>((raw >> 8u) & 0xFFu);
    const u32 gen = static_cast<u32>((raw >> 16u) & 0xFFFFFFFFu);
    if (slot_idx >= 32u || gen == 0u)
        return false;
    if (out_slot_idx != nullptr)
        *out_slot_idx = slot_idx;
    if (out_gen != nullptr)
        *out_gen = gen;
    return true;
}

/// Parse ATA IDENTIFY DEVICE (256 x little-endian u16 words) per ACS-4 §7.13.6.
/// Decodes LBA48/LBA28 sector count and Word 106 / Words 117..118 logical and
/// physical sector geometry (512n, 512e, and 4Kn native 4096-byte sectors).
/// Fails closed (returns false, `out->valid = false`) on null input, zero
/// sector count, or malformed Word 106 bit-12 logical sector size outside
/// power-of-two [512..4096].
inline bool AhciParseIdentifyGeometry(const u16 words[kAhciIdentifyWords], AhciIdentifyGeometry* out)
{
    if (out != nullptr)
    {
        *out = AhciIdentifyGeometry{};
    }
    if (words == nullptr || out == nullptr)
    {
        return false;
    }

    const u64 lba48 = static_cast<u64>(words[100]) | (static_cast<u64>(words[101]) << 16u) |
                      (static_cast<u64>(words[102]) << 32u) | (static_cast<u64>(words[103]) << 48u);
    const u64 lba28 = static_cast<u64>(words[60]) | (static_cast<u64>(words[61]) << 16u);
    const bool lba48_bit = (words[83] & (1u << 10u)) != 0u;
    const u64 sector_count = (lba48 != 0u) ? lba48 : lba28;
    if (sector_count == 0u || sector_count > kAhciLba48Limit)
    {
        return false;
    }

    const u16 w106 = words[106];
    const bool w106_valid = ((w106 & 0xC000u) == 0x4000u);
    u32 logical_bytes = kAhciMinSectorBytes;
    if (w106_valid && ((w106 & (1u << 12u)) != 0u))
    {
        const u32 logical_words = static_cast<u32>(words[117]) | (static_cast<u32>(words[118]) << 16u);
        if (logical_words < (kAhciMinSectorBytes / 2u) || logical_words > (kAhciMaxSectorBytes / 2u))
        {
            return false;
        }
        const u32 bytes = logical_words * 2u;
        if ((bytes & (bytes - 1u)) != 0u)
        {
            return false;
        }
        logical_bytes = bytes;
    }

    u32 physical_bytes = logical_bytes;
    if (w106_valid && ((w106 & (1u << 13u)) != 0u))
    {
        const u32 exp = static_cast<u32>(w106 & 0x0Fu);
        if (exp <= 8u)
        {
            const u64 phys = static_cast<u64>(logical_bytes) << exp;
            if (phys <= 65536ULL)
            {
                physical_bytes = static_cast<u32>(phys);
            }
        }
    }

    out->sector_count = sector_count;
    out->logical_sector_size = logical_bytes;
    out->physical_sector_size = physical_bytes;
    out->lba48_supported = lba48_bit || (lba48 != 0u);
    out->is_4kn = (logical_bytes == kAhciMaxSectorBytes);
    out->is_512e = (logical_bytes == kAhciMinSectorBytes && physical_bytes >= kAhciMaxSectorBytes);
    out->valid = true;
    return true;
}

/// True when HBA advertises Staggered Spin-Up (`CAP.SSS`) and the port either
/// has not yet asserted `PxCMD.SUD | PxCMD.POD` or its PHY link is not yet up.
constexpr bool AhciNeedsStaggeredSpinup(u32 hba_cap, u32 port_cmd, u32 port_ssts)
{
    if ((hba_cap & kAhciCapSss) == 0u)
    {
        return false;
    }
    const bool powered_and_spun = (port_cmd & (kAhciCmdSud | kAhciCmdPod)) == (kAhciCmdSud | kAhciCmdPod);
    return !powered_and_spun || !AhciSstsLinkUp(port_ssts);
}

/// Validate that a physical DMA buffer range `[phys_addr, phys_addr + byte_len)`
/// is addressable by an AHCI controller given `CAP.S64A` (`supports_64bit_dma`).
constexpr bool AhciDmaAddrSupported(u64 phys_addr, u64 byte_len, bool supports_64bit_dma)
{
    if (phys_addr == 0u || byte_len == 0u)
    {
        return false;
    }
    if (byte_len > (~0ULL - phys_addr))
    {
        return false;
    }
    if (!supports_64bit_dma && (phys_addr + byte_len) > 0x100000000ULL)
    {
        return false;
    }
    return true;
}

/// Fail-closed write-mutation policy helper for `no-disk-write=1`.
constexpr bool AhciWriteMutationAllowed(bool no_disk_write_enabled)
{
    return !no_disk_write_enabled;
}

// -------------------------------------------------------------
// Wave 25: SATA NCQ (READ/WRITE FPDMA QUEUED) FIS builder,
// 32-slot NCQ tag-bitmap tracker, and PxSSTS/PxSERR hotplug
// & COMRESET recovery planner.
// -------------------------------------------------------------

inline constexpr u8 kAhciFisTypeRegH2d = 0x27u;
inline constexpr u8 kAtaCmdReadFpdmaQueued = 0x60u;
inline constexpr u8 kAtaCmdWriteFpdmaQueued = 0x61u;
inline constexpr u8 kAtaCmdReadLogExt = 0x2Fu;
inline constexpr u8 kAtaLogNcqCommandError = 0x10u;

inline constexpr u32 kAhciCapSncq = 1u << 30u; // Supports Native Command Queuing
inline constexpr u32 kAhciNcqMaxSlots = 32u;

inline constexpr u32 kAhciSstsDetMask = 0x0Fu;
inline constexpr u32 kAhciSstsDetNone = 0x0u;
inline constexpr u32 kAhciSstsDetPresentNoPhy = 0x1u;
inline constexpr u32 kAhciSstsDetEstablished = 0x3u;
inline constexpr u32 kAhciSstsDetOffline = 0x4u;

inline constexpr u32 kAhciSstsIpmActive = 0x1u;
inline constexpr u32 kAhciSstsIpmPartial = 0x2u;
inline constexpr u32 kAhciSstsIpmSlumber = 0x6u;
inline constexpr u32 kAhciSstsIpmDevSleep = 0x8u;

inline constexpr u32 kAhciSerrErrPersistent = 1u << 9u;     // ERR.C
inline constexpr u32 kAhciSerrErrProtocol = 1u << 10u;      // ERR.P
inline constexpr u32 kAhciSerrErrInternal = 1u << 11u;      // ERR.E
inline constexpr u32 kAhciSerrDiagPhyRdyChange = 1u << 16u; // DIAG.N
inline constexpr u32 kAhciSerrDiagCommWake = 1u << 18u;     // DIAG.W
inline constexpr u32 kAhciSerrDiagExchanged = 1u << 26u;    // DIAG.X
inline constexpr u32 kAhciSerrFatalMask = kAhciSerrErrPersistent | kAhciSerrErrProtocol | kAhciSerrErrInternal;

/// 20-byte SATA Register Host-to-Device FIS (0x27) encoded for NCQ FPDMA
/// commands (all u8 fields: exact 20-byte wire layout without packed extensions).
struct AhciNcqFis
{
    u8 fis_type; // 0x27 (Register H2D)
    u8 pmport_c; // bit 7 = Command (1), bits 3:0 = PM port
    u8 command;  // 0x60 READ_FPDMA_QUEUED or 0x61 WRITE_FPDMA_QUEUED
    u8 featurel; // Sector Count [7:0] (NCQ puts sector count in Features!)
    u8 lba0;     // LBA [7:0]
    u8 lba1;     // LBA [15:8]
    u8 lba2;     // LBA [23:16]
    u8 device;   // bit 6 = 1 (LBA mode), bit 7 = FUA
    u8 lba3;     // LBA [31:24]
    u8 lba4;     // LBA [39:32]
    u8 lba5;     // LBA [47:40]
    u8 featureh; // Sector Count [15:8]
    u8 countl;   // bits 7:3 = NCQ Tag (0..31), bits 2:0 = 0
    u8 counth;   // bits 7:6 = Priority (0..2), bits 5:0 = 0
    u8 icc;
    u8 control;
    u8 reserved[4];
};
static_assert(sizeof(AhciNcqFis) == 20u, "SATA Register H2D FIS must be 20 bytes");

namespace detail
{

inline constexpr u32 AhciPopcount32(u32 v)
{
    u32 count = 0u;
    while (v != 0u)
    {
        v &= (v - 1u);
        ++count;
    }
    return count;
}

} // namespace detail

/// Build a 20-byte SATA NCQ Register H2D FIS (`READ_FPDMA_QUEUED` 0x60 or
/// `WRITE_FPDMA_QUEUED` 0x61) per ACS-4 §7.26 / §7.60.
/// Strictly refuses (returns false, zeroes `*out_fis`) when:
///   - `is_write` is true and `no_disk_write` is active,
///   - `out_fis == nullptr`, `tag >= 32`, `sector_count == 0`,
///   - `pm_port > 15` or `priority > 2`,
///   - LBA exceeds 48-bit range or `[lba, lba + sector_count)` overflows
///     `drive_sector_count` (when `drive_sector_count != 0`).
inline bool AhciBuildNcqFis(bool is_write, u8 tag, u64 lba, u16 sector_count, bool no_disk_write, AhciNcqFis* out_fis,
                            u64 drive_sector_count = 0u, bool fua = false, u8 priority = 0u, u8 pm_port = 0u)
{
    if (out_fis != nullptr)
    {
        *out_fis = AhciNcqFis{};
    }
    if (out_fis == nullptr)
    {
        return false;
    }
    if (is_write && !AhciWriteMutationAllowed(no_disk_write))
    {
        return false;
    }
    if (tag >= kAhciNcqMaxSlots || sector_count == 0u || pm_port > 0x0Fu || priority > 2u)
    {
        return false;
    }
    if (lba >= kAhciLba48Limit || static_cast<u64>(sector_count) > (kAhciLba48Limit - lba))
    {
        return false;
    }
    if (drive_sector_count != 0u &&
        (lba >= drive_sector_count || static_cast<u64>(sector_count) > (drive_sector_count - lba)))
    {
        return false;
    }

    out_fis->fis_type = kAhciFisTypeRegH2d;
    out_fis->pmport_c = static_cast<u8>(0x80u | (pm_port & 0x0Fu));
    out_fis->command = is_write ? kAtaCmdWriteFpdmaQueued : kAtaCmdReadFpdmaQueued;
    out_fis->featurel = static_cast<u8>(sector_count & 0xFFu);
    out_fis->lba0 = static_cast<u8>(lba & 0xFFu);
    out_fis->lba1 = static_cast<u8>((lba >> 8u) & 0xFFu);
    out_fis->lba2 = static_cast<u8>((lba >> 16u) & 0xFFu);
    out_fis->device = static_cast<u8>(0x40u | (fua ? 0x80u : 0x00u));
    out_fis->lba3 = static_cast<u8>((lba >> 24u) & 0xFFu);
    out_fis->lba4 = static_cast<u8>((lba >> 32u) & 0xFFu);
    out_fis->lba5 = static_cast<u8>((lba >> 40u) & 0xFFu);
    out_fis->featureh = static_cast<u8>((sector_count >> 8u) & 0xFFu);
    out_fis->countl = static_cast<u8>((tag & 0x1Fu) << 3u);
    out_fis->counth = static_cast<u8>((priority & 0x03u) << 6u);
    out_fis->icc = 0u;
    out_fis->control = 0u;
    return true;
}

/// Build a 20-byte Register H2D FIS for `READ LOG EXT` (0x2F) Log Page 0x10
/// (NCQ Command Error Log, 1 sector) used to clear a queued error condition.
inline bool AhciBuildNcqErrorLogFis(AhciNcqFis* out_fis, u8 pm_port = 0u)
{
    if (out_fis == nullptr || pm_port > 0x0Fu)
    {
        return false;
    }
    *out_fis = AhciNcqFis{};
    out_fis->fis_type = kAhciFisTypeRegH2d;
    out_fis->pmport_c = static_cast<u8>(0x80u | (pm_port & 0x0Fu));
    out_fis->command = kAtaCmdReadLogExt;
    out_fis->lba0 = kAtaLogNcqCommandError; // Log Address = 0x10
    out_fis->device = 0x40u;
    out_fis->countl = 1u; // 1 x 512-byte page
    return true;
}

/// Freestanding 32-slot SATA NCQ tag-bitmap tracker mirroring `PxSACT`.
/// Manages round-robin tag allocation, `PxSACT` completion matching, NCQ
/// error-log fencing/clear, timeout abort, and fail-closed `no-disk-write`
/// refusal on write FIS construction.
struct AhciNcqTracker
{
    u32 active_mask;
    u32 error_mask;
    u32 max_slots;
    u8 next_hint;
    u8 last_failed_tag;
    bool last_failed_tag_valid;
    bool error_log_pending;
    bool no_disk_write;

    u64 slot_lba[kAhciNcqMaxSlots];
    u16 slot_sectors[kAhciNcqMaxSlots];
    bool slot_is_write[kAhciNcqMaxSlots];
    u64 slot_submit_ms[kAhciNcqMaxSlots];

    u64 completed_count;
    u64 aborted_count;
    u64 timeout_count;
    u64 write_refused_count;

    void Init(u32 queue_depth = kAhciNcqMaxSlots, bool no_disk_write_enabled = false)
    {
        active_mask = 0u;
        error_mask = 0u;
        if (queue_depth == 0u)
        {
            max_slots = 1u;
        }
        else if (queue_depth > kAhciNcqMaxSlots)
        {
            max_slots = kAhciNcqMaxSlots;
        }
        else
        {
            max_slots = queue_depth;
        }
        next_hint = 0u;
        last_failed_tag = 0u;
        last_failed_tag_valid = false;
        error_log_pending = false;
        no_disk_write = no_disk_write_enabled;
        for (u32 i = 0u; i < kAhciNcqMaxSlots; ++i)
        {
            slot_lba[i] = 0u;
            slot_sectors[i] = 0u;
            slot_is_write[i] = false;
            slot_submit_ms[i] = 0u;
        }
        completed_count = 0u;
        aborted_count = 0u;
        timeout_count = 0u;
        write_refused_count = 0u;
    }

    void SetNoDiskWrite(bool enable) { no_disk_write = enable; }

    u32 InFlightCount() const { return detail::AhciPopcount32(active_mask); }

    bool IsSlotActive(u8 tag) const
    {
        return (tag < max_slots) && ((active_mask & (1u << static_cast<u32>(tag))) != 0u);
    }

    bool Allocate(bool is_write, u64 lba, u16 sector_count, u64 now_ms, u8* out_tag, AhciNcqFis* out_fis = nullptr,
                  u64 drive_sector_count = 0u, bool fua = false, u8 priority = 0u, u8 pm_port = 0u)
    {
        if (out_tag != nullptr)
        {
            *out_tag = 0u;
        }
        if (out_fis != nullptr)
        {
            *out_fis = AhciNcqFis{};
        }
        if (out_tag == nullptr || max_slots == 0u || max_slots > kAhciNcqMaxSlots || error_log_pending)
        {
            return false;
        }
        if (is_write && !AhciWriteMutationAllowed(no_disk_write))
        {
            ++write_refused_count;
            return false;
        }

        // Find a free slot starting from `next_hint`.
        u32 chosen = kAhciNcqMaxSlots;
        for (u32 step = 0u; step < max_slots; ++step)
        {
            const u32 cand = (static_cast<u32>(next_hint) + step) % max_slots;
            if ((active_mask & (1u << cand)) == 0u)
            {
                chosen = cand;
                break;
            }
        }
        if (chosen >= max_slots)
        {
            return false;
        }

        AhciNcqFis fis{};
        if (!AhciBuildNcqFis(is_write, static_cast<u8>(chosen), lba, sector_count, no_disk_write, &fis,
                             drive_sector_count, fua, priority, pm_port))
        {
            return false;
        }

        active_mask |= (1u << chosen);
        slot_lba[chosen] = lba;
        slot_sectors[chosen] = sector_count;
        slot_is_write[chosen] = is_write;
        slot_submit_ms[chosen] = now_ms;
        next_hint = static_cast<u8>((chosen + 1u) % max_slots);

        *out_tag = static_cast<u8>(chosen);
        if (out_fis != nullptr)
        {
            *out_fis = fis;
        }
        return true;
    }

    /// Reconcile hardware `PxSACT` against tracked `active_mask`. Every bit
    /// set in `active_mask` that has cleared in `hw_sact` has completed.
    /// Returns the bitmask of newly completed slots.
    u32 CompleteBySact(u32 hw_sact)
    {
        const u32 done = active_mask & ~hw_sact;
        if (done == 0u)
        {
            return 0u;
        }
        active_mask &= ~done;
        for (u32 i = 0u; i < kAhciNcqMaxSlots; ++i)
        {
            if ((done & (1u << i)) != 0u)
            {
                slot_lba[i] = 0u;
                slot_sectors[i] = 0u;
                slot_is_write[i] = false;
                slot_submit_ms[i] = 0u;
            }
        }
        completed_count += static_cast<u64>(detail::AhciPopcount32(done));
        return done;
    }

    bool CompleteSlot(u8 tag)
    {
        if (!IsSlotActive(tag))
        {
            return false;
        }
        const u32 bit = 1u << static_cast<u32>(tag);
        active_mask &= ~bit;
        slot_lba[tag] = 0u;
        slot_sectors[tag] = 0u;
        slot_is_write[tag] = false;
        slot_submit_ms[tag] = 0u;
        ++completed_count;
        return true;
    }

    /// Latch an NCQ TFES / queued error: blocks new allocations until
    /// `ClearErrorLog` or `AbortAll` completes port recovery.
    u32 OnNcqError(u32 hw_sact)
    {
        error_log_pending = true;
        error_mask = active_mask | (hw_sact & active_mask);
        return error_mask;
    }

    /// Complete `READ LOG EXT (0x10)` recovery: clears the error-log fence and
    /// aborts all affected in-flight tags so the caller can retry non-failed I/Os.
    /// Returns the bitmask of slots cleared from `active_mask`.
    u32 ClearErrorLog(u8 failed_tag, bool failed_tag_valid)
    {
        const u32 cleared = active_mask;
        last_failed_tag = (failed_tag_valid && failed_tag < kAhciNcqMaxSlots) ? failed_tag : 0u;
        last_failed_tag_valid = failed_tag_valid && (failed_tag < kAhciNcqMaxSlots);
        active_mask = 0u;
        error_mask = 0u;
        error_log_pending = false;
        for (u32 i = 0u; i < kAhciNcqMaxSlots; ++i)
        {
            if ((cleared & (1u << i)) != 0u)
            {
                slot_lba[i] = 0u;
                slot_sectors[i] = 0u;
                slot_is_write[i] = false;
                slot_submit_ms[i] = 0u;
            }
        }
        aborted_count += static_cast<u64>(detail::AhciPopcount32(cleared));
        return cleared;
    }

    /// Detect and abort active slots whose elapsed age `now_ms - slot_submit_ms`
    /// is at least `timeout_ms`. Latches `error_log_pending = true` whenever any
    /// slot times out (SATA NCQ requires port stop + recovery after timeout).
    /// Returns the bitmask of timed-out slots.
    ///
    /// Ownership contract: a timed-out tag is dropped from `active_mask` here,
    /// but the HBA still owns it (PxSACT/PxCI bit set, PRDT/data buffer may
    /// still be DMA'd) until the port command engine is stopped (PxCMD.ST=0 and
    /// PxCMD.CR observed 0, AHCI 1.3.1 sec 6.2.2). The `error_log_pending` fence
    /// blocks tag reuse until `ClearErrorLog` / `AbortAll`; callers MUST stop the
    /// engine before calling either of those, and before releasing or reusing
    /// any DMA buffer or command-table slot belonging to the returned tags.
    u32 AbortTimedOut(u64 now_ms, u64 timeout_ms)
    {
        if (timeout_ms == 0u || active_mask == 0u)
        {
            return 0u;
        }
        u32 timed_out = 0u;
        for (u32 i = 0u; i < max_slots && i < kAhciNcqMaxSlots; ++i)
        {
            const u32 bit = 1u << i;
            if ((active_mask & bit) == 0u)
            {
                continue;
            }
            if (now_ms >= slot_submit_ms[i] && (now_ms - slot_submit_ms[i]) >= timeout_ms)
            {
                timed_out |= bit;
            }
        }
        if (timed_out != 0u)
        {
            active_mask &= ~timed_out;
            error_mask |= timed_out;
            error_log_pending = true;
            for (u32 i = 0u; i < kAhciNcqMaxSlots; ++i)
            {
                if ((timed_out & (1u << i)) != 0u)
                {
                    slot_lba[i] = 0u;
                    slot_sectors[i] = 0u;
                    slot_is_write[i] = false;
                    slot_submit_ms[i] = 0u;
                }
            }
            const u64 n = static_cast<u64>(detail::AhciPopcount32(timed_out));
            timeout_count += n;
            aborted_count += n;
        }
        return timed_out;
    }

    /// Abort every in-flight slot (e.g. surprise removal or COMRESET recovery).
    u32 AbortAll()
    {
        const u32 aborted = active_mask;
        active_mask = 0u;
        error_mask = 0u;
        error_log_pending = false;
        for (u32 i = 0u; i < kAhciNcqMaxSlots; ++i)
        {
            slot_lba[i] = 0u;
            slot_sectors[i] = 0u;
            slot_is_write[i] = false;
            slot_submit_ms[i] = 0u;
        }
        aborted_count += static_cast<u64>(detail::AhciPopcount32(aborted));
        return aborted;
    }
};

enum class AhciPortRecoveryAction : u8
{
    None = 0,
    WakeFromLowPower,
    AbortAndDetach,
    AbortAndComreset,
    ReprobeAndAttach,
};

/// Decoded AHCI `PxSSTS`/`PxSERR` port link state and recovery plan for
/// hotplug, surprise-removal, fatal PHY error, and low-power wake handling.
struct AhciPortLinkEvent
{
    u8 det;
    u8 spd;
    u8 ipm;
    bool mmio_gone;
    bool link_up;
    bool phy_active;
    bool phyrdy_changed;
    bool device_exchanged;
    bool fatal_serr;
    bool abort_in_flight;
    bool stop_cmd_engine;
    bool issue_comreset;
    bool clear_serr_rw1c;
    u32 serr_clear_mask;
    u32 in_flight_abort_mask;
    AhciPortRecoveryAction action;
};

/// Decode `PxSSTS` (DET/SPD/IPM) and `PxSERR` (DIAG.N/X, ERR.C/P/E) into a
/// concrete state transition & recovery plan (`AhciPortLinkEvent`), including
/// graceful in-flight abort and COMRESET guidance.
constexpr AhciPortLinkEvent AhciEvaluatePortLinkEvent(bool was_online, u32 ssts, u32 serr, u32 in_flight_mask)
{
    AhciPortLinkEvent ev{};
    if (ssts == 0xFFFFFFFFu)
    {
        ev.det = 0x0Fu;
        ev.spd = 0x0Fu;
        ev.ipm = 0x0Fu;
        ev.mmio_gone = true;
        if (was_online || in_flight_mask != 0u)
        {
            ev.abort_in_flight = (in_flight_mask != 0u);
            ev.in_flight_abort_mask = in_flight_mask;
            ev.action = AhciPortRecoveryAction::AbortAndDetach;
        }
        return ev;
    }

    ev.det = static_cast<u8>(ssts & kAhciSstsDetMask);
    ev.spd = static_cast<u8>((ssts >> 4u) & 0x0Fu);
    ev.ipm = static_cast<u8>((ssts >> 8u) & 0x0Fu);
    ev.link_up = (ev.det == kAhciSstsDetEstablished);
    ev.phy_active = ev.link_up && (ev.ipm == kAhciSstsIpmActive);

    const u32 serr_valid = (serr == 0xFFFFFFFFu) ? 0u : serr;
    ev.phyrdy_changed = (serr_valid & kAhciSerrDiagPhyRdyChange) != 0u;
    ev.device_exchanged = (serr_valid & kAhciSerrDiagExchanged) != 0u;
    ev.fatal_serr = (serr_valid & kAhciSerrFatalMask) != 0u;
    ev.clear_serr_rw1c = (serr_valid != 0u);
    ev.serr_clear_mask = serr_valid;

    if (was_online)
    {
        if (ev.det == kAhciSstsDetNone || ev.det == kAhciSstsDetOffline)
        {
            ev.abort_in_flight = (in_flight_mask != 0u);
            ev.in_flight_abort_mask = in_flight_mask;
            ev.stop_cmd_engine = true;
            ev.action = AhciPortRecoveryAction::AbortAndDetach;
        }
        else if (ev.det == kAhciSstsDetPresentNoPhy || ev.device_exchanged || ev.fatal_serr)
        {
            ev.abort_in_flight = (in_flight_mask != 0u);
            ev.in_flight_abort_mask = in_flight_mask;
            ev.stop_cmd_engine = true;
            ev.issue_comreset = true;
            ev.action = AhciPortRecoveryAction::AbortAndComreset;
        }
        else if (ev.link_up && !ev.phy_active)
        {
            ev.action = AhciPortRecoveryAction::WakeFromLowPower;
        }
    }
    else
    {
        if (ev.phy_active && !ev.fatal_serr)
        {
            ev.action = AhciPortRecoveryAction::ReprobeAndAttach;
        }
        else if (ev.det == kAhciSstsDetPresentNoPhy)
        {
            ev.abort_in_flight = (in_flight_mask != 0u);
            ev.in_flight_abort_mask = in_flight_mask;
            ev.stop_cmd_engine = true;
            ev.issue_comreset = true;
            ev.action = AhciPortRecoveryAction::AbortAndComreset;
        }
        else if (ev.link_up && !ev.phy_active)
        {
            ev.action = AhciPortRecoveryAction::WakeFromLowPower;
        }
    }

    return ev;
}

/// Apply an `AhciPortLinkEvent` to an `AhciNcqTracker`, aborting all in-flight
/// NCQ slots gracefully when `ev.abort_in_flight` is set. Returns the aborted
/// slot bitmask.
inline u32 AhciApplyPortLinkEvent(AhciNcqTracker* tracker, const AhciPortLinkEvent& ev)
{
    if (tracker == nullptr || !ev.abort_in_flight)
    {
        return 0u;
    }
    return tracker->AbortAll();
}

// -------------------------------------------------------------
// Panic-time surface — mirrors NVMe's contract.
//
// The panic path falls back to AHCI when NVMe isn't available
// (no NVMe controller, or the namespace failed to come up).
// Reserved LBA range comes ONLY from a DuetOS-owned GPT partition
// (GptFindCrashDumpRegion + GptCrashDumpRegionSane). There is no
// tail-of-drive fallback — see nvme.h for the rationale.
// -------------------------------------------------------------

inline constexpr u64 kAhciDumpReservedSectors = 8192; // 4 MiB at 512B sectors

/// Completions, over all ports since boot, that a waiter found only by its
/// timeout because no interrupt arrived. Stays 0 on a healthy interrupt path;
/// each one cost that request up to a timer tick. Shown by `lsblk`.
u64 AhciMissedIrqCompletions();

/// True iff at least one SATA port is online and registered.
bool AhciAvailable();

/// Sector size of the first online port's drive (512 or 4096 for 4Kn).
/// 0 if no drive online.
u32 AhciNamespaceSectorSize();

/// Sector count of the first online port's drive. 0 if no drive
/// online.
u64 AhciNamespaceSectorCount();

/// First LBA of the reserved crash-dump region on the first online
/// port's drive — the start of a DuetOS-owned kDuetCrashDumpTypeGuid
/// partition, bounds-checked sane. 0 when no drive online OR no
/// owned/sane region exists; a 0 return means "skip disk persistence".
u64 AhciDumpReservedLba();

/// Write `len` bytes to the reserved crash-dump region on the
/// first online port. Same contract as NvmePanicWriteDump:
/// polled, no allocations, no scheduler dependencies — safe to
/// call from panic / trap context. Returns true iff every chunk
/// completed without error.
bool AhciPanicWriteDump(const u8* bytes, u64 len);

/// True iff the most recent AhciPanicWriteDump call succeeded.
bool AhciPanicWriteSucceededLast();

/// Number of bytes the most recent AhciPanicWriteDump landed.
u64 AhciPanicLastWriteBytes();

/// True iff the most recent AhciPanicWriteDump call skipped the persist
/// because the port lock was held elsewhere (ring-3 crash dump on a live
/// system; DP-12). Same contract as NvmePanicLastWriteDeviceBusy.
bool AhciPanicLastWriteDeviceBusy();

} // namespace duetos::drivers::storage
