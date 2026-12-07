#pragma once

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
/// stops every online port's command engine and clears PCI Bus Master Enable
/// while retaining mapped HBA MMIO and per-port DMA scratch regions. Resume
/// re-enables GHC.AE and re-programs PxCLB/PxFB/FRE/ST over existing buffers
/// without calling `mm::MapMmio` or allocating DMA memory.
::duetos::power::SuspendVerdict AhciSuspendPrepare();
void AhciSuspendResume();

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
    if (sector_count == 0u)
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
// Panic-time surface — mirrors NVMe's contract.
//
// The panic path falls back to AHCI when NVMe isn't available
// (no NVMe controller, or the namespace failed to come up).
// Reserved LBA range comes ONLY from a DuetOS-owned GPT partition
// (GptFindCrashDumpRegion + GptCrashDumpRegionSane). There is no
// tail-of-drive fallback — see nvme.h for the rationale.
// -------------------------------------------------------------

inline constexpr u64 kAhciDumpReservedSectors = 8192; // 4 MiB at 512B sectors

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

} // namespace duetos::drivers::storage
