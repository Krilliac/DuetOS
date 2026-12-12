#pragma once

#include "util/types.h"

/*
 * DuetOS system-volume selection - which FAT32 volume holds the system files
 * (GUARD.DAT, TPMBASE.DAT, later SEALKEY.DAT / AUTH.DUE) and which is the ESP
 * of the same install (boot-slot record, grub.cfg, /EFI).
 *
 * The installer writes an install record, `SYSVOL.DAT`, to the root of the
 * system volume and of the ESP (one file when they are the same volume). The
 * record names the volume's own identity and a random install id shared by
 * the two volumes of one install. SystemVolumeSelect() considers writable
 * DuetOS-owned volumes that are not RAM disks ("candidates") and picks:
 *   - system: the one candidate whose record carries the System role and
 *     whose recorded identity matches the volume itself;
 *   - ESP: the matching candidate with the Esp role and the same install id.
 * Removable / fixed and probe order play no part (DuetOS may run from USB).
 * It runs after every FAT32 probe-all pass and after a single probe adopts
 * a new owned volume, so a device that enumerates late (USB, hotplug) is
 * still considered.
 * Any other marker-carrying volume is never the system volume or ESP: it
 * stays mountable and writable for ordinary files, its reserved paths stay
 * gated (fs/system_reserved.h), and nothing is ever read from them.
 *
 * Identity (how a record is tied to the volume it sits on):
 *   - GPT partition: the partition's unique GUID from the GPT entry. A copy
 *     of the record on another partition does not match. Forging needs a
 *     GPT entry with the same GUID, i.e. offline write access to a disk.
 *   - No partition table (superfloppy / whole-device FAT32; DuetOS has no
 *     MBR partition parser, so an MBR disk's partitions are never probed):
 *     no identity outside the filesystem exists. The volume serial is the
 *     fixed ownership marker 0xCAFEBABE, so the record's random install id
 *     is the only distinguishing value and it sits in the record itself:
 *     copying SYSVOL.DAT to another non-GPT stick forges it. Selection
 *     therefore prefers nothing: two matching candidates are ambiguous and
 *     select none. (MBR, when a parser lands: disk signature + start LBA.)
 *
 * Fail-closed rules:
 *   - two or more matching System candidates: nothing is selected, loud
 *     WARN (a crafted stick causes denial of persistence, never takeover);
 *   - one matching System candidate next to an UNRECORDED candidate holding
 *     legacy install evidence (/boot/duetos-slot.cfg, /boot/.duetos-installed,
 *     GUARD.DAT, TPMBASE.DAT): nothing is selected. A stick carrying its own
 *     self-consistent record must not win over a real install that predates
 *     records, in either probe order;
 *   - records exist but none matches: nothing is selected, loud WARN;
 *   - no record on any candidate (installs that predate this rule): legacy
 *     adoption, only from a probe-all pass (never from one device probing
 *     alone). Evidence-holding volumes must all sit on one disk (else
 *     nothing is selected); the system volume is the first candidate on
 *     that disk (the first candidate overall when no volume holds
 *     evidence), the ESP the first one there holding /boot/duetos-slot.cfg.
 *     Their records are written once (all or nothing) with a loud WARN.
 *     Trust on first use: a crafted volume present at that boot while the
 *     real disk has not enumerated yet is adopted until the real disk
 *     appears (then the selection is revoked, below). Sealing slice 4 binds
 *     the identity into the sealed key blob, which closes this.
 * State (fat32_internal.h Fat32SelectionState): an unresolved decision is
 * re-made whenever another owned volume is adopted; a selection is never
 * re-pointed to a different volume. When a later volume contradicts it (a
 * second matching record, legacy evidence) or the selected volume vanishes
 * (forgotten, or its block device replaced: the device generation is part
 * of the selection), it is revoked: nothing is selected for the rest of the
 * registry generation. A missing ESP may still be filled in later.
 *
 * Context: kernel, task context (FAT32 I/O). Not for userland.
 */

namespace duetos::fs::fat32
{
struct Volume;
}

namespace duetos::fs
{

/// On-disk install record (root file `SYSVOL.DAT`, 64 bytes, little-endian).
inline constexpr char kSystemVolumeRecordPath[] = "/SYSVOL.DAT";
inline constexpr char kSystemVolumeRecordStaging[] = "/SYSVOL.DAT.tmp";
inline constexpr u32 kSystemVolumeRecordBytes = 64;
inline constexpr u32 kSystemVolumeRecordVersion = 1;
inline constexpr u32 kSystemVolumeRoleSystem = 1u << 0;
inline constexpr u32 kSystemVolumeRoleEsp = 1u << 1;

enum class SystemVolumeIdKind : u32
{
    None = 0,
    GptPartition = 1,     // id = GPT partition unique GUID
    NoPartitionTable = 2, // id = zero; only the install id distinguishes
};

struct SystemVolumeIdentity
{
    SystemVolumeIdKind kind = SystemVolumeIdKind::None;
    u8 id[16] = {};
};

struct SystemVolumeRecord
{
    u32 roles = 0;
    SystemVolumeIdentity identity{};
    u8 install_id[16] = {};
};

/// Identity of `v` as it is now: the GPT partition GUID when `v` sits on a
/// GPT partition, NoPartitionTable for a whole-device volume, None when `v`
/// is a partition view no GPT record describes (cannot be identified).
SystemVolumeIdentity SystemVolumeIdentityOf(const fat32::Volume* v);

/// Serialise / parse the 64-byte record (magic "DUETSYSV", version, roles,
/// id kind, id, install id, CRC32). Parse rejects a bad magic, version,
/// CRC, empty role set or unknown id kind.
void SystemVolumeRecordEncode(const SystemVolumeRecord& rec, u8 out[kSystemVolumeRecordBytes]);
bool SystemVolumeRecordDecode(const u8* buf, u64 len, SystemVolumeRecord* out);

/// Installer entry point: write the records of a fresh install. `esp` gets
/// the Esp role; `system_fat32` (nullptr when the system partition is
/// DuetFS) gets the System role, otherwise the ESP carries both. One fresh
/// random install id binds them. Takes the SystemFileWriteScope itself.
/// False when an identity cannot be determined or a write fails.
bool SystemVolumeRecordInstall(const fat32::Volume* esp, const fat32::Volume* system_fat32);

/// Outcome of one selection pass (also logged).
enum class SystemVolumeSelectResult : u8
{
    NoOwnedVolumes, // nothing to decide yet; not latched
    Selected,       // a unique recorded system volume
    Migrated,       // legacy: no records anywhere, first owned adopted
    Ambiguous,      // two or more matching system records: none selected
    NoMatch,        // records exist, none matches its volume: none selected
    Deferred,       // legacy adoption waits for a probe-all pass: none selected
    Revoked,        // a selection was contradicted or vanished: none, for good
};

/// Run selection over the current FAT32 registry and publish the result
/// (fat32::Fat32SystemVolume() / Fat32EspVolume()). `full_pass`: called
/// after a probe of every registered device (legacy adoption allowed);
/// false after a single device was adopted. Called through the hook this TU
/// registers at boot; host tests call it directly. Serialised by fat32.cpp
/// (one run at a time). Task context only (FAT32 I/O).
SystemVolumeSelectResult SystemVolumeSelect(bool full_pass = true);

} // namespace duetos::fs
