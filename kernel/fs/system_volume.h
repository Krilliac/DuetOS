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
 * the two volumes of one install. At boot, after the first FAT32 probe pass
 * that finds DuetOS volumes, SystemVolumeSelect() picks:
 *   - system: the one writable DuetOS-owned volume whose record carries the
 *     System role and whose recorded identity matches the volume itself;
 *   - ESP: the matching volume with the Esp role and the same install id.
 * Removable / fixed and probe order play no part (DuetOS may run from USB).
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
 *   - records exist but none matches: nothing is selected, loud WARN;
 *   - no record on any owned volume (installs that predate this rule):
 *     legacy migration adopts the first writable owned volume as system
 *     (and the first one holding /boot/duetos-slot.cfg as ESP), writes
 *     records for them once, and WARNs loudly. Trust on first use: a
 *     crafted volume present at that one boot with the real disk absent
 *     would be adopted. Sealing slice 4 binds the identity into the sealed
 *     key blob, which closes this.
 * The decision latches for the registry generation; volumes probed later
 * (hotplug) are never selected.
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
};

/// Run selection over the current FAT32 registry and latch the result
/// (fat32::Fat32SystemVolume() / Fat32EspVolume()). Called from
/// Fat32ProbeAllBlockDevices through the hook this TU registers at boot;
/// host tests call it directly.
SystemVolumeSelectResult SystemVolumeSelect();

} // namespace duetos::fs
