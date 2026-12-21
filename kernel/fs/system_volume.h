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
 * When it runs: a selection (record or legacy) is only ever MADE at the end
 * of a probe-all pass, which sees every registered block device; a single
 * Fat32Probe that adopts a new owned volume re-runs the decision too, but
 * there it can only revoke an existing selection, fill in a missing ESP,
 * or defer to the next probe-all pass. Boot runs probe-all once storage is
 * up; from the end of device bring-up the "sysvol-settle" task runs a late
 * storage pass every 0.5 s until 30 s after the last block registration
 * (5 min at most; SystemVolumeSettleStart).
 * After the window: new-volume transitions are FROZEN
 * (SystemVolumeFreezeSelection) -- no select, no contradiction-revoke, no
 * ESP fill; a selected volume that vanishes still revokes. The same task
 * becomes the hotplug watcher: every kSystemVolumeHotplugPollTicks it checks
 * for a non-RAM registry change and runs a late storage pass (GPT probe of
 * new whole disks, FAT32 probe of new devices) under the storage-pass mutex,
 * so a hot-plugged disk (NVMe / AHCI re-attach, USB mass storage) gets
 * partition views and FAT32 volumes. Those volumes are not mounted under
 * /disk/N (GAP in system_volume.cpp). The installer holds the same
 * storage-pass mutex from before its GPT write until it returns and works on
 * the partition views its GptProbeForGeneration registered (fs/installer.cpp),
 * so no pass probes or selects over a half-built install.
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
 *   - one matching System candidate otherwise: selected, at the end of a
 *     probe-all pass. Trust window: a self-consistent stick present while
 *     the real install's disk has not registered yet is selected until that
 *     disk is probed (then contradiction revokes it, below);
 *   - no record on any candidate (installs that predate this rule): legacy
 *     adoption, likewise only from a probe-all pass. Evidence-holding volumes must all sit on one disk (else
 *     nothing is selected); the system volume is the first candidate on
 *     that disk (the first candidate overall when no volume holds
 *     evidence), the ESP the first one there holding /boot/duetos-slot.cfg.
 *     Their records are written once (all or nothing) with a loud WARN.
 *     Trust on first use: a crafted volume present at that boot while the
 *     real disk has not enumerated yet is adopted until the real disk
 *     appears (then the selection is revoked, below). Sealing slice 4 binds
 *     the identity + install id into SEALKEY.DAT's authenticated metadata
 *     (security/seal_key.h): a crafted volume's key file opens only with
 *     this TPM's PCR policy or the operator's passphrase, so it can deny
 *     persistence but cannot supply accounts.
 * State (fat32_internal.h Fat32SelectionState): an unresolved decision is
 * re-made whenever another owned volume is adopted; a selection is never
 * re-pointed to a different volume. When a later volume contradicts it (a
 * second matching record, legacy evidence) or the selected volume vanishes
 * (forgotten, or its block device replaced: the device generation is part
 * of the selection), it is revoked: nothing is selected for the rest of the
 * registry generation. A selected ESP is held the same way (vanishing or
 * being contradicted revokes); a missing ESP may be filled in later.
 *
 * Context: kernel, task context (FAT32 I/O). Not for userland.
 */

namespace duetos::fs::fat32
{
struct Volume;
struct DirEntry;
} // namespace duetos::fs::fat32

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

/// Read `v`'s own SYSVOL.DAT. True only for a present, valid record whose
/// System role is set and whose recorded identity matches `v` as it is now
/// (the selection rule). Sealing (security/seal_boot.cpp) binds the install
/// root key to this identity + install id. Task context (FAT32 I/O).
bool SystemVolumeReadOwnRecord(const fat32::Volume* v, SystemVolumeRecord* out);

/// Outcome of SystemVolumeLookupRootFile.
enum class SystemFileLookup : u8
{
    Found,  ///< a regular file of that name is in the root directory
    Absent, ///< read up to a 0x00 end slot or an on-disk end-of-chain; no such name
    Error,  ///< any read failed, the chain is broken or too long, the name is a directory, or bad args
};

/// Look up one regular file in `v`'s ROOT directory, keeping "not there"
/// apart from "could not tell". Fat32LookupPath returns false for both a
/// miss and a failed directory read; the sealed files (security/seal_boot.cpp)
/// must not confuse them, or a transient read error reads as "no key file"
/// and provisioning runs over the real one. `name` is a single component (a
/// leading '/' is tolerated). Walks the directory itself, never the path
/// cache, and never through WalkDirChain (its single bool cannot keep a miss
/// apart from a failed walk): Absent only after a real end-of-directory
/// slot or a real end-of-chain marker; a failed FAT or cluster read, a free /
/// bad / out-of-range link, or a chain past kRootChainMaxClusters (64
/// clusters, or the 2 MiB / 65536 records a FAT directory may hold when that
/// is less, i.e. 32 clusters of 64 KiB) is Error. On
/// Found fills `*out`. Task context; takes the volume guard.
SystemFileLookup SystemVolumeLookupRootFile(const fat32::Volume* v, const char* name, fat32::DirEntry* out);

/// Installer entry point: write the records of a fresh install. `esp` gets
/// the Esp role; `system_fat32` (nullptr when the system partition is
/// DuetFS) gets the System role, otherwise the ESP carries both. One fresh
/// random install id binds them. Takes the SystemFileWriteScope itself.
/// False when an identity cannot be determined or a write fails.
bool SystemVolumeRecordInstall(const fat32::Volume* esp, const fat32::Volume* system_fat32);

/// Generation- and incarnation-pinned sibling of `SystemVolumeRecordInstall`:
/// pins each volume under its recursive volume guard and verifies `(handle,
/// block_generation, mount_incarnation)` before reading identity and writing
/// SYSVOL.DAT so a concurrent remount cannot redirect install records to
/// replacement media.
bool SystemVolumeRecordInstallPinned(const fat32::Volume* esp, u32 esp_handle, u32 esp_gen, u64 esp_incarnation,
                                     const fat32::Volume* system_fat32, u32 sys_handle, u32 sys_gen,
                                     u64 sys_incarnation);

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

/// True when DuetOS volumes exist but no system volume can be trusted this
/// boot: the latest decision was Ambiguous or NoMatch, or a selection was
/// revoked / its volume vanished. Consumers of the system files must then
/// report "unavailable, possible tampering", never "no store" (a crafted
/// stick could otherwise turn a detection into a silent first boot).
/// False when a system volume is selected or no DuetOS volume exists.
/// Lock-free; any context that may read FAT32 registry state.
bool SystemVolumeUnavailable();

/// Late storage pass: GPT-probe whole disks registered since the last
/// probe-all pass, FAT32-probe every new non-RAM block device
/// (fat32::Fat32ProbeNewBlockDevices), then one full selection pass, so a
/// disk that registered after the first probe-all is seen (and contradicts
/// or completes the selection). Quiet when nothing is new. It also notices a
/// selected system volume / ESP whose device vanished with no new adoption
/// (block unregister tells the FS nothing) and makes that run revoke.
/// Serialised with SystemVolumeStorageProbeAll by one storage-pass mutex
/// (GptProbe uses static scratch). Task context; never with FAT32 or GPT
/// locks held.
void SystemVolumeLateStoragePass();

/// GptProbeAllBlockDevices + fat32::Fat32ProbeAllBlockDevices under the same
/// storage-pass mutex: the deferred peexec= / elfexec= volume waits use it
/// so they never probe concurrently with the settle task. Task context.
void SystemVolumeStorageProbeAll();

/// RAII hold of the storage-pass mutex for a caller that runs its own GPT /
/// FAT32 probe-all (the boot thread's first storage probe) or must exclude
/// every pass for a while (the installer, for the whole install). Not recursive:
/// never call the two passes above inside it. Task context (sleeping lock).
class SystemVolumeStoragePassScope
{
  public:
    SystemVolumeStoragePassScope();
    ~SystemVolumeStoragePassScope();
    SystemVolumeStoragePassScope(const SystemVolumeStoragePassScope&) = delete;
    SystemVolumeStoragePassScope& operator=(const SystemVolumeStoragePassScope&) = delete;
};

/// Settle window for late storage. The boot settle task ("sysvol-settle")
/// runs a late storage pass every kSystemVolumeSettlePeriodTicks until
/// kSystemVolumeSettleQuietTicks after the last change of the non-RAM
/// block registry (a device registered, removed or replaced), and never
/// longer than kSystemVolumeSettleMaxTicks after it started. Ticks are
/// scheduler ticks (sched::kSchedTickNs, 100 Hz).
inline constexpr u64 kSystemVolumeSettlePeriodTicks = 50;  // 0.5 s
inline constexpr u64 kSystemVolumeSettleQuietTicks = 3000; // 30 s
inline constexpr u64 kSystemVolumeSettleMaxTicks = 30000;  // 5 min

/// Pure: the settle window is still open at `now`.
constexpr bool SystemVolumeSettleOpen(u64 start, u64 last_change, u64 now)
{
    return now - start < kSystemVolumeSettleMaxTicks && now - last_change < kSystemVolumeSettleQuietTicks;
}

/// Kernel: one late storage pass now, then spawn the settle task. Called
/// once at the end of device bring-up. Task context.
void SystemVolumeSettleStart();

/// Post-settle hotplug watcher poll period (1 s at 100 Hz).
inline constexpr u64 kSystemVolumeHotplugPollTicks = 100;

/// Freeze system-volume selection (one-way; task context — acquires the
/// sleeping selection mutex `g_selection_mutex`). Afterwards a new volume can
/// never select, contradict or fill the ESP: SystemVolumeSelect only revokes a
/// selection whose volume vanished, and otherwise returns the latched decision
/// unchanged. Called by the sysvol-settle task when the settle window closes;
/// host tests call it directly.
void SystemVolumeFreezeSelection();

/// True once SystemVolumeFreezeSelection has run. Lock-free.
bool SystemVolumeSelectionFrozen();

/// Callback run after a selection is revoked (the selected system volume or
/// ESP vanished or was contradicted), so a consumer that already read the
/// system files can re-publish its status as unavailable. Runs in the
/// selection run's task context (serialised, no FAT32 locks held); it may
/// sleep but must not probe storage. Registration is lock-free; up to
/// kSystemVolumeMaxRevokeHooks; false when full or `fn` is null.
using SystemVolumeRevokeHook = void (*)();
inline constexpr u32 kSystemVolumeMaxRevokeHooks = 4;
bool SystemVolumeOnRevoke(SystemVolumeRevokeHook fn);

} // namespace duetos::fs
