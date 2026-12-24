#pragma once

#include "fs/installer_plan.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — disk installer orchestration, v0.
 *
 * Drives the destructive sequence that turns a blank block device
 * into a DuetOS install/staging layout:
 *
 *   1. Lay down a fresh GPT (PMBR + headers + entries)
 *   2. Format two FAT32 partitions (ESP + system)
 *   3. Reserve a tail crash-dump partition typed
 *      `kDuetCrashDumpTypeGuid` so the panic-time NVMe / AHCI dump
 *      path can find it via `GptFindCrashDumpRegion` instead of
 *      trusting the last 4 MiB of the namespace to be unused
 *   4. Stage BOOTX64.EFI (an embedded GRUB x86_64-efi image) at the
 *      UEFI removable-media path, stage the embedded kernel ELF into both
 *      A/B slots on the ESP with read-back validation, and persist the
 *      boot-slot state + generated grub.cfg (`PersistSlotState`)
 *   5. Mount ESP at /esp, system at /system (taking both points over from an
 *      earlier install of the same session)
 *
 * The staged BOOTX64.EFI is GRUB, built to read the generated
 * /boot/grub/grub.cfg (+ grubenv) and load the kernel via Multiboot2;
 * tools/test/installer-uefi-boot-smoke.sh installs and then boots the disk
 * alone. The BIOS path is not installed: no i386-pc core image is written to
 * the disk.
 *
 * Pre-conditions enforced by `Install`, all before the first write:
 *   - the target passes CheckTarget (fs/installer_plan.h): a whole, writable,
 *     non-RAM disk with 512-byte sectors, at least kMinInstallSectors, that
 *     holds no mounted volume, is not the DuetOS ISO, and cannot be the disk
 *     this system was started from (DescribeTarget)
 *   - there is a kernel and a boot loader to install (embedded in the build,
 *     DUETOS_INSTALLER_KERNEL_EMBED + GRUB x86_64-efi tooling, or passed as
 *     BootArtifacts). A build without them used to erase the disk and leave
 *     it unbootable; InstallOptions::layout_only opts in to that layout
 *   - the calling line is an admin session on its own console
 * The user-typed confirmation is the caller's job.
 *
 * Side effects:
 *   - DESTRUCTIVE write to LBAs 0..33 + N-33..N-1 (GPT)
 *   - DESTRUCTIVE write to ESP partition payload (FAT32 BPB + FATs
 *     + root-cluster zero)
 *   - DESTRUCTIVE write to system partition payload (same shape)
 *   - Crash-dump partition payload is *not* zeroed — the panic-time
 *     writer overwrites whatever's there on first use
 *   - Two new entries materialise in the block layer + the VFS
 *     mount registry: /esp and /system
 *
 * Context: kernel, task context. Synchronous: minutes on a slow disk. The
 * shell runs it on a task of its own (shell/shell_install.cpp); pass an
 * InstallProgressFn that sleeps now and then so the watchdogs stay quiet.
 */

namespace duetos::fs::fat32
{
struct Volume;
}
namespace duetos::fs::boot_slot
{
struct GrubRootConfig;
struct State;
} // namespace duetos::fs::boot_slot

namespace duetos::fs::installer
{

// 512 MiB ESP: two debug-build kernel slots (2 x ~80 MiB) plus GRUB, grubenv and
// growth, and the common distro default. Fat32Format gives it 8-sector clusters.
inline constexpr u64 kEspSectors = 1048576;
inline constexpr u64 kCrashDumpSectors = 8192; // 4 MiB crash-dump tail

// Smallest system-partition span we accept. FAT32 spec floor is 65525
// clusters; at 1 sector per cluster (partitions up to 260 MiB) the volume
// needs 65525 data sectors plus 32 reserved plus two ~540-sector FATs, so a
// 65536-sector span would pass the planner and then fail Fat32Format.
// 69632 sectors (34 MiB) leaves 68520 clusters.
inline constexpr u64 kMinSystemSectors = 69632;

// GPT overhead: 1 PMBR + 1 primary header + 32 primary entries +
// 1 backup header + 32 backup entries = 67 reserved sectors.
inline constexpr u64 kGptOverheadSectors = 67;

// Smallest disk we'll install onto. Computed so the constants
// stay self-consistent: bumping kEspSectors / kCrashDumpSectors /
// kMinSystemSectors automatically lifts the floor.
inline constexpr u64 kMinInstallSectors = kEspSectors + kMinSystemSectors + kCrashDumpSectors + kGptOverheadSectors;

/// Result of an install attempt. `disk_handle` is the parent block
/// handle the install ran against; `esp_handle` and `system_handle`
/// are the freshly-created partition block handles, both mounted at
/// `/esp` and `/system` respectively. Filled only on success.
struct Report
{
    u32 disk_handle;
    u32 esp_handle;
    u32 esp_mount_id;
    u32 system_handle;
    u32 system_mount_id;
    u64 esp_first_lba;
    u64 esp_last_lba;
    u64 system_first_lba;
    u64 system_last_lba;
    u64 crashdump_first_lba;
    u64 crashdump_last_lba;
    u32 staged_slot;    // boot_slot::Slot (as u32) the embedded kernel ELF was staged into on the
                        // ESP; 0 (kInvalid) only after a layout_only install.
    bool efi_staged;    // true if /EFI/BOOT/BOOTX64.EFI was staged & verified on the ESP.
    bool slot_a_staged; // true if /boot/duetos-kernel-a.elf was staged & verified on the ESP.
    bool slot_b_staged; // true if /boot/duetos-kernel-b.elf was staged & verified on the ESP.
};

enum class Status : u32
{
    Ok = 0,
    InvalidHandle = 1,
    NotWritable = 2,
    DiskTooSmall = 3,
    GptInitFailed = 4,
    PartitionRegisterFailed = 5,
    EspFormatFailed = 6,
    SystemFormatFailed = 7,
    EspMountFailed = 8,
    SystemMountFailed = 9,
    EspGrubCfgWriteFailed = 10,
    SystemVolumeRecordFailed = 11, // SYSVOL.DAT install record write (fs/system_volume.h)
    // Refusals before the first write:
    NoKernelImage = 12,         // no kernel embedded in this build and none passed in
    NoBootLoader = 13,          // no GRUB x86_64-efi image embedded and none passed in
    DiskInUse = 14,             // holds a mounted or open volume, or this system may have been started from it
    NotWholeDisk = 15,          // a partition view or a RAM disk
    UnsupportedSectorSize = 16, // not 512 bytes per sector
    DiskChanged = 17,           // not the device the caller looked at (InstallOptions::expected_generation)
    NotAuthorized = 18,         // the calling line is not an admin session, or the session changed
    InstallMedia = 19,          // carries the DuetOS ISO (InstallOptions::replace_media)
    DiskTooLarge = 20,          // past the partition-cookie ceiling (1 PiB)
    DiskUnreadable = 21,        // a read of what is on it failed, so nobody knows what would be erased
    MountPointInUse = 22,       // /esp or /system is taken by a mount that no install made
    // After the erase: a file of the system partition (fallback kernel, install note) was not written.
    SystemFilesFailed = 23,
    // Before the first write: --replace could not close a volume on the disk; others may be closed already.
    DetachFailed = 24,
};

/// What an install is doing. The order is the order of work.
enum class InstallStep : u8
{
    PartitionTable = 1,
    FormatEsp,
    FormatSystem,
    SystemFiles, // on FAT32, the fallback kernel
    BootLoader,
    KernelA,
    KernelB,
    BootMenu, // slot state, grub.cfg, install note, install records, mounts
};
inline constexpr u32 kInstallStepCount = 8;

/// Called on the installing task: once when a step starts (`done` and `total`
/// 0), and within a FAT32 format or a file copy after every write and every
/// 4 KiB read back. There `done` / `total` are bytes written plus bytes read
/// back. May sleep, but runs with the storage-pass mutex held, and with the
/// FAT32 mount-table lock during a format or the lock of the volume being
/// written during a copy: it must not start a storage pass or touch a FAT32
/// volume, and other tasks that need one of these wait until the step ends.
using InstallProgressFn = void (*)(void* ctx, InstallStep step, u64 done, u64 total);

struct InstallOptions
{
    /// Lay out the partitions although there is no kernel or boot loader to
    /// put on them (`install H INSTALL --layout-only`, for a developer who
    /// stages the files by hand). The disk will not start. What the build does
    /// carry is copied, and must arrive. Without a kernel the slot record still
    /// says `active=a`: /boot/duetos-kernel-a.elf on the ESP is where to put one.
    bool layout_only = false;
    /// Detach the volumes mounted from the disk instead of refusing it
    /// (`install NAME --replace`): an earlier install on the disk is mounted at
    /// every boot. A disk this system may have been started from is refused
    /// regardless (DescribeTarget).
    bool replace_mounted = false;
    /// Erase a disk that carries the DuetOS ISO (`--replace-media`): most likely
    /// the stick this system was started from. It runs from memory by then.
    bool replace_media = false;
    /// BlockDeviceGeneration of the disk the person confirmed; 0 = not pinned.
    u32 expected_generation = 0;
    /// AuthSessionSnapshot::generation of the session that confirmed; 0 = not
    /// pinned. Checked with the admin rule right before the install grant.
    u64 expected_session = 0;
    InstallProgressFn progress = nullptr;
    void* progress_ctx = nullptr;
};

const char* StatusName(Status s);

/// Explicit optional boot-artifact payloads for `StageBootArtifacts` /
/// `InstallWithArtifacts`. Any null/zero payload falls back to the
/// build-embedded RAMFS blob when `allow_ramfs_fallback` is true.
struct BootArtifacts
{
    const u8* efi_bytes = nullptr;
    u64 efi_size = 0;
    const u8* kernel_a_bytes = nullptr;
    u64 kernel_a_size = 0;
    const u8* kernel_b_bytes = nullptr;
    u64 kernel_b_size = 0;
    const boot_slot::GrubRootConfig* grub_root = nullptr;
    u64 initial_epoch = 0;
    bool allow_ramfs_fallback = true;
};

/// Outcome of `StageBootArtifacts` against an ESP FAT32 volume.
struct BootStageReport
{
    bool efi_staged = false;
    bool slot_a_staged = false;
    bool slot_b_staged = false;
    bool grub_cfg_written = false;
    bool slot_state_written = false;
    u32 staged_slot = 0; // boot_slot::Slot as u32 (pending/active staged slot, 0 = none).
};

/// Run the install pipeline against `block_handle`. Returns
/// `Status::Ok` and fills `*out_report` on success. On any failure
/// returns the matching status, leaves `*out_report` untouched, and
/// logs a one-line `core::Log` reason. A copy that fails, whichever file it is,
/// fails the install, and no slot record is written before every slot's
/// kernel is on the disk (one exception: InstallOptions::layout_only in a build
/// without a kernel). The install note and the install records come last. A
/// failure after the slot record deletes all of these again, best effort, because
/// on a second disk they would take the system volume away from the computer's
/// own install. The disk of an install that failed after the erase
/// stays a legal target for the rest of the session. Caller is responsible for
/// having already verified the user-typed "INSTALL" confirmation
/// token before reaching here.
///
/// `use_duetfs_system` selects the filesystem laid down on the
/// system partition: false (default) → FAT32 (familiar tooling
/// elsewhere can read it), true → DuetFS (journalled writes,
/// CRC-checked blocks, encryption / compression / snapshots
/// available). The ESP is always FAT32 (UEFI-spec-mandated).
Status Install(u32 block_handle, bool use_duetfs_system, Report* out_report);

/// Like `Install`, allowing explicit kernel/EFI blobs and GRUB root
/// configuration to be staged onto the ESP instead of relying solely
/// on `.incbin`-embedded RAMFS blobs. Passing `artifacts == nullptr`
/// behaves identically to `Install`.
/// `options == nullptr` means the defaults.
Status InstallWithArtifacts(u32 block_handle, bool use_duetfs_system, const BootArtifacts* artifacts,
                            Report* out_report, const InstallOptions* options = nullptr);

/// Ok, or NoKernelImage / NoBootLoader: whether `artifacts` (nullptr = what
/// this build embeds) hold what a disk needs to start. Pure memory reads.
Status CheckPayload(const BootArtifacts* artifacts);

/// Fill `*out` with what the block, GPT and mount registries say about
/// `block_handle`, for CheckTarget and the disk list. Reads up to 260 KiB of the
/// device (only a blank one that far) and looks for DuetOS boot files on its FAT32 volumes. Task context;
/// the GPT registry has no lock of its own, so hold the storage-pass mutex
/// (fs/system_volume.h) across a list.
///
/// `runs_system` fails closed. The kernel cannot tell which disk GRUB loaded it
/// from, so only the ISO's menu (boot/grub/grub.cfg, `install-media=1`) says
/// that no disk is in use. Without that word, `slot=` or not, it is set for
/// every disk that could hold the running system: the selected system volume or
/// ESP, DuetOS boot files, or a DuetOS partition type; and while no system
/// volume is selected, any FAT32 or EFI system partition and any content no
/// partition table describes. A disk that an install of this session erased and
/// did not finish is excepted, unless the selected system volume or ESP is on it.
void DescribeTarget(u32 block_handle, TargetDisk* out);

/// Ok, or MountPointInUse: whether /esp and /system are free for an install on
/// `disk`, free meaning empty, left by an earlier install of this session, or
/// (with `replace_mounted`) on `disk` itself. Task context, storage-pass mutex
/// held.
Status CheckMountPoints(u32 disk, bool replace_mounted);

/// Stage-first atomic replacement + byte-for-byte read-back check on a
/// writable FAT32 volume. Used by both `installer` and `updater` to
/// atomically stage kernel ELF slot images, `BOOTX64.EFI`, slot-state
/// metadata, and `grub.cfg`.
bool StageFileVerified(const fat32::Volume* vol, const char* path, const u8* bytes, u64 len);

/// Where a staged file reports to; a null `fn` reports nothing.
struct StageProgress
{
    InstallProgressFn fn = nullptr;
    void* ctx = nullptr;
};

/// StageFileVerified for a file that does not exist yet, in chunks of 16 to
/// 256 KiB (by how long the last one took) with a progress call after each; the
/// caller reports the start of `step`. Up to three failed transfers are tried
/// again where the failure left the file as it was. The file is written once instead of staged and
/// swapped. The volume lock is held for the whole copy, sleeps in the progress
/// call included, so nobody sees the partial file. A power cut half way leaves
/// one, which is why an existing target (an update) takes the StageFileVerified
/// path instead.
bool StageFileWithProgress(const fat32::Volume* vol, const char* path, const u8* bytes, u64 len, InstallStep step,
                           const StageProgress& progress);

/// Stage the ESP directory skeleton (`/EFI`, `/EFI/BOOT`, `/boot`,
/// `/boot/grub`), optional `/EFI/BOOT/BOOTX64.EFI`, A/B kernel slot
/// images (`/boot/duetos-kernel-{a,b}.elf`), `/boot/duetos-slot.cfg`,
/// and `/boot/grub/grub.cfg`. Idempotent on already-initialised ESPs.
bool StageBootArtifacts(const fat32::Volume* esp_vol, const BootArtifacts* artifacts, BootStageReport* out_report,
                        const StageProgress& progress = {});

/// Pure-math layout planner — given `disk_sectors`, fills in the
/// inclusive LBA ranges Install would assign for ESP / system /
/// crash-dump (matching the main pipeline's layout). Returns
/// `Status::Ok` and populates `*out_report`'s six LBA fields if
/// the disk is large enough; returns `Status::DiskTooSmall`
/// otherwise. Other Report fields stay at their boot state. Used
/// by the boot-time self-test to assert the layout math against
/// known disk sizes without touching block I/O.
Status PlanLayout(u64 disk_sectors, Report* out_report);

/// Boot-time self-test: exercises the layout planner against
/// canonical disk sizes (just-too-small, just-large-enough,
/// 1 GB, 1 TB) and asserts the resulting LBA ranges are sane
/// (non-overlapping, monotonic, system >= 65536 sectors,
/// crash-dump = kCrashDumpSectors, ESP = kEspSectors). Panics on
/// any mismatch. Cheap — runs once at boot.
void InstallerSelfTest();

// ---------------------------------------------------------------
// FAT32-backed boot-slot persistence. boot_slot itself is FS-
// agnostic (callback-based SaveVia/LoadVia); these two helpers are
// the single FAT32 bridge every persist site shares — the
// installer at install time, the heartbeat boot-slot accounting,
// and the `bootslot` shell commands.
// ---------------------------------------------------------------

/// The FAT32 volume that carries the boot-slot state file: the ESP the
/// system-volume selection latched from the install record
/// (`fat32::Fat32EspVolume()`, fs/system_volume.h), so the boot-slot
/// writers and the system-reserved gate agree on one ESP. Returns nullptr
/// when no writable ESP was selected (boot-slot state stays in RAM).
const fat32::Volume* FindBootSlotVolume();

/// True when any registered FAT32 volume carries `/boot/duetos-slot.cfg`.
/// Tells a dev / ISO boot (no boot-slot layout anywhere: nothing to charge)
/// apart from an install whose ESP the system-volume selection did not pick
/// (ambiguous, no match, or a legacy ESP without the record at migration):
/// there the record exists but must not be touched. Caller holds the FAT32
/// best-effort bound (it does I/O); task context.
bool BootSlotLayoutPresent();

/// Bounded, watchdog-safe sibling of `BootSlotLayoutPresent`: acquires each
/// registered volume's own per-volume mutex with `timeout_ticks` before
/// probing `/boot/duetos-slot.cfg`. Returns false (and leaves `*out_present`
/// false) if any volume lock is contended so `kheartbeat` retries next beat
/// without blocking the heartbeat.
bool BootSlotLayoutPresentBestEffort(u64 timeout_ticks, bool* out_present);

/// True when `/boot/grub/grub.cfg` on `vol` is exactly what
/// `PersistSlotState(vol, state)` would write (or the volume manages no
/// grub.cfg), and -- when `state` has no live loader counter -- so is
/// `/boot/grub/grubenv`. False means the record and the GRUB files disagree
/// -- e.g. a crash between the state-file commit and the grub.cfg / grubenv
/// writes -- and the caller should persist again to reconcile them.
bool BootSlotGrubCfgCurrent(const fat32::Volume* vol, const boot_slot::State& state);

/// Build the sibling staging path `<path>.tmp` into `out[0..out_cap)`.
/// Rejects null/empty inputs, paths ending with `/`, and buffers too small
/// to hold `<path>.tmp` plus the NUL terminator.
inline bool MakeStagingPath(const char* path, char* out, u64 out_cap)
{
    if (path == nullptr || out == nullptr || out_cap < 6u)
    {
        return false;
    }
    u64 len = 0;
    while (path[len] != '\0')
    {
        ++len;
        if (len + 5u > out_cap)
        {
            out[0] = '\0';
            return false;
        }
    }
    if (len == 0 || path[len - 1u] == '/')
    {
        out[0] = '\0';
        return false;
    }
    for (u64 i = 0; i < len; ++i)
    {
        out[i] = path[i];
    }
    out[len + 0u] = '.';
    out[len + 1u] = 't';
    out[len + 2u] = 'm';
    out[len + 3u] = 'p';
    out[len + 4u] = '\0';
    return true;
}

enum class StageReplaceResult : u8
{
    Ok = 0,
    InvalidArgs = 1,
    StageWriteFailed = 2,
    StageVerifyFailed = 3,
    StageFlushFailed = 4,
    SwapFailed = 5,
};

/// Callback table for backend-agnostic stage-first atomic file replacement.
struct StageReplaceOps
{
    bool (*write_stage)(void* ctx, const char* staging_path, const void* buf, u64 len);
    bool (*verify_stage)(void* ctx, const char* staging_path, const void* buf, u64 len);
    bool (*flush)(void* ctx);
    bool (*swap_into_place)(void* ctx, const char* staging_path, const char* target_path);
    void (*remove_stage)(void* ctx, const char* staging_path);
};

/// Stage-first atomic replacement state machine:
///   1. Build sibling `<target_path>.tmp`.
///   2. Write full payload to staging path.
///   3. Verify staged size and byte-for-byte contents.
///   4. Flush staging bytes to durable media.
///   5. Atomically swap/rename staging path into `target_path` and flush.
/// On any failure in steps 2-4, cleans up staging via `remove_stage` so the
/// existing `target_path` is never deleted or left missing.
inline StageReplaceResult StageFirstAtomicReplace(const StageReplaceOps& ops, void* ctx, const char* target_path,
                                                  const void* buf, u64 len)
{
    if (target_path == nullptr || buf == nullptr || len == 0 || ops.write_stage == nullptr ||
        ops.verify_stage == nullptr || ops.flush == nullptr || ops.swap_into_place == nullptr ||
        ops.remove_stage == nullptr)
    {
        return StageReplaceResult::InvalidArgs;
    }
    char staging[260];
    if (!MakeStagingPath(target_path, staging, sizeof(staging)))
    {
        return StageReplaceResult::InvalidArgs;
    }
    if (!ops.write_stage(ctx, staging, buf, len))
    {
        ops.remove_stage(ctx, staging);
        return StageReplaceResult::StageWriteFailed;
    }
    if (!ops.verify_stage(ctx, staging, buf, len))
    {
        ops.remove_stage(ctx, staging);
        return StageReplaceResult::StageVerifyFailed;
    }
    if (!ops.flush(ctx))
    {
        ops.remove_stage(ctx, staging);
        return StageReplaceResult::StageFlushFailed;
    }
    if (!ops.swap_into_place(ctx, staging, target_path))
    {
        ops.remove_stage(ctx, staging);
        return StageReplaceResult::SwapFailed;
    }
    (void)ops.flush(ctx);
    return StageReplaceResult::Ok;
}

/// Persist `state` to `/boot/duetos-slot.cfg` on `vol` via
/// `boot_slot::SaveVia` + stage-first atomic replacement (write to
/// `.tmp`, verify read-back + size, flush, promote into place, clean up
/// staging), then regenerate `/boot/grub/grub.cfg` from the same state
/// — when the volume has a `/boot/grub` directory (i.e. it is an ESP) —
/// so GRUB's `set default` always tracks the state machine, then rewrites
/// the 1024-byte `/boot/grub/grubenv` try-counter mirror
/// (`boot_slot::GrubEnvGenerate`). Flushes the volume on success. Returns
/// false on any write failure.
bool PersistSlotState(const fat32::Volume* vol, const boot_slot::State& state);

/// Like `PersistSlotState`, regenerating `/boot/grub/grub.cfg` with the
/// caller's `GrubRootConfig` (passing `nullptr` uses the default
/// multi-disk `search --no-floppy --file` fallback with `(hd0,gptN)`
/// hints).
bool PersistSlotStateWithRoot(const fat32::Volume* vol, const boot_slot::State& state,
                              const boot_slot::GrubRootConfig* root_cfg);

/// Boot-time repair of a half-promoted boot-slot file: when a power cut (or a
/// failed re-create) inside `WriteFileReplacing` left `/boot/duetos-slot.cfg`,
/// `/boot/grub/grub.cfg` or `/boot/grub/grubenv` absent or cut short beside a
/// complete `<name>.tmp`, promote that copy; drop a staging copy that holds
/// nothing recoverable (it would block every later replace of the name) and an
/// orphan slot-kernel staging copy for a slot the record does not use. Slot
/// kernels are never promoted. Runs as a kernel system-file writer; a
/// read-only volume is only inspected. Returns true when a valid record is on
/// the volume afterwards, or when the volume holds no boot-slot layout.
/// Task context (volume I/O).
bool RecoverBootSlotFiles(const fat32::Volume* esp);

} // namespace duetos::fs::installer
