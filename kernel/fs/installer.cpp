/*
 * DuetOS — disk installer orchestration, v0.
 *
 * Companion to installer.h. Drives the GPT-init + FAT32-format +
 * mount + ESP-staging sequence that turns a blank block device into
 * a DuetOS install layout. It stages the experimental direct UEFI
 * loader, optional kernel bytes, and GRUB configuration, but does not
 * install GRUB's BIOS/EFI boot images. The resulting disk is layout
 * preparation only, not a supported bootable installation.
 *
 * Failure semantics: every step before the GPT write is purely
 * validation; the disk is not touched until we've gated on
 * writability + size. After the GPT write the disk is committed
 * and a partial failure leaves an inconsistent state that the
 * operator must repair (or re-run the installer). The Status
 * codes in installer.h let callers report exactly which stage
 * tripped.
 */

#include "fs/installer.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/storage/block.h"
#include "fs/boot_slot.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "fs/gpt.h"
#include "fs/installer_rollback.h"
#include "fs/mount.h"
#include "fs/ramfs.h"
#include "fs/system_reserved.h"
#include "fs/system_volume.h"
#include "diag/runtime_checker.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "util/random.h"

namespace duetos::fs::installer
{
namespace
{

namespace storage = drivers::storage;
namespace gpt = fs::gpt;

// MountEntry::block_handle is a backend key, not uniformly a raw block
// handle. FAT32 lookup consumes the volume-registry index returned by
// Fat32Probe; DuetFS consumes the partition block handle directly.
constexpr u32 InstallerMountKey(FsType fs_type, u32 block_handle, u32 fat32_volume_idx)
{
    return fs_type == FsType::Fat32 ? fat32_volume_idx : block_handle;
}

// EFI System Partition: C12A7328-F81F-11D2-BA4B-00A0C93EC93B
constexpr u8 kEspTypeGuid[gpt::kGuidBytes] = {
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
};

// Microsoft Basic Data: EBD0A0A2-B9E5-4433-87C0-68B6B72699C7. Used
// for the system partition because Windows + Linux fdisk both
// recognise it; a DuetOS-private system-partition GUID would force
// every external tool that wants to read our disk to know our type.
constexpr u8 kSystemTypeGuid[gpt::kGuidBytes] = {
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
};

void FillRandomGuid(u8 out[gpt::kGuidBytes])
{
    const u64 lo = duetos::core::RandomU64();
    const u64 hi = duetos::core::RandomU64();
    for (u32 i = 0; i < 8; ++i)
        out[i] = static_cast<u8>(lo >> (i * 8));
    for (u32 i = 0; i < 8; ++i)
        out[8 + i] = static_cast<u8>(hi >> (i * 8));
    // Stamp UUID v4 + RFC 4122 variant bits so external tooling
    // recognises this as a randomly-generated GUID rather than
    // entropy-soup.
    out[7] = static_cast<u8>((out[7] & 0x0F) | 0x40);
    out[8] = static_cast<u8>((out[8] & 0x3F) | 0x80);
}

// UTF-16LE encode a 7-bit ASCII label into a 72-byte zero-padded
// buffer (kPartitionNameChars = 36). label_len is the readable byte span;
// a NUL terminator stops encoding early and characters past 35 are truncated.
void Utf16LePartitionName(const char* label, u32 label_len, u8 out[72])
{
    for (u32 i = 0; i < 72; ++i)
        out[i] = 0;
    if (label == nullptr)
        return;
    const char* cursor = label;
    for (u32 i = 0; i < 35 && i < label_len; ++i, ++cursor)
    {
        if (*cursor == '\0')
            break;
        out[i * 2] = static_cast<u8>(*cursor);
        out[i * 2 + 1] = 0;
    }
}

// /system/boot/.duetos-installed sentinel. Operators can read it
// from another OS to confirm the disk really did go through the
// installer rather than being half-formatted by some other tool.
constexpr char kSystemSentinelPayload[] = "DuetOS installer v0 — system partition initialised\n"
                                          "Layout: /esp (ESP, FAT32), /system (Microsoft Basic Data, FAT32).\n"
                                          "Crash-dump partition reserved with kDuetCrashDumpTypeGuid.\n";

constexpr char kDuetFsSentinelPayload[] = "DuetOS installer v1 — DuetFS system partition initialised\n"
                                          "Layout: /esp (ESP, FAT32), /system (DuetFS, journalled + CRC).\n"
                                          "Crash-dump partition reserved with kDuetCrashDumpTypeGuid.\n";

// Write `len` bytes at `path`, replacing any existing file via stage-first
// atomic replacement:
//   1. Write full payload to sibling `<path>.tmp`.
//   2. Verify byte-for-byte read-back + length and flush staging to media
//      before touching the live target.
//   3. Promote into `path` with post-write verification + flush under
//      Fat32Guard, then remove the staging copy.
// On any error before promotion, staging is cleaned up and the existing
// target remains intact; on a power cut mid-promotion, the verified flushed
// `.tmp` recovery copy remains on disk for resume on next persist.
bool WriteFileReplacing(const fat32::Volume* vol, const char* path, const void* buf, u64 len)
{
    if (vol == nullptr || path == nullptr || buf == nullptr || len == 0)
        return false;
    char staging[260];
    if (!MakeStagingPath(path, staging, sizeof(staging)))
        return false;

    // Clear a leftover staging file from an earlier aborted write only when
    // the live target is still present (if the live target is absent, keep a
    // matching staging file so Fat32ReplaceAtPathPreservingOld can resume).
    fat32::DirEntry stale_tmp{};
    fat32::DirEntry live_target{};
    if (fat32::Fat32LookupPath(vol, staging, &stale_tmp) && fat32::Fat32LookupPath(vol, path, &live_target))
    {
        if ((stale_tmp.attributes & fat32::internal::kAttrDirectory) == 0)
            (void)fat32::Fat32DeleteAtPath(vol, staging);
    }

    const fat32::Fat32ReplaceStatus st = fat32::Fat32ReplaceAtPathPreservingOld(vol, path, staging, buf, len);
    if (st == fat32::Fat32ReplaceStatus::Committed || st == fat32::Fat32ReplaceStatus::CommittedStagingRetained)
        return true;

    // Keep the failing status: a large kernel image fails here for reasons
    // (no free clusters, readback mismatch) the callers only report as "false".
    core::LogWithValue(core::LogLevel::Warn, "fs/installer", "WriteFileReplacing failed, Fat32ReplaceStatus",
                       static_cast<u64>(st));

    if (st == fat32::Fat32ReplaceStatus::OldPreserved)
    {
        if (fat32::Fat32LookupPath(vol, staging, &stale_tmp) &&
            (stale_tmp.attributes & fat32::internal::kAttrDirectory) == 0)
            (void)fat32::Fat32DeleteAtPath(vol, staging);
    }
    return false;
}

// Ensure `dir_path` exists as a directory on `vol` (idempotent).
bool EnsureEspDir(const fat32::Volume* vol, const char* dir_path)
{
    if (vol == nullptr || dir_path == nullptr)
        return false;
    fat32::DirEntry existing{};
    if (fat32::Fat32LookupPath(vol, dir_path, &existing))
        return (existing.attributes & fat32::internal::kAttrDirectory) != 0;
    return fat32::Fat32MkdirAtPath(vol, dir_path);
}

bool WriteEspBootSkeleton(const fat32::Volume* vol, const u8* explicit_efi_bytes, u64 explicit_efi_len,
                          bool allow_ramfs_fallback, bool* out_efi_staged)
{
    if (out_efi_staged != nullptr)
        *out_efi_staged = false;
    if (vol == nullptr)
        return false;
    if (!EnsureEspDir(vol, "/EFI"))
        return false;
    if (!EnsureEspDir(vol, "/EFI/BOOT"))
        return false;
    if (!EnsureEspDir(vol, "/boot"))
        return false;
    if (!EnsureEspDir(vol, "/boot/grub"))
        return false;
    // Drop BOOTX64.EFI bytes at the canonical UEFI removable-media path.
    // Explicit payload (e.g. from signed updater or InstallWithArtifacts)
    // takes precedence; otherwise fall back to the build-embedded blob, a
    // GRUB x86_64-efi image (kernel/CMakeLists.txt DUETOS_GRUB_EFI) that
    // reads this ESP's /boot/grub/grub.cfg. Never the experimental
    // boot/uefi loader: it loads the kernel ELF straight from the ESP and
    // never reads grub.cfg or grubenv, so it would bypass slot selection.
    const u8* efi_bytes = explicit_efi_bytes;
    u64 efi_len = explicit_efi_len;
    if ((efi_bytes == nullptr || efi_len == 0) && allow_ramfs_fallback)
    {
        efi_bytes = RamfsBootX64EfiBytes();
        efi_len = RamfsBootX64EfiSize();
    }
    if (efi_bytes != nullptr && efi_len > 0)
    {
        if (!StageFileVerified(vol, "/EFI/BOOT/BOOTX64.EFI", efi_bytes, efi_len))
            return false;
        if (out_efi_staged != nullptr)
            *out_efi_staged = true;
    }
    return true;
}

bool WriteDuetFsSystemSentinel(const duetfs::Device* dev)
{
    if (dev == nullptr || dev->read == nullptr || dev->write == nullptr || dev->read_only != 0)
        return false;
    constexpr char kEtcDir[] = "/etc";
    constexpr char kSentinelPath[] = "/etc/installed";
    u32 etc_node = 0;
    const u32 dir_st = duetfs::duetfs_create_path(dev, reinterpret_cast<const u8*>(kEtcDir), sizeof(kEtcDir),
                                                  duetfs::kKindDir, &etc_node);
    if (dir_st != duetfs::kStatusOk && dir_st != duetfs::kStatusNameExists)
        return false;

    u32 sentinel_node = 0;
    const u32 file_st = duetfs::duetfs_create_path(dev, reinterpret_cast<const u8*>(kSentinelPath),
                                                   sizeof(kSentinelPath), duetfs::kKindFile, &sentinel_node);
    if (file_st != duetfs::kStatusOk)
    {
        if (file_st != duetfs::kStatusNameExists)
            return false;
        duetfs::LookupResult lr{};
        if (duetfs::duetfs_lookup(dev, reinterpret_cast<const u8*>(kSentinelPath), sizeof(kSentinelPath), &lr) !=
                duetfs::kStatusOk ||
            lr.kind != duetfs::kKindFile)
            return false;
        sentinel_node = lr.node_id;
    }

    const usize payload_len = sizeof(kDuetFsSentinelPayload) - 1;
    usize written = 0;
    const u32 wr_st = duetfs::duetfs_write_at(dev, sentinel_node, 0, kDuetFsSentinelPayload, payload_len, &written);
    return wr_st == duetfs::kStatusOk && written == payload_len;
}

bool WriteSystemSentinel(const fat32::Volume* vol, const u8* explicit_kern_bytes, u64 explicit_kern_len,
                         bool allow_ramfs_fallback)
{
    if (vol == nullptr)
        return false;
    // /boot is system-reserved (fs/system_reserved.h): the installer is one
    // of the kernel writers allowed through the FAT32 gate.
    SystemFileWriteScope system_scope(vol);
    if (!EnsureEspDir(vol, "/boot"))
        return false;
    const u64 sentinel_len = sizeof(kSystemSentinelPayload) - 1;
    if (!WriteFileReplacing(vol, "/boot/.duetos-installed", kSystemSentinelPayload, sentinel_len))
        return false;
    // Optional legacy single-kernel write. Uses explicit kernel bytes when
    // supplied, otherwise falls back to the `.incbin` stage-1 kernel ELF
    // when DUETOS_INSTALLER_KERNEL_EMBED is ON.
    const u8* kern_bytes = explicit_kern_bytes;
    u64 kern_len = explicit_kern_len;
    if ((kern_bytes == nullptr || kern_len == 0) && allow_ramfs_fallback)
    {
        kern_bytes = RamfsKernelElfBytes();
        kern_len = RamfsKernelElfSize();
    }
    if (kern_bytes != nullptr && kern_len > 0)
    {
        if (!StageFileVerified(vol, "/boot/duetos-kernel.elf", kern_bytes, kern_len))
            return false;
    }
    return true;
}

} // namespace

bool StageFileVerified(const fat32::Volume* vol, const char* path, const u8* bytes, u64 len)
{
    if (vol == nullptr || path == nullptr || bytes == nullptr || len == 0)
        return false;
    // Slot kernels live under the system-reserved /boot (also the updater's
    // entry point, which holds no scope of its own here).
    SystemFileWriteScope system_scope(vol);
    if (!WriteFileReplacing(vol, path, bytes, len))
        return false;
    fat32::DirEntry entry{};
    if (!fat32::Fat32LookupPath(vol, path, &entry) || static_cast<u64>(entry.size_bytes) != len)
    {
        core::LogWithValue(core::LogLevel::Warn, "fs/installer", "StageFileVerified: size/lookup mismatch, len", len);
        return false;
    }
    u8 chunk[4096];
    u64 off = 0;
    while (off < len)
    {
        const u64 want = (len - off < sizeof(chunk)) ? (len - off) : sizeof(chunk);
        if (fat32::Fat32ReadAt(vol, &entry, off, chunk, want) != static_cast<i64>(want))
        {
            core::LogWithValue(core::LogLevel::Warn, "fs/installer", "StageFileVerified: read-back short at offset",
                               off);
            return false;
        }
        for (u64 i = 0; i < want; ++i)
        {
            if (chunk[i] != bytes[off + i])
            {
                // Re-read the same byte with a short read: separates a source
                // buffer that changed in RAM from a bad large-chunk read.
                u8 again[8] = {};
                const bool reread_ok = fat32::Fat32ReadAt(vol, &entry, off + i, again, 1) == 1;
                core::LogWith2Values(core::LogLevel::Warn, "fs/installer", "StageFileVerified: read-back differs",
                                     "offset", off + i, "expected", bytes[off + i]);
                core::LogWith2Values(core::LogLevel::Warn, "fs/installer", "StageFileVerified: observed", "chunk_byte",
                                     chunk[i], "reread_byte", reread_ok ? again[0] : 0x1FFull);
                return false;
            }
        }
        off += want;
    }
    return true;
}

bool StageBootArtifacts(const fat32::Volume* esp_vol, const BootArtifacts* artifacts, BootStageReport* out_report)
{
    namespace bs = fs::boot_slot;
    if (esp_vol == nullptr)
        return false;
    // The ESP is DuetOS-formatted, so it can be the system volume whose
    // /boot the FAT32 gate reserves: the whole skeleton + slot staging runs
    // as a kernel system-file writer.
    SystemFileWriteScope system_scope(esp_vol);

    const bool allow_fallback = (artifacts == nullptr) ? true : artifacts->allow_ramfs_fallback;
    const u8* efi_bytes = (artifacts != nullptr) ? artifacts->efi_bytes : nullptr;
    const u64 efi_size = (artifacts != nullptr) ? artifacts->efi_size : 0;
    const u8* kern_a_bytes = (artifacts != nullptr) ? artifacts->kernel_a_bytes : nullptr;
    const u64 kern_a_size = (artifacts != nullptr) ? artifacts->kernel_a_size : 0;
    const u8* kern_b_bytes = (artifacts != nullptr) ? artifacts->kernel_b_bytes : nullptr;
    const u64 kern_b_size = (artifacts != nullptr) ? artifacts->kernel_b_size : 0;
    const bs::GrubRootConfig* grub_root = (artifacts != nullptr) ? artifacts->grub_root : nullptr;
    const u64 initial_epoch = (artifacts != nullptr) ? artifacts->initial_epoch : 0;

    BootStageReport rep{};
    if (!WriteEspBootSkeleton(esp_vol, efi_bytes, efi_size, allow_fallback, &rep.efi_staged))
    {
        core::Log(core::LogLevel::Error, "fs/installer", "StageBootArtifacts: ESP boot-skeleton write failed");
        return false;
    }
    if (!rep.efi_staged)
    {
        // Built without GRUB x86_64-efi tooling (empty blob): the layout is
        // written but UEFI firmware has nothing to boot on this disk.
        core::Log(core::LogLevel::Warn, "fs/installer",
                  "StageBootArtifacts: no UEFI boot loader staged; the disk will not boot under UEFI");
    }

    bs::State slot_state = bs::Default();
    slot_state.installed_epoch = initial_epoch;
    bs::Slot staged = bs::Slot::kInvalid;

    const bool has_explicit_a = (kern_a_bytes != nullptr && kern_a_size > 0);
    const bool has_explicit_b = (kern_b_bytes != nullptr && kern_b_size > 0);

    if (has_explicit_a || has_explicit_b)
    {
        if (has_explicit_a)
        {
            rep.slot_a_staged = StageFileVerified(esp_vol, bs::SlotKernelPath(bs::Slot::kA), kern_a_bytes, kern_a_size);
            if (!rep.slot_a_staged)
                return false;
            staged = bs::Slot::kA;
        }
        if (has_explicit_b)
        {
            rep.slot_b_staged = StageFileVerified(esp_vol, bs::SlotKernelPath(bs::Slot::kB), kern_b_bytes, kern_b_size);
            if (!rep.slot_b_staged)
                return false;
            slot_state = bs::BeginInstallWithEpoch(slot_state, bs::Slot::kB, initial_epoch);
            staged = bs::Slot::kB;
        }
    }
    else if (allow_fallback)
    {
        const u8* slot_kern_bytes = RamfsKernelElfBytes();
        const u64 slot_kern_len = RamfsKernelElfSize();
        if (slot_kern_bytes != nullptr && slot_kern_len > 0)
        {
            // Seed slot A (active/fallback) and stage slot B (inactive target)
            // so both A/B GRUB menuentries point at verified kernel ELFs.
            rep.slot_a_staged =
                StageFileVerified(esp_vol, bs::SlotKernelPath(bs::Slot::kA), slot_kern_bytes, slot_kern_len);
            const bs::Slot target = bs::Other(slot_state.active);
            rep.slot_b_staged = StageFileVerified(esp_vol, bs::SlotKernelPath(target), slot_kern_bytes, slot_kern_len);
            if (rep.slot_b_staged)
            {
                slot_state = bs::BeginInstallWithEpoch(slot_state, target, initial_epoch);
                staged = target;
            }
            else if (rep.slot_a_staged)
            {
                staged = bs::Slot::kA;
            }
            else
            {
                core::Log(core::LogLevel::Warn, "fs/installer",
                          "StageBootArtifacts: slot-kernel stage/validate failed — legacy entry remains the boot path");
            }
        }
    }

    if (!PersistSlotStateWithRoot(esp_vol, slot_state, grub_root))
    {
        core::Log(core::LogLevel::Error, "fs/installer", "StageBootArtifacts: ESP grub.cfg/slot-state write failed");
        return false;
    }

    rep.slot_state_written = true;
    rep.grub_cfg_written = true;
    rep.staged_slot = static_cast<u32>(staged);
    if (out_report != nullptr)
        *out_report = rep;
    return true;
}

namespace
{

// True when `vol` has the ESP boot layout the slot record lives in (a
// /boot directory). The dev / QEMU scratch volume has none.
bool HasBootLayout(const fat32::Volume* vol)
{
    fat32::DirEntry boot_dir;
    return vol != nullptr && fat32::Fat32LookupPath(vol, "/boot", &boot_dir) &&
           (boot_dir.attributes & fat32::internal::kAttrDirectory) != 0;
}

// The grub.cfg PersistSlotState writes for `state` when the caller passes
// no GrubRootConfig. Returns its length (0 on overflow).
u64 GenerateGrubCfg(const boot_slot::State& state, const boot_slot::GrubRootConfig* root_cfg, u8* out, u64 cap)
{
    namespace bs = fs::boot_slot;
    bs::GrubRootConfig default_root{};
    default_root.esp_root_hint = "(hd0,gpt1)";
    default_root.system_root_hint = "(hd0,gpt2)";
    default_root.esp_fs_uuid = nullptr;
    default_root.system_fs_uuid = nullptr;
    default_root.use_search_fallback = true;
    return bs::GrubCfgGenerateWithRoot(state, (root_cfg != nullptr) ? root_cfg : &default_root, out, cap);
}

// Post-mkfs check that `dev` now holds DuetFS. duetfs_probe returns 1 for
// DuetFS, 0 for not DuetFS and kProbeRefused when it could not look (the
// metadata lock was refused inside a critical section). A refusal is not a
// verdict: retry once, and if it is refused again report failure so the
// install stops instead of trusting an unverified volume.
bool DuetFsProbeConfirms(const duetfs::Device* dev)
{
    u32 probe = duetfs::duetfs_probe(dev);
    if (probe == duetfs::kProbeRefused)
        probe = duetfs::duetfs_probe(dev);
    if (probe == 1)
        return true;
    core::Log(core::LogLevel::Warn, "fs/installer",
              probe == duetfs::kProbeRefused ? "DuetFS probe refused twice; volume unverified"
                                             : "DuetFS probe: volume is not DuetFS");
    return false;
}

} // namespace

const fat32::Volume* FindBootSlotVolume()
{
    // The ESP the system-volume selection latched from the install record
    // (fs/system_volume.h), so the boot-slot writers and the reserved-path
    // gate agree on one ESP. nullptr when none was selected: slot state then
    // stays in RAM.
    const fat32::Volume* esp = fat32::Fat32EspVolume();
    return (esp != nullptr && !fat32::Fat32VolumeIsReadOnly(esp)) ? esp : nullptr;
}

bool BootSlotLayoutPresent()
{
    for (u32 i = 0; i < fat32::Fat32VolumeCount(); ++i)
    {
        const fat32::Volume* v = fat32::Fat32Volume(i);
        fat32::DirEntry entry;
        if (v != nullptr && fat32::Fat32LookupPath(v, boot_slot::kSlotStateFilePath, &entry) &&
            (entry.attributes & fat32::internal::kAttrDirectory) == 0)
            return true;
    }
    return false;
}

bool BootSlotLayoutPresentBestEffort(u64 timeout_ticks, bool* out_present)
{
    if (out_present != nullptr)
        *out_present = false;
    const u32 count = fat32::Fat32VolumeCount();
    for (u32 i = 0; i < count; ++i)
    {
        const fat32::Volume* v = fat32::Fat32Volume(i);
        if (v == nullptr)
            continue;
        if (!fat32::Fat32BeginBestEffortForVolume(v, timeout_ticks))
            return false;
        fat32::DirEntry entry{};
        const bool hit = fat32::Fat32LookupPath(v, boot_slot::kSlotStateFilePath, &entry) &&
                         (entry.attributes & fat32::internal::kAttrDirectory) == 0;
        fat32::Fat32EndBestEffortForVolume(v);
        if (hit)
        {
            if (out_present != nullptr)
                *out_present = true;
            return true;
        }
    }
    return true;
}

namespace
{

// True when the file at `path` on `vol` holds exactly `want[0..want_len)`.
bool FileEquals(const fat32::Volume* vol, const char* path, const u8* want, u64 want_len)
{
    fat32::DirEntry file;
    if (!fat32::Fat32LookupPath(vol, path, &file) || file.size_bytes != want_len)
        return false;
    u8 chunk[256];
    for (u64 off = 0; off < want_len; off += sizeof(chunk))
    {
        const u64 take = (want_len - off < sizeof(chunk)) ? (want_len - off) : sizeof(chunk);
        if (fat32::Fat32ReadAt(vol, &file, off, chunk, take) != static_cast<i64>(take))
            return false;
        for (u64 i = 0; i < take; ++i)
        {
            if (chunk[i] != want[off + i])
                return false;
        }
    }
    return true;
}

} // namespace

bool BootSlotGrubCfgCurrent(const fat32::Volume* vol, const boot_slot::State& state)
{
    namespace bs = fs::boot_slot;
    fat32::DirEntry grub_dir;
    if (vol == nullptr || !fat32::Fat32LookupPath(vol, "/boot/grub", &grub_dir))
        return true; // no grub.cfg is managed on this volume
    u8 want[bs::kGrubCfgWithRootCapacity];
    const u64 want_len = GenerateGrubCfg(state, nullptr, want, sizeof(want));
    if (want_len == 0)
        return true; // cannot generate one; rewriting would fail the same way
    if (!FileEquals(vol, bs::kGrubCfgPath, want, want_len))
        return false;
    // With a live loader counter GRUB owns grubenv between persists (it
    // decrements it), so only grub.cfg is compared. Without one, grubenv must
    // be the counter-free block: a persist that died after grub.cfg would
    // otherwise leave a stale counter for the next install to inherit.
    const bool counter_live =
        (state.pending == bs::Slot::kA || state.pending == bs::Slot::kB) && state.tries_remaining > 0;
    if (counter_live)
        return true;
    u8 env[bs::kGrubEnvBytes];
    if (bs::GrubEnvGenerate(state, env, sizeof(env)) != bs::kGrubEnvBytes)
        return true;
    return FileEquals(vol, bs::kGrubEnvPath, env, sizeof(env));
}

bool PersistSlotStateWithRoot(const fat32::Volume* vol, const boot_slot::State& state,
                              const boot_slot::GrubRootConfig* root_cfg)
{
    namespace bs = fs::boot_slot;
    if (vol == nullptr)
        return false;
    if (!HasBootLayout(vol))
    {
        // Expected on dev boots (the scratch volume has no ESP layout), so
        // it is not a write failure: say so once, not on every persist.
        static constinit bool s_no_layout_logged = false;
        if (!s_no_layout_logged)
        {
            s_no_layout_logged = true;
            core::Log(core::LogLevel::Info, "fs/installer", "boot-slot persist: volume has no /boot layout; skipped");
        }
        return false;
    }
    // duetos-slot.cfg and grub.cfg are system-reserved: the slot persist
    // (heartbeat, updater, shell bootslot) is a kernel system-file writer.
    SystemFileWriteScope system_scope(vol);
    struct Ctx
    {
        const fat32::Volume* vol;
    } ctx{vol};
    auto save_fn = +[](void* c, const u8* buf, u64 len) -> bool
    {
        auto* x = static_cast<Ctx*>(c);
        return WriteFileReplacing(x->vol, bs::kSlotStateFilePath, buf, len);
    };
    if (!bs::SaveVia(save_fn, &ctx, state))
    {
        core::Log(core::LogLevel::Warn, "fs/installer", "boot-slot persist: state-file write failed");
        return false;
    }
    // Regenerate grub.cfg so `set default` tracks the new state.
    // Only volumes that carry a /boot/grub directory (the ESP the
    // installer laid down) get a cfg; the QEMU/dev scratch volume
    // persists the state file alone.
    fat32::DirEntry grub_dir;
    if (fat32::Fat32LookupPath(vol, "/boot/grub", &grub_dir))
    {
        u8 cfg[bs::kGrubCfgWithRootCapacity];
        const u64 cfg_len = GenerateGrubCfg(state, root_cfg, cfg, sizeof(cfg));
        if (cfg_len == 0 || !WriteFileReplacing(vol, bs::kGrubCfgPath, cfg, cfg_len))
        {
            core::Log(core::LogLevel::Warn, "fs/installer", "boot-slot persist: grub.cfg regenerate failed");
            return false;
        }
        // GRUB's try counter mirrors the record on every persist: set to the
        // budget on install, cleared on confirm / rollback, and re-synced to
        // the record after each charge (which already folded GRUB's lower
        // count in, so this never raises what GRUB left). Written after
        // grub.cfg. A crash (or a failed write) in between leaves the old
        // block; the generated script boots the pending slot only for a
        // counter of 1..budget, so an old block without one (or with 0)
        // boots the active slot, and that boot's charge persists again.
        u8 env[bs::kGrubEnvBytes];
        if (bs::GrubEnvGenerate(state, env, sizeof(env)) != bs::kGrubEnvBytes ||
            !WriteFileReplacing(vol, bs::kGrubEnvPath, env, sizeof(env)))
        {
            core::Log(core::LogLevel::Warn, "fs/installer", "boot-slot persist: grubenv write failed");
            return false;
        }
    }
    return fat32::Fat32Sync(vol);
}

bool PersistSlotState(const fat32::Volume* vol, const boot_slot::State& state)
{
    return PersistSlotStateWithRoot(vol, state, nullptr);
}

// Boot-time repair of a half-promoted boot-slot file. WriteFileReplacing ends
// with Fat32ReplaceAtPathPreservingOld, which retires the final name before it
// re-creates it, so a power cut (or a failed re-create) in between leaves the
// final absent (or cut short) beside a verified, flushed `<name>.tmp`. Nothing
// else promotes that copy: GRUB would find no grub.cfg and the updater would
// read no record. For the three small files the copy is read back, checked
// complete and promoted through the same replace (which resumes from a matching
// staging copy). A staging copy that fails the check while the final is absent
// holds nothing recoverable and would block every later replace of that name
// (the replace refuses a non-matching staging file), so it is deleted.
// Slot kernels are NOT promoted: their size is unknown here, so a partial
// stage cannot be told from a whole one; the updater stages only the inactive
// slot and flips `pending` after staging, so an orphan copy is never the only
// bootable image. One for a slot the record does not use is dropped, one for an
// active or pending slot is kept and reported.
// Returns true when a valid record is on the volume afterwards, or when the
// volume holds no boot-slot layout at all. Task context; a read-only volume is
// left alone (returns false only when it holds a layout but no usable record).
bool RecoverBootSlotFiles(const fat32::Volume* esp)
{
    namespace bs = fs::boot_slot;
    if (esp == nullptr)
        return false;
    const auto regular = [&](const char* path, fat32::DirEntry* out) -> bool
    { return fat32::Fat32LookupPath(esp, path, out) && (out->attributes & fat32::internal::kAttrDirectory) == 0; };
    const auto record_valid = [](const u8* b, u64 n) -> bool
    {
        bs::State st{};
        return n > 0 && b[n - 1] == '\n' && bs::Parse(b, n, &st) && st.valid;
    };
    const auto cfg_valid = [](const u8* b, u64 n) -> bool { return bs::GrubCfgLooksComplete(b, n); };
    const auto env_valid = [](const u8* b, u64 n) -> bool
    {
        constexpr char kHeader[] = "# GRUB Environment Block\n";
        if (n != bs::kGrubEnvBytes)
            return false;
        for (u64 i = 0; kHeader[i] != '\0'; ++i)
        {
            if (b[i] != static_cast<u8>(kHeader[i]))
                return false;
        }
        return true;
    };
    u8 buf[bs::kGrubCfgWithRootCapacity];
    // Whole-file read of a regular file no larger than `cap`; 0 on any failure.
    const auto read_small = [&](const fat32::DirEntry& e, u64 cap) -> u64
    {
        if (e.size_bytes == 0 || e.size_bytes > cap || cap > sizeof(buf))
            return 0;
        const i64 n = fat32::Fat32ReadFile(esp, &e, buf, cap);
        return n == static_cast<i64>(e.size_bytes) ? static_cast<u64>(n) : 0;
    };
    const bool writable = !fat32::Fat32VolumeIsReadOnly(esp);
    SystemFileWriteScope system_scope(esp);

    const auto promote = [&](const char* final_path, u64 cap, bool (*valid)(const u8*, u64))
    {
        char staging[260];
        fat32::DirEntry se{};
        fat32::DirEntry fe{};
        if (!writable || !MakeStagingPath(final_path, staging, sizeof(staging)) || !regular(staging, &se))
            return;
        const bool final_present = regular(final_path, &fe);
        if (final_present)
        {
            const u64 fn = read_small(fe, cap);
            if (fn != 0 && valid(buf, fn))
                return; // final is whole; the next WriteFileReplacing clears the stale staging copy
        }
        const u64 n = read_small(se, cap);
        if (n == 0 || !valid(buf, n))
        {
            // Nothing recoverable. With the final absent this copy would make
            // every later replace of the name fail, so drop it.
            if (!final_present)
                (void)fat32::Fat32DeleteAtPath(esp, staging);
            return;
        }
        const fat32::Fat32ReplaceStatus st = fat32::Fat32ReplaceAtPathPreservingOld(esp, final_path, staging, buf, n);
        if (st == fat32::Fat32ReplaceStatus::Committed || st == fat32::Fat32ReplaceStatus::CommittedStagingRetained)
            core::LogWithString(core::LogLevel::Warn, "fs/installer", "boot-slot file promoted from staging copy",
                                "path", final_path);
        else
            core::LogWithString(core::LogLevel::Warn, "fs/installer", "boot-slot file staging promotion failed", "path",
                                final_path);
    };
    // Record first: it is the authority the other two derive from.
    promote(bs::kSlotStateFilePath, 256, +record_valid);
    promote(bs::kGrubCfgPath, bs::kGrubCfgWithRootCapacity, +cfg_valid);
    promote(bs::kGrubEnvPath, bs::kGrubEnvBytes, +env_valid);

    fat32::DirEntry rec_entry{};
    bs::State rec{};
    bool have_record = false;
    if (regular(bs::kSlotStateFilePath, &rec_entry))
    {
        const u64 n = read_small(rec_entry, 256);
        have_record = n != 0 && record_valid(buf, n) && bs::Parse(buf, n, &rec) && rec.valid;
    }
    if (writable && have_record)
    {
        const bs::Slot slots[2] = {bs::Slot::kA, bs::Slot::kB};
        for (const bs::Slot s : slots)
        {
            const char* final_path = bs::SlotKernelPath(s);
            char staging[260];
            fat32::DirEntry e{};
            if (final_path == nullptr || !MakeStagingPath(final_path, staging, sizeof(staging)) ||
                !regular(staging, &e) || fat32::Fat32LookupPath(esp, final_path, &e))
                continue;
            if (rec.active == s || rec.pending == s)
            {
                static constinit bool s_kept_logged = false;
                if (!__atomic_exchange_n(&s_kept_logged, true, __ATOMIC_RELAXED))
                    core::LogWithString(core::LogLevel::Warn, "fs/installer",
                                        "slot kernel missing; its staging copy is kept, not promoted", "path",
                                        final_path);
                continue;
            }
            (void)fat32::Fat32DeleteAtPath(esp, staging);
            core::LogWithString(core::LogLevel::Warn, "fs/installer",
                                "orphan slot-kernel staging copy dropped; re-apply the update", "path", final_path);
        }
    }
    if (have_record)
        return true;
    fat32::DirEntry layout{};
    return !fat32::Fat32LookupPath(esp, "/boot/grub", &layout);
}

const char* StatusName(Status s)
{
    switch (s)
    {
    case Status::Ok:
        return "Ok";
    case Status::InvalidHandle:
        return "InvalidHandle";
    case Status::NotWritable:
        return "NotWritable";
    case Status::DiskTooSmall:
        return "DiskTooSmall";
    case Status::GptInitFailed:
        return "GptInitFailed";
    case Status::PartitionRegisterFailed:
        return "PartitionRegisterFailed";
    case Status::EspFormatFailed:
        return "EspFormatFailed";
    case Status::SystemFormatFailed:
        return "SystemFormatFailed";
    case Status::EspMountFailed:
        return "EspMountFailed";
    case Status::SystemMountFailed:
        return "SystemMountFailed";
    case Status::EspGrubCfgWriteFailed:
        return "EspGrubCfgWriteFailed";
    case Status::SystemVolumeRecordFailed:
        return "SystemVolumeRecordFailed";
    }
    return "?";
}

Status Install(u32 block_handle, bool use_duetfs_system, Report* out_report)
{
    return InstallWithArtifacts(block_handle, use_duetfs_system, nullptr, out_report);
}

namespace
{

// The install authority is the CALLING shell line's session, not "somebody
// is logged in at some console": an admin session must be active, it must not
// be a Remote (drsh) session, and the line must have arrived on the console
// that owns the session (a serial line cannot act for a local admin, nor the
// reverse; the same rule as the guard prompt, security/auth.h AuthChannel).
// The grant this check guards is itself bound to the calling task (block.cpp),
// so only this line's own writes can spend it. Role and console both
// come from ONE auth snapshot (one g_auth_lock hold), so the decision names a
// single session: a logout/login racing the check cannot pair one session's
// admin role with another session's console.
bool CallerMaySpendInstallGrant()
{
    const core::AuthSessionSnapshot session = core::AuthCurrentSession();
    const core::AuthChannel line = core::AuthTaskChannelOr(sched::CurrentTaskId(), core::AuthChannel::Local);
    return core::AuthSnapshotAdminOnLine(session, line) && session.channel != core::AuthChannel::Remote;
}

// True when `view` is a live partition view of `disk` covering exactly the
// inclusive range [first_lba, last_lba]: the GptProbe view the install takes
// for a partition it just laid down.
bool IsPartitionViewOf(u32 view, u32 disk, u64 first_lba, u64 last_lba)
{
    u32 parent = storage::kBlockHandleInvalid;
    u64 first = 0;
    return storage::BlockDevicePartitionOf(view, &parent, &first) && parent == disk && first == first_lba &&
           storage::BlockDeviceSectorCount(view) == last_lba - first_lba + 1;
}

} // namespace

Status InstallWithArtifacts(u32 block_handle, bool use_duetfs_system, const BootArtifacts* artifacts,
                            Report* out_report)
{
    if (out_report == nullptr)
        return Status::InvalidHandle;

    if (block_handle >= storage::BlockDeviceCount())
    {
        core::Log(core::LogLevel::Warn, "fs/installer", "Install: block handle out of range");
        return Status::InvalidHandle;
    }
    // The generation the device is validated at; every subsequent grant, GPT
    // write/probe, partition-view creation, format, probe, and rollback is
    // pinned to this generation (or the atomically returned child partition
    // generations) so a replacement disk reusing the slot is refused.
    const u32 validated_generation = storage::BlockDeviceGeneration(block_handle);
    if (validated_generation == 0u || !storage::BlockDeviceIsAlive(block_handle) ||
        !storage::BlockDeviceIsWritable(block_handle))
    {
        core::Log(core::LogLevel::Warn, "fs/installer", "Install: block handle not writable");
        return Status::NotWritable;
    }
    const u64 disk_sectors = storage::BlockDeviceSectorCount(block_handle);
    Report layout{};
    const Status plan = PlanLayout(disk_sectors, &layout);
    if (plan != Status::Ok)
    {
        core::Log(core::LogLevel::Warn, "fs/installer", "Install: layout planner refused this disk size");
        return plan;
    }
    const u64 esp_first = layout.esp_first_lba;
    const u64 esp_last = layout.esp_last_lba;
    const u64 sys_first = layout.system_first_lba;
    const u64 sys_last = layout.system_last_lba;
    const u64 crash_first = layout.crashdump_first_lba;
    const u64 crash_last = layout.crashdump_last_lba;

    u8 disk_guid[gpt::kGuidBytes];
    u8 esp_unique[gpt::kGuidBytes];
    u8 sys_unique[gpt::kGuidBytes];
    u8 crash_unique[gpt::kGuidBytes];
    FillRandomGuid(disk_guid);
    FillRandomGuid(esp_unique);
    FillRandomGuid(sys_unique);
    FillRandomGuid(crash_unique);

    u8 esp_name[72];
    u8 sys_name[72];
    u8 crash_name[72];
    Utf16LePartitionName("DuetOS ESP", sizeof("DuetOS ESP") - 1, esp_name);
    Utf16LePartitionName("DuetOS System", sizeof("DuetOS System") - 1, sys_name);
    Utf16LePartitionName("DuetOS CrashDump", sizeof("DuetOS CrashDump") - 1, crash_name);

    gpt::PartitionSpec specs[3];
    specs[0].type_guid = kEspTypeGuid;
    specs[0].unique_guid = esp_unique;
    specs[0].first_lba = esp_first;
    specs[0].last_lba = esp_last;
    specs[0].attributes = 0;
    specs[0].name_utf16le = esp_name;

    specs[1].type_guid = use_duetfs_system ? gpt::kDuetFsTypeGuid : kSystemTypeGuid;
    specs[1].unique_guid = sys_unique;
    specs[1].first_lba = sys_first;
    specs[1].last_lba = sys_last;
    specs[1].attributes = 0;
    specs[1].name_utf16le = sys_name;

    specs[2].type_guid = gpt::kDuetCrashDumpTypeGuid;
    specs[2].unique_guid = crash_unique;
    specs[2].first_lba = crash_first;
    specs[2].last_lba = crash_last;
    specs[2].attributes = 0;
    specs[2].name_utf16le = crash_name;

    // All preconditions and layout checks have passed, and the caller
    // already verified the operator's literal "INSTALL" confirmation.
    // Snapshot the owned-write registry and guard all speculative
    // installer registrations with RAII rollback so any failure before
    // Install() finishes leaves zero permanent whole-disk allow-list
    // entries behind (Hardware-Safety.md).
    struct OwnedRegionRollbackGuard
    {
        u64 snap;
        bool active;
        ~OwnedRegionRollbackGuard()
        {
            if (active)
                storage::BlockOwnedRegionRollback(snap);
        }
        void Commit() { active = false; }
    };
    OwnedRegionRollbackGuard owned_guard{storage::BlockOwnedRegionSnapshot(), true};

    if (!storage::BlockOwnedRegionAddForGeneration(block_handle, validated_generation, 0, disk_sectors,
                                                   "installer-target"))
    {
        core::Log(core::LogLevel::Error, "fs/installer", "Install: target device changed before ownership grant");
        return Status::NotWritable;
    }

    // The install is a storage pass of its own: hold the storage-pass mutex
    // (fs/system_volume.h) from before the GPT write until Install() returns.
    // While it is held no other pass (the "sysvol-settle" task's late pass,
    // a probe-all, the peexec / boot-exec volume waits) can GPT-probe the
    // target, FAT32-probe its half-built partitions, or run a full-pass
    // system-volume selection over volumes that carry no install record yet.
    // Such a selection took the legacy (trust-on-first-use) migration and
    // wrote SYSVOL.DAT into the new volumes mid-install, and the installer's
    // later records then revoked it. The installer's own Fat32Probe runs only
    // the single-device selection, which defers and never writes; the first
    // full pass after release sees the install records and selects them.
    // Destroyed after part_guard (declared later), so a failed install's
    // partitions and volumes are torn down before any other pass can see
    // them. Lock order: mutex -> install grant (a flag) / block spinlock,
    // never the reverse; the grant is taken, and dropped, inside this hold.
    // Nothing from here to the return takes the mutex again (it is not
    // recursive): the GPT, FAT32, DuetFS, record and mount calls below never
    // start a storage pass.
    SystemVolumeStoragePassScope storage_pass;

    // Scoped, kernel-owned install grant, held across the GPT write ONLY (the
    // PMBR + GPT header are the writes the Production guard refuses). It is
    // bound to this disk, the generation validated above and THIS task (a
    // write to the disk from any other task stays refused); the admin
    // authority is re-checked right before it is taken. The boot-sector
    // window (declared after the grant, so destroyed first) keeps the health
    // checker off LBA 0/1 during the write and then re-baselines exactly the
    // sectors the grant wrote, on success, partial write and failure alike,
    // before the grant ends and drops every mark.
    bool gpt_written = false;
    {
        if (!CallerMaySpendInstallGrant())
        {
            core::Log(core::LogLevel::Warn, "fs/installer", "Install: refused, the calling session is not an admin");
            return Status::NotWritable;
        }
        storage::BlockInstallGrant install_grant(block_handle, validated_generation);
        if (!install_grant.Held())
        {
            core::Log(core::LogLevel::Error, "fs/installer", "Install: install grant refused for this device");
            return Status::NotWritable;
        }
        core::BootSectorInstallWindow boot_sector_window(block_handle);
        gpt_written =
            gpt::GptInitDiskForGeneration(block_handle, validated_generation, disk_sectors, disk_guid, specs, 3);
    }
    // The GPT write and the formats below may erase a DuetFS volume that was
    // here, even when they fail: DuetFS must not answer from its kept state.
    (void)duetfs::duetfs_forget_mounts();
    if (!gpt_written)
    {
        core::Log(core::LogLevel::Error, "fs/installer", "Install: GptInitDisk failed");
        return Status::GptInitFailed;
    }

    // Re-probe to refresh the in-memory Disk record and register a
    // partition view per entry in the block layer for FAT32 to format.
    // Without this, the next Fat32Format call would touch raw whole-disk
    // LBAs instead of partition-relative LBAs. (GptProbe's static scratch is
    // covered by the storage-pass hold above.)
    u32 gpt_idx = 0;
    if (!gpt::GptProbeForGeneration(block_handle, validated_generation, &gpt_idx))
    {
        core::Log(core::LogLevel::Error, "fs/installer", "Install: re-probe of fresh GPT failed");
        return Status::GptInitFailed;
    }

    // The install works on the partition views GptProbeForGeneration just
    // registered (table order: ESP, system, crash dump, as GptInitDiskForGeneration
    // laid them) and never registers duplicate views of its own. A second set
    // over the same LBAs gave each partition two block devices; once a storage
    // pass probed both, FAT32 adopted two Volumes per partition writing the same
    // sectors. Each child's exact creation generation is carried through so
    // rollback, ownership grants, formatting, and mounts stay generation-pinned.
    u32 views[3] = {storage::kBlockHandleInvalid, storage::kBlockHandleInvalid, storage::kBlockHandleInvalid};
    u32 gens[3] = {0u, 0u, 0u};
    for (u32 i = 0; i < 3; ++i)
        (void)gpt::GptPartitionBlockHandle(gpt_idx, i, &views[i], &gens[i]);
    const u32 esp_handle = views[0];
    const u32 sys_handle = views[1];
    const u32 crash_handle = views[2];
    const u32 esp_gen = gens[0];
    const u32 sys_gen = gens[1];
    const u32 crash_gen = gens[2];
    // From here every early return unregisters the views (devices, probed
    // FAT32 volumes, mounts), pinned to each child's exact creation generation.
    // Declared after owned_guard and storage_pass, so it is destroyed first:
    // the devices go while the storage-pass mutex is still held and before
    // their owned-region rows.
    InstallPartitionRollback part_guard(esp_handle, esp_gen, sys_handle, sys_gen, crash_handle, crash_gen);
    if (esp_handle == storage::kBlockHandleInvalid || sys_handle == storage::kBlockHandleInvalid ||
        crash_handle == storage::kBlockHandleInvalid)
    {
        core::Log(core::LogLevel::Error, "fs/installer", "Install: fresh GPT partition view missing");
        return Status::PartitionRegisterFailed;
    }
    if (!IsPartitionViewOf(esp_handle, block_handle, esp_first, esp_last) ||
        !IsPartitionViewOf(sys_handle, block_handle, sys_first, sys_last) ||
        !IsPartitionViewOf(crash_handle, block_handle, crash_first, crash_last))
    {
        core::Log(core::LogLevel::Error, "fs/installer", "Install: fresh GPT partition views do not match the layout");
        return Status::PartitionRegisterFailed;
    }

    // Register the newly-created partition handles so partition-relative
    // format/mount/crash-dump writes pass the chokepoint on both the
    // partition handle and the parent disk handle.
    if (!storage::BlockOwnedRegionAddForGeneration(esp_handle, esp_gen, 0, kEspSectors, "installer-esp") ||
        !storage::BlockOwnedRegionAddForGeneration(sys_handle, sys_gen, 0, sys_last - sys_first + 1,
                                                   "installer-system") ||
        !storage::BlockOwnedRegionAddForGeneration(crash_handle, crash_gen, 0, kCrashDumpSectors,
                                                   "installer-crashdump"))
    {
        core::Log(core::LogLevel::Error, "fs/installer", "Install: partition ownership registration failed");
        return Status::PartitionRegisterFailed;
    }

    const bool esp_formatted = fat32::Fat32FormatForGeneration(esp_handle, esp_gen, kEspSectors);
    (void)duetfs::duetfs_forget_mounts();
    if (!esp_formatted)
    {
        core::Log(core::LogLevel::Error, "fs/installer", "Install: Fat32Format(ESP) failed");
        return Status::EspFormatFailed;
    }
    if (use_duetfs_system)
    {
        // DuetFS chose for the system partition. Adapter cookies up
        // a Device pinned to `(sys_handle, sys_gen)`, then mkfs lays down a
        // fresh DuetFS image.
        const duetfs::Device sys_dev = duetfs::MakeBlockHandleDeviceForGeneration(sys_handle, sys_gen);
        if (sys_dev.read == nullptr || sys_dev.write == nullptr || sys_dev.block_count == 0 || sys_dev.read_only != 0)
        {
            core::Log(core::LogLevel::Error, "fs/installer", "Install: DuetFS adapter rejected the partition handle");
            return Status::SystemFormatFailed;
        }
        const u32 mkfs_st = duetfs::duetfs_mkfs(&sys_dev);
        if (mkfs_st != duetfs::kStatusOk)
        {
            core::Log(core::LogLevel::Error, "fs/installer", "Install: duetfs_mkfs(system) failed");
            return Status::SystemFormatFailed;
        }
        if (!DuetFsProbeConfirms(&sys_dev))
        {
            core::Log(core::LogLevel::Error, "fs/installer", "Install: DuetFS post-format probe rejected");
            return Status::SystemFormatFailed;
        }
    }
    else
    {
        const bool sys_formatted = fat32::Fat32FormatForGeneration(sys_handle, sys_gen, sys_last - sys_first + 1);
        (void)duetfs::duetfs_forget_mounts();
        if (!sys_formatted)
        {
            core::Log(core::LogLevel::Error, "fs/installer", "Install: Fat32Format(system) failed");
            return Status::SystemFormatFailed;
        }
    }

    u32 esp_vol_idx = 0;
    u64 esp_incarnation = 0;
    if (!fat32::Fat32ProbeForGeneration(esp_handle, esp_gen, &esp_vol_idx, &esp_incarnation) || esp_incarnation == 0u)
    {
        core::Log(core::LogLevel::Error, "fs/installer", "Install: ESP probe after format failed");
        return Status::EspFormatFailed;
    }
    u32 sys_vol_idx = storage::kBlockHandleInvalid;
    u64 sys_incarnation = 0;
    bool duetfs_sentinel_written = false;
    if (!use_duetfs_system)
    {
        if (!fat32::Fat32ProbeForGeneration(sys_handle, sys_gen, &sys_vol_idx, &sys_incarnation) ||
            sys_incarnation == 0u)
        {
            core::Log(core::LogLevel::Error, "fs/installer", "Install: system probe after format failed");
            return Status::SystemFormatFailed;
        }
        const bool allow_fallback = (artifacts == nullptr) ? true : artifacts->allow_ramfs_fallback;
        const u8* legacy_kern = nullptr;
        u64 legacy_kern_len = 0;
        if (artifacts != nullptr)
        {
            if (artifacts->kernel_b_bytes != nullptr && artifacts->kernel_b_size > 0)
            {
                legacy_kern = artifacts->kernel_b_bytes;
                legacy_kern_len = artifacts->kernel_b_size;
            }
            else if (artifacts->kernel_a_bytes != nullptr && artifacts->kernel_a_size > 0)
            {
                legacy_kern = artifacts->kernel_a_bytes;
                legacy_kern_len = artifacts->kernel_a_size;
            }
        }
        const fat32::Volume* sys_vol = fat32::Fat32Volume(sys_vol_idx);
        fat32::Fat32PinnedVolumeGuard sys_pin(sys_vol, sys_handle, sys_gen, sys_incarnation);
        if (!sys_pin.Valid())
        {
            core::Log(core::LogLevel::Error, "fs/installer", "Install: system volume replaced before sentinel write");
            return Status::SystemFormatFailed;
        }
        if (!WriteSystemSentinel(sys_vol, legacy_kern, legacy_kern_len, allow_fallback))
        {
            // Sentinel is informational; format succeeded so we
            // don't unwind. Log loud.
            core::Log(core::LogLevel::Warn, "fs/installer", "Install: system sentinel write failed (continuing)");
        }
    }
    else
    {
        // Write the DuetFS installation sentinel (/etc/installed) through the
        // Rust DuetFS FFI (duetfs_create_path + duetfs_write_at), pinned to
        // `(sys_handle, sys_gen)`.
        const duetfs::Device sys_dev = duetfs::MakeBlockHandleDeviceForGeneration(sys_handle, sys_gen);
        duetfs_sentinel_written = WriteDuetFsSystemSentinel(&sys_dev);
        if (!duetfs_sentinel_written)
        {
            core::Log(core::LogLevel::Warn, "fs/installer",
                      "Install: DuetFS /etc/installed sentinel write failed (continuing)");
        }
    }

    const fat32::Volume* esp_vol = fat32::Fat32Volume(esp_vol_idx);
    BootStageReport stage_report{};
    {
        fat32::Fat32PinnedVolumeGuard esp_pin(esp_vol, esp_handle, esp_gen, esp_incarnation);
        if (!esp_pin.Valid() || !StageBootArtifacts(esp_vol, artifacts, &stage_report))
        {
            core::Log(core::LogLevel::Error, "fs/installer", "Install: ESP boot-artifact staging failed");
            return Status::EspGrubCfgWriteFailed;
        }
    }
    // Install records (SYSVOL.DAT) that let the next boot pick this install's
    // system volume and ESP; pinned to the exact probed mount incarnations and
    // block generations so concurrent remounts cannot redirect the records.
    const fat32::Volume* sys_vol_for_rec = nullptr;
    if (!use_duetfs_system)
    {
        sys_vol_for_rec = fat32::Fat32Volume(sys_vol_idx);
        if (sys_vol_for_rec == nullptr)
        {
            core::Log(core::LogLevel::Error, "fs/installer",
                      "Install: FAT32 system volume vanished before writing install records");
            return Status::SystemVolumeRecordFailed;
        }
    }
    if (!fs::SystemVolumeRecordInstallPinned(esp_vol, esp_handle, esp_gen, esp_incarnation, sys_vol_for_rec, sys_handle,
                                             sys_gen, sys_incarnation))
    {
        core::Log(core::LogLevel::Error, "fs/installer", "Install: system-volume install record write failed");
        return Status::SystemVolumeRecordFailed;
    }

    if (!storage::BlockDeviceIsAlive(block_handle) ||
        storage::BlockDeviceGeneration(block_handle) != validated_generation ||
        !storage::BlockDeviceIsAlive(esp_handle) || storage::BlockDeviceGeneration(esp_handle) != esp_gen ||
        !storage::BlockDeviceIsAlive(sys_handle) || storage::BlockDeviceGeneration(sys_handle) != sys_gen)
    {
        core::Log(core::LogLevel::Error, "fs/installer", "Install: target or partition changed before VfsMount");
        return Status::EspMountFailed;
    }

    const MountId esp_mount = VfsMountPinned(
        "/esp", FsType::Fat32, InstallerMountKey(FsType::Fat32, esp_handle, esp_vol_idx), esp_gen, esp_incarnation);
    if (esp_mount == kInvalidMountId)
    {
        core::Log(core::LogLevel::Error, "fs/installer", "Install: VfsMount(/esp) failed");
        return Status::EspMountFailed;
    }
    part_guard.mounts[0] = esp_mount;
    const FsType sys_fs_type = use_duetfs_system ? FsType::DuetFs : FsType::Fat32;
    const MountId sys_mount =
        VfsMountPinned("/system", sys_fs_type, InstallerMountKey(sys_fs_type, sys_handle, sys_vol_idx), sys_gen,
                       use_duetfs_system ? 0u : sys_incarnation);
    if (sys_mount == kInvalidMountId)
    {
        core::Log(core::LogLevel::Error, "fs/installer", "Install: VfsMount(/system) failed");
        return Status::SystemMountFailed;
    }
    part_guard.mounts[1] = sys_mount;

    out_report->disk_handle = block_handle;
    out_report->esp_handle = esp_handle;
    out_report->esp_mount_id = esp_mount;
    out_report->system_handle = sys_handle;
    out_report->system_mount_id = sys_mount;
    out_report->esp_first_lba = esp_first;
    out_report->esp_last_lba = esp_last;
    out_report->system_first_lba = sys_first;
    out_report->system_last_lba = sys_last;
    out_report->crashdump_first_lba = crash_first;
    out_report->crashdump_last_lba = crash_last;
    out_report->staged_slot = stage_report.staged_slot;
    out_report->efi_staged = stage_report.efi_staged;
    out_report->slot_a_staged = stage_report.slot_a_staged;
    out_report->slot_b_staged = stage_report.slot_b_staged;
    out_report->duetfs_sentinel_written = duetfs_sentinel_written;

    part_guard.Commit();
    owned_guard.Commit();
    core::Log(core::LogLevel::Info, "fs/installer", "Install: complete");
    return Status::Ok;
}

Status PlanLayout(u64 disk_sectors, Report* out_report)
{
    if (out_report == nullptr)
        return Status::InvalidHandle;
    if (disk_sectors < kMinInstallSectors)
        return Status::DiskTooSmall;

    // Layout (sector indices, inclusive, 512-byte sectors):
    //   PMBR + primary header + entries: 0..33
    //   ESP                           : 34..(34 + ESP - 1)
    //   System                        : ESP_end+1..(crashdump_first - 1)
    //   Crash-dump                    : (last_usable - crashdump + 1)..last_usable
    //   Backup entries + header       : (disk_end - 33)..(disk_end - 1)
    //
    // System partition takes "everything else" so the user gets
    // every spare sector. On a minimum-size disk the system gets ~34
    // MiB; on a 1 TB disk the system gets ~999.9 GB.
    const u64 first_usable = 34;
    const u64 last_usable = disk_sectors - 34; // inclusive — UEFI 5.3.2

    const u64 esp_first = first_usable;
    const u64 esp_last = esp_first + kEspSectors - 1;

    const u64 crash_last = last_usable;
    const u64 crash_first = crash_last - kCrashDumpSectors + 1;

    const u64 sys_first = esp_last + 1;
    const u64 sys_last = crash_first - 1;

    if (sys_first > sys_last || sys_last - sys_first + 1 < kMinSystemSectors)
        return Status::DiskTooSmall;
    // Partition-view cookies encode first_lba in 41 bits (block.h): reject an
    // oversized disk whose crash-dump partition starts past the cookie ceiling
    // BEFORE any GPT/disk write can happen.
    if (esp_first > storage::kPartitionCookieMaxFirstLba || sys_first > storage::kPartitionCookieMaxFirstLba ||
        crash_first > storage::kPartitionCookieMaxFirstLba)
        return Status::PartitionRegisterFailed;

    out_report->esp_first_lba = esp_first;
    out_report->esp_last_lba = esp_last;
    out_report->system_first_lba = sys_first;
    out_report->system_last_lba = sys_last;
    out_report->crashdump_first_lba = crash_first;
    out_report->crashdump_last_lba = crash_last;
    return Status::Ok;
}

namespace
{

void AssertOrPanic(bool cond, const char* msg)
{
    if (!cond)
    {
        core::Log(core::LogLevel::Error, "fs/installer", msg);
        core::Panic("fs/installer", msg);
    }
}

bool LayoutOk(const Report& r)
{
    return r.esp_first_lba <= r.esp_last_lba && r.esp_last_lba < r.system_first_lba &&
           r.system_first_lba <= r.system_last_lba && r.system_last_lba < r.crashdump_first_lba &&
           r.crashdump_first_lba <= r.crashdump_last_lba;
}

} // namespace

void InstallerSelfTest()
{
    // Backend identity is deliberately not uniform: FAT32 mounts by the
    // post-probe volume index, while DuetFS mounts by the raw block handle.
    AssertOrPanic(InstallerMountKey(FsType::Fat32, 7, 2) == 2, "selftest: FAT32 mount key must use volume index");
    AssertOrPanic(InstallerMountKey(FsType::DuetFs, 7, 2) == 7, "selftest: DuetFS mount key must use block handle");

    // Just-too-small: kMinInstallSectors - 1 must refuse.
    {
        Report r{};
        const Status s = PlanLayout(kMinInstallSectors - 1, &r);
        AssertOrPanic(s == Status::DiskTooSmall, "selftest: undersized disk should refuse");
    }
    // Just-large-enough: kMinInstallSectors must succeed and produce a
    // sane layout.
    {
        Report r{};
        const Status s = PlanLayout(kMinInstallSectors, &r);
        AssertOrPanic(s == Status::Ok, "selftest: kMinInstallSectors should succeed");
        AssertOrPanic(LayoutOk(r), "selftest: minimum-size layout malformed");
        AssertOrPanic(r.esp_last_lba - r.esp_first_lba + 1 == kEspSectors, "selftest: ESP did not match kEspSectors");
        AssertOrPanic(r.crashdump_last_lba - r.crashdump_first_lba + 1 == kCrashDumpSectors,
                      "selftest: crash-dump did not match kCrashDumpSectors");
        AssertOrPanic(r.system_last_lba - r.system_first_lba + 1 >= kMinSystemSectors,
                      "selftest: system partition under FAT32 floor");
    }
    // 1 GiB disk (2 097 152 sectors at 512B): ESP + crash-dump fixed,
    // system absorbs the rest.
    {
        Report r{};
        const Status s = PlanLayout(2097152ULL, &r);
        AssertOrPanic(s == Status::Ok, "selftest: 1 GiB disk should succeed");
        AssertOrPanic(LayoutOk(r), "selftest: 1 GiB layout malformed");
        AssertOrPanic(r.system_last_lba - r.system_first_lba + 1 > 65536,
                      "selftest: 1 GiB system partition implausibly small");
    }
    // 1 TiB disk (2 147 483 648 sectors at 512B): same shape, much
    // larger system partition. Sanity-check the system span is on
    // the order of the disk.
    {
        Report r{};
        const Status s = PlanLayout(2147483648ULL, &r);
        AssertOrPanic(s == Status::Ok, "selftest: 1 TiB disk should succeed");
        AssertOrPanic(LayoutOk(r), "selftest: 1 TiB layout malformed");
        const u64 sys_span = r.system_last_lba - r.system_first_lba + 1;
        AssertOrPanic(sys_span > 2000000000ULL, "selftest: 1 TiB system partition shrunk");
    }
    // Null-out: must reject without writing.
    {
        const Status s = PlanLayout(2097152ULL, nullptr);
        AssertOrPanic(s == Status::InvalidHandle, "selftest: null report must refuse");
    }
    // Oversized disk (>1 PiB at 512B sectors) whose crash-dump first_lba
    // exceeds the 41-bit partition-cookie ceiling must be refused up front.
    {
        Report r{};
        const u64 max_ok_sectors = storage::kPartitionCookieMaxFirstLba + kCrashDumpSectors + 33ULL;
        AssertOrPanic(PlanLayout(max_ok_sectors, &r) == Status::Ok,
                      "selftest: max cookie-addressable disk should succeed");
        AssertOrPanic(PlanLayout(max_ok_sectors + 1ULL, &r) == Status::PartitionRegisterFailed,
                      "selftest: disk past partition-cookie ceiling must refuse");
    }
    // Stage-first staging-path derivation checks.
    {
        char stg[64] = {};
        AssertOrPanic(MakeStagingPath("/boot/grub/grub.cfg", stg, sizeof(stg)), "selftest: MakeStagingPath valid path");
        const char expect[] = "/boot/grub/grub.cfg.tmp";
        for (u32 i = 0; i < sizeof(expect); ++i)
            AssertOrPanic(stg[i] == expect[i], "selftest: MakeStagingPath mismatch");
        AssertOrPanic(!MakeStagingPath("/boot/", stg, sizeof(stg)), "selftest: trailing slash must refuse");
        AssertOrPanic(!MakeStagingPath("/boot/grub/grub.cfg", stg, 10), "selftest: tiny buffer must refuse");
    }
    arch::SerialWrite("[fs/installer] self-test OK (PlanLayout: minimum / 1 GiB / 1 TiB / undersized refused + "
                      "stage-first path verified)\n");
}

} // namespace duetos::fs::installer
