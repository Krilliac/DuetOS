/*
 * DuetOS — disk installer orchestration, v0.
 *
 * Companion to installer.h. Drives the GPT-init + FAT32-format +
 * mount + ESP-staging sequence that turns a blank block device into
 * a DuetOS install layout: GRUB at the UEFI removable-media path, the
 * kernel in both boot slots and the generated GRUB configuration. The
 * disk starts under UEFI; nothing is installed for BIOS firmware.
 *
 * Failure semantics: every step before the GPT write is purely
 * validation; the disk is not touched until every refusal in
 * installer.h has been checked. After the GPT write the disk is committed
 * and a partial failure leaves an inconsistent state that the
 * operator must repair (or re-run the installer). The Status
 * codes in installer.h let callers report exactly which stage
 * tripped.
 */

#include "fs/installer.h"

#include "arch/x86_64/serial.h"
#include "core/boot_cmdline.h"
#include "core/panic.h"
#include "drivers/storage/block.h"
#include "fs/boot_slot.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/exfat.h"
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
                          bool allow_ramfs_fallback, bool* out_efi_staged, const StageProgress& progress)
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
        if (!StageFileWithProgress(vol, "/EFI/BOOT/BOOTX64.EFI", efi_bytes, efi_len, InstallStep::BootLoader, progress))
            return false;
        if (out_efi_staged != nullptr)
            *out_efi_staged = true;
    }
    return true;
}

constexpr char kSystemSentinelPath[] = "/boot/.duetos-installed";
constexpr char kDuetFsSentinelPath[] = "/etc/installed";

bool WriteDuetFsSystemSentinel(const duetfs::Device* dev)
{
    if (dev == nullptr || dev->read == nullptr || dev->write == nullptr || dev->read_only != 0)
        return false;
    constexpr char kEtcDir[] = "/etc";
    u32 etc_node = 0;
    const u32 dir_st = duetfs::duetfs_create_path(dev, reinterpret_cast<const u8*>(kEtcDir), sizeof(kEtcDir),
                                                  duetfs::kKindDir, &etc_node);
    if (dir_st != duetfs::kStatusOk && dir_st != duetfs::kStatusNameExists)
        return false;

    u32 sentinel_node = 0;
    const u32 file_st = duetfs::duetfs_create_path(dev, reinterpret_cast<const u8*>(kDuetFsSentinelPath),
                                                   sizeof(kDuetFsSentinelPath), duetfs::kKindFile, &sentinel_node);
    if (file_st != duetfs::kStatusOk)
    {
        if (file_st != duetfs::kStatusNameExists)
            return false;
        duetfs::LookupResult lr{};
        if (duetfs::duetfs_lookup(dev, reinterpret_cast<const u8*>(kDuetFsSentinelPath), sizeof(kDuetFsSentinelPath),
                                  &lr) != duetfs::kStatusOk ||
            lr.kind != duetfs::kKindFile)
            return false;
        sentinel_node = lr.node_id;
    }

    const usize payload_len = sizeof(kDuetFsSentinelPayload) - 1;
    usize written = 0;
    const u32 wr_st = duetfs::duetfs_write_at(dev, sentinel_node, 0, kDuetFsSentinelPayload, payload_len, &written);
    return wr_st == duetfs::kStatusOk && written == payload_len;
}

bool WriteSystemSentinel(const fat32::Volume* vol)
{
    if (vol == nullptr)
        return false;
    SystemFileWriteScope system_scope(vol); // as in StageFallbackKernel
    return EnsureEspDir(vol, "/boot") &&
           WriteFileReplacing(vol, kSystemSentinelPath, kSystemSentinelPayload, sizeof(kSystemSentinelPayload) - 1);
}

// The kernel of the legacy single-kernel menu entry, on the system partition.
bool StageFallbackKernel(const fat32::Volume* vol, const u8* explicit_kern_bytes, u64 explicit_kern_len,
                         bool allow_ramfs_fallback, const StageProgress& progress)
{
    if (vol == nullptr)
        return false;
    // /boot is system-reserved (fs/system_reserved.h): the installer is one
    // of the kernel writers allowed through the FAT32 gate.
    SystemFileWriteScope system_scope(vol);
    if (!EnsureEspDir(vol, "/boot"))
        return false;
    // Explicit kernel bytes when supplied, otherwise the `.incbin` stage-1 kernel ELF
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
        if (!StageFileWithProgress(vol, "/boot/duetos-kernel.elf", kern_bytes, kern_len, InstallStep::SystemFiles,
                                   progress))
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

bool StageFileWithProgress(const fat32::Volume* vol, const char* path, const u8* bytes, u64 len, InstallStep step,
                           const StageProgress& progress)
{
    fat32::DirEntry entry{};
    if (progress.fn == nullptr || vol == nullptr || path == nullptr || bytes == nullptr || len == 0 ||
        fat32::Fat32LookupPath(vol, path, &entry))
        return StageFileVerified(vol, path, bytes, len);
    SystemFileWriteScope system_scope(vol);
    // A chunk is as large as the disk is fast: 256 KiB takes milliseconds on
    // NVMe and half a minute on a bad USB stick. An append costs the same few
    // dozen commands whatever its size, so take the largest chunk that stays
    // under 3 s: doubled after at most 1.5 s, halved past 3 s.
    constexpr u64 kMinChunk = 16 * 1024;
    constexpr u64 kMaxChunk = 256 * 1024;
    constexpr u64 kQuickTicks = 150;
    constexpr u64 kSlowTicks = 300;
    u64 write_chunk = kMinChunk;
    // USB sticks drop a transfer now and then. Giving up would cost the copy, and
    // deleting the part already written takes minutes on such a stick.
    u32 retries = 3;
    const u64 total = len * 2; // write, then read back
    for (u64 off = 0; off < len;)
    {
        const u64 want = (len - off < write_chunk) ? (len - off) : write_chunk;
        const u64 started = sched::SchedNowTicks();
        const i64 wrote = (off == 0) ? fat32::Fat32CreateAtPath(vol, path, bytes, want)
                                     : fat32::Fat32AppendAtPath(vol, path, bytes + off, want);
        if (wrote != static_cast<i64>(want))
        {
            core::LogWithValue(core::LogLevel::Warn, "fs/installer", "StageFileWithProgress: write failed at offset",
                               off);
            // Again only when the file is no longer than before. Fat32AppendAtPath
            // links clusters before it stores the size, so a write that failed in
            // between leaves clusters behind the end. The next append has to
            // reuse them; one that writes behind them instead leaves a file that
            // the read-back below rejects.
            const bool exists = fat32::Fat32LookupPath(vol, path, &entry);
            if (retries != 0 && (off == 0 ? !exists : exists && entry.size_bytes == off))
            {
                --retries;
                continue;
            }
            (void)fat32::Fat32DeleteAtPath(vol, path);
            return false;
        }
        off += want;
        const u64 took = sched::SchedNowTicks() - started;
        if (took <= kQuickTicks && write_chunk < kMaxChunk)
            write_chunk *= 2;
        else if (took > kSlowTicks && write_chunk > kMinChunk)
            write_chunk /= 2;
        progress.fn(progress.ctx, step, off, total);
    }
    bool same = fat32::Fat32Sync(vol) && fat32::Fat32LookupPath(vol, path, &entry) && entry.size_bytes == len;
    u8 chunk[4096];
    for (u64 off = 0; same && off < len;)
    {
        const u64 want = (len - off < sizeof(chunk)) ? (len - off) : sizeof(chunk);
        same = fat32::Fat32ReadAt(vol, &entry, off, chunk, want) == static_cast<i64>(want);
        if (!same && retries != 0)
        {
            --retries;
            same = true;
            continue;
        }
        for (u64 i = 0; same && i < want; ++i)
            same = chunk[i] == bytes[off + i];
        if (!same)
        {
            core::LogWithValue(core::LogLevel::Warn, "fs/installer", "StageFileWithProgress: read-back differs near",
                               off);
            break;
        }
        off += want;
        progress.fn(progress.ctx, step, len + off, total);
    }
    if (!same)
        (void)fat32::Fat32DeleteAtPath(vol, path);
    return same;
}

bool StageBootArtifacts(const fat32::Volume* esp_vol, const BootArtifacts* artifacts, BootStageReport* out_report,
                        const StageProgress& progress)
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
    u64 kern_a_size = (artifacts != nullptr) ? artifacts->kernel_a_size : 0;
    const u8* kern_b_bytes = (artifacts != nullptr) ? artifacts->kernel_b_bytes : nullptr;
    u64 kern_b_size = (artifacts != nullptr) ? artifacts->kernel_b_size : 0;
    if (allow_fallback && (kern_a_bytes == nullptr || kern_a_size == 0) &&
        (kern_b_bytes == nullptr || kern_b_size == 0))
    {
        // Both slots, so both A/B GRUB entries point at a verified kernel. Empty
        // (0 bytes) in a build that embeds none.
        kern_a_bytes = kern_b_bytes = RamfsKernelElfBytes();
        kern_a_size = kern_b_size = RamfsKernelElfSize();
    }
    const bs::GrubRootConfig* grub_root = (artifacts != nullptr) ? artifacts->grub_root : nullptr;
    const u64 initial_epoch = (artifacts != nullptr) ? artifacts->initial_epoch : 0;

    BootStageReport rep{};
    const auto step = [&](InstallStep s)
    {
        if (progress.fn != nullptr)
            progress.fn(progress.ctx, s, 0, 0);
    };
    step(InstallStep::BootLoader);
    if (!WriteEspBootSkeleton(esp_vol, efi_bytes, efi_size, allow_fallback, &rep.efi_staged, progress))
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

    // A copy that fails ends the staging before the slot record is written, so
    // no record names a slot whose kernel is not there. With no kernel at all
    // (InstallOptions::layout_only in a build without one) the record names slot
    // A, where the developer's own kernel goes.
    if (kern_a_bytes != nullptr && kern_a_size > 0)
    {
        step(InstallStep::KernelA);
        rep.slot_a_staged = StageFileWithProgress(esp_vol, bs::SlotKernelPath(bs::Slot::kA), kern_a_bytes, kern_a_size,
                                                  InstallStep::KernelA, progress);
        if (!rep.slot_a_staged)
        {
            core::Log(core::LogLevel::Error, "fs/installer", "StageBootArtifacts: slot A kernel copy failed");
            return false;
        }
        staged = bs::Slot::kA;
    }
    if (kern_b_bytes != nullptr && kern_b_size > 0)
    {
        step(InstallStep::KernelB);
        rep.slot_b_staged = StageFileWithProgress(esp_vol, bs::SlotKernelPath(bs::Slot::kB), kern_b_bytes, kern_b_size,
                                                  InstallStep::KernelB, progress);
        if (!rep.slot_b_staged)
        {
            core::Log(core::LogLevel::Error, "fs/installer", "StageBootArtifacts: slot B kernel copy failed");
            return false;
        }
        staged = bs::Slot::kB;
        fat32::DirEntry kernel_a{};
        if (rep.slot_a_staged || fat32::Fat32LookupPath(esp_vol, bs::SlotKernelPath(bs::Slot::kA), &kernel_a))
            slot_state = bs::BeginInstallWithEpoch(slot_state, bs::Slot::kB, initial_epoch);
        else // the only kernel there is: nothing to fall back to
            slot_state.active = slot_state.last_healthy = bs::Slot::kB;
    }

    step(InstallStep::BootMenu);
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
    case Status::NoKernelImage:
        return "NoKernelImage";
    case Status::NoBootLoader:
        return "NoBootLoader";
    case Status::DiskInUse:
        return "DiskInUse";
    case Status::NotWholeDisk:
        return "NotWholeDisk";
    case Status::UnsupportedSectorSize:
        return "UnsupportedSectorSize";
    case Status::DiskChanged:
        return "DiskChanged";
    case Status::NotAuthorized:
        return "NotAuthorized";
    case Status::InstallMedia:
        return "InstallMedia";
    case Status::DiskTooLarge:
        return "DiskTooLarge";
    case Status::DiskUnreadable:
        return "DiskUnreadable";
    case Status::MountPointInUse:
        return "MountPointInUse";
    case Status::SystemFilesFailed:
        return "SystemFilesFailed";
    case Status::DetachFailed:
        return "DetachFailed";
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

// The whole disk behind a block handle: itself, or a partition view's parent.
u32 WholeDiskOf(u32 handle)
{
    u32 parent = storage::kBlockHandleInvalid;
    u64 first = 0;
    return storage::BlockDevicePartitionOf(handle, &parent, &first) ? parent : handle;
}

// The block device under a mount, kBlockHandleInvalid when it has none.
// MountEntry::block_handle is a per-backend key (see InstallerMountKey).
u32 MountDevice(const MountEntry& e)
{
    switch (e.fs_type)
    {
    case FsType::Fat32:
    {
        const fat32::Volume* v = fat32::Fat32Volume(e.block_handle);
        return (v != nullptr) ? v->block_handle : storage::kBlockHandleInvalid;
    }
    case FsType::Exfat:
    {
        const exfat::Volume* v = exfat::ExfatVolumeByIndex(e.block_handle - 1u);
        return (v != nullptr) ? v->block_handle : storage::kBlockHandleInvalid;
    }
    case FsType::DuetFs:
    case FsType::Ext4:
    case FsType::Ntfs:
        return e.block_handle;
    case FsType::Ramfs:
    case FsType::RamVol:
    case FsType::Smb2:
    case FsType::Nfs3:
        break;
    }
    return storage::kBlockHandleInvalid;
}

bool NoteMountOnDisk(const MountEntry& e, MountId, void* cookie)
{
    auto* d = static_cast<TargetDisk*>(cookie);
    const u32 dev = MountDevice(e);
    if (dev >= storage::BlockDeviceCount() || WholeDiskOf(dev) != d->handle)
        return true;
    PlanText(d->mounted_at, sizeof(d->mounted_at)).Add(e.mount_point);
    return false;
}

PartKind PartKindOf(const u8* type_guid)
{
    if (PlanGuidEq(type_guid, kPlanEspGuid))
        return PartKind::EfiSystem;
    if (PlanGuidEq(type_guid, kPlanBasicDataGuid))
        return PartKind::BasicData;
    if (PlanGuidEq(type_guid, kPlanMsReservedGuid))
        return PartKind::MicrosoftReserved;
    if (PlanGuidEq(type_guid, kPlanWinRecoveryGuid))
        return PartKind::WindowsRecovery;
    if (PlanGuidEq(type_guid, kPlanLinuxDataGuid))
        return PartKind::LinuxData;
    if (PlanGuidEq(type_guid, gpt::kDuetFsTypeGuid))
        return PartKind::DuetFs;
    if (PlanGuidEq(type_guid, gpt::kDuetCrashDumpTypeGuid))
        return PartKind::DuetCrashDump;
    return PartKind::Other;
}

// BlockDeviceGeneration of each disk that an install of this session started to
// erase and did not finish; 0 = none. Such a disk passed CheckTarget and lost its
// partition table to us, so the running system was not started from it, whatever
// DuetOS partitions it carries now. A replacement in the slot has another
// generation. Guarded by the storage-pass mutex.
constinit u32 g_unfinished_generation[storage::kBlockMaxDevices] = {};

bool UnfinishedInstallOn(const TargetDisk& d)
{
    return d.handle < storage::kBlockMaxDevices && d.generation != 0u &&
           g_unfinished_generation[d.handle] == d.generation;
}

// The ISO's GRUB menu (boot/grub/grub.cfg) adds the word to every entry; the
// menu of an installed disk (boot_slot.cpp) never does.
bool StartedFromInstallMedia()
{
    return core::CmdlineMatches(core::FindBootCmdline(0), "install-media", "1");
}

bool HoldsDuetOsBootFile(const fat32::Volume* v)
{
    const char* const paths[] = {kSystemVolumeRecordPath, boot_slot::kSlotStateFilePath,
                                 boot_slot::SlotKernelPath(boot_slot::Slot::kA),
                                 boot_slot::SlotKernelPath(boot_slot::Slot::kB), "/boot/duetos-kernel.elf"};
    for (const char* path : paths)
    {
        fat32::DirEntry e{};
        if (fat32::Fat32LookupPath(v, path, &e))
            return true;
    }
    return false;
}

// Could the running system, started from SOME installed disk, be on `d`? Which
// disk GRUB loaded the kernel from is not known (`slot=` is absent on the
// legacy menu entry, and two installs leave the system volume undecided), so
// every doubt counts as yes.
bool MayHoldRunningSystem(const TargetDisk& d)
{
    const fat32::Volume* const system = fat32::Fat32SystemVolume();
    const fat32::Volume* const esp = fat32::Fat32EspVolume();
    const bool undecided = system == nullptr;
    if (UnfinishedInstallOn(d))
    {
        // Only a storage pass that has since picked a volume on it as the
        // system's makes it one the system uses.
        return (system != nullptr && WholeDiskOf(system->block_handle) == d.handle) ||
               (esp != nullptr && WholeDiskOf(esp->block_handle) == d.handle);
    }
    if (undecided && (d.contents == DiskContents::Other || d.contents == DiskContents::Unknown))
        return true;
    for (u32 i = 0; i < d.part_count; ++i)
    {
        if (d.parts[i] == PartKind::DuetCrashDump || d.parts[i] == PartKind::DuetFs ||
            (undecided && d.parts[i] == PartKind::EfiSystem))
            return true;
    }
    for (u32 i = 0; i < fat32::Fat32VolumeCount(); ++i)
    {
        const fat32::Volume* v = fat32::Fat32Volume(i);
        if (v != nullptr && WholeDiskOf(v->block_handle) == d.handle &&
            (undecided || v == system || v == esp || HoldsDuetOsBootFile(v)))
            return true;
    }
    return false;
}

// Fills contents, parts and install_media of a live device.
void ReadContents(TargetDisk* out)
{
    bool ours = false; // carries a DuetOS partition type
    for (u32 i = 0; i < gpt::GptDiskCount() && out->contents != DiskContents::Gpt; ++i)
    {
        const gpt::Disk* d = gpt::GptDisk(i);
        if (d == nullptr || d->block_handle != out->handle)
            continue;
        out->contents = DiskContents::Gpt;
        for (u32 p = 0; p < d->partition_count && p < kPlanMaxParts; ++p)
        {
            const PartKind kind = PartKindOf(d->partitions[p].type_guid);
            out->parts[out->part_count++] = kind;
            ours = ours || kind == PartKind::DuetCrashDump || kind == PartKind::DuetFs;
        }
    }
    u8 head[4096];
    if (out->sector_size < 512 || out->sector_size > sizeof(head))
        return;
    const u32 sectors = static_cast<u32>(sizeof(head) / out->sector_size);
    // An install over the ISO leaves its descriptor behind in the reserved
    // sectors of the new ESP, hence `ours`. A read error is not "no ISO": the
    // disk stays Unknown, which CheckTarget refuses.
    if (!ours && kIsoDescriptorOffset % out->sector_size == 0 &&
        out->sector_count >= kIsoDescriptorOffset / out->sector_size + sectors)
    {
        if (storage::BlockDeviceReadForGeneration(out->handle, out->generation, kIsoDescriptorOffset / out->sector_size,
                                                  sectors, head) < 0)
        {
            out->contents = DiskContents::Unknown;
            return;
        }
        out->install_media = IsInstallMediaDescriptor(head);
    }
    if (out->contents == DiskContents::Gpt || out->sector_count < sectors)
        return;
    // Blank is said only after both ends: btrfs and Linux MD start behind the
    // first 4 KiB, older MD formats keep their one block in the last 128 KiB.
    const u64 end_span = 128 * 1024 / out->sector_size;
    const u64 last = out->sector_count - sectors;
    for (u64 lba = 0;;)
    {
        if (storage::BlockDeviceReadForGeneration(out->handle, out->generation, lba, sectors, head) < 0)
            return;
        // Only what was read: 520-byte sectors do not fill the buffer.
        for (u32 i = 0; i < sectors * out->sector_size; ++i)
        {
            if (head[i] != 0)
            {
                out->contents = DiskContents::Other;
                return;
            }
        }
        if (lba == last)
            break;
        lba += sectors;
        if (lba >= end_span && out->sector_count > end_span && lba < out->sector_count - end_span)
            lba = out->sector_count - end_span;
        if (lba > last)
            lba = last;
    }
    out->contents = DiskContents::Blank;
}

Status StatusOfProblem(TargetProblem p)
{
    switch (p)
    {
    case TargetProblem::None:
        return Status::Ok;
    case TargetProblem::Gone:
        return Status::InvalidHandle;
    case TargetProblem::Partition:
    case TargetProblem::MemoryDisk:
        return Status::NotWholeDisk;
    case TargetProblem::ReadOnly:
        return Status::NotWritable;
    case TargetProblem::SectorSize:
        return Status::UnsupportedSectorSize;
    case TargetProblem::TooSmall:
        return Status::DiskTooSmall;
    case TargetProblem::TooLarge:
        return Status::DiskTooLarge;
    case TargetProblem::Unreadable:
        return Status::DiskUnreadable;
    case TargetProblem::RunsSystem:
    case TargetProblem::Mounted:
        return Status::DiskInUse;
    case TargetProblem::InstallMedia:
        return Status::InstallMedia;
    }
    return Status::InvalidHandle;
}

struct MountsOnDisk
{
    u32 disk;
    u32 count;
    MountId ids[kMaxMounts];
};

bool CollectMountOnDisk(const MountEntry& e, MountId id, void* cookie)
{
    auto* m = static_cast<MountsOnDisk*>(cookie);
    const u32 dev = MountDevice(e);
    if (dev < storage::BlockDeviceCount() && WholeDiskOf(dev) == m->disk && m->count < kMaxMounts)
        m->ids[m->count++] = id;
    return true;
}

// `--replace`: drop the mounts and FAT32 volumes that live on `disk`, so
// nothing keeps writing through them while the disk is laid out anew.
bool DetachDiskVolumes(u32 disk)
{
    MountsOnDisk found{disk, 0, {}};
    VfsMountEnumerate(&CollectMountOnDisk, &found);
    for (u32 i = 0; i < found.count; ++i)
    {
        if (!VfsUmount(found.ids[i]))
            return false;
    }
    for (u32 i = 0; i < fat32::Fat32VolumeCount(); ++i)
    {
        const fat32::Volume* v = fat32::Fat32Volume(i);
        if (v != nullptr && WholeDiskOf(v->block_handle) == disk &&
            !fat32::Fat32ForgetVolumeForGeneration(v->block_handle, v->block_generation))
            return false;
    }
    return true;
}

// MountEntry::mount_seq of the /esp and /system that the last finished install
// of this session mounted; 0 = none. `mount -t` accepts these paths as well, so
// the path alone does not say whose mount it is. Guarded by the storage-pass
// mutex.
constinit u32 g_install_mount_seq[2] = {};

struct InstallMountPoints
{
    // What an earlier install left there.
    u32 count = 0;
    MountId ids[2] = {};
    // Everything else, by the whole disk under it (kBlockHandleInvalid: none).
    u32 foreign_count = 0;
    u32 foreign_disks[2] = {};
};

bool CollectInstallMountPoint(const MountEntry& e, MountId id, void* cookie)
{
    auto* m = static_cast<InstallMountPoints*>(cookie);
    const bool esp = PlanStrEq(e.mount_point, "/esp");
    if (!esp && !PlanStrEq(e.mount_point, "/system"))
        return true;
    // One mount per path (fs/mount.cpp), so two slots hold them all.
    if (e.mount_seq != 0 && e.mount_seq == g_install_mount_seq[esp ? 0 : 1])
    {
        if (m->count < 2)
            m->ids[m->count++] = id;
    }
    else if (m->foreign_count < 2)
    {
        const u32 dev = MountDevice(e);
        m->foreign_disks[m->foreign_count++] =
            dev < storage::BlockDeviceCount() ? WholeDiskOf(dev) : storage::kBlockHandleInvalid;
    }
    return true;
}

// The earlier install's volumes stay open, which keeps its disk "in use".
void ReleaseInstallMountPoints()
{
    InstallMountPoints found{};
    VfsMountEnumerate(&CollectInstallMountPoint, &found);
    for (u32 i = 0; i < found.count; ++i)
        (void)VfsUmount(found.ids[i]);
}

struct MountSeqQuery
{
    MountId id;
    u32 seq;
};

bool ReadMountSeq(const MountEntry& e, MountId id, void* cookie)
{
    auto* q = static_cast<MountSeqQuery*>(cookie);
    if (id == q->id)
        q->seq = e.mount_seq;
    return id != q->id;
}

u32 MountSeqOf(MountId id)
{
    MountSeqQuery q{id, 0};
    VfsMountEnumerate(&ReadMountSeq, &q);
    return q.seq;
}

// A FAT32 volume of the install, pinned as Fat32PinnedVolumeGuard wants it.
struct InstallVolume
{
    const fat32::Volume* vol = nullptr;
    u32 handle = storage::kBlockHandleInvalid;
    u32 generation = 0;
    u64 incarnation = 0;

    // Deletes `path` and the volume's install record. False when one stays.
    bool RemoveEvidence(const char* path) const
    {
        fat32::Fat32PinnedVolumeGuard pin(vol, handle, generation, incarnation);
        if (!pin.Valid())
            return false;
        SystemFileWriteScope system_scope(vol);
        const char* const files[] = {path, kSystemVolumeRecordPath};
        bool gone = true;
        for (const char* file : files)
        {
            fat32::DirEntry e{};
            if (fat32::Fat32LookupPath(vol, file, &e))
                gone = fat32::Fat32DeleteAtPath(vol, file) && gone;
        }
        return fat32::Fat32Sync(vol) && gone;
    }
};

// Takes back what a later boot reads as an installed DuetOS (fs/system_volume.cpp;
// registry_hive_sysvol.cpp for DuetFS): the slot record, the install note and the
// install records. Left on a second disk by a failed install, any of them makes
// the computer's own install ambiguous, and it then selects no system volume.
// Best effort: a disk that is gone or takes no more writes keeps what it has, which
// is why these files are also the last ones written.
struct InstallEvidenceRollback
{
    InstallVolume esp;
    InstallVolume system; // no volume on DuetFS
    u32 duetfs_handle;    // kBlockHandleInvalid on FAT32
    u32 duetfs_generation;
    bool active = true;

    ~InstallEvidenceRollback()
    {
        if (!active)
            return;
        bool gone = esp.RemoveEvidence(boot_slot::kSlotStateFilePath);
        if (system.vol != nullptr)
            gone = system.RemoveEvidence(kSystemSentinelPath) && gone;
        if (duetfs_handle != storage::kBlockHandleInvalid)
        {
            const duetfs::Device dev = duetfs::MakeBlockHandleDeviceForGeneration(duetfs_handle, duetfs_generation);
            const u32 st = dev.write == nullptr
                               ? duetfs::kStatusIo
                               : duetfs::duetfs_unlink_path(&dev, reinterpret_cast<const u8*>(kDuetFsSentinelPath),
                                                            sizeof(kDuetFsSentinelPath));
            gone = (st == duetfs::kStatusOk || st == duetfs::kStatusNotFound) && gone;
        }
        if (!gone)
            core::Log(core::LogLevel::Warn, "fs/installer",
                      "Install: could not clear the unfinished install; unplug that disk if DuetOS "
                      "then finds no system volume");
    }
    void Commit() { active = false; }
};

// Progress of a format, as the install step it belongs to. Lives on the
// installing task's stack for the length of the call.
struct FormatStep
{
    const StageProgress& progress;
    InstallStep step;

    static void Report(void* ctx, u64 done, u64 total)
    {
        const auto* self = static_cast<const FormatStep*>(ctx);
        if (self->progress.fn != nullptr)
            self->progress.fn(self->progress.ctx, self->step, done, total);
    }
};

} // namespace

// What the install would copy: refuse before erasing anything when the disk
// could not start afterwards.
Status CheckPayload(const BootArtifacts* a)
{
    const bool fallback = a == nullptr || a->allow_ramfs_fallback;
    const bool kernel = (a != nullptr && ((a->kernel_a_bytes != nullptr && a->kernel_a_size > 0) ||
                                          (a->kernel_b_bytes != nullptr && a->kernel_b_size > 0))) ||
                        (fallback && RamfsKernelElfBytes() != nullptr && RamfsKernelElfSize() > 0);
    if (!kernel)
        return Status::NoKernelImage;
    const bool loader = (a != nullptr && a->efi_bytes != nullptr && a->efi_size > 0) ||
                        (fallback && RamfsBootX64EfiBytes() != nullptr && RamfsBootX64EfiSize() > 0);
    return loader ? Status::Ok : Status::NoBootLoader;
}

void DescribeTarget(u32 block_handle, TargetDisk* out)
{
    if (out == nullptr)
        return;
    *out = TargetDisk{};
    out->handle = block_handle;
    if (block_handle >= storage::BlockDeviceCount() || !storage::BlockDeviceIsAlive(block_handle))
        return;
    out->generation = storage::BlockDeviceGeneration(block_handle);
    out->alive = true;
    PlanText(out->name, sizeof(out->name)).Add(storage::BlockDeviceName(block_handle));
    out->is_partition = storage::BlockDeviceIsPartition(block_handle);
    out->ram_backed = storage::BlockDeviceIsRamBacked(block_handle);
    out->writable = storage::BlockDeviceIsWritable(block_handle);
    out->sector_size = storage::BlockDeviceSectorSize(block_handle);
    out->sector_count = storage::BlockDeviceSectorCount(block_handle);
    VfsMountEnumerate(&NoteMountOnDisk, out);
    // An open volume keeps writing without a mount point too: an install that
    // moves /esp and /system leaves those of the disk before it.
    for (u32 i = 0; i < fat32::Fat32VolumeCount(); ++i)
    {
        const fat32::Volume* v = fat32::Fat32Volume(i);
        out->open_volume = out->open_volume || (v != nullptr && WholeDiskOf(v->block_handle) == block_handle);
    }
    ReadContents(out);
    out->runs_system = !StartedFromInstallMedia() && MayHoldRunningSystem(*out);
}

Status CheckMountPoints(u32 disk, bool replace_mounted)
{
    InstallMountPoints found{};
    VfsMountEnumerate(&CollectInstallMountPoint, &found);
    for (u32 i = 0; i < found.foreign_count; ++i)
    {
        if (!replace_mounted || found.foreign_disks[i] != disk)
            return Status::MountPointInUse;
    }
    return Status::Ok;
}

Status InstallWithArtifacts(u32 block_handle, bool use_duetfs_system, const BootArtifacts* artifacts,
                            Report* out_report, const InstallOptions* options)
{
    if (out_report == nullptr)
        return Status::InvalidHandle;
    const InstallOptions opt = (options != nullptr) ? *options : InstallOptions{};
    const StageProgress progress{opt.progress, opt.progress_ctx};
    const auto step = [&](InstallStep s)
    {
        if (progress.fn != nullptr)
            progress.fn(progress.ctx, s, 0, 0);
    };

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
    if (opt.expected_generation != 0u && opt.expected_generation != validated_generation)
    {
        core::Log(core::LogLevel::Warn, "fs/installer", "Install: refused, not the disk that was confirmed");
        return Status::DiskChanged;
    }
    // Ok while the validated device is still in its slot.
    const auto same_device = [&]() -> Status
    {
        if (validated_generation == 0u || !storage::BlockDeviceIsAlive(block_handle))
            return Status::InvalidHandle;
        return storage::BlockDeviceGeneration(block_handle) == validated_generation ? Status::Ok : Status::DiskChanged;
    };
    if (const Status device = same_device(); device != Status::Ok)
    {
        core::Log(core::LogLevel::Warn, "fs/installer", "Install: the disk is not connected");
        return device;
    }
    if (!storage::BlockDeviceIsWritable(block_handle))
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
    if (!opt.layout_only)
    {
        const Status payload = CheckPayload(artifacts);
        if (payload != Status::Ok)
        {
            core::LogWithString(core::LogLevel::Warn, "fs/installer", "Install: refused, the disk would not start",
                                "reason", StatusName(payload));
            return payload;
        }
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
    specs[0].type_guid = kPlanEspGuid;
    specs[0].unique_guid = esp_unique;
    specs[0].first_lba = esp_first;
    specs[0].last_lba = esp_last;
    specs[0].attributes = 0;
    specs[0].name_utf16le = esp_name;

    // FAT32: Microsoft Basic Data, which Windows and Linux tools recognise; a
    // private GUID would hide the volume from every other system.
    specs[1].type_guid = use_duetfs_system ? gpt::kDuetFsTypeGuid : kPlanBasicDataGuid;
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

    // Only the size of the disk and the payload have been checked so far. The
    // disk itself, the mount points and the session are checked below, under the
    // storage-pass mutex, right before the first write.
    //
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
    // Destroyed after owned_guard and part_guard (declared later), so a failed
    // install's partitions, volumes and allow-list row are gone before any
    // other pass can see them. Lock order: mutex -> install grant (a flag) / block spinlock,
    // never the reverse; the grant is taken, and dropped, inside this hold.
    // Nothing from here to the return takes the mutex again (it is not
    // recursive): the GPT, FAT32, DuetFS, record and mount calls below never
    // start a storage pass.
    SystemVolumeStoragePassScope storage_pass;

    // Everything registered for the disk on the owned-write allow-list from
    // here on is taken back by any return before Install() finishes, so a
    // failure leaves no permanent whole-disk entry behind (Hardware-Safety.md).
    // Marked and rolled back inside the hold above: a pass that ran while this
    // one waited may have registered a volume on the same disk, and that row
    // is not the install's to delete. The partition views' own entries go with
    // the views (part_guard).
    struct OwnedRegionRollbackGuard
    {
        u64 snap;
        u32 disk;
        bool active;
        ~OwnedRegionRollbackGuard()
        {
            if (active)
                storage::BlockOwnedRegionRollback(snap, disk);
        }
        void Commit() { active = false; }
    };
    OwnedRegionRollbackGuard owned_guard{storage::BlockOwnedRegionSnapshot(), block_handle, true};

    // Same rule the disk list applies, asked again now that no storage pass can
    // bring up another volume on the disk.
    {
        const Status device = same_device();
        if (device != Status::Ok)
        {
            core::Log(core::LogLevel::Warn, "fs/installer", "Install: refused, the disk changed while waiting");
            return device;
        }
        TargetDisk target{};
        DescribeTarget(block_handle, &target);
        const Status refused =
            StatusOfProblem(CheckTarget(target, kMinInstallSectors, {opt.replace_mounted, opt.replace_media}));
        if (refused != Status::Ok)
        {
            core::LogWithString(core::LogLevel::Warn, "fs/installer", "Install: refused, unsuitable target", "reason",
                                StatusName(refused));
            return refused;
        }
        const Status mounts = CheckMountPoints(block_handle, opt.replace_mounted);
        if (mounts != Status::Ok)
        {
            core::Log(core::LogLevel::Warn, "fs/installer", "Install: refused, /esp or /system is taken by a mount");
            return mounts;
        }
    }

    // Scoped, kernel-owned install grant, held across the GPT write ONLY (the
    // PMBR + GPT header are the writes the Production guard refuses). It is
    // bound to this disk, the generation validated above and THIS task (a
    // write to the disk from any other task stays refused); the admin
    // authority is re-checked right before it is taken. The boot-sector
    // window (declared after the grant, so destroyed first) keeps the health
    // checker off LBA 0/1 during the write and then re-baselines exactly the
    // sectors the grant wrote, on success, partial write and failure alike,
    // before the grant ends and drops every mark.
    step(InstallStep::PartitionTable);
    bool gpt_written = false;
    {
        if (!CallerMaySpendInstallGrant() ||
            (opt.expected_session != 0u && core::AuthCurrentSession().generation != opt.expected_session))
        {
            core::Log(core::LogLevel::Warn, "fs/installer", "Install: refused, the calling session is not an admin");
            return Status::NotAuthorized;
        }
        // Only a disk and a caller that nothing refused go on the owned-write
        // allow-list.
        if (!storage::BlockOwnedRegionAddForGeneration(block_handle, validated_generation, 0, disk_sectors,
                                                       "installer-target"))
        {
            core::Log(core::LogLevel::Error, "fs/installer", "Install: ownership registration refused");
            const Status device = same_device();
            return device != Status::Ok ? device : Status::NotWritable;
        }
        storage::BlockInstallGrant install_grant(block_handle, validated_generation);
        if (!install_grant.Held())
        {
            core::Log(core::LogLevel::Error, "fs/installer", "Install: install grant refused for this device");
            return Status::NotWritable;
        }
        if (opt.replace_mounted && !DetachDiskVolumes(block_handle))
        {
            core::Log(core::LogLevel::Error, "fs/installer", "Install: a volume on the disk could not be detached");
            return Status::DetachFailed;
        }
        g_unfinished_generation[block_handle] = validated_generation;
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

    FormatStep format{progress, InstallStep::FormatEsp};
    step(InstallStep::FormatEsp);
    const bool esp_formatted =
        fat32::Fat32FormatForGeneration(esp_handle, esp_gen, kEspSectors, &FormatStep::Report, &format);
    (void)duetfs::duetfs_forget_mounts();
    if (!esp_formatted)
    {
        core::Log(core::LogLevel::Error, "fs/installer", "Install: Fat32Format(ESP) failed");
        return Status::EspFormatFailed;
    }
    format.step = InstallStep::FormatSystem;
    step(InstallStep::FormatSystem);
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
        const bool sys_formatted = fat32::Fat32FormatForGeneration(sys_handle, sys_gen, sys_last - sys_first + 1,
                                                                   &FormatStep::Report, &format);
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
    step(InstallStep::SystemFiles);
    u32 sys_vol_idx = storage::kBlockHandleInvalid;
    u64 sys_incarnation = 0;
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
            core::Log(core::LogLevel::Error, "fs/installer", "Install: system volume replaced before the kernel copy");
            return Status::SystemFormatFailed;
        }
        if (!StageFallbackKernel(sys_vol, legacy_kern, legacy_kern_len, allow_fallback, progress))
        {
            // Missed, the fallback menu entry has nothing to start, and a disk that
            // drops a file after the retries is not one to call installed.
            core::Log(core::LogLevel::Error, "fs/installer", "Install: system file copy failed");
            return Status::SystemFilesFailed;
        }
    }

    const fat32::Volume* esp_vol = fat32::Fat32Volume(esp_vol_idx);
    // From the slot record on, a failure has something to take back. Declared
    // after part_guard, so it runs while the volumes are still open.
    InstallEvidenceRollback evidence_guard{
        {esp_vol, esp_handle, esp_gen, esp_incarnation},
        use_duetfs_system ? InstallVolume{}
                          : InstallVolume{fat32::Fat32Volume(sys_vol_idx), sys_handle, sys_gen, sys_incarnation},
        use_duetfs_system ? sys_handle : storage::kBlockHandleInvalid,
        sys_gen};
    BootStageReport stage_report{};
    {
        fat32::Fat32PinnedVolumeGuard esp_pin(esp_vol, esp_handle, esp_gen, esp_incarnation);
        if (!esp_pin.Valid() || !StageBootArtifacts(esp_vol, artifacts, &stage_report, progress))
        {
            core::Log(core::LogLevel::Error, "fs/installer", "Install: ESP boot-artifact staging failed");
            return Status::EspGrubCfgWriteFailed;
        }
    }
    // The install note, last of the files: a power cut before this point leaves
    // no note on the disk.
    bool note_written = false;
    if (use_duetfs_system)
    {
        // Through the Rust DuetFS FFI, pinned to `(sys_handle, sys_gen)`.
        const duetfs::Device sys_dev = duetfs::MakeBlockHandleDeviceForGeneration(sys_handle, sys_gen);
        note_written = WriteDuetFsSystemSentinel(&sys_dev);
    }
    else
    {
        const fat32::Volume* sys_vol = fat32::Fat32Volume(sys_vol_idx);
        fat32::Fat32PinnedVolumeGuard sys_pin(sys_vol, sys_handle, sys_gen, sys_incarnation);
        note_written = sys_pin.Valid() && WriteSystemSentinel(sys_vol);
    }
    if (!note_written)
    {
        core::Log(core::LogLevel::Error, "fs/installer", "Install: install note write failed");
        return Status::SystemFilesFailed;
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

    ReleaseInstallMountPoints();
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

    g_install_mount_seq[0] = MountSeqOf(esp_mount);
    g_install_mount_seq[1] = MountSeqOf(sys_mount);
    g_unfinished_generation[block_handle] = 0u;
    evidence_guard.Commit();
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
    static_assert(kMaxInstallSectors == storage::kPartitionCookieMaxFirstLba + kCrashDumpSectors + 33,
                  "CheckTarget's ceiling is the largest disk this planner takes");
    // Partition-view cookies encode first_lba in 41 bits (block.h): reject an
    // oversized disk whose crash-dump partition starts past the cookie ceiling
    // BEFORE any GPT/disk write can happen.
    if (esp_first > storage::kPartitionCookieMaxFirstLba || sys_first > storage::kPartitionCookieMaxFirstLba ||
        crash_first > storage::kPartitionCookieMaxFirstLba)
        return Status::DiskTooLarge;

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
        AssertOrPanic(PlanLayout(kMaxInstallSectors, &r) == Status::Ok,
                      "selftest: max cookie-addressable disk should succeed");
        AssertOrPanic(PlanLayout(kMaxInstallSectors + 1ULL, &r) == Status::DiskTooLarge,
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
