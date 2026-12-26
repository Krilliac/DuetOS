#pragma once

#include "fs/installer.h"

/*
 * DuetOS - disk installer: progress and result as plain sentences.
 *
 * Pure functions over installer::Report / Status / InstallStep, used by the
 * `install` command (shell/shell_install.cpp) and driven by
 * tests/host/test_installer_report_text.cpp. No kernel dependencies.
 *
 * Ownership: caller-owned buffers. Any context.
 */

namespace duetos::fs::installer
{

/// Whether the disk starts on its own: firmware finds GRUB, GRUB finds a kernel.
constexpr bool ReportStartsAlone(const Report& r)
{
    return r.efi_staged && r.staged_slot != 0;
}

/// The one sentence that answers "did it work".
constexpr const char* ReportHeadline(const Report& r)
{
    if (ReportStartsAlone(r))
        return "Installed. Remove the install media and restart.";
    if (!r.efi_staged && r.staged_slot == 0)
        return "The disk is laid out but will not start: it has no boot loader and no kernel.";
    if (!r.efi_staged)
        return "The disk is laid out but will not start: it has no boot loader.";
    return "The disk is laid out but will not start: it has no kernel.";
}

inline constexpr u32 kReportDetailLines = 4;

/// Detail line `i` (0 .. kReportDetailLines-1) of a finished install.
constexpr void ReportDetail(const Report& r, bool duetfs, const char* disk_name, u32 i, char* out, u32 cap)
{
    const auto bytes = [](u64 first, u64 last) { return (last - first + 1) * 512; };
    PlanText t(out, cap);
    t.Add("  ");
    switch (i)
    {
    case 0:
        t.Add("Disk:         ").Add(disk_name);
        t.Add(ReportStartsAlone(r) ? ", starts in UEFI mode" : "");
        break;
    case 1:
        t.Add("EFI system:   ").AddSize(bytes(r.esp_first_lba, r.esp_last_lba)).Add(", now at /esp");
        break;
    case 2:
    {
        // FAT32 counts sectors in 32 bits (fat32_format.cpp TotalSectors32).
        constexpr u64 kFat32Most = 0xFFFFFFFFull * 512;
        const u64 part = bytes(r.system_first_lba, r.system_last_lba);
        const bool cut = !duetfs && part > kFat32Most;
        t.Add("DuetOS files: ").AddSize(cut ? kFat32Most : part).Add(duetfs ? " (DuetFS)" : " (FAT32)");
        if (cut)
            t.Add(" of ").AddSize(part);
        t.Add(", now at /system");
        break;
    }
    case 3:
        t.Add("Crash dumps:  ").AddSize(bytes(r.crashdump_first_lba, r.crashdump_last_lba));
        break;
    default:
        break;
    }
}

/// Whether a failed install had already erased the disk.
constexpr bool StatusLeavesDiskErased(Status s)
{
    switch (s)
    {
    case Status::GptInitFailed:
    case Status::PartitionRegisterFailed:
    case Status::EspFormatFailed:
    case Status::SystemFormatFailed:
    case Status::EspMountFailed:
    case Status::SystemMountFailed:
    case Status::EspGrubCfgWriteFailed:
    case Status::SystemVolumeRecordFailed:
    case Status::SystemFilesFailed:
        return true;
    default:
        return false;
    }
}

constexpr const char* FailureText(Status s)
{
    switch (s)
    {
    case Status::Ok:
        break;
    case Status::InvalidHandle:
        return "that disk is not connected.";
    case Status::NotWritable:
        return "the disk is read-only.";
    case Status::DiskTooSmall:
        return "the disk is too small.";
    case Status::GptInitFailed:
        return "the partition table could not be written.";
    case Status::PartitionRegisterFailed:
        return "the new partitions did not come up.";
    case Status::EspFormatFailed:
        return "the EFI system partition could not be formatted.";
    case Status::SystemFormatFailed:
        return "the system partition could not be formatted.";
    case Status::EspMountFailed:
    case Status::SystemMountFailed:
        return "the new volumes could not be mounted.";
    case Status::EspGrubCfgWriteFailed:
        return "the boot files could not be written.";
    case Status::SystemVolumeRecordFailed:
        return "the install record could not be written.";
    case Status::NoKernelImage:
        return "this DuetOS build carries no kernel to install. Use a release image.";
    case Status::NoBootLoader:
        return "this DuetOS build carries no boot loader to install. Use a release image.";
    case Status::DiskInUse:
        return "the disk is in use by this system.";
    case Status::NotWholeDisk:
        return "that is a partition or a memory disk, not a whole disk.";
    case Status::UnsupportedSectorSize:
        return "the disk does not use 512-byte sectors.";
    case Status::DiskChanged:
        return "the disk was replaced since you confirmed it.";
    case Status::InstallMedia:
        return "the disk is DuetOS install media.";
    case Status::DiskTooLarge:
        return "the disk is too large.";
    case Status::DiskUnreadable:
        return "the disk could not be read.";
    case Status::MountPointInUse:
        return "/esp or /system is in use by another mount; use mount -u first.";
    case Status::SystemFilesFailed:
        return "the system files could not be written.";
    case Status::DetachFailed:
        return "a volume on the disk could not be closed; others may be unmounted now.";
    case Status::NotAuthorized:
        return "you are no longer logged in as admin on this console.";
    }
    return "unknown error.";
}

constexpr const char* StepText(InstallStep s)
{
    switch (s)
    {
    case InstallStep::PartitionTable:
        return "Erasing the disk and writing its partition table";
    case InstallStep::FormatEsp:
        return "Formatting the EFI system partition";
    case InstallStep::FormatSystem:
        return "Formatting the DuetOS partition";
    case InstallStep::SystemFiles:
        return "Copying the system files";
    case InstallStep::BootLoader:
        return "Copying the boot loader";
    case InstallStep::KernelA:
        return "Copying the kernel (slot A)";
    case InstallStep::KernelB:
        return "Copying the kernel (slot B)";
    case InstallStep::BootMenu:
        return "Writing the boot menu";
    }
    return "Working";
}

/// "[6/8] Copying the kernel (slot A), 45%". `done` / `total` as InstallProgressFn.
constexpr void ProgressText(InstallStep s, u64 done, u64 total, char* out, u32 cap)
{
    PlanText t(out, cap);
    t.Add("[").AddDec(static_cast<u32>(s)).Add("/").AddDec(kInstallStepCount).Add("] ").Add(StepText(s));
    if (total != 0 && done != 0)
        t.Add(", ").AddDec((done < total ? done : total) * 100 / total).Add("%");
}

/// Which progress calls become a line, and how long the installing task then
/// rests. Ticks are scheduler ticks (100 Hz).
struct ProgressPacer
{
    static constexpr u64 kLineEvery = 200; // 2 s: with a slow chunk of 3 s, a line every 5 s
    static constexpr u64 kRestAfter = 4;

    u8 last_step = 0;
    u64 last_line = 0;
    u64 last_rest = 0;

    /// True for a new step, and every kLineEvery ticks within one.
    constexpr bool LineDue(InstallStep s, u64 now)
    {
        if (static_cast<u8>(s) == last_step && now - last_line < kLineEvery)
            return false;
        last_step = static_cast<u8>(s);
        last_line = now;
        return true;
    }
    /// Ticks to sleep: at least one tick in six of the time worked, so the task
    /// never holds a CPU for a second (soft-lockup) nor over 90% of a health
    /// scan (runaway-cpu). Call Rested() with the time after the sleep.
    constexpr u64 RestDue(u64 now) const { return now - last_rest < kRestAfter ? 0 : (now - last_rest) / 5 + 1; }
    constexpr void Rested(u64 now) { last_rest = now; }
};

} // namespace duetos::fs::installer
