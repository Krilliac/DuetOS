#pragma once

#include "util/types.h"

/*
 * DuetOS - disk installer: which disk may be erased, and how to say it.
 *
 * Pure rules and text for the target choice of `install` (shell_install.cpp)
 * and the same refusal inside `installer::Install` (installer.cpp), so the
 * list a person reads and the check that guards the write cannot disagree.
 * No kernel dependencies: tests/host/test_installer_plan.cpp drives it with a
 * device table. `installer::DescribeTarget` fills a TargetDisk from the live
 * block, GPT and mount registries.
 *
 * Ownership: plain values, caller-owned buffers. Any context.
 */

namespace duetos::fs::installer
{

/// What a partition is for, as far as a person choosing a disk cares.
enum class PartKind : u8
{
    Other,
    EfiSystem,
    BasicData, // Windows / FAT data; also the DuetOS FAT32 system partition
    MicrosoftReserved,
    WindowsRecovery,
    LinuxData,
    DuetFs,
    DuetCrashDump,
};

/// What the start of the disk shows.
enum class DiskContents : u8
{
    Unknown, // could not be read
    Blank,   // the first and the last 128 KiB are all zero
    Gpt,     // a valid GUID partition table
    Other,   // something else (MBR, a bare filesystem, a damaged table)
};

/// ISO 9660 volume id of duetos.iso (kernel/CMakeLists.txt, `-volid`).
inline constexpr char kInstallMediaVolumeId[] = "DUETOS_INSTALL";
/// Byte offset of an ISO 9660 image's primary volume descriptor.
inline constexpr u32 kIsoDescriptorOffset = 32768;

/// Largest disk the installer lays out (512-byte sectors): its crash-dump
/// partition has to start within the 41 bits of a partition view's cookie
/// (installer.cpp asserts it against block.h).
inline constexpr u64 kMaxInstallSectors = (1ull << 41) - 1 + 8192 + 33;

inline constexpr u32 kPlanMaxParts = 16; // == gpt::kMaxPartitionsPerDisk
inline constexpr u32 kPlanTextMax = 160;

struct TargetDisk
{
    char name[24] = {};
    u32 handle = 0;
    u32 generation = 0; // of the device described; Install() pins to it
    bool alive = false;
    bool is_partition = false;
    bool ram_backed = false;
    bool writable = false;
    bool runs_system = false;   // this kernel was, or may have been, started from this disk
    bool install_media = false; // carries the DuetOS ISO
    char mounted_at[64] = {};   // first mount point on the disk, "" = none
    bool open_volume = false;   // a FAT32 volume on it is in the registry, mounted or not
    u32 sector_size = 0;
    u64 sector_count = 0;
    DiskContents contents = DiskContents::Unknown;
    u32 part_count = 0;
    PartKind parts[kPlanMaxParts] = {};

    /// Size in bytes; the maximum when it does not fit.
    constexpr u64 Bytes() const
    {
        return sector_size != 0 && sector_count > ~0ull / sector_size ? ~0ull : sector_count * sector_size;
    }
};

enum class TargetProblem : u8
{
    None,
    Gone,
    Partition,
    MemoryDisk,
    ReadOnly,
    SectorSize,
    TooSmall,
    TooLarge,
    Unreadable,
    RunsSystem,
    InstallMedia,
    Mounted,
};

/// What the person typed an explicit flag for. Nothing overrides Unreadable
/// (nobody knows what would be erased) or RunsSystem.
struct TargetConsent
{
    bool replace_mounted = false; // --replace
    bool replace_media = false;   // --replace-media
};

/// The one rule for "may this device be erased". The first problem found, or
/// None. `min_sectors` is installer::kMinInstallSectors (512-byte sectors).
constexpr TargetProblem CheckTarget(const TargetDisk& d, u64 min_sectors, const TargetConsent& consent = {})
{
    if (!d.alive || d.generation == 0)
        return TargetProblem::Gone;
    if (d.is_partition)
        return TargetProblem::Partition;
    if (d.ram_backed)
        return TargetProblem::MemoryDisk;
    if (!d.writable)
        return TargetProblem::ReadOnly;
    if (d.sector_size != 512)
        return TargetProblem::SectorSize;
    if (d.sector_count < min_sectors)
        return TargetProblem::TooSmall;
    if (d.sector_count > kMaxInstallSectors)
        return TargetProblem::TooLarge;
    if (d.contents == DiskContents::Unknown)
        return TargetProblem::Unreadable;
    if (d.runs_system)
        return TargetProblem::RunsSystem;
    if (d.install_media && !consent.replace_media)
        return TargetProblem::InstallMedia;
    if ((d.mounted_at[0] != '\0' || d.open_volume) && !consent.replace_mounted)
        return TargetProblem::Mounted;
    return TargetProblem::None;
}

/// Whether the disk list has a row for `d`. Partitions and memory disks are
/// never targets and only push the disks off the screen; naming one still gets
/// its reason.
constexpr bool IsListed(const TargetDisk& d)
{
    return d.alive && !d.is_partition && !d.ram_backed;
}

/// Bounded text builder over a caller buffer; always NUL-terminated, cuts
/// rather than overflows.
struct PlanText
{
    char* out;
    u32 cap;
    u32 len = 0;

    constexpr PlanText(char* buf, u32 size) : out(buf), cap(size)
    {
        if (cap != 0)
            out[0] = '\0';
    }
    constexpr PlanText& Add(const char* s)
    {
        for (; s != nullptr && *s != '\0' && len + 1 < cap; ++s)
            out[len++] = *s;
        if (cap != 0)
            out[len] = '\0';
        return *this;
    }
    constexpr PlanText& AddDec(u64 v)
    {
        char digits[21] = {};
        u32 n = 20;
        do
        {
            digits[--n] = static_cast<char>('0' + v % 10);
            v /= 10;
        } while (v != 0);
        return Add(digits + n);
    }
    /// Spaces up to column `col`, at least one.
    constexpr PlanText& PadTo(u32 col)
    {
        do
            Add(" ");
        while (len < col && len + 1 < cap);
        return *this;
    }
    /// "512 MiB", "1.0 GiB", "931.5 GiB", "1.8 TiB": one decimal from GiB up,
    /// rounded down so a disk never reads larger than it is.
    constexpr PlanText& AddSize(u64 bytes)
    {
        constexpr u64 kMiB = 1024ull * 1024;
        constexpr u64 kGiB = kMiB * 1024;
        constexpr u64 kTiB = kGiB * 1024;
        if (bytes < kMiB)
            return AddDec(bytes / 1024).Add(" KiB");
        if (bytes < kGiB)
            return AddDec(bytes / kMiB).Add(" MiB");
        const u64 unit = bytes < kTiB ? kGiB : kTiB;
        AddDec(bytes / unit).Add(".").AddDec(bytes % unit * 10 / unit);
        return Add(unit == kGiB ? " GiB" : " TiB");
    }
};

constexpr const char* PartKindName(PartKind k)
{
    switch (k)
    {
    case PartKind::EfiSystem:
        return "EFI system";
    case PartKind::BasicData:
        return "Windows/FAT data";
    case PartKind::MicrosoftReserved:
        return "Microsoft reserved";
    case PartKind::WindowsRecovery:
        return "Windows recovery";
    case PartKind::LinuxData:
        return "Linux data";
    case PartKind::DuetFs:
        return "DuetFS";
    case PartKind::DuetCrashDump:
        return "DuetOS crash dump";
    case PartKind::Other:
        break;
    }
    return "other";
}

/// GPT type GUIDs in on-disk (mixed-endian) byte order.
inline constexpr u8 kPlanEspGuid[16] = {0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
                                        0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B};
inline constexpr u8 kPlanBasicDataGuid[16] = {0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
                                              0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7};
inline constexpr u8 kPlanMsReservedGuid[16] = {0x16, 0xE3, 0xC9, 0xE3, 0x5C, 0x0B, 0xB8, 0x4D,
                                               0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE};
inline constexpr u8 kPlanWinRecoveryGuid[16] = {0xA4, 0xBB, 0x94, 0xDE, 0xD1, 0x06, 0x40, 0x4D,
                                                0xA1, 0x6A, 0xBF, 0xD5, 0x01, 0x79, 0xD6, 0xAC};
inline constexpr u8 kPlanLinuxDataGuid[16] = {0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47,
                                              0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4};

constexpr bool PlanGuidEq(const u8* a, const u8* b)
{
    for (u32 i = 0; i < 16; ++i)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

/// Whether `d` (at least 72 bytes from kIsoDescriptorOffset) is the primary
/// volume descriptor of the DuetOS ISO: type 1, "CD001", and the space-padded
/// 32-byte volume id at offset 40.
constexpr bool IsInstallMediaDescriptor(const u8* d)
{
    constexpr u8 kMagic[6] = {1, 'C', 'D', '0', '0', '1'};
    for (u32 i = 0; i < sizeof(kMagic); ++i)
    {
        if (d[i] != kMagic[i])
            return false;
    }
    constexpr u32 kIdLen = sizeof(kInstallMediaVolumeId) - 1;
    for (u32 i = 0; i < 32; ++i)
    {
        if (d[40 + i] != static_cast<u8>(i < kIdLen ? kInstallMediaVolumeId[i] : ' '))
            return false;
    }
    return true;
}

/// Text helpers for the list and the confirmation. All write at most `cap`
/// bytes including the NUL.
constexpr void ContentsText(const TargetDisk& d, char* out, u32 cap)
{
    PlanText t(out, cap);
    if (d.install_media)
    {
        t.Add("DuetOS install media");
        return;
    }
    switch (d.contents)
    {
    case DiskContents::Unknown:
        t.Add("could not be read");
        return;
    case DiskContents::Blank:
        t.Add("looks blank");
        return;
    case DiskContents::Other:
        t.Add("has data, no GPT partition table");
        return;
    case DiskContents::Gpt:
        break;
    }
    if (d.part_count == 0)
    {
        t.Add("empty partition table");
        return;
    }
    t.AddDec(d.part_count).Add(d.part_count == 1 ? " partition: " : " partitions: ");
    for (u32 i = 0; i < d.part_count && i < kPlanMaxParts; ++i)
        t.Add(i == 0 ? "" : ", ").Add(PartKindName(d.parts[i]));
}

constexpr void ProblemText(const TargetDisk& d, TargetProblem p, u64 min_sectors, char* out, u32 cap)
{
    PlanText t(out, cap);
    switch (p)
    {
    case TargetProblem::None:
        return;
    case TargetProblem::Gone:
        t.Add("no longer connected");
        return;
    case TargetProblem::Partition:
        t.Add("a partition; choose the whole disk");
        return;
    case TargetProblem::MemoryDisk:
        t.Add("a memory disk, lost at power-off");
        return;
    case TargetProblem::ReadOnly:
        t.Add("read-only");
        return;
    case TargetProblem::SectorSize:
        t.Add("uses ").AddDec(d.sector_size).Add("-byte sectors; only 512 is supported");
        return;
    case TargetProblem::TooSmall:
        t.Add("too small; ").AddSize((min_sectors * 512 + 1024 * 1024 - 1)).Add(" needed");
        return;
    case TargetProblem::TooLarge:
        t.Add("too large; ").AddSize(kMaxInstallSectors * 512).Add(" at most");
        return;
    case TargetProblem::Unreadable:
        t.Add("could not be read");
        return;
    case TargetProblem::RunsSystem:
        t.Add("may be running DuetOS; use install media to replace it");
        return;
    case TargetProblem::InstallMedia:
        t.Add("DuetOS install media (install ").Add(d.name).Add(" --replace-media)");
        return;
    case TargetProblem::Mounted:
        // Volumes of an earlier install are mounted at boot and `mount -u` does
        // not detach boot mounts, so reinstalling needs its own opt-in.
        t.Add("in use");
        if (d.mounted_at[0] != '\0')
            t.Add(" at ").Add(d.mounted_at);
        t.Add(" (install ").Add(d.name).Add(" --replace)");
        return;
    }
}

/// One line of the disk list: name, size, then why not or what is on it.
constexpr void TargetRowText(const TargetDisk& d, u64 min_sectors, char* out, u32 cap)
{
    char tail[kPlanTextMax] = {};
    const TargetProblem p = CheckTarget(d, min_sectors);
    if (p == TargetProblem::None)
        ContentsText(d, tail, sizeof(tail));
    else
        ProblemText(d, p, min_sectors, tail, sizeof(tail));
    PlanText(out, cap).Add("  ").Add(d.name).PadTo(14).AddSize(d.Bytes()).PadTo(26).Add(tail);
}

constexpr bool PlanStrEq(const char* a, const char* b)
{
    while (*a != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == *b;
}

/// A block handle as `lsblk` prints it: hex, with or without 0x. (Read as
/// decimal, "0010" would name disk 10 instead of disk 16.)
constexpr bool ParseHandleHex(const char* s, u32* out)
{
    if (s == nullptr || out == nullptr)
        return false;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
        s += 2;
    u32 v = 0;
    u32 digits = 0;
    for (; *s != '\0'; ++s, ++digits)
    {
        const char c = *s;
        const u32 d = (c >= '0' && c <= '9')   ? static_cast<u32>(c - '0')
                      : (c >= 'a' && c <= 'f') ? static_cast<u32>(c - 'a') + 10
                      : (c >= 'A' && c <= 'F') ? static_cast<u32>(c - 'A') + 10
                                               : 16u;
        if (d == 16u || digits == 4)
            return false;
        v = v * 16 + d;
    }
    *out = v;
    return digits != 0;
}

/// The confirmation line: exactly "ERASE <name>", surrounding blanks allowed.
/// Anything else, a different disk's name included, is not a confirmation.
constexpr bool IsEraseConfirmation(const char* line, const char* name)
{
    if (line == nullptr || name == nullptr || name[0] == '\0')
        return false;
    while (*line == ' ')
        ++line;
    const char* word = "ERASE ";
    for (; *word != '\0'; ++word, ++line)
    {
        if (*line != *word)
            return false;
    }
    while (*line == ' ')
        ++line;
    for (; *name != '\0'; ++name, ++line)
    {
        if (*line != *name)
            return false;
    }
    while (*line == ' ')
        ++line;
    return *line == '\0';
}

} // namespace duetos::fs::installer
