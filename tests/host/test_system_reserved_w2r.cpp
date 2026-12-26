// Hosted test for the system-reserved path gate (fs/system_reserved.h,
// fs/fat32_reserved.cpp) over the real FAT32 driver on in-memory disks.
// Wave-2 sealing lane w2r, slice 1.
//
// Problem it pins: a process with FsWrite could rewrite GUARD.DAT,
// TPMBASE.DAT, /boot/grub/grub.cfg and /boot/duetos-slot.cfg on the system
// volume, because the Linux syscalls (ResolveFat32ForMutation's volume-0
// fallback) and the native / Win32 `/disk/<idx>/` route checked only
// read-only, CanaryCheck and PersistenceCheck before calling the FAT32
// mutators. The gate now lives inside every mutator:
//   1. PathIsSystemReservedShape: whole segments, case-insensitive, `..`
//      collapse, temp names, any prefix of the walk.
//   2. Every mutator the Linux syscalls / file_route reach (create, write by
//      path and by identity, append, truncate, delete, rename source and
//      target, mkdir, rmdir, replace) refuses a reserved path on the system
//      volume, including case / `.` / `..` variants and a rename INTO /boot.
//   3. Non-reserved files, and the same names on a non-system volume, are
//      unaffected.
//   4. The kernel's own writers (guard.cpp SaveDiskExceptions and
//      tpm_baseline_boot.cpp SaveStore, verbatim; the boot-slot stage-first
//      replace) succeed inside a SystemFileWriteScope.
//   5. The scope never leaks to another task: a second thread's delete
//      blocks on the volume lock and is refused once the scope ends.
//   6. The system volume follows the registry (forget -> next owned volume).
//   7. Syscall / subsystem / file_route TUs never construct the scope.
//   8. The installer's ESP staging (StageBootArtifacts) and the boot-slot
//      persist (PersistSlotStateWithRoot: heartbeat / updater / shell
//      bootslot) still write /boot on the system volume, compiled verbatim
//      from installer.cpp, while a syscall-path write to the same files is
//      refused.

#include "boot_slot_spinlock_shim.h"
#include "drivers/storage/block.h"
#include "fs/boot_slot.h"
#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "fs/installer.h"
#include "fs/system_reserved.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "mm/kheap.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <thread>
#include <vector>

namespace
{

constexpr duetos::u32 kSectorBytes = 512u;
constexpr duetos::u64 kFormatSectors = 70000ull;
constexpr duetos::u32 kDisks = 2u;

std::vector<duetos::u8> g_disk[kDisks];

// Crash-point log: when non-null, every BlockDeviceWrite to disk 0 is
// appended (handle, lba, bytes) so a test can rebuild the disk as it stood
// after the first N writes (a power cut at that point).
struct LoggedWrite
{
    duetos::u64 lba;
    std::vector<duetos::u8> bytes;
};
std::vector<LoggedWrite>* g_write_log = nullptr;

} // namespace

namespace duetos::drivers::storage
{

u32 BlockDeviceCount()
{
    return kDisks;
}
u32 BlockDeviceSectorSize(u32 handle)
{
    return handle < kDisks ? kSectorBytes : 0u;
}
u64 BlockDeviceSectorCount(u32 handle)
{
    return handle < kDisks ? g_disk[handle].size() / kSectorBytes : 0u;
}
std::atomic<bool> g_disk_read_only[kDisks] = {};
// fat32.cpp keys the system-volume selection on the device generation.
u32 BlockDeviceGeneration(u32)
{
    return 1u;
}
bool BlockDeviceIsAlive(u32)
{
    return true;
}
bool BlockDeviceIsRamBacked(u32)
{
    return false;
}
bool BlockDeviceIsWritable(u32 handle)
{
    return handle < kDisks && !g_disk[handle].empty() && !g_disk_read_only[handle].load();
}
void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}

i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    const u64 sectors = BlockDeviceSectorCount(handle);
    if (handle >= kDisks || buf == nullptr || lba > sectors || count > sectors - lba)
        return -1;
    std::memcpy(buf, &g_disk[handle][static_cast<std::size_t>(lba) * kSectorBytes], std::size_t(count) * kSectorBytes);
    return 0;
}

i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    const u64 sectors = BlockDeviceSectorCount(handle);
    if (handle >= kDisks || buf == nullptr || lba > sectors || count > sectors - lba)
        return -1;
    std::memcpy(&g_disk[handle][static_cast<std::size_t>(lba) * kSectorBytes], buf, std::size_t(count) * kSectorBytes);
    if (g_write_log != nullptr && handle == 0u)
    {
        const auto* src = static_cast<const duetos::u8*>(buf);
        g_write_log->push_back({lba, std::vector<duetos::u8>(src, src + std::size_t(count) * kSectorBytes)});
    }
    return 0;
}

i32 BlockDeviceFlush(u32)
{
    return 0;
}
bool BlockDeviceSupportsDiscard(u32)
{
    return false;
}
i32 BlockDeviceDiscard(u32, u64, u32)
{
    return 0;
}

} // namespace duetos::drivers::storage

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(static_cast<std::size_t>(bytes == 0 ? 1 : bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace
{
std::atomic<int> g_warns{0};
} // namespace

namespace duetos::core
{
void Log(LogLevel l, const char*, const char*, const char*, u32)
{
    if (l == LogLevel::Warn)
        ++g_warns;
}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogA(LogLevel l, LogArea, const char*, const char*, const char*, u32)
{
    if (l == LogLevel::Warn)
        ++g_warns;
}
void LogAWithValue(LogLevel l, LogArea, const char*, const char*, u64, const char*, u32)
{
    if (l == LogLevel::Warn)
        ++g_warns;
}
void LogAWithString(LogLevel l, LogArea, const char*, const char*, const char*, const char*, const char*, u32)
{
    if (l == LogLevel::Warn)
        ++g_warns;
}
void LogAWith2Values(LogLevel, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
}
} // namespace duetos::core

// ---------------------------------------------------------------------------
// The kernel's own system-file writers, verbatim (host_kernel_function).
// ---------------------------------------------------------------------------

namespace w2r_guard
{
using namespace duetos;
constexpr u32 kImageDigestBytes = 32;
constexpr u32 kMaxAllowed = 8;
constexpr const char* kDiskAllowlistFile = "GUARD.DAT";
struct
{
    u32 count = 0;
    u8 digests[kMaxAllowed][kImageDigestBytes] = {};
} g_allowlist;
namespace sync
{
struct SpinLock
{
};
struct SpinLockGuard
{
    explicit SpinLockGuard(SpinLock&) {}
};
} // namespace sync
sync::SpinLock g_allowlist_lock;
#include "w2r_guard_find_volume.inc"
#include "w2r_guard_save_disk_exceptions.inc"
} // namespace w2r_guard

// installer.cpp's ESP writers, verbatim. No embedded RAMFS blobs on host.
namespace duetos::sched
{
u64 SchedNowTicks()
{
    return 0;
}
} // namespace duetos::sched

namespace duetos::fs
{
const u8* RamfsBootX64EfiBytes()
{
    return nullptr;
}
u64 RamfsBootX64EfiSize()
{
    return 0;
}
const u8* RamfsKernelElfBytes()
{
    return nullptr;
}
u64 RamfsKernelElfSize()
{
    return 0;
}
} // namespace duetos::fs

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem, message);
    std::abort();
}
} // namespace duetos::core

namespace duetos::fs::installer
{
#include "w2r_inst_write_file_replacing.inc"
#include "w2r_inst_ensure_esp_dir.inc"
#include "w2r_inst_write_esp_boot_skeleton.inc"
#include "w2r_inst_stage_file_verified.inc"
#include "w2r_inst_stage_file_with_progress.inc"
#include "w2r_inst_has_boot_layout.inc"
#include "w2r_inst_generate_grub_cfg.inc"
#include "w2r_inst_persist_slot_state_with_root.inc"
#include "w2r_inst_stage_boot_artifacts.inc"
#include "w2r_inst_recover_boot_slot_files.inc"
} // namespace duetos::fs::installer

namespace w2r_tpm
{
using namespace duetos;
constexpr char kTpmBaselineStoreFile[] = "TPMBASE.DAT";
#include "w2r_tpm_find_volume.inc"
#include "w2r_tpm_save_store.inc"
} // namespace w2r_tpm

namespace
{

using namespace duetos;
using namespace duetos::fs::fat32;
using duetos::fs::PathIsSystemReservedShape;
using duetos::fs::SystemFileWriteScope;

const char kPayload[] = "reserved-original";
const char kEvil[] = "EVIL-EVIL-EVIL-EVIL";

void FormatDisk(u32 handle)
{
    g_disk[handle].assign(static_cast<std::size_t>(kFormatSectors) * kSectorBytes, 0u);
    EXPECT_TRUE(Fat32Format(handle, kFormatSectors));
}

// Whole-file read-back; empty string when the path is missing.
std::string ReadAll(const Volume* v, const char* path, bool* found)
{
    DirEntry e{};
    *found = Fat32LookupPath(v, path, &e) && (e.attributes & 0x10) == 0;
    if (!*found)
        return {};
    std::vector<char> out(e.size_bytes + 1u, 0);
    const i64 got = Fat32ReadFile(v, &e, out.data(), out.size());
    return std::string(out.data(), got < 0 ? 0u : static_cast<std::size_t>(got));
}

bool Exists(const Volume* v, const char* path)
{
    DirEntry e{};
    return Fat32LookupPath(v, path, &e);
}

void ExpectContent(const Volume* v, const char* path, const char* want)
{
    bool found = false;
    const std::string got = ReadAll(v, path, &found);
    EXPECT_TRUE(found);
    EXPECT_STREQ(got.c_str(), want);
}

// Fresh system volume (disk 0, slot 0) seeded, under the scope, with the
// files the real system volume carries.
const Volume* FreshSystemVolume()
{
    (void)Fat32Shutdown();
    FormatDisk(0u);
    u32 idx = 99u;
    EXPECT_TRUE(Fat32Probe(0u, &idx));
    EXPECT_EQ(idx, 0u);
    const Volume* v = Fat32Volume(idx);
    EXPECT_TRUE(v != nullptr);
    // Selection (fs/system_volume.cpp, tested in test_system_volume_w2r)
    // would pick this volume; latch it directly here.
    duetos::fs::fat32::internal::Fat32SetSelectedVolumes(v, v,
                                                         duetos::fs::fat32::internal::Fat32SelectionState::Selected);
    EXPECT_TRUE(Fat32SystemVolume() == v);
    EXPECT_TRUE(Fat32EspVolume() == v);
    {
        SystemFileWriteScope scope(v);
        EXPECT_TRUE(Fat32MkdirAtPath(v, "/boot"));
        EXPECT_TRUE(Fat32MkdirAtPath(v, "/boot/grub"));
        EXPECT_TRUE(Fat32MkdirAtPath(v, "/boot/empty"));
        const u64 n = sizeof(kPayload) - 1u;
        EXPECT_EQ(Fat32CreateAtPath(v, "/boot/grub/grub.cfg", kPayload, n), static_cast<i64>(n));
        EXPECT_EQ(Fat32CreateAtPath(v, "/boot/duetos-slot.cfg", kPayload, n), static_cast<i64>(n));
        EXPECT_EQ(Fat32CreateInRoot(v, "GUARD.DAT", kPayload, n), static_cast<i64>(n));
        EXPECT_EQ(Fat32CreateInRoot(v, "TPMBASE.DAT", kPayload, n), static_cast<i64>(n));
        EXPECT_TRUE(Fat32MkdirAtPath(v, "/EFI"));
        EXPECT_TRUE(Fat32MkdirAtPath(v, "/EFI/BOOT"));
        EXPECT_EQ(Fat32CreateAtPath(v, "/EFI/BOOT/BOOTX64.EFI", kPayload, n), static_cast<i64>(n));
    }
    const u64 n = sizeof(kPayload) - 1u;
    EXPECT_EQ(Fat32CreateAtPath(v, "/NOTES.TXT", kPayload, n), static_cast<i64>(n));
    EXPECT_TRUE(Fat32MkdirAtPath(v, "/SUB"));
    EXPECT_EQ(Fat32CreateAtPath(v, "/SUB/A.TXT", kPayload, n), static_cast<i64>(n));
    return v;
}

void ExpectReservedIntact(const Volume* v)
{
    ExpectContent(v, "/GUARD.DAT", kPayload);
    ExpectContent(v, "/TPMBASE.DAT", kPayload);
    ExpectContent(v, "/boot/grub/grub.cfg", kPayload);
    ExpectContent(v, "/boot/duetos-slot.cfg", kPayload);
    ExpectContent(v, "/EFI/BOOT/BOOTX64.EFI", kPayload);
    EXPECT_FALSE(Exists(v, "/EFI/BOOT/BOOTX64.EFI.tmp"));
    EXPECT_FALSE(Exists(v, "/EFI/evil"));
    EXPECT_TRUE(Exists(v, "/boot/empty"));
    EXPECT_FALSE(Exists(v, "/boot/evil"));
    EXPECT_FALSE(Exists(v, "/SEALKEY.DAT"));
    EXPECT_FALSE(Exists(v, "/GUARD.DAT.tmp"));
}

bool AllowAll(const Volume*, const DirEntry&, void*)
{
    return true;
}

} // namespace

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

namespace
{

void TestPredicateShape()
{
    // Reserved: /boot and below, the root trust files, temp names.
    const char* reserved[] = {
        "/boot",
        "boot",
        "/BOOT/",
        "/boot/grub/grub.cfg",
        "/Boot/Grub/GRUB.CFG",
        "\\boot\\grub\\grub.cfg",
        "//boot//grub/./grub.cfg",
        "/boot/duetos-slot.cfg",
        "/boot/duetos-slot.cfg.tmp",
        "/boot/..",
        "/x/../boot/evil",
        "../../boot",
        "GUARD.DAT",
        "/guard.dat",
        "/./GUARD.DAT",
        "/sub/../GUARD.DAT",
        "/GUARD.DAT/..",
        "/GUARD.DAT.tmp",
        "/guard.dat~",
        "/GUARD.DAT ",
        "TPMBASE.DAT",
        "/tpmbase.dat.new",
        "/SEALKEY.DAT",
        "/UPDFLOOR.DAT",
        "/updfloor.dat.new",
        "/AUTH.DUE",
        "/auth.duet",
        "/AUTH.DUET.tmp",
        "/EFI",
        "efi",
        "/EFI/BOOT/BOOTX64.EFI",
        "/efi/boot/bootx64.efi",
        "\\Efi\\Boot\\BootX64.efi",
        "/EFI/BOOT/BOOTX64.EFI.tmp",
        "/x/../EFI/BOOT/evil.efi",
        "/EFI/..",
    };
    for (const char* p : reserved)
    {
        if (!PathIsSystemReservedShape(p))
            std::fprintf(stderr, "expected reserved: %s\n", p);
        EXPECT_TRUE(PathIsSystemReservedShape(p));
    }
    // Not reserved: other names, partial segments, nested look-alikes.
    const char* open_paths[] = {
        "",
        "/",
        "/bootx",
        "/boot.cfg",
        "/bootmgr",
        "/home/boot/grub.cfg",
        "/SUB/GUARD.DAT",
        "/GUARD.DATA",
        "/GUARD.DA",
        "/XGUARD.DAT",
        "/TPMBASE.DATX",
        "/AUTH.DU",
        "/NOTES.TXT",
        "/x/../NOTES.TXT",
        "/EFIX",
        "/EFI.TXT",
        "/SUB/EFI/BOOT/BOOTX64.EFI",
    };
    for (const char* p : open_paths)
    {
        if (PathIsSystemReservedShape(p))
            std::fprintf(stderr, "expected open: %s\n", p);
        EXPECT_FALSE(PathIsSystemReservedShape(p));
    }
    EXPECT_FALSE(PathIsSystemReservedShape(nullptr));
}

// The FAT32 calls the Linux unlink / rename / write / truncate / mkdir /
// rmdir / open(O_CREAT) handlers make, with no scope.
void TestLinuxShapedMutationsRefused()
{
    const Volume* v = FreshSystemVolume();
    const u64 n = sizeof(kEvil) - 1u;
    const int warns_before = g_warns.load();

    // unlink (UnlinkCanonical -> Fat32DeleteAtPath), with case / `.` / `//`
    // variants that resolve on the volume.
    for (const char* p : {"GUARD.DAT", "/guard.dat", "/./GUARD.DAT", "//TPMBASE.DAT", "/BOOT/GRUB/GRUB.CFG",
                          "/boot//grub/./grub.cfg", "/boot/duetos-slot.cfg"})
        EXPECT_FALSE(Fat32DeleteAtPath(v, p));
    EXPECT_FALSE(Fat32DeleteInRoot(v, "TPMBASE.DAT"));

    // rename (RenameCanonical -> Fat32RenameAtPathOverwriteIf): reserved
    // source, reserved target, and a rename INTO /boot.
    EXPECT_TRUE(Fat32RenameAtPathOverwriteIf(v, "/GUARD.DAT", "/G2.DAT", &AllowAll, nullptr) ==
                Fat32GuardedStatus::Failed);
    EXPECT_TRUE(Fat32RenameAtPathOverwriteIf(v, "/NOTES.TXT", "/boot/grub/grub.cfg", &AllowAll, nullptr) ==
                Fat32GuardedStatus::Failed);
    EXPECT_TRUE(Fat32RenameAtPathOverwriteIf(v, "/NOTES.TXT", "/Boot/evil.cfg", &AllowAll, nullptr) ==
                Fat32GuardedStatus::Failed);
    EXPECT_FALSE(Fat32RenameAtPathOverwrite(v, "/NOTES.TXT", "/tpmbase.dat"));
    EXPECT_FALSE(Fat32RenameAtPath(v, "/NOTES.TXT", "/SEALKEY.DAT"));
    EXPECT_FALSE(Fat32RenameAtPath(v, "/boot/duetos-slot.cfg", "/SLOT.CFG"));

    // write by path (growing write) and by identity (an fd opened earlier).
    EXPECT_EQ(Fat32WriteAtPath(v, "/boot/duetos-slot.cfg", 0, kEvil, n), -1);
    EXPECT_EQ(Fat32AppendAtPath(v, "/GUARD.DAT", kEvil, n), -1);
    EXPECT_EQ(Fat32AppendInRoot(v, "GUARD.DAT", kEvil, n), -1);
    for (const char* p : {"/GUARD.DAT", "/boot/grub/grub.cfg", "/boot/duetos-slot.cfg"})
    {
        DirEntry e{};
        EXPECT_TRUE(Fat32LookupPath(v, p, &e));
        EXPECT_TRUE(e.slot_pos != 0);
        EXPECT_EQ(Fat32WriteInPlace(v, &e, 0, kEvil, 4), -1);
        EXPECT_EQ(Fat32AppendAtSlot(v, e.slot_pos, e.slot_gen, kEvil, n), -1);
        EXPECT_EQ(Fat32TruncateAtSlot(v, e.slot_pos, e.slot_gen, 0), -1);
        // An entry with no slot identity (raw clusters) fails closed here.
        DirEntry raw = e;
        raw.slot_pos = 0;
        raw.slot_gen = 0;
        EXPECT_EQ(Fat32WriteInPlace(v, &raw, 0, kEvil, 4), -1);
    }

    // truncate(2) / open(O_TRUNC) / ftruncate.
    EXPECT_EQ(Fat32TruncateAtPath(v, "/GUARD.DAT", 0), -1);
    EXPECT_EQ(Fat32TruncateInRoot(v, "TPMBASE.DAT", 0), -1);
    EXPECT_TRUE(Fat32TruncateChecked(v, "/boot/grub/grub.cfg", 0, 0, 0, nullptr, nullptr) ==
                Fat32CheckedStatus::IoError);

    // mkdir / rmdir / creat.
    EXPECT_FALSE(Fat32MkdirAtPath(v, "/boot/evil"));
    EXPECT_FALSE(Fat32MkdirAtPath(v, "/BOOT/evil"));
    EXPECT_FALSE(Fat32RmdirAtPath(v, "/boot/empty"));
    EXPECT_EQ(Fat32CreateAtPath(v, "/GUARD.DAT.tmp", kEvil, n), -1);
    EXPECT_EQ(Fat32CreateAtPath(v, "/sealkey.dat", kEvil, n), -1);
    EXPECT_EQ(Fat32CreateAtPath(v, "/AUTH.DUE", kEvil, n), -1);
    EXPECT_EQ(Fat32CreateInRoot(v, "auth.duet", kEvil, n), -1);
    EXPECT_EQ(Fat32CreateAtPath(v, "/boot/grub/evil.cfg", kEvil, n), -1);
    EXPECT_TRUE(Fat32ReplaceAtPathPreservingOld(v, "/boot/duetos-slot.cfg", "/boot/duetos-slot.cfg.tmp", kEvil, n) ==
                Fat32ReplaceStatus::OldPreserved);

    // /EFI/** (the firmware-loaded loader): every mutator, with case and
    // separator variants.
    for (const char* p : {"/EFI/BOOT/BOOTX64.EFI", "/efi/boot/bootx64.efi", "\\EFI\\BOOT\\BOOTX64.EFI"})
    {
        EXPECT_FALSE(Fat32DeleteAtPath(v, p));
        EXPECT_EQ(Fat32WriteAtPath(v, p, 0, kEvil, n), -1);
        EXPECT_EQ(Fat32AppendAtPath(v, p, kEvil, n), -1);
        EXPECT_EQ(Fat32TruncateAtPath(v, p, 0), -1);
    }
    {
        DirEntry e{};
        EXPECT_TRUE(Fat32LookupPath(v, "/EFI/BOOT/BOOTX64.EFI", &e));
        EXPECT_EQ(Fat32WriteInPlace(v, &e, 0, kEvil, 4), -1);
        EXPECT_EQ(Fat32AppendAtSlot(v, e.slot_pos, e.slot_gen, kEvil, n), -1);
        EXPECT_EQ(Fat32TruncateAtSlot(v, e.slot_pos, e.slot_gen, 0), -1);
    }
    EXPECT_FALSE(Fat32RenameAtPathOverwrite(v, "/NOTES.TXT", "/EFI/BOOT/BOOTX64.EFI"));
    EXPECT_TRUE(Fat32RenameAtPathOverwriteIf(v, "/NOTES.TXT", "/efi/boot/BOOTX64.EFI", &AllowAll, nullptr) ==
                Fat32GuardedStatus::Failed);
    EXPECT_FALSE(Fat32RenameAtPath(v, "/EFI/BOOT/BOOTX64.EFI", "/LOADER.EFI"));
    EXPECT_TRUE(Fat32DeleteAtPathIf(v, "/EFI/BOOT/BOOTX64.EFI", &AllowAll, nullptr) == Fat32GuardedStatus::Failed);
    EXPECT_EQ(Fat32CreateAtPath(v, "/EFI/BOOT/BOOTX64.EFI.tmp", kEvil, n), -1);
    EXPECT_FALSE(Fat32MkdirAtPath(v, "/EFI/evil"));
    EXPECT_FALSE(Fat32RmdirAtPath(v, "/EFI/BOOT"));
    EXPECT_TRUE(Fat32ReplaceAtPathPreservingOld(v, "/EFI/BOOT/BOOTX64.EFI", "/EFI/BOOT/BOOTX64.EFI.tmp", kEvil, n) ==
                Fat32ReplaceStatus::OldPreserved);

    ExpectReservedIntact(v);
    EXPECT_TRUE(g_warns.load() > warns_before); // refusals are visible
}

// file_route's /disk/<idx>/ unlink + rename go through the Win32 sharing
// wrappers onto the guarded FAT32 calls (Win32Fat32DeleteChecked ->
// Fat32DeleteAtPathIf); the stripped `rest` keeps its leading '/'.
void TestDiskRouteShapedMutationsRefused()
{
    const Volume* v = FreshSystemVolume();
    EXPECT_TRUE(Fat32DeleteAtPathIf(v, "/GUARD.DAT", &AllowAll, nullptr) == Fat32GuardedStatus::Failed);
    EXPECT_TRUE(Fat32DeleteAtPathIf(v, "/boot/grub/grub.cfg", &AllowAll, nullptr) == Fat32GuardedStatus::Failed);
    EXPECT_TRUE(Fat32RenameAtPathOverwriteIf(v, "/SUB/A.TXT", "/boot/duetos-slot.cfg", &AllowAll, nullptr) ==
                Fat32GuardedStatus::Failed);
    ExpectReservedIntact(v);
}

void TestNonReservedUnaffected()
{
    const Volume* v = FreshSystemVolume();
    const u64 n = sizeof(kEvil) - 1u;
    EXPECT_EQ(Fat32CreateAtPath(v, "/bootx.txt", kEvil, n), static_cast<i64>(n));
    EXPECT_EQ(Fat32CreateAtPath(v, "/GUARD.DATA", kEvil, n), static_cast<i64>(n));
    EXPECT_TRUE(Fat32MkdirAtPath(v, "/SUB/boot"));
    EXPECT_EQ(Fat32CreateAtPath(v, "/SUB/boot/grub.cfg", kEvil, n), static_cast<i64>(n));
    EXPECT_EQ(Fat32CreateAtPath(v, "/SUB/GUARD.DAT", kEvil, n), static_cast<i64>(n));
    EXPECT_EQ(Fat32AppendAtPath(v, "/NOTES.TXT", kEvil, n), static_cast<i64>(n));
    // By identity: a root file and a file in a subdirectory while /boot
    // exists (the /boot-subtree walk must answer "not inside").
    for (const char* p : {"/NOTES.TXT", "/SUB/A.TXT", "/SUB/boot/grub.cfg"})
    {
        DirEntry e{};
        EXPECT_TRUE(Fat32LookupPath(v, p, &e));
        EXPECT_EQ(Fat32WriteInPlace(v, &e, 0, "XY", 2), 2);
        EXPECT_EQ(Fat32AppendAtSlot(v, e.slot_pos, e.slot_gen, "Z", 1), 1);
    }
    EXPECT_TRUE(Fat32RenameAtPathOverwrite(v, "/SUB/A.TXT", "/SUB/B.TXT"));
    EXPECT_TRUE(Fat32DeleteAtPath(v, "/SUB/B.TXT"));
    EXPECT_TRUE(Fat32DeleteAtPath(v, "/GUARD.DATA"));
    EXPECT_TRUE(Fat32MkdirAtPath(v, "/bootx"));
    EXPECT_TRUE(Fat32RmdirAtPath(v, "/bootx"));
    ExpectReservedIntact(v);
}

} // namespace

namespace
{

// The kernel's own writers keep working: guard.cpp and tpm_baseline_boot.cpp
// verbatim (they take the scope themselves), and the boot-slot stage-first
// replace + mkdir the installer / updater do once they hold the scope.
void TestInternalWritersSucceed()
{
    const Volume* v = FreshSystemVolume();

    // guard save: delete + create of GUARD.DAT with a 2-entry allowlist.
    w2r_guard::g_allowlist.count = 2;
    for (u32 i = 0; i < 2; ++i)
        for (u32 k = 0; k < w2r_guard::kImageDigestBytes; ++k)
            w2r_guard::g_allowlist.digests[i][k] = static_cast<u8>(i * 40u + k);
    w2r_guard::SaveDiskExceptions();
    DirEntry g{};
    EXPECT_TRUE(Fat32LookupPath(v, "/GUARD.DAT", &g));
    EXPECT_EQ(g.size_bytes, 2u * w2r_guard::kImageDigestBytes);
    // guard save with an empty list deletes the file.
    w2r_guard::g_allowlist.count = 0;
    w2r_guard::SaveDiskExceptions();
    EXPECT_FALSE(Exists(v, "/GUARD.DAT"));

    // tpm baseline save: create-only.
    {
        SystemFileWriteScope scope(v);
        EXPECT_TRUE(Fat32DeleteInRoot(v, "TPMBASE.DAT"));
    }
    const char blob[] = "TPMB-blob";
    EXPECT_TRUE(w2r_tpm::SaveStore(nullptr, reinterpret_cast<const u8*>(blob), sizeof(blob) - 1u));
    ExpectContent(v, "/TPMBASE.DAT", blob);
    EXPECT_FALSE(w2r_tpm::SaveStore(nullptr, reinterpret_cast<const u8*>(blob), sizeof(blob) - 1u));

    // boot-slot write (installer WriteFileReplacing's calls) and the ESP
    // skeleton mkdir, inside the scope. Nested scopes are fine.
    const char slot[] = "active=B\n";
    {
        SystemFileWriteScope outer(v);
        SystemFileWriteScope inner(v);
        EXPECT_TRUE(Fat32ReplaceAtPathPreservingOld(v, "/boot/duetos-slot.cfg", "/boot/duetos-slot.cfg.tmp", slot,
                                                    sizeof(slot) - 1u) == Fat32ReplaceStatus::Committed);
        EXPECT_TRUE(Fat32MkdirAtPath(v, "/boot/fonts"));
        EXPECT_TRUE(Fat32RmdirAtPath(v, "/boot/fonts"));
    }
    ExpectContent(v, "/boot/duetos-slot.cfg", slot);
    EXPECT_FALSE(Exists(v, "/boot/duetos-slot.cfg.tmp"));
    // Out of scope again: refused.
    EXPECT_FALSE(Fat32DeleteAtPath(v, "/boot/duetos-slot.cfg"));
    ExpectContent(v, "/boot/duetos-slot.cfg", slot);
}

// A scope held by one task is invisible to every other task: the other
// task's mutator blocks on the volume lock and, once the scope ends, finds
// the mark cleared and is refused.
void TestScopeDoesNotLeakAcrossTasks()
{
    const Volume* v = FreshSystemVolume();
    std::atomic<bool> scope_open{false};
    std::atomic<bool> scope_closed{false};
    std::atomic<bool> deleted{true};
    std::atomic<bool> finished_before_close{false};

    std::thread holder(
        [&]
        {
            SystemFileWriteScope scope(v);
            scope_open.store(true);
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            scope_closed.store(true);
        });
    while (!scope_open.load())
        std::this_thread::yield();
    std::thread intruder(
        [&]
        {
            deleted.store(Fat32DeleteAtPath(v, "/GUARD.DAT"));
            finished_before_close.store(!scope_closed.load());
        });
    holder.join();
    intruder.join();
    EXPECT_FALSE(deleted.load());
    EXPECT_FALSE(finished_before_close.load());
    ExpectReservedIntact(v);
}

// Every writable volume is gated, whatever its slot or ownership: the
// review's layout where an owned scratch volume probes below the ESP (so the
// ESP is not the "first owned" volume) must still leave the ESP's /boot and
// /EFI refused. Fat32SystemVolume() (guard / tpm persistence only) skips
// read-only mounts.
void TestEveryWritableVolumeGated()
{
    const Volume* v0 = FreshSystemVolume(); // slot 0: probes first
    FormatDisk(1u);
    u32 idx1 = 99u;
    EXPECT_TRUE(Fat32Probe(1u, &idx1));
    EXPECT_EQ(idx1, 1u);
    const Volume* esp = Fat32Volume(idx1);
    EXPECT_TRUE(Fat32SystemVolume() == v0);
    const u64 n = sizeof(kEvil) - 1u;
    {
        SystemFileWriteScope scope(esp);
        EXPECT_TRUE(Fat32MkdirAtPath(esp, "/boot"));
        EXPECT_TRUE(Fat32MkdirAtPath(esp, "/EFI"));
        EXPECT_EQ(Fat32CreateAtPath(esp, "/boot/duetos-slot.cfg", kPayload, sizeof(kPayload) - 1u),
                  static_cast<i64>(sizeof(kPayload) - 1u));
        EXPECT_EQ(Fat32CreateAtPath(esp, "/EFI/LOADER.EFI", kPayload, sizeof(kPayload) - 1u),
                  static_cast<i64>(sizeof(kPayload) - 1u));
    }
    EXPECT_TRUE(fs::IsSystemReservedPath(0u, "/boot/grub/grub.cfg"));
    EXPECT_TRUE(fs::IsSystemReservedPath(1u, "/boot/grub/grub.cfg"));
    EXPECT_TRUE(fs::IsSystemReservedPath(1u, "/EFI/BOOT/BOOTX64.EFI"));
    EXPECT_FALSE(fs::IsSystemReservedPath(1u, "/NOTES.TXT"));
    EXPECT_FALSE(fs::IsSystemReservedPath(7u, "/GUARD.DAT"));

    EXPECT_FALSE(Fat32DeleteAtPath(esp, "/boot/duetos-slot.cfg"));
    EXPECT_EQ(Fat32WriteAtPath(esp, "/boot/duetos-slot.cfg", 0, kEvil, n), -1);
    EXPECT_FALSE(Fat32DeleteAtPath(esp, "/EFI/LOADER.EFI"));
    EXPECT_EQ(Fat32CreateInRoot(esp, "GUARD.DAT", kEvil, n), -1);
    EXPECT_FALSE(Fat32MkdirAtPath(esp, "/efi/boot"));
    DirEntry e{};
    EXPECT_TRUE(Fat32LookupPath(esp, "/boot/duetos-slot.cfg", &e));
    EXPECT_EQ(Fat32WriteInPlace(esp, &e, 0, kEvil, 4), -1);
    ExpectContent(esp, "/boot/duetos-slot.cfg", kPayload);
    ExpectContent(esp, "/EFI/LOADER.EFI", kPayload);

    // A Volume copy outside the registry (never the registry slot pointer)
    // is gated all the same: the gate keys on nothing but the path / record.
    static Volume copy;
    copy = *esp;
    EXPECT_FALSE(Fat32DeleteAtPath(&copy, "/boot/duetos-slot.cfg"));
    EXPECT_EQ(Fat32WriteInPlace(&copy, &e, 0, kEvil, 4), -1);
    ExpectContent(esp, "/boot/duetos-slot.cfg", kPayload);

    // Forget the selected volume: the latch does not move to another
    // volume (a later probe never re-selects); the ESP's gate (ownership
    // marker) does not change.
    EXPECT_TRUE(Fat32ForgetVolume(0u));
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    EXPECT_FALSE(Fat32DeleteAtPath(esp, "/boot/duetos-slot.cfg"));
    (void)Fat32Shutdown();
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);

    // A read-only owned mount never resolves as the system-file volume.
    FormatDisk(0u);
    duetos::drivers::storage::g_disk_read_only[0].store(true);
    u32 ro_idx = 99u;
    EXPECT_TRUE(Fat32Probe(0u, &ro_idx));
    EXPECT_TRUE(Fat32VolumeIsReadOnly(Fat32Volume(ro_idx)));
    EXPECT_TRUE(Fat32VolumeIsDuetOsOwned(Fat32Volume(ro_idx)));
    duetos::fs::fat32::internal::Fat32SetSelectedVolumes(Fat32Volume(ro_idx), nullptr,
                                                         duetos::fs::fat32::internal::Fat32SelectionState::Selected);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    duetos::drivers::storage::g_disk_read_only[0].store(false);
    (void)Fat32Shutdown();
}

// Identity verdicts are cached per record location; a path-addressed
// mutation retires them. A free root file renamed (inside the scope) to a
// reserved name must be refused by identity afterwards, and the cached
// "free" answer for an untouched file must keep answering without a walk.
void TestVerdictCacheInvalidation()
{
    const Volume* v = FreshSystemVolume();
    const u64 n = sizeof(kPayload) - 1u;
    EXPECT_EQ(Fat32CreateAtPath(v, "/MOVE.TXT", kPayload, n), static_cast<i64>(n));
    DirEntry e{};
    EXPECT_TRUE(Fat32LookupPath(v, "/MOVE.TXT", &e));
    EXPECT_EQ(Fat32WriteInPlace(v, &e, 0, "MO", 2), 2); // computes + caches "free"
    EXPECT_EQ(Fat32WriteInPlace(v, &e, 0, "MO", 2), 2); // cached
    {
        SystemFileWriteScope scope(v);
        EXPECT_TRUE(Fat32RenameAtPath(v, "/MOVE.TXT", "/AUTH.DUE"));
    }
    DirEntry r{};
    EXPECT_TRUE(Fat32LookupPath(v, "/AUTH.DUE", &r));
    EXPECT_EQ(Fat32WriteInPlace(v, &r, 0, "XX", 2), -1);
    EXPECT_EQ(Fat32AppendAtSlot(v, r.slot_pos, r.slot_gen, "X", 1), -1);
    EXPECT_EQ(Fat32WriteInPlace(v, &e, 0, "XX", 2), -1); // old identity: gone or reserved
    {
        SystemFileWriteScope scope(v);
        EXPECT_TRUE(Fat32RenameAtPath(v, "/AUTH.DUE", "/BACK.TXT"));
    }
    DirEntry b{};
    EXPECT_TRUE(Fat32LookupPath(v, "/BACK.TXT", &b));
    EXPECT_EQ(Fat32WriteInPlace(v, &b, 0, "OK", 2), 2);
    ExpectReservedIntact(v);
}

} // namespace

namespace
{

// Coordinator follow-up: the ESP can be the system volume (Fat32Format stamps
// it DuetOS-owned). The installer's staging and the boot-slot persist take
// the scope themselves and still write; a syscall-path write to the very same
// files is refused.
void TestInstallerAndSlotPersistUnderTheGate()
{
    namespace bs = duetos::fs::boot_slot;
    namespace inst = duetos::fs::installer;
    const Volume* v = FreshSystemVolume();

    // Boot-slot persist (heartbeat / updater / shell bootslot path).
    bs::State st = bs::Default();
    st = bs::BeginInstallWithEpoch(st, bs::Slot::kB, 7);
    EXPECT_TRUE(inst::PersistSlotStateWithRoot(v, st, nullptr));
    bool found = false;
    const std::string slot_text = ReadAll(v, bs::kSlotStateFilePath, &found);
    EXPECT_TRUE(found);
    EXPECT_TRUE(slot_text != kPayload && !slot_text.empty());
    const std::string grub_text = ReadAll(v, bs::kGrubCfgPath, &found);
    EXPECT_TRUE(found);
    EXPECT_TRUE(grub_text != kPayload && !grub_text.empty());
    EXPECT_FALSE(Exists(v, "/boot/duetos-slot.cfg.tmp"));

    // Installer ESP staging: skeleton dirs, slot-A kernel, slot record.
    static const u8 kKernelA[] = {0x7F, 'E', 'L', 'F', 2, 1, 1, 0, 'w', '2', 'r'};
    inst::BootArtifacts art{};
    art.kernel_a_bytes = kKernelA;
    art.kernel_a_size = sizeof(kKernelA);
    static const u8 kLoader[] = {'M', 'Z', 0x90, 0, 'w', '2', 'r'};
    art.efi_bytes = kLoader;
    art.efi_size = sizeof(kLoader);
    art.allow_ramfs_fallback = false;
    inst::BootStageReport rep{};
    EXPECT_TRUE(inst::StageBootArtifacts(v, &art, &rep));
    EXPECT_TRUE(rep.slot_a_staged);
    EXPECT_TRUE(rep.slot_state_written);
    DirEntry kern{};
    EXPECT_TRUE(Fat32LookupPath(v, bs::SlotKernelPath(bs::Slot::kA), &kern));
    EXPECT_EQ(kern.size_bytes, static_cast<u32>(sizeof(kKernelA)));
    EXPECT_TRUE(rep.efi_staged);
    DirEntry loader{};
    EXPECT_TRUE(Fat32LookupPath(v, "/EFI/BOOT/BOOTX64.EFI", &loader));
    EXPECT_EQ(loader.size_bytes, static_cast<u32>(sizeof(kLoader)));

    // The same files through the syscall-shaped calls: refused, unchanged.
    const std::string slot_now = ReadAll(v, bs::kSlotStateFilePath, &found);
    const u64 n = sizeof(kEvil) - 1u;
    EXPECT_EQ(Fat32WriteAtPath(v, bs::kSlotStateFilePath, 0, kEvil, n), -1);
    EXPECT_FALSE(Fat32DeleteAtPath(v, bs::kGrubCfgPath));
    EXPECT_EQ(Fat32WriteInPlace(v, &kern, 0, kEvil, 4), -1);
    EXPECT_EQ(Fat32TruncateAtSlot(v, kern.slot_pos, kern.slot_gen, 0), -1);
    EXPECT_FALSE(Fat32RenameAtPathOverwrite(v, "/NOTES.TXT", bs::SlotKernelPath(bs::Slot::kB)));
    // The staged firmware loader: path, identity and rename-over all refused.
    EXPECT_FALSE(Fat32DeleteAtPath(v, "/EFI/BOOT/BOOTX64.EFI"));
    EXPECT_EQ(Fat32WriteAtPath(v, "/efi/boot/bootx64.efi", 0, kEvil, n), -1);
    EXPECT_EQ(Fat32WriteInPlace(v, &loader, 0, kEvil, 4), -1);
    EXPECT_EQ(Fat32TruncateAtSlot(v, loader.slot_pos, loader.slot_gen, 0), -1);
    EXPECT_FALSE(Fat32RenameAtPathOverwrite(v, "/NOTES.TXT", "/EFI/BOOT/BOOTX64.EFI"));
    EXPECT_TRUE(Fat32LookupPath(v, "/EFI/BOOT/BOOTX64.EFI", &loader));
    EXPECT_EQ(loader.size_bytes, static_cast<u32>(sizeof(kLoader)));
    const std::string slot_after = ReadAll(v, bs::kSlotStateFilePath, &found);
    EXPECT_STREQ(slot_after.c_str(), slot_now.c_str());
    EXPECT_TRUE(Exists(v, bs::kGrubCfgPath));
    EXPECT_TRUE(Fat32LookupPath(v, bs::SlotKernelPath(bs::Slot::kA), &kern));
    EXPECT_EQ(kern.size_bytes, static_cast<u32>(sizeof(kKernelA)));
}


// Rebuild the in-memory disk 0 as it stood after the first `k` logged writes
// on top of `base`, then remount it as the selected system volume (the state a
// reboot after a power cut at that point sees).
const Volume* RemountAfterWrites(const std::vector<duetos::u8>& base, const std::vector<LoggedWrite>& log,
                                 std::size_t k)
{
    (void)Fat32Shutdown();
    g_disk[0] = base;
    for (std::size_t i = 0; i < k; ++i)
        std::memcpy(&g_disk[0][static_cast<std::size_t>(log[i].lba) * kSectorBytes], log[i].bytes.data(),
                    log[i].bytes.size());
    u32 idx = 99u;
    EXPECT_TRUE(Fat32Probe(0u, &idx));
    const Volume* v = Fat32Volume(idx);
    EXPECT_TRUE(v != nullptr);
    duetos::fs::fat32::internal::Fat32SetSelectedVolumes(v, v,
                                                         duetos::fs::fat32::internal::Fat32SelectionState::Selected);
    return v;
}

std::vector<duetos::u8> SerialiseRecord(const duetos::fs::boot_slot::State& st)
{
    duetos::u8 buf[256];
    const u64 n = duetos::fs::boot_slot::Serialise(st, buf, sizeof(buf));
    return std::vector<duetos::u8>(buf, buf + n);
}

std::vector<duetos::u8> FileBytes(const Volume* v, const char* path, bool* found)
{
    const std::string s = ReadAll(v, path, found);
    return std::vector<duetos::u8>(s.begin(), s.end());
}

// Item 2 (slot-state-replace-not-atomic): the record, grub.cfg and grubenv are
// replaced delete-then-create, so a power cut between the two leaves the final
// name absent beside a verified `<name>.tmp`. Cut the power after every write
// of a persist of the new record N over the old record O and boot again: the
// boot-time recovery must leave a whole record equal to O or N (never missing,
// never Default()), a whole grub.cfg equal to the one generated for O or N, a
// full-size grubenv, and the next persist must succeed (a leftover staging
// copy must not block it).
void TestBootSlotCrashPointRecovery()
{
    namespace bs = duetos::fs::boot_slot;
    namespace inst = duetos::fs::installer;
    const Volume* v = FreshSystemVolume();
    bs::State old_rec = bs::BeginInstallWithEpoch(bs::Default(), bs::Slot::kB, 8);
    old_rec.installed_epoch = 7;
    const bs::State new_rec = bs::MarkHealthy(old_rec, bs::Slot::kB);
    EXPECT_TRUE(new_rec.installed_epoch == 8 && new_rec.active == bs::Slot::kB);
    EXPECT_TRUE(inst::PersistSlotStateWithRoot(v, old_rec, nullptr));
    const std::vector<duetos::u8> base = g_disk[0];

    std::vector<LoggedWrite> log;
    g_write_log = &log;
    EXPECT_TRUE(inst::PersistSlotStateWithRoot(v, new_rec, nullptr));
    g_write_log = nullptr;
    EXPECT_TRUE(log.size() > 10u);

    const std::vector<duetos::u8> rec_o = SerialiseRecord(old_rec);
    const std::vector<duetos::u8> rec_n = SerialiseRecord(new_rec);
    duetos::u8 cfg_buf[bs::kGrubCfgWithRootCapacity];
    const u64 cfg_o_len = inst::GenerateGrubCfg(old_rec, nullptr, cfg_buf, sizeof(cfg_buf));
    const std::vector<duetos::u8> cfg_o(cfg_buf, cfg_buf + cfg_o_len);
    const u64 cfg_n_len = inst::GenerateGrubCfg(new_rec, nullptr, cfg_buf, sizeof(cfg_buf));
    const std::vector<duetos::u8> cfg_n(cfg_buf, cfg_buf + cfg_n_len);

    std::size_t record_missing_before = 0;
    std::size_t cfg_missing_before = 0;
    for (std::size_t k = 0; k <= log.size(); ++k)
    {
        const Volume* cut = RemountAfterWrites(base, log, k);
        bool found = false;
        const std::vector<duetos::u8> before = FileBytes(cut, bs::kSlotStateFilePath, &found);
        if (!found || (before != rec_o && before != rec_n))
            ++record_missing_before;
        (void)FileBytes(cut, bs::kGrubCfgPath, &found);
        if (!found)
            ++cfg_missing_before;

        EXPECT_TRUE(inst::RecoverBootSlotFiles(cut));
        const std::vector<duetos::u8> rec = FileBytes(cut, bs::kSlotStateFilePath, &found);
        EXPECT_TRUE(found);
        EXPECT_TRUE(rec == rec_o || rec == rec_n);
        const std::vector<duetos::u8> cfg = FileBytes(cut, bs::kGrubCfgPath, &found);
        EXPECT_TRUE(found);
        EXPECT_TRUE(cfg == cfg_o || cfg == cfg_n);
        const std::vector<duetos::u8> env = FileBytes(cut, bs::kGrubEnvPath, &found);
        EXPECT_TRUE(found);
        EXPECT_EQ(env.size(), static_cast<std::size_t>(bs::kGrubEnvBytes));
        if (::duetos_host_test::failure_count() != 0)
        {
            std::fprintf(stderr, "crash point k=%zu of %zu failed\n", k, log.size());
            return;
        }
        // The next persist must not be blocked by a leftover staging copy.
        EXPECT_TRUE(inst::PersistSlotStateWithRoot(cut, new_rec, nullptr));
        EXPECT_TRUE(FileBytes(cut, bs::kSlotStateFilePath, &found) == rec_n);
        EXPECT_TRUE(FileBytes(cut, bs::kGrubCfgPath, &found) == cfg_n);
    }
    // The window is real: without recovery some cut points have no record.
    EXPECT_TRUE(record_missing_before > 0u);
    std::fprintf(stderr,
                 "crash points: %zu writes, record missing/odd before recovery at %zu, grub.cfg missing at %zu\n",
                 log.size(), record_missing_before, cfg_missing_before);
}

// An orphan slot-kernel staging copy for a slot the record does not use is
// dropped (it would make the next stage of that slot fail), one for the
// active slot is kept, and no kernel staging copy is ever promoted.
void TestOrphanKernelStagingRecovery()
{
    namespace bs = duetos::fs::boot_slot;
    namespace inst = duetos::fs::installer;
    const Volume* v = FreshSystemVolume();
    EXPECT_TRUE(inst::PersistSlotStateWithRoot(v, bs::Default(), nullptr)); // active A, no pending
    static const char kStageA[] = "/boot/duetos-kernel-a.elf.tmp";
    static const char kStageB[] = "/boot/duetos-kernel-b.elf.tmp";
    {
        SystemFileWriteScope scope(v);
        EXPECT_EQ(Fat32CreateAtPath(v, kStageA, "partial-a", 9), 9);
        EXPECT_EQ(Fat32CreateAtPath(v, kStageB, "partial-b", 9), 9);
    }
    EXPECT_TRUE(inst::RecoverBootSlotFiles(v));
    EXPECT_FALSE(Exists(v, bs::SlotKernelPath(bs::Slot::kA))); // never promoted
    EXPECT_FALSE(Exists(v, bs::SlotKernelPath(bs::Slot::kB)));
    EXPECT_TRUE(Exists(v, kStageA));  // active slot: kept for the operator
    EXPECT_FALSE(Exists(v, kStageB)); // unused slot: dropped
}

// A record staging copy that is not a whole record, with the final absent,
// holds nothing recoverable; it must be dropped so the re-seed can persist.
void TestUnrecoverableRecordStagingIsDropped()
{
    namespace bs = duetos::fs::boot_slot;
    namespace inst = duetos::fs::installer;
    const Volume* v = FreshSystemVolume();
    static const char kStage[] = "/boot/duetos-slot.cfg.tmp";
    {
        SystemFileWriteScope scope(v);
        // The fixture volume carries a stand-in record; the case under test is
        // an absent final beside an unrecoverable staging copy.
        (void)Fat32DeleteAtPath(v, bs::kSlotStateFilePath);
        EXPECT_EQ(Fat32CreateAtPath(v, kStage, "active=", 7), 7);
    }
    EXPECT_FALSE(inst::RecoverBootSlotFiles(v)); // layout present, no usable record
    EXPECT_FALSE(Exists(v, kStage));
    EXPECT_TRUE(inst::PersistSlotStateWithRoot(v, bs::Default(), nullptr));
    EXPECT_TRUE(Exists(v, bs::kSlotStateFilePath));
}
} // namespace

namespace
{

// The scope itself, and every public deputy that takes it on behalf of a
// caller-supplied path / payload / state (installer staging + boot-slot
// persist, the updater's ESP writers). Reaching any of them from a syscall
// handler, subsystem thunk or file_route would hand a guest the scope's
// authority by proxy.
constexpr const char* kScopeAuthorityTokens[] = {
    "SystemFileWriteScope",        "fs/installer.h",        "fs/updater.h",         "StageFileVerified",
    "StageBootArtifacts",          "PersistSlotState",      "InstallWithArtifacts", "UpdaterApplyBundle",
    "UpdaterPersistBootSlotState", "UpdaterConfirmHealthy", "UpdaterRollback",      "UpdaterBeginBootAttempt",
    "UpdaterConfirmBootHealthy",
};

bool FileMentionsScope(const std::filesystem::path& p)
{
    std::ifstream in(p, std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    for (const char* token : kScopeAuthorityTokens)
    {
        if (text.find(token) != std::string::npos)
        {
            std::fprintf(stderr, "untrusted TU reaches scope authority (%s): %s\n", token, p.string().c_str());
            return true;
        }
    }
    return false;
}

// The scope is kernel-internal authority over the boot chain: no syscall
// handler, subsystem thunk or file_route path may construct it or call a
// deputy that does (that would let a guest binary through the gate). A new
// front-end that does fails here.
void TestUntrustedTusNeverTakeTheScope()
{
    namespace sfs = std::filesystem;
    const sfs::path kernel_dir(W2R_KERNEL_DIR);
    EXPECT_TRUE(sfs::is_directory(kernel_dir / "fs"));
    u32 scanned = 0;
    for (const char* dir : {"subsystems", "syscall"})
    {
        const sfs::path root = kernel_dir / dir;
        EXPECT_TRUE(sfs::is_directory(root));
        for (const auto& ent : sfs::recursive_directory_iterator(root))
        {
            if (!ent.is_regular_file())
                continue;
            const auto ext = ent.path().extension();
            if (ext != ".cpp" && ext != ".h" && ext != ".inc")
                continue;
            ++scanned;
            EXPECT_FALSE(FileMentionsScope(ent.path()));
        }
    }
    for (const char* f : {"fs/file_route.cpp", "fs/file_route.h", "fs/win32_fat32_holds.cpp"})
    {
        EXPECT_TRUE(sfs::is_regular_file(kernel_dir / f));
        ++scanned;
        EXPECT_FALSE(FileMentionsScope(kernel_dir / f));
    }
    // A scan that found nothing would pass vacuously.
    EXPECT_TRUE(scanned > 100u);
}

} // namespace

int main()
{
    TestPredicateShape();
    TestLinuxShapedMutationsRefused();
    TestDiskRouteShapedMutationsRefused();
    TestNonReservedUnaffected();
    TestInternalWritersSucceed();
    TestScopeDoesNotLeakAcrossTasks();
    TestEveryWritableVolumeGated();
    TestVerdictCacheInvalidation();
    TestInstallerAndSlotPersistUnderTheGate();
    TestBootSlotCrashPointRecovery();
    TestOrphanKernelStagingRecovery();
    TestUnrecoverableRecordStagingIsDropped();
    TestUntrustedTusNeverTakeTheScope();
    return duetos_host_test::finish_main("system_reserved_w2r");
}
