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

#include "drivers/storage/block.h"
#include "fs/boot_slot.h"
#include "fs/fat32.h"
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
bool BlockDeviceIsWritable(u32 handle)
{
    return handle < kDisks && !g_disk[handle].empty();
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
#include "w2r_inst_has_boot_layout.inc"
#include "w2r_inst_generate_grub_cfg.inc"
#include "w2r_inst_persist_slot_state_with_root.inc"
#include "w2r_inst_stage_boot_artifacts.inc"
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
    EXPECT_TRUE(Fat32SystemVolume() == v);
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
        "/AUTH.DUE",
        "/auth.duet",
        "/AUTH.DUET.tmp",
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

// Only the system volume is protected, and the system volume follows the
// registry.
void TestSystemVolumeSelection()
{
    const Volume* v0 = FreshSystemVolume();
    FormatDisk(1u);
    u32 idx1 = 99u;
    EXPECT_TRUE(Fat32Probe(1u, &idx1));
    EXPECT_EQ(idx1, 1u);
    const Volume* v1 = Fat32Volume(idx1);
    EXPECT_TRUE(Fat32SystemVolume() == v0);
    EXPECT_TRUE(fs::IsSystemReservedPath(0u, "/boot/grub/grub.cfg"));
    EXPECT_FALSE(fs::IsSystemReservedPath(1u, "/boot/grub/grub.cfg"));
    EXPECT_FALSE(fs::IsSystemReservedPath(0u, "/NOTES.TXT"));
    EXPECT_FALSE(fs::IsSystemReservedPath(7u, "/GUARD.DAT"));

    // The same names on a non-system volume are ordinary files.
    const u64 n = sizeof(kEvil) - 1u;
    EXPECT_TRUE(Fat32MkdirAtPath(v1, "/boot"));
    EXPECT_EQ(Fat32CreateAtPath(v1, "/boot/x.cfg", kEvil, n), static_cast<i64>(n));
    EXPECT_EQ(Fat32CreateInRoot(v1, "GUARD.DAT", kEvil, n), static_cast<i64>(n));
    EXPECT_TRUE(Fat32DeleteInRoot(v1, "GUARD.DAT"));

    // Forget the system volume: the next owned volume takes over, and its
    // /boot is protected from then on.
    EXPECT_TRUE(Fat32ForgetVolume(0u));
    EXPECT_TRUE(Fat32SystemVolume() == v1);
    EXPECT_FALSE(Fat32DeleteAtPath(v1, "/boot/x.cfg"));
    EXPECT_TRUE(Exists(v1, "/boot/x.cfg"));
    (void)Fat32Shutdown();
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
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
    art.allow_ramfs_fallback = false;
    inst::BootStageReport rep{};
    EXPECT_TRUE(inst::StageBootArtifacts(v, &art, &rep));
    EXPECT_TRUE(rep.slot_a_staged);
    EXPECT_TRUE(rep.slot_state_written);
    DirEntry kern{};
    EXPECT_TRUE(Fat32LookupPath(v, bs::SlotKernelPath(bs::Slot::kA), &kern));
    EXPECT_EQ(kern.size_bytes, static_cast<u32>(sizeof(kKernelA)));
    EXPECT_TRUE(Exists(v, "/EFI/BOOT"));

    // The same files through the syscall-shaped calls: refused, unchanged.
    const std::string slot_now = ReadAll(v, bs::kSlotStateFilePath, &found);
    const u64 n = sizeof(kEvil) - 1u;
    EXPECT_EQ(Fat32WriteAtPath(v, bs::kSlotStateFilePath, 0, kEvil, n), -1);
    EXPECT_FALSE(Fat32DeleteAtPath(v, bs::kGrubCfgPath));
    EXPECT_EQ(Fat32WriteInPlace(v, &kern, 0, kEvil, 4), -1);
    EXPECT_EQ(Fat32TruncateAtSlot(v, kern.slot_pos, kern.slot_gen, 0), -1);
    EXPECT_FALSE(Fat32RenameAtPathOverwrite(v, "/NOTES.TXT", bs::SlotKernelPath(bs::Slot::kB)));
    const std::string slot_after = ReadAll(v, bs::kSlotStateFilePath, &found);
    EXPECT_STREQ(slot_after.c_str(), slot_now.c_str());
    EXPECT_TRUE(Exists(v, bs::kGrubCfgPath));
    EXPECT_TRUE(Fat32LookupPath(v, bs::SlotKernelPath(bs::Slot::kA), &kern));
    EXPECT_EQ(kern.size_bytes, static_cast<u32>(sizeof(kKernelA)));
}

} // namespace

namespace
{

bool FileMentionsScope(const std::filesystem::path& p)
{
    std::ifstream in(p, std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return text.find("SystemFileWriteScope") != std::string::npos;
}

// The scope is kernel-internal authority over the boot chain: no syscall
// handler, subsystem thunk or file_route path may construct it (that would
// let a guest binary through the gate). A new front-end that does fails here.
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
            if (FileMentionsScope(ent.path()))
                std::fprintf(stderr, "untrusted TU takes SystemFileWriteScope: %s\n", ent.path().string().c_str());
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
    TestSystemVolumeSelection();
    TestInstallerAndSlotPersistUnderTheGate();
    TestUntrustedTusNeverTakeTheScope();
    return duetos_host_test::finish_main("system_reserved_w2r");
}
