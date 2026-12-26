// fat32_selftest.cpp — Fat32SelfTest, extracted from fat32.cpp.
//
// Behaviour-preserving move: the function only ever called the public
// Fat32* surface declared in fat32.h, so it lives equally well in a
// sibling translation unit. fat32.cpp shrinks by ~610 lines and the
// self-test that runs once at boot is now editable in isolation.

#include "fs/fat32.h"

#include "arch/x86_64/hypervisor.h"
#include "arch/x86_64/serial.h"
#include "core/boot_safety_policy.h"
#include "core/panic.h"
#include "drivers/storage/block.h"
#include "fs/fat32_internal.h"
#include "fs/fat32_write_bounds.h"
#include "fs/dir_snapshot.h"
#include "fs/file_route.h"
#include "fs/mount.h"
#include "fs/ramfs.h"
#include "fs/vfs.h"
#include "log/klog.h"
#include "proc/process.h"
#include "proc/selftest_authorization.h"
#include "sched/sched.h"

namespace duetos::fs::fat32
{

namespace
{
// Match the FAT32 spec attribute bit and the byte-zeroing helper from
// fat32.cpp's anonymous namespace. Re-declared here because anonymous-
// namespace symbols are TU-local; the test only ever needed these as
// trivial primitives, so duplicating them is simpler than promoting
// them to a header.
constexpr u8 kAttrDirectory = 0x10;
inline void Zero(void* p, u64 n)
{
    auto* b = static_cast<volatile u8*>(p);
    for (u64 i = 0; i < n; ++i)
        b[i] = 0;
}

void ExerciseEmptyFileRoute(const Volume* volume, u32 volume_idx)
{
    using ::duetos::core::Process;

    char mount_point[16]{};
    if (!VfsFormatDiskMountPoint(volume_idx, mount_point, sizeof(mount_point)))
        ::duetos::core::Panic("fs/route", "empty-file route mount-point format failed");
    const MountId mount_id = VfsMount(mount_point, FsType::Fat32, volume_idx);
    if (mount_id == kInvalidMountId)
        ::duetos::core::Panic("fs/route", "empty-file route fixture mount failed");

    char path[32]{};
    u32 path_len = 0;
    while (mount_point[path_len] != '\0')
    {
        path[path_len] = mount_point[path_len];
        ++path_len;
    }
    constexpr char kLeaf[] = "/RTEMPTY.TXT";
    for (u32 i = 0; i < sizeof(kLeaf); ++i)
        path[path_len + i] = kLeaf[i];

    static Process process{};
    process.pid = 0xF32EU;
    const ::duetos::core::ScopedSelfTestAuthorization process_authorization(process);
    process.root = RamfsTrustedRoot();
    for (u32 i = 0; i < Process::kWin32HandleCap; ++i)
    {
        process.win32_handles[i].kind = Process::FsBackingKind::None;
        process.win32_handles[i].ramfs_node = nullptr;
        process.win32_handles[i].fat32_volume_idx = 0;
        process.win32_handles[i].cursor = 0;
    }

    const u64 handle = routing::CreateForProcess(&process, path, nullptr, 0);
    if (handle == u64(-1))
        ::duetos::core::Panic("fs/route", "create-empty route failed");
    u64 size = 1;
    if (routing::FstatForProcess(&process, handle, &size) != 0 || size != 0)
        ::duetos::core::Panic("fs/route", "create-empty route initial size mismatch");
    constexpr char kPayload[] = "empty-grow";
    constexpr u64 kPayloadLen = sizeof(kPayload) - 1;
    if (routing::WriteForProcess(&process, handle, kPayload, kPayloadLen) != kPayloadLen)
        ::duetos::core::Panic("fs/route", "create-empty route first write failed");
    if (routing::FstatForProcess(&process, handle, &size) != 0 || size != kPayloadLen)
        ::duetos::core::Panic("fs/route", "create-empty route grown size mismatch");
    if (routing::SeekForProcess(&process, handle, 0, /*SET=*/0) != 0)
        ::duetos::core::Panic("fs/route", "create-empty route readback seek failed");
    char readback[kPayloadLen]{};
    if (routing::ReadForProcess(&process, handle, readback, sizeof(readback)) != sizeof(readback))
        ::duetos::core::Panic("fs/route", "create-empty route readback count mismatch");
    for (u64 i = 0; i < sizeof(readback); ++i)
    {
        if (readback[i] != kPayload[i])
            ::duetos::core::Panic("fs/route", "create-empty route payload mismatch");
    }
    routing::CloseForProcess(&process, handle);
    if (!Fat32DeleteAtPath(volume, "/RTEMPTY.TXT"))
        ::duetos::core::Panic("fs/route", "create-empty route cleanup failed");
    if (!VfsUmount(mount_id))
        ::duetos::core::Panic("fs/route", "create-empty route unmount failed");
    arch::SerialWrite("[fs/route-selftest] empty-create-write PASS (RAM FAT32)\n");
}

// Regression guard for the route write path (ledger FL-61): a file that was
// truncated below the writer's cursor is zero-extended by the next write (one
// Fat32WriteAtSlot call), never failed. The race itself (a truncate landing
// between the route's size snapshot and the write) is pinned by the host test
// test_fat32_write_at_slot; this exercises the same route end to end.
void ExerciseTruncateRaceRoute(const Volume* volume, u32 volume_idx)
{
    using ::duetos::core::Process;

    char mount_point[16]{};
    if (!VfsFormatDiskMountPoint(volume_idx, mount_point, sizeof(mount_point)))
        ::duetos::core::Panic("fs/route", "truncate-race mount-point format failed");
    const MountId mount_id = VfsMount(mount_point, FsType::Fat32, volume_idx);
    if (mount_id == kInvalidMountId)
        ::duetos::core::Panic("fs/route", "truncate-race fixture mount failed");

    char path[32]{};
    u32 path_len = 0;
    while (mount_point[path_len] != '\0')
    {
        path[path_len] = mount_point[path_len];
        ++path_len;
    }
    constexpr char kLeaf[] = "/RTTRUNC.TXT";
    for (u32 i = 0; i < sizeof(kLeaf); ++i)
        path[path_len + i] = kLeaf[i];

    static Process process{};
    process.pid = 0xF33EU;
    const ::duetos::core::ScopedSelfTestAuthorization process_authorization(process);
    process.root = RamfsTrustedRoot();
    for (u32 i = 0; i < Process::kWin32HandleCap; ++i)
    {
        process.win32_handles[i].kind = Process::FsBackingKind::None;
        process.win32_handles[i].ramfs_node = nullptr;
        process.win32_handles[i].fat32_volume_idx = 0;
        process.win32_handles[i].cursor = 0;
    }

    const u64 handle = routing::CreateForProcess(&process, path, nullptr, 0);
    if (handle == u64(-1))
        ::duetos::core::Panic("fs/route", "truncate-race create failed");
    static u8 fill[8192];
    for (u32 i = 0; i < sizeof(fill); ++i)
        fill[i] = static_cast<u8>((i * 7u + 3u) | 1u);
    if (routing::WriteForProcess(&process, handle, fill, sizeof(fill)) != sizeof(fill))
        ::duetos::core::Panic("fs/route", "truncate-race initial write failed");
    if (routing::TruncateForProcess(&process, handle, 100) == u64(-1))
        ::duetos::core::Panic("fs/route", "truncate-race truncate failed");
    if (routing::SeekForProcess(&process, handle, 4000, /*SET=*/0) != 4000)
        ::duetos::core::Panic("fs/route", "truncate-race seek failed");
    constexpr char kPayload[] = "0123456789";
    if (routing::WriteForProcess(&process, handle, kPayload, 10) != 10)
        ::duetos::core::Panic("fs/route", "truncate-race write past truncated EOF failed");
    u64 size = 0;
    if (routing::FstatForProcess(&process, handle, &size) != 0 || size != 4010)
        ::duetos::core::Panic("fs/route", "truncate-race size mismatch");
    if (routing::SeekForProcess(&process, handle, 0, /*SET=*/0) != 0)
        ::duetos::core::Panic("fs/route", "truncate-race readback seek failed");
    static u8 back[4010];
    if (routing::ReadForProcess(&process, handle, back, sizeof(back)) != sizeof(back))
        ::duetos::core::Panic("fs/route", "truncate-race readback count mismatch");
    for (u32 i = 0; i < 100; ++i)
    {
        if (back[i] != fill[i])
            ::duetos::core::Panic("fs/route", "truncate-race kept prefix corrupted");
    }
    for (u32 i = 100; i < 4000; ++i)
    {
        if (back[i] != 0)
            ::duetos::core::Panic("fs/route", "truncate-race hole not zero-filled");
    }
    for (u32 i = 0; i < 10; ++i)
    {
        if (back[4000 + i] != static_cast<u8>(kPayload[i]))
            ::duetos::core::Panic("fs/route", "truncate-race payload mismatch");
    }
    routing::CloseForProcess(&process, handle);
    if (!Fat32DeleteAtPath(volume, "/RTTRUNC.TXT"))
        ::duetos::core::Panic("fs/route", "truncate-race cleanup failed");
    if (!VfsUmount(mount_id))
        ::duetos::core::Panic("fs/route", "truncate-race unmount failed");
    arch::SerialWrite("[fs/route-selftest] truncate-race-write PASS (RAM FAT32)\n");
}

// Regression guard for windowed directory listings (ledger FL-66): a FAT32
// directory with more entries than one window (kDirSnapshotInitialCap) lists
// completely through the Win32 path (DirSnapshotOpen/Next, refilling), survives
// a mid-listing rewind, and a Linux dirfd (DirSnapshotOpenFull, which getdents
// reads directly with no refill) publishes every entry in one array.
void ExerciseDirWindowRoute(const Volume* volume, u32 volume_idx)
{
    using ::duetos::core::Process;
    constexpr u32 kFiles = 300; // > kDirSnapshotInitialCap (256)

    char mount_point[16]{};
    if (!VfsFormatDiskMountPoint(volume_idx, mount_point, sizeof(mount_point)))
        ::duetos::core::Panic("fs/dirwin", "mount-point format failed");
    const MountId mount_id = VfsMount(mount_point, FsType::Fat32, volume_idx);
    if (mount_id == kInvalidMountId)
        ::duetos::core::Panic("fs/dirwin", "fixture mount failed");

    if (!Fat32MkdirAtPath(volume, "/WINDIR"))
        ::duetos::core::Panic("fs/dirwin", "mkdir failed");
    char leaf[24]{};
    const char kPrefix[] = "/WINDIR/W";
    for (u32 i = 0; i < sizeof(kPrefix) - 1; ++i)
        leaf[i] = kPrefix[i];
    const u32 pfx = sizeof(kPrefix) - 1;
    const char kSuffix[] = ".TXT";
    const u8 byte = 0x5A;
    for (u32 n = 0; n < kFiles; ++n)
    {
        for (u32 d = 0; d < 4; ++d)
            leaf[pfx + d] = static_cast<char>('0' + (n / (d == 0 ? 1000u : d == 1 ? 100u : d == 2 ? 10u : 1u)) % 10u);
        for (u32 i = 0; i < sizeof(kSuffix); ++i)
            leaf[pfx + 4 + i] = kSuffix[i];
        if (Fat32CreateAtPath(volume, leaf, &byte, 1) != 1)
            ::duetos::core::Panic("fs/dirwin", "fixture file create failed");
    }

    char path[32]{};
    u32 path_len = 0;
    while (mount_point[path_len] != '\0')
    {
        path[path_len] = mount_point[path_len];
        ++path_len;
    }
    const char kDir[] = "/WINDIR";
    for (u32 i = 0; i < sizeof(kDir); ++i)
        path[path_len + i] = kDir[i];

    static Process process{};
    process.pid = 0xF34EU;
    process.root = RamfsTrustedRoot();

    // Win32 path: windowed. Enumerate everything, rewind mid-way, enumerate again.
    const i32 slot = DirSnapshotOpen(&process, path);
    if (slot < 0)
        ::duetos::core::Panic("fs/dirwin", "windowed open failed");
    for (u32 pass = 0; pass < 2; ++pass)
    {
        u32 seen = 0;
        DirSnapshotEntry e{};
        i32 rc;
        while ((rc = DirSnapshotNext(&process, static_cast<u32>(slot), &e)) == 1)
        {
            if (e.name[0] == 'W')
                ++seen;
            if (pass == 0 && seen == 270) // past the first window boundary
                break;
        }
        if (rc < 0)
            ::duetos::core::Panic("fs/dirwin", "windowed next failed");
        if (pass == 0)
        {
            if (seen != 270)
                ::duetos::core::Panic("fs/dirwin", "first pass ended before the second window");
            if (DirSnapshotRewind(&process, static_cast<u32>(slot)) != 0)
                ::duetos::core::Panic("fs/dirwin", "mid-listing rewind failed");
        }
        else if (seen != kFiles)
            ::duetos::core::Panic("fs/dirwin", "windowed listing lost entries after rewind");
    }
    DirSnapshotClose(&process, static_cast<u32>(slot));

    // Linux dirfd path: whole directory in one array (getdents never refills).
    const i32 full = DirSnapshotOpenFull(&process, path);
    if (full < 0)
        ::duetos::core::Panic("fs/dirwin", "full open failed");
    const auto& dh = process.win32_dirs[static_cast<u32>(full)];
    u32 listed = 0;
    const auto* ents = static_cast<const DirEntry*>(dh.entries);
    for (u32 i = 0; ents != nullptr && i < dh.entry_count; ++i)
    {
        if (ents[i].name[0] == 'W')
            ++listed;
    }
    if (dh.cursor_more || listed != kFiles)
        ::duetos::core::Panic("fs/dirwin", "dirfd snapshot is not the whole directory");
    DirSnapshotClose(&process, static_cast<u32>(full));

    for (u32 n = 0; n < kFiles; ++n)
    {
        for (u32 d = 0; d < 4; ++d)
            leaf[pfx + d] = static_cast<char>('0' + (n / (d == 0 ? 1000u : d == 1 ? 100u : d == 2 ? 10u : 1u)) % 10u);
        if (!Fat32DeleteAtPath(volume, leaf))
            ::duetos::core::Panic("fs/dirwin", "cleanup delete failed");
    }
    if (!Fat32RmdirAtPath(volume, "/WINDIR"))
        ::duetos::core::Panic("fs/dirwin", "cleanup rmdir failed");
    if (!VfsUmount(mount_id))
        ::duetos::core::Panic("fs/dirwin", "unmount failed");
    arch::SerialWrite("[fs/dirwin-selftest] windowed-listing PASS (RAM FAT32)\n");
}
} // namespace

void Fat32SelfTest()
{
    KLOG_TRACE_SCOPE("fs/fat32", "Fat32SelfTest");
    using arch::SerialWrite;

    const u32 block_count = drivers::storage::BlockDeviceCount();
    for (u32 h = 0; h < block_count; ++h)
    {
        const char* name = drivers::storage::BlockDeviceName(h);
        SerialWrite("[fs/fat32] probing handle=");
        arch::SerialWriteHex(static_cast<u64>(h));
        SerialWrite(" (");
        SerialWrite(name);
        SerialWrite(")\n");
        if (!Fat32Probe(h, nullptr))
        {
            SerialWrite("[fs/fat32]   -> not FAT32 (or unsupported geometry)\n");
        }
    }

    if (Fat32VolumeCount() == 0)
    {
        SerialWrite("[fs/fat32] self-test: NO VOLUMES FOUND\n");
        return;
    }

    // Stop after probe + volume-mount when running under an emulator (slow
    // MMIO traps) or when `no-disk-write=1` / `hw-safe=1` is active (must not
    // mutate persistent storage on physical hardware).
    if (arch::IsEmulator() || duetos::core::BootNoDiskWrite())
    {
        SerialWrite(duetos::core::BootNoDiskWrite()
                        ? "[fs/fat32] self-test: no-disk-write=1 active — skipping CRUD phases (probe + mount only)\n"
                        : "[fs/fat32] self-test: emulator detected — skipping CRUD phases (probe + mount only)\n");
        return;
    }

    // Success criterion: at least one volume has at least one non-directory
    // entry in its root. Matches what `build_fat32` seeds (HELLO.TXT).
    bool any_file = false;
    for (u32 vi = 0; vi < Fat32VolumeCount(); ++vi)
    {
        const Volume* vp = Fat32Volume(vi);
        if (vp == nullptr)
            continue;
        const Volume& v = *vp;
        for (u32 ei = 0; ei < v.root_entry_count; ++ei)
        {
            if ((v.root_entries[ei].attributes & kAttrDirectory) == 0)
            {
                any_file = true;
                break;
            }
        }
        if (any_file)
            break;
    }
    if (!any_file)
    {
        SerialWrite("[fs/fat32] self-test WARN: volumes found but no files in any root\n");
        return;
    }

    // Content check: read the seed file from the first volume and
    // compare against the string the image-builder writes.
    //   tools/qemu/make-gpt-image.py : FAT_FILE_BODY = "hello from fat32\n"
    // A mismatch points at either an image-builder change that
    // forgot to update this assertion, or a driver regression in
    // the cluster-chain walk.
    const Volume* v0 = Fat32Volume(0);
    DirEntry hello{};
    if (!Fat32FindInRootCopy(v0, "HELLO.TXT", &hello))
    {
        SerialWrite("[fs/fat32] self-test WARN: HELLO.TXT not found in first volume\n");
        return;
    }
    static u8 buf[64];
    Zero(buf, sizeof(buf));
    const i64 n = Fat32ReadFile(v0, &hello, buf, sizeof(buf));
    if (n < 0)
    {
        SerialWrite("[fs/fat32] self-test FAILED: read error on HELLO.TXT\n");
        return;
    }
    const char* expect = "hello from fat32\n";
    u32 elen = 0;
    while (expect[elen] != 0)
        ++elen;
    if (static_cast<u64>(n) != elen)
    {
        SerialWrite("[fs/fat32] self-test FAILED: HELLO.TXT wrong size\n");
        return;
    }
    for (u32 i = 0; i < elen; ++i)
    {
        if (buf[i] != static_cast<u8>(expect[i]))
        {
            SerialWrite("[fs/fat32] self-test FAILED: HELLO.TXT content mismatch\n");
            return;
        }
    }
    SerialWrite("[fs/fat32] self-test OK (HELLO.TXT contents verified)\n");

    // Second phase: prove the path walker resolves a nested entry.
    // Image-builder seeds /SUB/INNER.TXT with body "inner file\n".
    DirEntry inner;
    if (!Fat32LookupPath(v0, "/SUB/INNER.TXT", &inner))
    {
        SerialWrite("[fs/fat32] self-test WARN: /SUB/INNER.TXT not found\n");
        return;
    }
    Zero(buf, sizeof(buf));
    const i64 n2 = Fat32ReadFile(v0, &inner, buf, sizeof(buf));
    const char* expect2 = "inner file\n";
    u32 elen2 = 0;
    while (expect2[elen2] != 0)
        ++elen2;
    if (n2 != static_cast<i64>(elen2))
    {
        SerialWrite("[fs/fat32] self-test FAILED: /SUB/INNER.TXT wrong size\n");
        return;
    }
    for (u32 i = 0; i < elen2; ++i)
    {
        if (buf[i] != static_cast<u8>(expect2[i]))
        {
            SerialWrite("[fs/fat32] self-test FAILED: /SUB/INNER.TXT content mismatch\n");
            return;
        }
    }
    SerialWrite("[fs/fat32] self-test OK (/SUB/INNER.TXT path-walked + verified)\n");

    // Third phase: LFN decoding. The image-builder seeds a file
    // whose long name is "LongFile.txt" (SFN fallback LONGFI~1.TXT);
    // the long name must survive the walker's accumulator and be
    // lookup-able via the LFN path.
    DirEntry lng;
    if (!Fat32LookupPath(v0, "/LongFile.txt", &lng))
    {
        SerialWrite("[fs/fat32] self-test WARN: /LongFile.txt not resolved via LFN\n");
        return;
    }
    Zero(buf, sizeof(buf));
    const i64 n3 = Fat32ReadFile(v0, &lng, buf, sizeof(buf));
    const char* expect3 = "long filename file\n";
    u32 elen3 = 0;
    while (expect3[elen3] != 0)
        ++elen3;
    if (n3 != static_cast<i64>(elen3))
    {
        SerialWrite("[fs/fat32] self-test FAILED: LongFile.txt wrong size\n");
        return;
    }
    for (u32 i = 0; i < elen3; ++i)
    {
        if (buf[i] != static_cast<u8>(expect3[i]))
        {
            SerialWrite("[fs/fat32] self-test FAILED: LongFile.txt content mismatch\n");
            return;
        }
    }
    SerialWrite("[fs/fat32] self-test OK (LFN /LongFile.txt decoded + verified)\n");

    // Fourth phase: streamed read across multiple clusters. The
    // image-builder seeds /BIG.TXT as 6000 bytes of a printable-
    // ASCII pattern spanning clusters 7+8.
    DirEntry big;
    if (!Fat32LookupPath(v0, "/BIG.TXT", &big))
    {
        SerialWrite("[fs/fat32] self-test WARN: /BIG.TXT not found\n");
        return;
    }
    struct StreamCtx
    {
        u64 total;
        u8 first_byte;
        u8 last_byte;
        u8 byte_4095;
        u8 byte_4096;
        bool captured_first;
    };
    StreamCtx sc{0, 0, 0, 0, 0, false};
    const bool stream_ok = Fat32ReadFileStream(
        v0, &big,
        [](const u8* data, u64 len, void* ctx) -> bool
        {
            auto* s = static_cast<StreamCtx*>(ctx);
            if (!s->captured_first && len > 0)
            {
                s->first_byte = data[0];
                s->captured_first = true;
            }
            // Boundary bytes. `data` is this cluster's first byte,
            // so the absolute offset of data[i] is `s->total + i`.
            for (u64 i = 0; i < len; ++i)
            {
                const u64 abs = s->total + i;
                if (abs == 4095)
                    s->byte_4095 = data[i];
                if (abs == 4096)
                    s->byte_4096 = data[i];
            }
            s->total += len;
            if (len > 0)
                s->last_byte = data[len - 1];
            return true;
        },
        &sc);
    if (!stream_ok)
    {
        SerialWrite("[fs/fat32] self-test FAILED: /BIG.TXT stream read error\n");
        return;
    }
    // Expected pattern: byte i = 0x20 + (i % 95).
    const u8 exp_first = 0x20 + (0 % 95);
    const u8 exp_4095 = 0x20 + (4095 % 95);
    const u8 exp_4096 = 0x20 + (4096 % 95);
    const u8 exp_last = 0x20 + (5999 % 95);
    if (sc.total != 6000 || sc.first_byte != exp_first || sc.byte_4095 != exp_4095 || sc.byte_4096 != exp_4096 ||
        sc.last_byte != exp_last)
    {
        SerialWrite("[fs/fat32] self-test FAILED: /BIG.TXT pattern mismatch\n");
        return;
    }
    SerialWrite("[fs/fat32] self-test OK (streamed /BIG.TXT 6000 B across clusters)\n");

    // Fifth phase: in-place write. Take HELLO.TXT (body "hello from
    // fat32\n"), overwrite bytes [0..5) from "hello" to "HELLO",
    // read back, then restore. Round-trip verifies the whole chain:
    //   Fat32WriteInPlace -> BlockDeviceWrite -> AHCI/NVMe WRITE_DMA
    //   -> re-read -> byte-compare -> restore.
    // Volume 0 picked because we already verified HELLO.TXT there.
    DirEntry hello2{};
    if (!Fat32FindInRootCopy(v0, "HELLO.TXT", &hello2))
    {
        SerialWrite("[fs/fat32] self-test WARN: HELLO.TXT missing for write test\n");
        return;
    }
    const u8 upper[] = {'H', 'E', 'L', 'L', 'O'};
    const u8 lower[] = {'h', 'e', 'l', 'l', 'o'};
    if (Fat32WriteInPlace(v0, &hello2, 0, upper, 5) != 5)
    {
        SerialWrite("[fs/fat32] self-test FAILED: HELLO.TXT write returned wrong count\n");
        return;
    }
    Zero(buf, sizeof(buf));
    const i64 n4 = Fat32ReadFile(v0, &hello2, buf, sizeof(buf));
    if (n4 != 17 || buf[0] != 'H' || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'L' || buf[4] != 'O' || buf[5] != ' ')
    {
        SerialWrite("[fs/fat32] self-test FAILED: HELLO.TXT read-back after write mismatch\n");
        return;
    }
    // Restore to the original body so subsequent re-runs see a
    // clean fixture. Not strictly necessary (the image is rebuilt
    // every run by make-gpt-image.py) but makes the on-disk state
    // match the image-builder's output at test end.
    if (Fat32WriteInPlace(v0, &hello2, 0, lower, 5) != 5)
    {
        SerialWrite("[fs/fat32] self-test FAILED: HELLO.TXT restore write failed\n");
        return;
    }
    SerialWrite("[fs/fat32] self-test OK (HELLO.TXT in-place round-trip verified)\n");

    // Sixth phase: append-and-grow. Take HELLO.TXT (17 B, single
    // cluster) and extend it by 5000 bytes of pattern — forces
    // allocation of a second cluster, FAT chaining, directory
    // entry size update. Read back the whole thing and verify
    // the original 17 B prefix + the 5000 B pattern tail.
    const char* hello_name = "HELLO.TXT";
    const u32 grow_by = 5000;
    static u8 pattern[5000];
    for (u32 i = 0; i < grow_by; ++i)
        pattern[i] = static_cast<u8>(0x41 + (i % 26)); // A..Z repeating
    const i64 appended = Fat32AppendInRoot(v0, hello_name, pattern, grow_by);
    if (appended != static_cast<i64>(grow_by))
    {
        SerialWrite("[fs/fat32] self-test FAILED: append returned wrong count\n");
        return;
    }
    DirEntry grown{};
    if (!Fat32FindInRootCopy(v0, hello_name, &grown) || grown.size_bytes != 17 + grow_by)
    {
        SerialWrite("[fs/fat32] self-test FAILED: grown HELLO.TXT size wrong\n");
        return;
    }
    // Verify by streamed read — can't fit 5017 B in buf[64].
    struct VerifyCtx
    {
        u64 total;
        bool prefix_ok;
        bool tail_ok;
        bool tail_seen;
    };
    VerifyCtx vc{0, true, true, false};
    Fat32ReadFileStream(
        v0, &grown,
        [](const u8* data, u64 len, void* ctx) -> bool
        {
            auto* c = static_cast<VerifyCtx*>(ctx);
            const char* prefix = "hello from fat32\n";
            const u64 prefix_len = 17;
            for (u64 i = 0; i < len; ++i)
            {
                const u64 abs = c->total + i;
                if (abs < prefix_len)
                {
                    if (data[i] != static_cast<u8>(prefix[abs]))
                        c->prefix_ok = false;
                }
                else
                {
                    const u64 off = abs - prefix_len;
                    const u8 expect = static_cast<u8>(0x41 + (off % 26));
                    if (data[i] != expect)
                        c->tail_ok = false;
                    c->tail_seen = true;
                }
            }
            c->total += len;
            return true;
        },
        &vc);
    if (vc.total != 17 + grow_by || !vc.prefix_ok || !vc.tail_seen || !vc.tail_ok)
    {
        SerialWrite("[fs/fat32] self-test FAILED: grown HELLO.TXT read-back mismatch\n");
        return;
    }
    SerialWrite("[fs/fat32] self-test OK (append grew HELLO.TXT 17 -> 5017 B)\n");

    // Seventh phase: create. New file "NEW.TXT" with content
    // "created at runtime\n" (19 bytes). Must enumerate + read
    // back exactly.
    const u8 create_body[] = "created at runtime\n";
    const u64 create_len = 19;
    if (Fat32CreateInRoot(v0, "NEW.TXT", create_body, create_len) != static_cast<i64>(create_len))
    {
        SerialWrite("[fs/fat32] self-test FAILED: create NEW.TXT\n");
        return;
    }
    DirEntry newent{};
    if (!Fat32FindInRootCopy(v0, "NEW.TXT", &newent) || newent.size_bytes != create_len)
    {
        SerialWrite("[fs/fat32] self-test FAILED: NEW.TXT not visible / wrong size\n");
        return;
    }
    Zero(buf, sizeof(buf));
    const i64 n5 = Fat32ReadFile(v0, &newent, buf, sizeof(buf));
    if (n5 != static_cast<i64>(create_len))
    {
        SerialWrite("[fs/fat32] self-test FAILED: NEW.TXT read-back wrong size\n");
        return;
    }
    for (u32 i = 0; i < create_len; ++i)
    {
        if (buf[i] != create_body[i])
        {
            SerialWrite("[fs/fat32] self-test FAILED: NEW.TXT content mismatch\n");
            return;
        }
    }
    SerialWrite("[fs/fat32] self-test OK (created NEW.TXT 19 B, round-tripped)\n");

    // Eighth phase: truncate. Shrink NEW.TXT from 19 to 7 bytes
    // ("created"), then verify. Cluster is not freed (fits in
    // one cluster either way) but the size field and any future
    // read must stop at 7.
    if (Fat32TruncateInRoot(v0, "NEW.TXT", 7) != 7)
    {
        SerialWrite("[fs/fat32] self-test FAILED: truncate NEW.TXT -> 7\n");
        return;
    }
    DirEntry trunc_ent{};
    if (!Fat32FindInRootCopy(v0, "NEW.TXT", &trunc_ent) || trunc_ent.size_bytes != 7)
    {
        SerialWrite("[fs/fat32] self-test FAILED: NEW.TXT post-truncate size wrong\n");
        return;
    }
    Zero(buf, sizeof(buf));
    const i64 n6 = Fat32ReadFile(v0, &trunc_ent, buf, sizeof(buf));
    if (n6 != 7 || buf[0] != 'c' || buf[6] != 'd')
    {
        SerialWrite("[fs/fat32] self-test FAILED: NEW.TXT post-truncate content\n");
        return;
    }
    SerialWrite("[fs/fat32] self-test OK (truncated NEW.TXT 19 -> 7 B)\n");

    // Ninth phase: delete. Remove NEW.TXT; enumeration must no
    // longer see it.
    if (!Fat32DeleteInRoot(v0, "NEW.TXT"))
    {
        SerialWrite("[fs/fat32] self-test FAILED: delete NEW.TXT\n");
        return;
    }
    DirEntry gone_ent{};
    if (Fat32FindInRootCopy(v0, "NEW.TXT", &gone_ent))
    {
        SerialWrite("[fs/fat32] self-test FAILED: NEW.TXT still visible after delete\n");
        return;
    }
    SerialWrite("[fs/fat32] self-test OK (deleted NEW.TXT)\n");

    // Tenth phase: create + read + delete a file in /SUB, using
    // the path-based API. Exercises the parent-directory
    // resolution step and the generic InDir primitives.
    const u8 sub_body[] = "sub file\n";
    const u64 sub_len = 9;
    if (Fat32CreateAtPath(v0, "/SUB/CHILD.TXT", sub_body, sub_len) != static_cast<i64>(sub_len))
    {
        SerialWrite("[fs/fat32] self-test FAILED: create /SUB/CHILD.TXT\n");
        return;
    }
    DirEntry child;
    if (!Fat32LookupPath(v0, "/SUB/CHILD.TXT", &child) || child.size_bytes != sub_len)
    {
        SerialWrite("[fs/fat32] self-test FAILED: /SUB/CHILD.TXT not resolvable after create\n");
        return;
    }
    Zero(buf, sizeof(buf));
    const i64 n7 = Fat32ReadFile(v0, &child, buf, sizeof(buf));
    if (n7 != static_cast<i64>(sub_len))
    {
        SerialWrite("[fs/fat32] self-test FAILED: /SUB/CHILD.TXT read-back wrong size\n");
        return;
    }
    for (u32 i = 0; i < sub_len; ++i)
    {
        if (buf[i] != sub_body[i])
        {
            SerialWrite("[fs/fat32] self-test FAILED: /SUB/CHILD.TXT content mismatch\n");
            return;
        }
    }
    if (!Fat32DeleteAtPath(v0, "/SUB/CHILD.TXT"))
    {
        SerialWrite("[fs/fat32] self-test FAILED: delete /SUB/CHILD.TXT\n");
        return;
    }
    DirEntry after_del;
    if (Fat32LookupPath(v0, "/SUB/CHILD.TXT", &after_del))
    {
        SerialWrite("[fs/fat32] self-test FAILED: /SUB/CHILD.TXT still visible after delete\n");
        return;
    }
    SerialWrite("[fs/fat32] self-test OK (subdir CRUD on /SUB/CHILD.TXT)\n");

    // Eleventh phase: LFN emission on create. Name "MixedCase.Report.md"
    // triggers the LFN path (multi-dot, mixed case, > 8 base). The
    // walker reads the long name back via its LFN accumulator; we
    // verify both that the created file is findable by its long
    // name AND that the SFN fallback is findable too.
    const char* long_name = "MixedCase.Report.md";
    const u8 long_body[] = "lfn create smoke\n";
    const u64 long_body_len = 17;
    if (Fat32CreateAtPath(v0, "/MixedCase.Report.md", long_body, long_body_len) != static_cast<i64>(long_body_len))
    {
        SerialWrite("[fs/fat32] self-test FAILED: create MixedCase.Report.md\n");
        return;
    }
    DirEntry lng_create;
    if (!Fat32LookupPath(v0, "/MixedCase.Report.md", &lng_create))
    {
        SerialWrite("[fs/fat32] self-test FAILED: long-name lookup post-create\n");
        return;
    }
    // Exact long-name match in DirEntry.name proves the walker
    // correctly accumulated our emitted LFN fragments.
    for (u32 i = 0; long_name[i] != 0; ++i)
    {
        if (lng_create.name[i] != long_name[i])
        {
            SerialWrite("[fs/fat32] self-test FAILED: long-name round-trip mismatch\n");
            return;
        }
    }
    Zero(buf, sizeof(buf));
    const i64 n8 = Fat32ReadFile(v0, &lng_create, buf, sizeof(buf));
    if (n8 != static_cast<i64>(long_body_len))
    {
        SerialWrite("[fs/fat32] self-test FAILED: long-name body size\n");
        return;
    }
    for (u32 i = 0; i < long_body_len; ++i)
    {
        if (buf[i] != long_body[i])
        {
            SerialWrite("[fs/fat32] self-test FAILED: long-name body mismatch\n");
            return;
        }
    }
    if (!Fat32DeleteAtPath(v0, "/MixedCase.Report.md"))
    {
        SerialWrite("[fs/fat32] self-test FAILED: delete long-name file\n");
        return;
    }
    SerialWrite("[fs/fat32] self-test OK (LFN emitted + read back on create/delete)\n");

    // Twelfth phase: mkdir / rmdir round-trip. Create /NEWDIR,
    // verify it's a directory, create a file inside it, verify
    // rmdir FAILS when non-empty, remove the file, rmdir
    // succeeds, verify the directory is gone.
    if (!Fat32MkdirAtPath(v0, "/NEWDIR"))
    {
        SerialWrite("[fs/fat32] self-test FAILED: mkdir /NEWDIR\n");
        return;
    }
    DirEntry mkd;
    if (!Fat32LookupPath(v0, "/NEWDIR", &mkd) || (mkd.attributes & 0x10) == 0)
    {
        SerialWrite("[fs/fat32] self-test FAILED: /NEWDIR not a directory post-mkdir\n");
        return;
    }
    const u8 inside_body[] = "inside\n";
    if (Fat32CreateAtPath(v0, "/NEWDIR/FILE.TXT", inside_body, 7) != 7)
    {
        SerialWrite("[fs/fat32] self-test FAILED: create /NEWDIR/FILE.TXT\n");
        return;
    }
    if (Fat32RmdirAtPath(v0, "/NEWDIR"))
    {
        SerialWrite("[fs/fat32] self-test FAILED: rmdir on non-empty dir should refuse\n");
        return;
    }
    if (!Fat32DeleteAtPath(v0, "/NEWDIR/FILE.TXT"))
    {
        SerialWrite("[fs/fat32] self-test FAILED: delete /NEWDIR/FILE.TXT\n");
        return;
    }
    if (!Fat32RmdirAtPath(v0, "/NEWDIR"))
    {
        SerialWrite("[fs/fat32] self-test FAILED: rmdir /NEWDIR when empty\n");
        return;
    }
    DirEntry after_rmdir;
    if (Fat32LookupPath(v0, "/NEWDIR", &after_rmdir))
    {
        SerialWrite("[fs/fat32] self-test FAILED: /NEWDIR still visible after rmdir\n");
        return;
    }
    SerialWrite("[fs/fat32] self-test OK (mkdir + rmdir round-trip with empty-check)\n");

    // Thirteenth phase: directory entry create/delete loop. The
    // historical comment here said "fill /SUB with 70 long-named
    // files to overflow its single 4 KiB cluster (128 slots)" so
    // the directory-growth path got exercised, but emulated NVMe +
    // AHCI under QEMU make every Fat32CreateAtPath / DeleteAtPath
    // round-trip through ~10 sector ops; 70 × 2 disks × 10 ≈
    // 1400 emulated sector accesses, which dominated the boot
    // smoke wall clock once KVM was enabled (the per-MMIO trap
    // cost stayed the same). Reduced to 8 — still a real
    // create/delete-in-loop smoke covering LFN slot allocation,
    // FAT growth, and direntry teardown, just not the >128-slot
    // overflow case. Move that to a dedicated stress test that
    // runs outside boot when QEMU disk perf becomes acceptable
    // (or on bare metal, where it always was).
    if (!Fat32MkdirAtPath(v0, "/SUB/GROWTEST"))
    {
        SerialWrite("[fs/fat32] self-test FAILED: mkdir /SUB/GROWTEST\n");
        return;
    }
    const u32 grow_count = 8;
    for (u32 i = 0; i < grow_count; ++i)
    {
        // Name forces LFN path: mixed case + long base.
        char name[64];
        const char* prefix = "/SUB/GROWTEST/LongEntry";
        const char* cursor = prefix;
        u32 w = 0;
        while (w < 24 && w + 8 < sizeof(name) && *cursor != 0)
        {
            name[w] = *cursor++;
            ++w;
        }
        // Append "NN.txt".
        name[w++] = static_cast<char>('0' + (i / 10) % 10);
        name[w++] = static_cast<char>('0' + i % 10);
        name[w++] = '.';
        name[w++] = 't';
        name[w++] = 'x';
        name[w++] = 't';
        name[w] = 0;
        const u8 body[2] = {'x', '\n'};
        if (Fat32CreateAtPath(v0, name, body, 2) != 2)
        {
            SerialWrite("[fs/fat32] self-test FAILED: growth create at ");
            SerialWrite(name);
            SerialWrite("\n");
            return;
        }
    }
    // Verify the last-written file is readable + has expected body.
    DirEntry last_ent;
    if (!Fat32LookupPath(v0, "/SUB/GROWTEST/LongEntry07.txt", &last_ent) || last_ent.size_bytes != 2)
    {
        SerialWrite("[fs/fat32] self-test FAILED: growth last-entry read-back\n");
        return;
    }
    // Tear down.
    for (u32 i = 0; i < grow_count; ++i)
    {
        char name[64];
        const char* prefix = "/SUB/GROWTEST/LongEntry";
        const char* cursor = prefix;
        u32 w = 0;
        while (w < 24 && w + 8 < sizeof(name) && *cursor != 0)
        {
            name[w] = *cursor++;
            ++w;
        }
        name[w++] = static_cast<char>('0' + (i / 10) % 10);
        name[w++] = static_cast<char>('0' + i % 10);
        name[w++] = '.';
        name[w++] = 't';
        name[w++] = 'x';
        name[w++] = 't';
        name[w] = 0;
        if (!Fat32DeleteAtPath(v0, name))
        {
            SerialWrite("[fs/fat32] self-test FAILED: growth delete at ");
            SerialWrite(name);
            SerialWrite("\n");
            return;
        }
    }
    if (!Fat32RmdirAtPath(v0, "/SUB/GROWTEST"))
    {
        SerialWrite("[fs/fat32] self-test FAILED: rmdir /SUB/GROWTEST post-teardown\n");
        return;
    }
    SerialWrite("[fs/fat32] self-test OK (dir create+delete loop x8 + teardown)\n");
}

// Ownership-gate coverage. Runs UNCONDITIONALLY (no emulator skip).
// Two tiers:
//   1. A pure in-memory predicate test (no allocation) — the Vector B
//      regression guard that gates CI. Fails loud (panic) so a future
//      change that lets a foreign volume satisfy Fat32VolumeIsDuetOsOwned
//      halts the boot rather than silently re-opening the corruption
//      path.
//   2. A full Fat32Format → Fat32Probe round-trip + foreign-rejection
//      integration test on a RAM disk (memory-backed, so no emulated-
//      MMIO cost — unlike the NVMe/AHCI CRUD phases the emulator skip
//      guards). A real FAT32 needs ≥65525 clusters (~33 MiB); when the
//      kheap can spare that (the common case, incl. CI) this tier runs
//      and exercises the end-to-end gate. If the allocation fails under
//      a tight heap it SKIPs cleanly (no FAIL) rather than blocking boot.
void Fat32OwnershipSelfTest()
{
    using arch::SerialWrite;

    // ---- Tier 1: pure predicate test (always runs; no block I/O).
    // Uses static storage so Fat32OwnershipSelfTest keeps its stack frame < 4 KiB
    // (sizeof(Volume) is ~4.6 KiB due to root_entries[kMaxDirEntries]).
    {
        static Volume owned{};
        Zero(&owned, sizeof(owned));
        owned.volume_id = kDuetOsVolumeId;
        const char owned_lbl[11] = {'D', 'U', 'E', 'T', 'O', 'S', ' ', ' ', ' ', ' ', ' '};
        for (u32 i = 0; i < 11; ++i)
            owned.volume_label[i] = owned_lbl[i];
        owned.volume_label[11] = '\0';
        if (Fat32OwnedRegistryEnforced())
        {
            // Second-factor gate (gm:s23:05): forged markers on an unregistered
            // handle must be rejected while enforcement is active.
            owned.block_handle = drivers::storage::kBlockHandleInvalid;
            if (Fat32VolumeIsDuetOsOwned(&owned))
            {
                ::duetos::core::Panic("fs/fat32",
                                      "ownership-predicate self-test: accepted unregistered handle under enforcement");
            }
            const Volume* registered_vol = Fat32Volume(0);
            if (registered_vol != nullptr)
            {
                owned.block_handle = registered_vol->block_handle;
                if (!Fat32VolumeIsDuetOsOwned(&owned))
                {
                    ::duetos::core::Panic("fs/fat32", "ownership-predicate self-test: DuetOS-marked volume rejected");
                }
            }
        }
        else if (!Fat32VolumeIsDuetOsOwned(&owned))
        {
            ::duetos::core::Panic("fs/fat32", "ownership-predicate self-test: DuetOS-marked volume rejected");
        }

        // Right label, wrong serial → foreign.
        owned.volume_id = 0x12345678u;
        if (Fat32VolumeIsDuetOsOwned(&owned))
        {
            ::duetos::core::Panic("fs/fat32", "ownership-predicate self-test: accepted volume with wrong serial");
        }

        // Right serial, foreign label ("NO NAME") → foreign.
        owned.volume_id = kDuetOsVolumeId;
        const char foreign_lbl[11] = {'N', 'O', ' ', 'N', 'A', 'M', 'E', ' ', ' ', ' ', ' '};
        for (u32 i = 0; i < 11; ++i)
            owned.volume_label[i] = foreign_lbl[i];
        if (Fat32VolumeIsDuetOsOwned(&owned))
        {
            ::duetos::core::Panic("fs/fat32", "ownership-predicate self-test: accepted volume with foreign label");
        }

        // Prefix-only label ("DUETOSX") must NOT pass on the prefix alone.
        for (u32 i = 0; i < 11; ++i)
            owned.volume_label[i] = owned_lbl[i];
        owned.volume_label[6] = 'X';
        if (Fat32VolumeIsDuetOsOwned(&owned))
        {
            ::duetos::core::Panic("fs/fat32", "ownership-predicate self-test: accepted DUETOS-prefixed foreign label");
        }

        if (Fat32VolumeIsDuetOsOwned(nullptr))
        {
            ::duetos::core::Panic("fs/fat32", "ownership-predicate self-test: accepted nullptr");
        }
        SerialWrite("[fs/fat32] ownership-predicate self-test OK (owned accepted; wrong serial/label/prefix + null "
                    "rejected)\n");
    }

    // ---- Tier 1b: per-volume lock granularity + Fat32DriverLockOwner check.
    // Runs unconditionally (pure in-memory, zero block I/O) and validates that
    // two distinct volumes map to independent slots, disjoint 4 KiB scratch
    // buffers, independent per-volume mutexes (vol B best-effort succeeds while
    // vol A is held, recursive re-entry on vol A succeeds), and tear-free
    // Fat32DriverLockOwner reporting.
    {
        static Volume vol_a{};
        static Volume vol_b{};
        Zero(&vol_a, sizeof(vol_a));
        Zero(&vol_b, sizeof(vol_b));
        vol_a.block_handle = 0;
        vol_b.block_handle = 1;

        const u32 slot_a = internal::VolumeSlotIndex(&vol_a);
        const u32 slot_b = internal::VolumeSlotIndex(&vol_b);
        const u8* scratch_a = internal::VolumeScratch(&vol_a);
        const u8* scratch_b = internal::VolumeScratch(&vol_b);
        const usize addr_a = reinterpret_cast<usize>(scratch_a);
        const usize addr_b = reinterpret_cast<usize>(scratch_b);
        const bool disjoint_scratch =
            (addr_a + internal::kScratchBytes <= addr_b) || (addr_b + internal::kScratchBytes <= addr_a);
        if (slot_a == slot_b || !disjoint_scratch)
        {
            ::duetos::core::Panic("fs/fat32", "per-volume lock self-test: volumes alias slot or scratch");
        }

        u64 tid_before = 0;
        u64 rip_before = 1;
        Fat32DriverLockOwner(&tid_before, &rip_before);
        if (tid_before != ~u64{0} || rip_before != 0)
        {
            ::duetos::core::Panic("fs/fat32", "per-volume lock self-test: lock owner non-free before acquire");
        }

        const bool sched_online = (sched::CurrentTask() != nullptr);
        const u64 expected_tid = sched_online ? sched::CurrentTaskId() : ~u64{0};
        u64 tid_held_a = ~u64{0};
        u64 rip_held_a = 0;
        bool vol_a_reenter_rejected = false;
        {
            internal::Fat32VolumeGuard guard_a(&vol_a);
            // Recursive guard on the same volume must succeed without blocking.
            internal::Fat32VolumeGuard nested_a(&vol_a);
            Fat32DriverLockOwner(&tid_held_a, &rip_held_a);
            // Best-effort on vol A must fail (already held by this task when
            // scheduler is online).
            if (sched_online)
                vol_a_reenter_rejected = !Fat32BeginBestEffortForVolume(&vol_a, 0);
            else
                vol_a_reenter_rejected = true;
        }

        u64 tid_between = 0;
        u64 rip_between = 1;
        Fat32DriverLockOwner(&tid_between, &rip_between);

        // Acquire vol B in a separate scope (never holding two kLockClassFat32
        // mutexes simultaneously on the same thread, keeping lockdep clean if
        // ever invoked post-scheduler). Multi-thread concurrent vol A / vol B
        // isolation is verified in test_fat32_concurrency_wave14.cpp.
        u64 tid_held_b = ~u64{0};
        u64 rip_held_b = 0;
        const bool vol_b_best_effort_ok = Fat32BeginBestEffortForVolume(&vol_b, 0);
        if (vol_b_best_effort_ok)
        {
            internal::Fat32VolumeGuard nested_b(&vol_b);
            Fat32DriverLockOwner(&tid_held_b, &rip_held_b);
            Fat32EndBestEffortForVolume(&vol_b);
        }

        u64 tid_after = 0;
        u64 rip_after = 1;
        Fat32DriverLockOwner(&tid_after, &rip_after);

        if ((sched_online && (tid_held_a != expected_tid || rip_held_a == 0)) ||
            (sched_online && (tid_held_b != expected_tid || rip_held_b == 0)) || !vol_a_reenter_rejected ||
            !vol_b_best_effort_ok || tid_between != ~u64{0} || rip_between != 0 || tid_after != ~u64{0} ||
            rip_after != 0)
        {
            ::duetos::core::Panic("fs/fat32", "per-volume lock self-test: lock state or owner mismatch");
        }
        SerialWrite("[fat32-selftest] per-volume locks + lock-owner PASS\n");
    }

    // ---- Tier 2: Fat32Format → Fat32Probe round-trip on a fresh RAM
    // disk. ~33 MiB is the FAT32 floor (65525 clusters); the emulator
    // kheap can't spare it, so this tier SKIPs under emulation.
    constexpr u64 kFmtSectorCount = 70000;
    const u32 fmt_h = drivers::storage::RamBlockDeviceCreate("ramfat32", 512, kFmtSectorCount);
    if (fmt_h == drivers::storage::kBlockHandleInvalid)
    {
        SerialWrite("[fs/fat32] format-self-test SKIP: ramdisk create failed\n");
        return;
    }
    if (!Fat32Format(fmt_h, kFmtSectorCount))
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: Fat32Format returned false\n");
        return;
    }
    u32 fmt_idx = 0;
    if (!Fat32Probe(fmt_h, &fmt_idx))
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: post-format probe rejected\n");
        return;
    }
    const Volume* fmt_v = Fat32Volume(fmt_idx);
    if (fmt_v == nullptr || fmt_v->bytes_per_sector != 512 || fmt_v->num_fats != 2 || fmt_v->root_cluster != 2)
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: BPB fields didn't round-trip\n");
        return;
    }
    // A DuetOS-formatted volume must carry both ownership markers and be
    // recognised as owned — the adoption gate's accept path.
    if (!Fat32VolumeIsDuetOsOwned(fmt_v) || fmt_v->volume_id != kDuetOsVolumeId)
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: formatted volume not recognised as DuetOS-owned\n");
        return;
    }

    // Oversized append must fail before allocating a first cluster or patching
    // the directory entry. Keep this on the RAM-backed format fixture so it
    // runs under emulators even when the slower physical-disk CRUD tier skips.
    const u8 empty_byte = 0;
    if (Fat32CreateInRoot(fmt_v, "EMPTY.BIN", &empty_byte, 0) != 0)
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: create EMPTY.BIN\n");
        return;
    }
    if (Fat32AppendInRoot(fmt_v, "EMPTY.BIN", &empty_byte, internal::kFat32MaxFileSize + 1) != -1)
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: oversized append accepted\n");
        return;
    }
    DirEntry empty_after;
    if (!Fat32LookupPath(fmt_v, "/EMPTY.BIN", &empty_after) || empty_after.size_bytes != 0 ||
        empty_after.first_cluster >= 2)
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: oversized append mutated EMPTY.BIN\n");
        return;
    }
    if (Fat32WriteAtPath(fmt_v, "/EMPTY.BIN", 1, &empty_byte, 1) != -1 ||
        Fat32WriteAtPath(fmt_v, "/EMPTY.BIN", 0, &empty_byte, internal::kFat32MaxFileSize + 1) != -1 ||
        !Fat32LookupPath(fmt_v, "/EMPTY.BIN", &empty_after) || empty_after.size_bytes != 0 ||
        empty_after.first_cluster >= 2)
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: rejected empty write mutated EMPTY.BIN\n");
        return;
    }
    constexpr u8 kEmptyWrite[] = {'e', 'm', 'p', 't', 'y', '-', 'g', 'r', 'o', 'w'};
    if (Fat32WriteAtPath(fmt_v, "/EMPTY.BIN", 0, kEmptyWrite, sizeof(kEmptyWrite)) !=
        static_cast<i64>(sizeof(kEmptyWrite)))
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: write into EMPTY.BIN\n");
        return;
    }
    DirEntry empty_grown;
    u8 empty_grown_bytes[sizeof(kEmptyWrite)]{};
    if (!Fat32LookupPath(fmt_v, "/EMPTY.BIN", &empty_grown) || empty_grown.size_bytes != sizeof(kEmptyWrite) ||
        empty_grown.first_cluster < 2 ||
        Fat32ReadAt(fmt_v, &empty_grown, 0, empty_grown_bytes, sizeof(empty_grown_bytes)) !=
            static_cast<i64>(sizeof(empty_grown_bytes)))
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: EMPTY.BIN growth metadata/readback\n");
        return;
    }
    for (u64 i = 0; i < sizeof(kEmptyWrite); ++i)
    {
        if (empty_grown_bytes[i] != kEmptyWrite[i])
        {
            SerialWrite("[fs/fat32] format-self-test FAILED: EMPTY.BIN payload mismatch\n");
            return;
        }
    }
    if (!Fat32DeleteInRoot(fmt_v, "EMPTY.BIN"))
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: delete EMPTY.BIN\n");
        return;
    }

    if (Fat32CreateInRoot(fmt_v, "ZEROGROW.BIN", nullptr, 0) != 0 ||
        Fat32TruncateInRoot(fmt_v, "ZEROGROW.BIN", sizeof(kEmptyWrite)) != static_cast<i64>(sizeof(kEmptyWrite)))
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: grow clusterless file by truncate\n");
        return;
    }
    DirEntry zero_grown;
    u8 zero_grown_bytes[sizeof(kEmptyWrite)]{};
    if (!Fat32LookupPath(fmt_v, "/ZEROGROW.BIN", &zero_grown) || zero_grown.size_bytes != sizeof(kEmptyWrite) ||
        zero_grown.first_cluster < 2 ||
        Fat32ReadAt(fmt_v, &zero_grown, 0, zero_grown_bytes, sizeof(zero_grown_bytes)) !=
            static_cast<i64>(sizeof(zero_grown_bytes)))
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: truncated empty file metadata/readback\n");
        return;
    }
    for (u64 i = 0; i < sizeof(zero_grown_bytes); ++i)
    {
        if (zero_grown_bytes[i] != 0)
        {
            SerialWrite("[fs/fat32] format-self-test FAILED: truncated empty file not zero-filled\n");
            return;
        }
    }
    if (!Fat32DeleteInRoot(fmt_v, "ZEROGROW.BIN"))
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: delete ZEROGROW.BIN\n");
        return;
    }

    // A replacement that cannot create its staging file must leave the
    // last-known-good destination untouched. A directory at the staging path
    // deterministically forces the create leg to fail without filling the RAM
    // disk or relying on allocator pressure.
    constexpr u8 kOldSession[] = "theme=classic\n";
    constexpr u8 kNewSession[] = "theme=amber\n";
    constexpr u64 kOldSessionLen = sizeof(kOldSession) - 1;
    constexpr u64 kNewSessionLen = sizeof(kNewSession) - 1;
    if (Fat32CreateAtPath(fmt_v, "/SAVE.CFG", kOldSession, kOldSessionLen) != static_cast<i64>(kOldSessionLen) ||
        !Fat32MkdirAtPath(fmt_v, "/SAVE.TMP"))
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: replacement fixture setup\n");
        return;
    }
    const Fat32ReplaceStatus replace =
        Fat32ReplaceAtPathPreservingOld(fmt_v, "/SAVE.CFG", "/SAVE.TMP", kNewSession, kNewSessionLen);
    DirEntry saved;
    u8 saved_bytes[sizeof(kOldSession)]{};
    const bool old_still_present =
        Fat32LookupPath(fmt_v, "/SAVE.CFG", &saved) && saved.size_bytes == kOldSessionLen &&
        Fat32ReadAt(fmt_v, &saved, 0, saved_bytes, kOldSessionLen) == static_cast<i64>(kOldSessionLen);
    bool old_matches = old_still_present;
    for (u64 i = 0; i < kOldSessionLen && old_matches; ++i)
        old_matches = saved_bytes[i] == kOldSession[i];
    if (replace != Fat32ReplaceStatus::OldPreserved || !old_matches)
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: replacement destroyed old file on staging failure\n");
        return;
    }
    if (!Fat32RmdirAtPath(fmt_v, "/SAVE.TMP"))
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: remove blocked staging fixture\n");
        return;
    }
    const Fat32ReplaceStatus committed =
        Fat32ReplaceAtPathPreservingOld(fmt_v, "/SAVE.CFG", "/SAVE.TMP", kNewSession, kNewSessionLen);
    DirEntry replaced;
    u8 replaced_bytes[sizeof(kNewSession)]{};
    const bool new_present =
        Fat32LookupPath(fmt_v, "/SAVE.CFG", &replaced) && replaced.size_bytes == kNewSessionLen &&
        Fat32ReadAt(fmt_v, &replaced, 0, replaced_bytes, kNewSessionLen) == static_cast<i64>(kNewSessionLen);
    bool new_matches = new_present;
    for (u64 i = 0; i < kNewSessionLen && new_matches; ++i)
        new_matches = replaced_bytes[i] == kNewSession[i];
    DirEntry stale_stage;
    if (committed != Fat32ReplaceStatus::Committed || !new_matches || Fat32LookupPath(fmt_v, "/SAVE.TMP", &stale_stage))
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: verified replacement did not commit cleanly\n");
        return;
    }
    // Simulate a crash after staging but before final creation: only the
    // verified recovery name remains. A retry with the same bytes must promote
    // it to the final name and remove the staging entry.
    if (!Fat32DeleteAtPath(fmt_v, "/SAVE.CFG") ||
        Fat32CreateAtPath(fmt_v, "/SAVE.TMP", kOldSession, kOldSessionLen) != static_cast<i64>(kOldSessionLen))
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: staged-recovery fixture setup\n");
        return;
    }
    const Fat32ReplaceStatus recovered =
        Fat32ReplaceAtPathPreservingOld(fmt_v, "/SAVE.CFG", "/SAVE.TMP", kOldSession, kOldSessionLen);
    DirEntry recovered_entry;
    u8 recovered_bytes[sizeof(kOldSession)]{};
    const bool recovered_present =
        Fat32LookupPath(fmt_v, "/SAVE.CFG", &recovered_entry) && recovered_entry.size_bytes == kOldSessionLen &&
        Fat32ReadAt(fmt_v, &recovered_entry, 0, recovered_bytes, kOldSessionLen) == static_cast<i64>(kOldSessionLen);
    bool recovered_matches = recovered_present;
    for (u64 i = 0; i < kOldSessionLen && recovered_matches; ++i)
        recovered_matches = recovered_bytes[i] == kOldSession[i];
    if (recovered != Fat32ReplaceStatus::Committed || !recovered_matches ||
        Fat32LookupPath(fmt_v, "/SAVE.TMP", &stale_stage))
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: staged recovery did not promote cleanly\n");
        return;
    }
    if (!Fat32DeleteAtPath(fmt_v, "/SAVE.CFG"))
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: replacement fixture cleanup\n");
        return;
    }
    // A stale staging file for a DIFFERENT payload is not proof that the
    // requested save is recoverable. With no final file, the helper must reject
    // it without deleting or relabeling it as the current recovery copy.
    if (Fat32CreateAtPath(fmt_v, "/SAVE.TMP", kOldSession, kOldSessionLen) != static_cast<i64>(kOldSessionLen))
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: stale-stage fixture setup\n");
        return;
    }
    const Fat32ReplaceStatus stale =
        Fat32ReplaceAtPathPreservingOld(fmt_v, "/SAVE.CFG", "/SAVE.TMP", kNewSession, kNewSessionLen);
    DirEntry stale_entry;
    u8 stale_bytes[sizeof(kOldSession)]{};
    const bool stale_present =
        Fat32LookupPath(fmt_v, "/SAVE.TMP", &stale_entry) && stale_entry.size_bytes == kOldSessionLen &&
        Fat32ReadAt(fmt_v, &stale_entry, 0, stale_bytes, kOldSessionLen) == static_cast<i64>(kOldSessionLen);
    bool stale_matches = stale_present;
    for (u64 i = 0; i < kOldSessionLen && stale_matches; ++i)
        stale_matches = stale_bytes[i] == kOldSession[i];
    if (stale != Fat32ReplaceStatus::Invalid || !stale_matches ||
        Fat32LookupPath(fmt_v, "/SAVE.CFG", &recovered_entry) || !Fat32DeleteAtPath(fmt_v, "/SAVE.TMP"))
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: stale stage mislabeled or mutated\n");
        return;
    }
    ExerciseEmptyFileRoute(fmt_v, fmt_idx);
    ExerciseTruncateRaceRoute(fmt_v, fmt_idx);
    ExerciseDirWindowRoute(fmt_v, fmt_idx);
    SerialWrite(
        "[fs/fat32] format-self-test OK (probe + owned + oversized append + stage-first replacement recovery)\n");

    // Retract the fixture from the registry now that the owned-adoption
    // assertions have passed. Critical: this self-test runs on EVERY
    // boot, and on a boot with no real owned FAT volume (e.g. a machine
    // whose only disk is a foreign Windows/Linux one, now correctly
    // rejected) the fixture would otherwise be left as Fat32Volume(0) —
    // and the persistence sinks (KlogPersistInstall /
    // FixJournalPersistInstall, which run later in boot) would write
    // KERNEL.LOG / KERNEL.FIX to this ephemeral RAM disk instead of
    // correctly skipping. The block device itself persists (no teardown
    // API) but is no longer a registered volume.
    if (!Fat32ForgetVolume(fmt_h))
    {
        SerialWrite("[fs/fat32] format-self-test FAILED: could not retract fixture volume\n");
        return;
    }
    Fat32OwnedRegistryRemove(fmt_h);

    // ---- Foreign-volume adoption gate (Vector B regression guard).
    // Strip the DuetOS markers from LBA 0 and re-probe: a volume with a
    // valid FAT32 BPB but no DuetOS marker (a Windows ESP, a real Linux
    // FAT, a USB stick) MUST NOT be adopted — otherwise it could become
    // Fat32Volume(0), which the boot persistence sinks and ~all
    // FAT-backed kernel storage treat as the system data volume, writing
    // DuetOS files into a partition DuetOS does not own.
    {
        u8 sec[512];
        if (drivers::storage::BlockDeviceRead(fmt_h, 0, 1, sec) < 0)
        {
            SerialWrite("[fs/fat32] foreign-volume self-test SKIP: LBA 0 read failed\n");
            return;
        }
        // Overwrite BS_VolID (offset 67) and BS_VolLab (offset 71) with a
        // generic non-DuetOS identity (serial 0, label "NO NAME    ").
        // Left in place — NOT restored: a foreign LBA 0 means any later
        // re-probe (the fault-domain recovery walks every handle) also
        // refuses to re-adopt this leaked RAM disk, so it stays inert.
        sec[67] = sec[68] = sec[69] = sec[70] = 0;
        const char foreign_label[11] = {'N', 'O', ' ', 'N', 'A', 'M', 'E', ' ', ' ', ' ', ' '};
        for (u32 i = 0; i < 11; ++i)
            sec[71 + i] = static_cast<u8>(foreign_label[i]);
        if (drivers::storage::BlockDeviceWrite(fmt_h, 0, 1, sec) < 0)
        {
            SerialWrite("[fs/fat32] foreign-volume self-test SKIP: LBA 0 write failed\n");
            return;
        }
        const u32 count_before = Fat32VolumeCount();
        u32 foreign_idx = 0xFFFFFFFFu;
        const bool adopted = Fat32Probe(fmt_h, &foreign_idx);
        if (adopted || Fat32VolumeCount() != count_before)
        {
            SerialWrite("[fs/fat32] foreign-volume self-test FAILED: unmarked FAT volume was adopted\n");
            return;
        }
        SerialWrite("[fs/fat32] foreign-volume self-test OK (unmarked FAT volume not adopted)\n");

        // Explicit opt-in read-only foreign mount must land at slot >= 1
        // (NEVER slot 0), carry read_only == true, and refuse every write.
        u32 ro_idx = 0;
        const MountId ro_mount = VfsMountForeignFat32ReadOnly("/mnt/foreign-selftest", fmt_h, &ro_idx);
        const Volume* ro_v = (ro_mount != kInvalidMountId) ? Fat32Volume(ro_idx) : nullptr;
        const MountEntry* ro_me = VfsMountFind("/mnt/foreign-selftest");
        const Volume* slot0 = Fat32Volume(0);
        const u8 byte = 0x5Au;
        if (ro_mount == kInvalidMountId || ro_idx == 0 || ro_v == nullptr || !Fat32VolumeIsReadOnly(ro_v) ||
            ro_me == nullptr || !ro_me->read_only || (slot0 != nullptr && slot0->block_handle == fmt_h) ||
            Fat32CreateInRoot(ro_v, "DENY.TXT", &byte, 1) != -1 ||
            Fat32WriteAtPath(ro_v, "/DENY.TXT", 0, &byte, 1) != -1 || Fat32TruncateInRoot(ro_v, "DENY.TXT", 0) != -1 ||
            Fat32DeleteInRoot(ro_v, "DENY.TXT") || Fat32MkdirAtPath(ro_v, "/DENYDIR") || Fat32Trim(ro_v) != -1)
        {
            if (ro_mount != kInvalidMountId)
                (void)VfsUmount(ro_mount);
            (void)Fat32ForgetVolume(fmt_h);
            SerialWrite("[fs/fat32] foreign-ro-mount self-test FAILED\n");
            return;
        }
        (void)VfsUmount(ro_mount);
        (void)Fat32ForgetVolume(fmt_h);
        SerialWrite("[fs/fat32] foreign-ro-mount self-test OK (slot>=1, read-only, writes refused)\n");
    }
}

} // namespace duetos::fs::fat32
