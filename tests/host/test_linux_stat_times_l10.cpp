// Hosted test, lane L10 (linux-fs-syscalls), item stat-no-timestamps.
//
// The real kernel/fs/file_times.cpp (the timestamp overlay) is compiled and
// driven through the header-only helpers of
// kernel/subsystems/linux/linux_stat_times.h; Stat144ToStatx is extracted
// verbatim from kernel/subsystems/linux/extra_syscalls.cpp.
//
//  - FILETIME <-> timespec conversion, stat-buffer time fields (offsets 72 /
//    88 / 104), and utimensat / utimes / utime request resolution (UTIME_NOW,
//    UTIME_OMIT, EINVAL ranges).
//  - Row keying: Linux rows are case-sensitive, scoped by the process root,
//    and never collide with a Win32-keyed row.
//  - Store helpers: utimensat keeps an omitted time, a write advances mtime
//    and ctime, a create drops a stale row, unlink forgets, rename carries
//    (and RENAME_EXCHANGE swaps).
//  - kFileTimesCap holds a make tree's worth of rows (256).
//  - statx reports the stat times (it used to leave them 0).
//
//  - The real stat entry points (LinuxStatCanonicalPath, LinuxFillStatFromSnapshot)
//    are extracted verbatim over a faked untimed fill: a stored row shows up in
//    st_atim / st_mtim / st_ctim, no row leaves the fill alone. FillStatFromEntry
//    reports the FAT on-disk write time.
//
// The wiring of the open / write / stat entry points is covered by
// test_linux_file_io_w3ubc (FinishRegularWrite) and test_w3u_bd_fs_metadata
// (utimensat stores, stat reads back).

#include "host_test_helper.h"

#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "fs/file_times.h"
#include "fs/vfs.h"
#include "proc/process.h"
#include "security/canary.h"
#include "subsystems/linux/linux_stat_times.h"
#include "subsystems/linux/linux_file_id.h"
#include "subsystems/linux/syscall_internal.h"
#include "util/nospec.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "Panic(%s): %s\n", sub ? sub : "", msg ? msg : "");
    std::abort();
}
} // namespace duetos::core

using namespace duetos;
using namespace duetos::subsystems::linux::internal;
namespace ft = duetos::fs::file_times;

namespace
{
core::Process g_proc{};
core::Process g_other_root{};
const char* g_cwd_path = "/tmp/cwd";
core::Process::LinuxFd g_test_fd{};
core::Process::LinuxFd g_bound_fd{};
fs::fat32::Volume g_fat_vol{};
fs::fat32::DirEntry g_fat_root_entries[4]{};
u32 g_fat_root_count = 0;
fs::fat32::DirEntry g_fat_sub1_entries[4]{};
u32 g_fat_sub1_count = 0;
fs::fat32::DirEntry g_fat_sub2_entries[4]{};
u32 g_fat_sub2_count = 0;
} // namespace

namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_proc;
}
bool ProcessSnapshotLinuxCwd(const Process*, LinuxCwdSnapshot* out)
{
    if (out == nullptr)
        return false;
    std::memset(out, 0, sizeof(*out));
    std::strncpy(out->path, g_cwd_path, sizeof(out->path) - 1);
    out->length = static_cast<u32>(std::strlen(out->path));
    return true;
}
bool ProcessHasCap(const Process*, Cap)
{
    return true;
}
void RecordFsChange(Process*, FsChange, u64) {}
u64 RecordSandboxDenial(Cap)
{
    return 0;
}
bool LinuxFdAcquire(Process*, u32 fd, u8, LinuxFdAcquired* out)
{
    if (fd != 3 || g_test_fd.state == 0 || out == nullptr)
        return false;
    *out = {};
    out->snapshot = g_test_fd;
    return true;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired*) {}
bool LinuxFdPrepare(LinuxFdPrepared* prepared, const Process::LinuxFd& payload, ipc::KObject*, u32)
{
    if (prepared == nullptr)
        return false;
    *prepared = {};
    prepared->snapshot = payload;
    return true;
}
void LinuxFdPreparedRelease(LinuxFdPrepared*) {}
i32 LinuxFdBindLowest(Process*, u32, LinuxFdPrepared* prepared, bool, LinuxFdAcquired*)
{
    if (prepared == nullptr)
        return -1;
    g_bound_fd = prepared->snapshot;
    return 3;
}
} // namespace duetos::core

namespace duetos::mm
{
bool CopyFromUser(void* dst, const void* src, u64 n)
{
    if (src == nullptr)
        return false;
    std::memcpy(dst, src, static_cast<size_t>(n));
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 n)
{
    if (dst == nullptr)
        return false;
    std::memcpy(dst, src, static_cast<size_t>(n));
    return true;
}
} // namespace duetos::mm

namespace duetos::fs
{
bool VfsMountVisibleFromRoot(const RamfsNode*, const char*)
{
    return true;
}
namespace fat32
{
const Volume* Fat32Volume(u32 idx)
{
    return idx == 0 ? &g_fat_vol : nullptr;
}
bool Fat32LookupPath(const Volume* v, const char* path, DirEntry* out)
{
    if (v != &g_fat_vol || path == nullptr || out == nullptr)
        return false;
    if (std::strcmp(path, "/") == 0)
    {
        *out = {};
        out->attributes = 0x10;
        out->first_cluster = 2;
        out->mount_incarnation = 1;
        return true;
    }
    return false;
}
Fat32PinnedVolumeGuard::Fat32PinnedVolumeGuard(const Volume* v, u32, u32, u64 expected_incarnation)
    : m_slot(0), m_owns(false), m_valid(v == &g_fat_vol && expected_incarnation == 1u)
{
}
Fat32PinnedVolumeGuard::~Fat32PinnedVolumeGuard()
{
    (void)m_slot;
    (void)m_owns;
}
bool Fat32ListDirByClusterChecked(const Volume* v, u32 cluster, DirEntry* out, u32 cap, u32* count_out)
{
    if (v != &g_fat_vol || out == nullptr || count_out == nullptr)
        return false;
    const DirEntry* src = nullptr;
    u32 cnt = 0;
    if (cluster == 2)
    {
        src = g_fat_root_entries;
        cnt = g_fat_root_count;
    }
    else if (cluster == 10)
    {
        src = g_fat_sub1_entries;
        cnt = g_fat_sub1_count;
    }
    else if (cluster == 20)
    {
        src = g_fat_sub2_entries;
        cnt = g_fat_sub2_count;
    }
    if (cnt > cap)
        cnt = cap;
    for (u32 i = 0; i < cnt; ++i)
        out[i] = src[i];
    *count_out = cnt;
    return true;
}
} // namespace fat32
} // namespace duetos::fs

namespace duetos::security
{
bool CanaryMatchesPath(const char*)
{
    return false;
}
} // namespace duetos::security

// The untimed fills the stat wrappers sit on, faked: mode 0100644, size 7, no times.
namespace duetos::subsystems::linux::internal
{
namespace
{
constexpr i64 kStatEnoent = -2;
bool g_untimed_fail = false;
void FakeUntimed(u8* out)
{
    std::memset(out, 0, 144);
    out[24] = 0xA4;
    out[25] = 0x81;
    out[48] = 7;
}
// struct statx timestamps, as extra_syscalls.cpp lays them out.
struct __attribute__((packed)) Statx
{
    u32 stx_mask;
    u32 stx_blksize;
    u64 stx_attributes;
    u32 stx_nlink;
    u32 stx_uid;
    u32 stx_gid;
    u16 stx_mode;
    u16 _pad1;
    u64 stx_ino;
    u64 stx_size;
    u64 stx_blocks;
    u64 stx_attributes_mask;
    i64 stx_atime_sec;
    u32 stx_atime_nsec;
    i32 _pad_a;
    i64 stx_btime_sec;
    u32 stx_btime_nsec;
    i32 _pad_b;
    i64 stx_ctime_sec;
    u32 stx_ctime_nsec;
    i32 _pad_c;
    i64 stx_mtime_sec;
    u32 stx_mtime_nsec;
    i32 _pad_m;
    u32 stx_rdev_major;
    u32 stx_rdev_minor;
    u32 stx_dev_major;
    u32 stx_dev_minor;
    u64 stx_mnt_id;
    u64 stx_dio_mem_align;
    u64 stx_dio_offset_align;
    u64 _spare[11];
};
static_assert(sizeof(Statx) == 256, "Statx size drift");

#include "l10_stat144_to_statx.inc"
} // namespace
i64 CopyAndCanonicalizeLinuxPathAt(core::Process*, i64, u64 user_path, char (&out)[256], bool)
{
    if (user_path == 0)
        return kEFAULT;
    std::strncpy(out, reinterpret_cast<const char*>(user_path), sizeof(out) - 1);
    out[sizeof(out) - 1] = '\0';
    return 0;
}
i64 DoFstat(u64 fd, u64 user_buf)
{
    if (fd != 3 || g_test_fd.state == 0)
        return kEBADF;
    u8 sbuf[144];
    if (!LinuxFillStatFromSnapshot(&g_proc, g_test_fd, sbuf))
        return kEBADF;
    return mm::CopyToUser(reinterpret_cast<void*>(user_buf), sbuf, sizeof(sbuf)) ? 0 : kEFAULT;
}
static bool FillStatFromSnapshotUntimed(core::Process*, const core::Process::LinuxFd&, u8* out)
{
    if (g_untimed_fail)
        return false;
    FakeUntimed(out);
    return true;
}
static i64 StatCanonicalPathUntimed(core::Process*, const char*, bool, u8* out)
{
    if (g_untimed_fail)
        return kStatEnoent;
    FakeUntimed(out);
    return 0;
}

#include "l10_put_stat_u64.inc"
#include "l10_put_stat_u32.inc"
#include "l10_fill_stat_raw.inc"
#include "l10_fill_stat_from_entry.inc"
#include "l10_fill_stat_snapshot.inc"
#include "l10_stat_canonical.inc"
#include "l10_do_statx.inc"
#include "l10_do_open_by_handle_at.inc"
namespace
{
constexpr u64 kAtSymlinkNofollow = 0x100;
constexpr u64 kAtEmptyPath = 0x1000;
} // namespace
#include "l10_do_newfstatat.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{

constexpr u64 kUnix2023Ft = (1700000000ULL + 11644473600ULL) * 10000000ULL;

void TestConversions()
{
    EXPECT_EQ(LinuxUnixNsToFiletime(0), 11644473600ULL * 10000000ULL);
    EXPECT_EQ(LinuxUnixNsToFiletime(1700000000ULL * 1000000000ULL + 500ULL), kUnix2023Ft + 5ULL);
    EXPECT_EQ(LinuxTimespecToFiletime(1700000000, 500), kUnix2023Ft + 5ULL);
    // Before 1601 clamps to the smallest non-sentinel value, never 0 ("unchanged").
    EXPECT_EQ(LinuxTimespecToFiletime(-20000000000LL, 0), 1ULL);
    // Signed extrema (INT64_MAX / INT64_MIN) and representability boundary: no UB!
    constexpr i64 kI64Max = 9223372036854775807LL;
    constexpr i64 kI64Min = (-9223372036854775807LL - 1LL);
    EXPECT_EQ(LinuxTimespecToFiletime(kI64Max, 0), ~0ULL - 1ULL);
    EXPECT_EQ(LinuxTimespecToFiletime(kI64Max, 999999999), ~0ULL - 1ULL);
    EXPECT_EQ(LinuxTimespecToFiletime(kI64Min, 0), 1ULL);
    EXPECT_EQ(LinuxTimespecToFiletime(-11644473600LL, 0), 1ULL);
    EXPECT_EQ(LinuxTimespecToFiletime(-11644473600LL, 100), 1ULL);
    EXPECT_EQ(LinuxTimespecToFiletime(-11644473600LL, 200), 2ULL);
    i64 sec = -1;
    i64 nsec = -1;
    LinuxFiletimeToTimespec(kUnix2023Ft + 5ULL, &sec, &nsec);
    EXPECT_EQ(sec, 1700000000LL);
    EXPECT_EQ(nsec, 500LL);
    LinuxFiletimeToTimespec(0, &sec, &nsec); // unknown sentinel -> 0 / 0
    EXPECT_EQ(sec, 0LL);
    EXPECT_EQ(nsec, 0LL);
    // Representable pre-1970 timestamps round-trip to normalized negative sec + nonnegative nsec.
    const u64 pre_epoch_ft = LinuxTimespecToFiletime(-1, 500000000);
    EXPECT_TRUE(pre_epoch_ft > 0 && pre_epoch_ft < 11644473600ULL * 10000000ULL);
    LinuxFiletimeToTimespec(pre_epoch_ft, &sec, &nsec);
    EXPECT_EQ(sec, -1LL);
    EXPECT_EQ(nsec, 500000000LL);
    const u64 exact_neg_sec = LinuxTimespecToFiletime(-86400, 0);
    LinuxFiletimeToTimespec(exact_neg_sec, &sec, &nsec);
    EXPECT_EQ(sec, -86400LL);
    EXPECT_EQ(nsec, 0LL);
    LinuxFiletimeToTimespec(1, &sec, &nsec);
    EXPECT_EQ(sec, -11644473600LL);
    EXPECT_EQ(nsec, 100LL);
}

void TestStatTimeFields()
{
    u8 st[144];
    std::memset(st, 0, sizeof(st));
    ft::FileTimes t{kUnix2023Ft + 30ULL, kUnix2023Ft + 10ULL, kUnix2023Ft + 20ULL}; // ctime, atime, mtime
    LinuxStatPutTimes(st, t);
    EXPECT_EQ(LinuxStatGetI64(st, 72), 1700000000LL);
    EXPECT_EQ(LinuxStatGetI64(st, 80), 1000LL);
    EXPECT_EQ(LinuxStatGetI64(st, 88), 1700000000LL);
    EXPECT_EQ(LinuxStatGetI64(st, 96), 2000LL);
    EXPECT_EQ(LinuxStatGetI64(st, 104), 1700000000LL);
    EXPECT_EQ(LinuxStatGetI64(st, 112), 3000LL);
    const ft::FileTimes back = LinuxStatGetTimes(st);
    EXPECT_EQ(back.last_access, t.last_access);
    EXPECT_EQ(back.last_write, t.last_write);
    EXPECT_EQ(back.creation, t.creation);
}

void TestRequests()
{
    const u64 now = kUnix2023Ft;
    LinuxUtimeRequest r{};
    const i64 none[4] = {};
    EXPECT_TRUE(LinuxUtimeRequestFromTimespec(false, none, now, &r));
    EXPECT_TRUE(r.set_atime && r.set_mtime);
    EXPECT_EQ(r.atime_ft, now);
    EXPECT_EQ(r.mtime_ft, now);

    const i64 omit_atime[4] = {0, kLinuxUtimeOmit, 1500000000, 7};
    EXPECT_TRUE(LinuxUtimeRequestFromTimespec(true, omit_atime, now, &r));
    EXPECT_FALSE(r.set_atime);
    EXPECT_TRUE(r.set_mtime);
    EXPECT_EQ(r.mtime_ft, LinuxTimespecToFiletime(1500000000, 7));

    const i64 now_mtime[4] = {1600000000, 0, 0, kLinuxUtimeNow};
    EXPECT_TRUE(LinuxUtimeRequestFromTimespec(true, now_mtime, now, &r));
    EXPECT_TRUE(r.set_atime);
    EXPECT_EQ(r.atime_ft, LinuxTimespecToFiletime(1600000000, 0));
    EXPECT_EQ(r.mtime_ft, now);

    const i64 bad_hi[4] = {0, 1000000000, 0, 0};
    EXPECT_FALSE(LinuxUtimeRequestFromTimespec(true, bad_hi, now, &r));
    const i64 bad_neg[4] = {0, 0, 0, -1};
    EXPECT_FALSE(LinuxUtimeRequestFromTimespec(true, bad_neg, now, &r));

    const i64 tv[4] = {1600000000, 250000, 1600000001, 999999};
    EXPECT_TRUE(LinuxUtimeRequestFromTimeval(true, tv, now, &r));
    EXPECT_EQ(r.atime_ft, LinuxTimespecToFiletime(1600000000, 250000000));
    EXPECT_EQ(r.mtime_ft, LinuxTimespecToFiletime(1600000001, 999999000));
    const i64 tv_bad[4] = {0, 1000000, 0, 0};
    EXPECT_FALSE(LinuxUtimeRequestFromTimeval(true, tv_bad, now, &r));
    EXPECT_TRUE(LinuxUtimeRequestFromTimeval(false, tv_bad, now, &r));
    EXPECT_EQ(r.atime_ft, now);

    const i64 ub[2] = {1600000000, 1600000100};
    r = LinuxUtimeRequestFromUtimbuf(true, ub, now);
    EXPECT_EQ(r.atime_ft, LinuxTimespecToFiletime(1600000000, 0));
    EXPECT_EQ(r.mtime_ft, LinuxTimespecToFiletime(1600000100, 0));
    r = LinuxUtimeRequestFromUtimbuf(false, ub, now);
    EXPECT_EQ(r.mtime_ft, now);
}

void TestKeys()
{
    ft::FileTimesKey a{};
    ft::FileTimesKey b{};
    EXPECT_TRUE(LinuxFileTimesKey(&g_proc, "/tmp/x", &a));
    EXPECT_EQ(a.kind, ft::kKindLinuxPath);
    EXPECT_STREQ(a.path, "/tmp/x");
    EXPECT_FALSE(LinuxFileTimesKey(&g_proc, "tmp/x", &b));
    EXPECT_FALSE(LinuxFileTimesKey(&g_proc, "", &b));
    EXPECT_FALSE(LinuxFileTimesKey(nullptr, "/x", &b));
    char longpath[400];
    std::memset(longpath, 'a', sizeof(longpath));
    longpath[0] = '/';
    longpath[399] = '\0';
    EXPECT_FALSE(LinuxFileTimesKey(&g_proc, longpath, &b));

    // A different process root is a different key for the same path.
    EXPECT_TRUE(LinuxFileTimesKey(&g_other_root, "/tmp/x", &b));
    EXPECT_TRUE(a.volume != b.volume);

    // Forked parent & child sharing the same custom VfsNode root get the same
    // volume key (not PID-dependent), while distinct custom roots stay isolated.
    core::Process custom_parent{};
    core::Process custom_child{};
    core::Process custom_other{};
    custom_parent.pid = 10;
    custom_child.pid = 11;
    custom_other.pid = 12;
    custom_parent.has_custom_vfs_root = true;
    custom_child.has_custom_vfs_root = true;
    custom_other.has_custom_vfs_root = true;
    custom_parent.root_node.backend = fs::VfsBackend::DuetFs;
    custom_parent.root_node.duetfs_block_handle = 2;
    custom_parent.root_node.duetfs_node_id = 77;
    custom_child.root_node = custom_parent.root_node;
    custom_other.root_node = custom_parent.root_node;
    custom_other.root_node.duetfs_node_id = 78;
    ft::FileTimesKey kp{}, kc{}, ko{};
    EXPECT_TRUE(LinuxFileTimesKey(&custom_parent, "/x", &kp));
    EXPECT_TRUE(LinuxFileTimesKey(&custom_child, "/x", &kc));
    EXPECT_TRUE(LinuxFileTimesKey(&custom_other, "/x", &ko));
    EXPECT_EQ(kp.volume, kc.volume);
    EXPECT_TRUE(kp.volume != ko.volume);
}

void TestStoreRequestKeepsOmitted()
{
    const char* path = "/tmp/store";
    const ft::FileTimes base{kUnix2023Ft + 1, kUnix2023Ft + 2, kUnix2023Ft + 3}; // ctime, atime, mtime
    LinuxUtimeRequest req{};
    req.set_atime = true;
    req.atime_ft = kUnix2023Ft + 900;
    req.set_mtime = false;
    const u64 now = kUnix2023Ft + 1000;
    EXPECT_TRUE(LinuxFileTimesStoreRequest(&g_proc, path, req, now, base));
    u8 st[144];
    std::memset(st, 0, sizeof(st));
    EXPECT_TRUE(LinuxFileTimesApplyToStat(&g_proc, path, st));
    const ft::FileTimes got = LinuxStatGetTimes(st);
    EXPECT_EQ(got.last_access, kUnix2023Ft + 900);
    EXPECT_EQ(got.last_write, kUnix2023Ft + 3); // omitted: base kept
    EXPECT_EQ(got.creation, now);               // ctime = now

    // No row: the stat buffer is left alone.
    std::memset(st, 0, sizeof(st));
    EXPECT_FALSE(LinuxFileTimesApplyToStat(&g_proc, "/tmp/never", st));
    EXPECT_EQ(LinuxStatGetI64(st, 88), 0LL);
    LinuxFileTimesForget(&g_proc, path);
}

void TestCaseSensitiveAndRootScoped()
{
    LinuxUtimeRequest req{true, true, kUnix2023Ft + 50, kUnix2023Ft + 60};
    const ft::FileTimes base{};
    EXPECT_TRUE(LinuxFileTimesStoreRequest(&g_proc, "/tmp/Case", req, kUnix2023Ft + 70, base));
    u8 st[144];
    std::memset(st, 0, sizeof(st));
    EXPECT_FALSE(LinuxFileTimesApplyToStat(&g_proc, "/tmp/case", st));       // Linux names are case-sensitive
    EXPECT_FALSE(LinuxFileTimesApplyToStat(&g_other_root, "/tmp/Case", st)); // another root never sees it
    EXPECT_TRUE(LinuxFileTimesApplyToStat(&g_proc, "/tmp/Case", st));
    LinuxFileTimesForget(&g_proc, "/tmp/Case");
}

void TestWriteAndCreate()
{
    const char* path = "/tmp/w";
    // A write creates the row with every time at "now" ...
    LinuxFileTimesNoteWrite(&g_proc, path, kUnix2023Ft + 100);
    u8 st[144];
    std::memset(st, 0, sizeof(st));
    EXPECT_TRUE(LinuxFileTimesApplyToStat(&g_proc, path, st));
    EXPECT_EQ(LinuxStatGetTimes(st).last_write, kUnix2023Ft + 100);
    // ... a later write advances mtime and ctime but not atime.
    LinuxFileTimesNoteWrite(&g_proc, path, kUnix2023Ft + 200);
    EXPECT_TRUE(LinuxFileTimesApplyToStat(&g_proc, path, st));
    const ft::FileTimes t = LinuxStatGetTimes(st);
    EXPECT_EQ(t.last_write, kUnix2023Ft + 200);
    EXPECT_EQ(t.creation, kUnix2023Ft + 200);
    EXPECT_EQ(t.last_access, kUnix2023Ft + 100);
    // A time of 0 (RTC unreadable) never stamps.
    LinuxFileTimesNoteWrite(&g_proc, path, 0);
    EXPECT_TRUE(LinuxFileTimesApplyToStat(&g_proc, path, st));
    EXPECT_EQ(LinuxStatGetTimes(st).last_write, kUnix2023Ft + 200);

    // A create over a stale row: the new file does not inherit the old times.
    LinuxFileTimesNoteCreate(&g_proc, path, kUnix2023Ft + 900);
    EXPECT_TRUE(LinuxFileTimesApplyToStat(&g_proc, path, st));
    const ft::FileTimes c = LinuxStatGetTimes(st);
    EXPECT_EQ(c.last_write, kUnix2023Ft + 900);
    EXPECT_EQ(c.last_access, kUnix2023Ft + 900);
    EXPECT_EQ(c.creation, kUnix2023Ft + 900);

    // unlink / rmdir forget the row.
    LinuxFileTimesForget(&g_proc, path);
    std::memset(st, 0, sizeof(st));
    EXPECT_FALSE(LinuxFileTimesApplyToStat(&g_proc, path, st));
}

void TestRename()
{
    u8 st[144];
    LinuxFileTimesNoteWrite(&g_proc, "/tmp/a", kUnix2023Ft + 10);
    LinuxFileTimesNoteWrite(&g_proc, "/tmp/b", kUnix2023Ft + 20);
    // Plain rename: a's times move to b (replacing b's), a has none.
    LinuxFileTimesRename(&g_proc, "/tmp/a", "/tmp/b", false, kUnix2023Ft + 30);
    std::memset(st, 0, sizeof(st));
    EXPECT_FALSE(LinuxFileTimesApplyToStat(&g_proc, "/tmp/a", st));
    EXPECT_TRUE(LinuxFileTimesApplyToStat(&g_proc, "/tmp/b", st));
    EXPECT_EQ(LinuxStatGetTimes(st).last_write, kUnix2023Ft + 10);
    EXPECT_EQ(LinuxStatGetTimes(st).creation, kUnix2023Ft + 30); // ctime of the moved object

    // RENAME_EXCHANGE swaps the rows.
    LinuxFileTimesNoteWrite(&g_proc, "/tmp/c", kUnix2023Ft + 40);
    LinuxFileTimesRename(&g_proc, "/tmp/b", "/tmp/c", true, kUnix2023Ft + 50);
    EXPECT_TRUE(LinuxFileTimesApplyToStat(&g_proc, "/tmp/b", st));
    EXPECT_EQ(LinuxStatGetTimes(st).last_write, kUnix2023Ft + 40);
    EXPECT_TRUE(LinuxFileTimesApplyToStat(&g_proc, "/tmp/c", st));
    EXPECT_EQ(LinuxStatGetTimes(st).last_write, kUnix2023Ft + 10);
    LinuxFileTimesForget(&g_proc, "/tmp/b");
    LinuxFileTimesForget(&g_proc, "/tmp/c");

    // Renaming a file that has no row leaves the target without one.
    LinuxFileTimesNoteWrite(&g_proc, "/tmp/old", kUnix2023Ft + 60);
    LinuxFileTimesRename(&g_proc, "/tmp/nothing", "/tmp/old", false, kUnix2023Ft + 70);
    EXPECT_FALSE(LinuxFileTimesApplyToStat(&g_proc, "/tmp/old", st));
}

// A make tree's sources and objects must stay resident (LRU eviction of a
// source file's row would make it look ancient): 256 rows, the oldest goes
// only when the 257th arrives.
void TestCapacity()
{
    EXPECT_EQ(ft::kFileTimesCap, 256u);
    char path[32];
    for (u32 i = 0; i < ft::kFileTimesCap; ++i)
    {
        std::snprintf(path, sizeof(path), "/cap/%u", i);
        LinuxFileTimesNoteWrite(&g_proc, path, kUnix2023Ft + 1000 + i);
    }
    u8 st[144];
    std::memset(st, 0, sizeof(st));
    EXPECT_TRUE(LinuxFileTimesApplyToStat(&g_proc, "/cap/0", st));
    EXPECT_TRUE(LinuxFileTimesApplyToStat(&g_proc, "/cap/255", st));
    // Reading never refreshes the LRU stamp; the 257th row evicts the oldest write.
    LinuxFileTimesNoteWrite(&g_proc, "/cap/extra", kUnix2023Ft + 5000);
    EXPECT_FALSE(LinuxFileTimesApplyToStat(&g_proc, "/cap/0", st));
    EXPECT_TRUE(LinuxFileTimesApplyToStat(&g_proc, "/cap/1", st));
    for (u32 i = 0; i < ft::kFileTimesCap; ++i)
    {
        std::snprintf(path, sizeof(path), "/cap/%u", i);
        LinuxFileTimesForget(&g_proc, path);
    }
    LinuxFileTimesForget(&g_proc, "/cap/extra");
}

// statx used to leave stx_atime / mtime / ctime 0 while claiming them in
// stx_mask (0x07ff).
void TestStatxCopiesTimes()
{
    u8 s[144];
    std::memset(s, 0, sizeof(s));
    LinuxStatPutTimes(s, ft::FileTimes{kUnix2023Ft + 30ULL, kUnix2023Ft + 10ULL, kUnix2023Ft + 20ULL});
    Statx x{};
    Stat144ToStatx(s, &x);
    EXPECT_EQ(x.stx_atime_sec, 1700000000LL);
    EXPECT_EQ(x.stx_atime_nsec, 1000u);
    EXPECT_EQ(x.stx_mtime_sec, 1700000000LL);
    EXPECT_EQ(x.stx_mtime_nsec, 2000u);
    EXPECT_EQ(x.stx_ctime_sec, 1700000000LL);
    EXPECT_EQ(x.stx_ctime_nsec, 3000u);
}

// The real stat entry points: a stored row is what stat / fstat report; with
// no row (or no canonical path) the untimed fill is returned untouched.
void TestStatWrappersReadOverlay()
{
    u8 st[144];
    g_untimed_fail = false;
    LinuxUtimeRequest req{true, true, kUnix2023Ft + 111, kUnix2023Ft + 222};
    EXPECT_TRUE(LinuxFileTimesStoreRequest(&g_proc, "/tmp/stat", req, kUnix2023Ft + 333, ft::FileTimes{}));
    std::memset(st, 0xEE, sizeof(st));
    EXPECT_EQ(LinuxStatCanonicalPath(&g_proc, "/tmp/stat", true, st), 0);
    EXPECT_EQ(LinuxStatGetTimes(st).last_write, kUnix2023Ft + 222); // main: untimed zeros
    EXPECT_EQ(LinuxStatGetTimes(st).last_access, kUnix2023Ft + 111);
    EXPECT_EQ(LinuxStatGetTimes(st).creation, kUnix2023Ft + 333);
    EXPECT_EQ(LinuxStatGetI64(st, 88), 1700000000LL);
    EXPECT_EQ(LinuxStatGetI64(st, 96), 22200LL);

    core::Process::LinuxFd snap{};
    snap.state = 2;
    std::strncpy(snap.path, "/tmp/stat", sizeof(snap.path) - 1);
    std::memset(st, 0xEE, sizeof(st));
    EXPECT_TRUE(LinuxFillStatFromSnapshot(&g_proc, snap, st));
    EXPECT_EQ(LinuxStatGetTimes(st).last_write, kUnix2023Ft + 222);

    // Production FAT32 fd shape: volume-relative `path` (no leading '/') paired
    // with canonical `times_path` MUST still read back the timestamp overlay.
    core::Process::LinuxFd fat_snap{};
    fat_snap.state = 2;
    fat_snap.vfs_backing = core::Process::kLinuxFdBackingFat32;
    std::strncpy(fat_snap.path, "stat", sizeof(fat_snap.path) - 1);
    std::strncpy(fat_snap.times_path, "/tmp/stat", sizeof(fat_snap.times_path) - 1);
    std::memset(st, 0xEE, sizeof(st));
    EXPECT_TRUE(LinuxFillStatFromSnapshot(&g_proc, fat_snap, st));
    EXPECT_EQ(LinuxStatGetTimes(st).last_write, kUnix2023Ft + 222);
    EXPECT_EQ(LinuxStatGetTimes(st).last_access, kUnix2023Ft + 111);

    // A different path, an untagged relative path (empty times_path), and a failed fill: no overlay.
    std::memset(st, 0, sizeof(st));
    EXPECT_EQ(LinuxStatCanonicalPath(&g_proc, "/tmp/other", true, st), 0);
    EXPECT_EQ(LinuxStatGetI64(st, 88), 0LL);
    std::strncpy(snap.path, "stat", sizeof(snap.path) - 1);
    snap.times_path[0] = '\0';
    EXPECT_TRUE(LinuxFillStatFromSnapshot(&g_proc, snap, st));
    EXPECT_EQ(LinuxStatGetI64(st, 88), 0LL);
    g_untimed_fail = true;
    EXPECT_EQ(LinuxStatCanonicalPath(&g_proc, "/tmp/stat", true, st), kStatEnoent);
    EXPECT_FALSE(LinuxFillStatFromSnapshot(&g_proc, snap, st));
    g_untimed_fail = false;

    // I4: DoNewFstatat and DoStatx with (AT_FDCWD, "", AT_EMPTY_PATH) MUST read
    // back CWD timestamps stored under `g_cwd_path` identically.
    g_cwd_path = "/tmp/cwd";
    LinuxUtimeRequest cwd_req{true, true, kUnix2023Ft + 444, kUnix2023Ft + 555};
    EXPECT_TRUE(LinuxFileTimesStoreRequest(&g_proc, "/tmp/cwd", cwd_req, kUnix2023Ft + 666, ft::FileTimes{}));
    const char empty_s[] = "";
    u8 cwd_st[144]{};
    EXPECT_EQ(DoNewFstatat(kAtFdCwd, reinterpret_cast<u64>(empty_s), reinterpret_cast<u64>(cwd_st), kAtEmptyPath), 0);
    EXPECT_EQ(LinuxStatGetTimes(cwd_st).last_access, kUnix2023Ft + 444);
    EXPECT_EQ(LinuxStatGetTimes(cwd_st).last_write, kUnix2023Ft + 555);
    EXPECT_EQ(LinuxStatGetTimes(cwd_st).creation, kUnix2023Ft + 666);
    Statx cwd_stx{};
    EXPECT_EQ(DoStatx(static_cast<u64>(kAtFdCwd), reinterpret_cast<u64>(empty_s), kAtEmptyPath, 0x07ff,
                      reinterpret_cast<u64>(&cwd_stx)),
              0);
    EXPECT_EQ(cwd_stx.stx_atime_sec, 1700000000LL);
    EXPECT_EQ(cwd_stx.stx_atime_nsec, 44400u);
    EXPECT_EQ(cwd_stx.stx_mtime_sec, 1700000000LL);
    EXPECT_EQ(cwd_stx.stx_mtime_nsec, 55500u);
    EXPECT_EQ(cwd_stx.stx_ctime_sec, 1700000000LL);
    EXPECT_EQ(cwd_stx.stx_ctime_nsec, 66600u);

    // L10 r4 I6: null user_path without AT_EMPTY_PATH MUST fail with -EFAULT
    // rather than falling into the CWD/dirfd empty-path lookup branch.
    EXPECT_EQ(DoStatx(static_cast<u64>(kAtFdCwd), 0, 0, 0x07ff, reinterpret_cast<u64>(&cwd_stx)), kEFAULT);
    EXPECT_EQ(DoStatx(3, 0, 0, 0x07ff, reinterpret_cast<u64>(&cwd_stx)), kEFAULT);

    LinuxFileTimesForget(&g_proc, "/tmp/cwd");
    LinuxFileTimesForget(&g_proc, "/tmp/stat");
}

// A FAT32 file reports its on-disk write time (FAT keeps no separate ctime /
// atime, so all three mirror it).
void TestFatEntryReportsWriteTime()
{
    fs::fat32::DirEntry e{};
    e.attributes = 0x20;
    e.first_cluster = 5;
    e.size_bytes = 100;
    // 2023-11-14 22:13:20 local-as-UTC.
    e.mtime_date = static_cast<u16>(((2023 - 1980) << 9) | (11 << 5) | 14);
    e.mtime_time = static_cast<u16>((22 << 11) | (13 << 5) | (20 / 2));
    u8 st[144];
    FillStatFromEntry(e, st);
    EXPECT_EQ(LinuxStatGetI64(st, 88), 1700000000LL);
    EXPECT_EQ(LinuxStatGetI64(st, 96), 0LL);
    EXPECT_EQ(LinuxStatGetI64(st, 72), 1700000000LL);
    EXPECT_EQ(LinuxStatGetI64(st, 104), 1700000000LL);
    EXPECT_EQ(LinuxStatGetI64(st, 48), 100LL); // size untouched
    // No recorded date: no time.
    e.mtime_date = 0;
    FillStatFromEntry(e, st);
    EXPECT_EQ(LinuxStatGetI64(st, 88), 0LL);
}

// L10 r4 I5: DoOpenByHandleAt sets canonical `/disk/0/...` times_path and
// volume-relative leaf `path` (matching OpenOnFat32VolumeOnce) and rejects
// paths that would overflow `times_path` with -ENAMETOOLONG instead of
// silently truncating.
void TestOpenByHandleAtTimesPathAndOverflow()
{
    auto make_handle = [](u32 cluster, u32 size, u8(&buf)[16])
    {
        const u32 hb = 8;
        const u32 ht = 1;
        for (u32 i = 0; i < 4; ++i)
        {
            buf[i] = static_cast<u8>((hb >> (i * 8)) & 0xFF);
            buf[4 + i] = static_cast<u8>((ht >> (i * 8)) & 0xFF);
            buf[8 + i] = static_cast<u8>((cluster >> (i * 8)) & 0xFF);
            buf[12 + i] = static_cast<u8>((size >> (i * 8)) & 0xFF);
        }
    };

    // Root directory contains F.TXT (cluster 5, size 12) and a 100-char subdir (cluster 10).
    std::memset(g_fat_root_entries, 0, sizeof(g_fat_root_entries));
    std::memset(g_fat_sub1_entries, 0, sizeof(g_fat_sub1_entries));
    std::memset(g_fat_sub2_entries, 0, sizeof(g_fat_sub2_entries));

    g_fat_root_count = 2;
    std::strncpy(g_fat_root_entries[0].name, "F.TXT", sizeof(g_fat_root_entries[0].name) - 1);
    g_fat_root_entries[0].attributes = 0x20;
    g_fat_root_entries[0].first_cluster = 5;
    g_fat_root_entries[0].size_bytes = 12;

    std::memset(g_fat_root_entries[1].name, 'a', 100);
    g_fat_root_entries[1].name[100] = '\0';
    g_fat_root_entries[1].attributes = 0x10;
    g_fat_root_entries[1].first_cluster = 10;

    // Subdir 1 contains DEEP.TXT (cluster 11, size 34) and a second 100-char subdir (cluster 20).
    g_fat_sub1_count = 2;
    std::strncpy(g_fat_sub1_entries[0].name, "DEEP.TXT", sizeof(g_fat_sub1_entries[0].name) - 1);
    g_fat_sub1_entries[0].attributes = 0x20;
    g_fat_sub1_entries[0].first_cluster = 11;
    g_fat_sub1_entries[0].size_bytes = 34;

    std::memset(g_fat_sub1_entries[1].name, 'b', 100);
    g_fat_sub1_entries[1].name[100] = '\0';
    g_fat_sub1_entries[1].attributes = 0x10;
    g_fat_sub1_entries[1].first_cluster = 20;

    // Subdir 2 contains a 60-char file: "/disk/0/" (8) + 100 + 1 + 100 + 1 + 60 = 270 >= 256 -> ENAMETOOLONG.
    g_fat_sub2_count = 1;
    std::memset(g_fat_sub2_entries[0].name, 'c', 60);
    g_fat_sub2_entries[0].name[60] = '\0';
    g_fat_sub2_entries[0].attributes = 0x20;
    g_fat_sub2_entries[0].first_cluster = 21;
    g_fat_sub2_entries[0].size_bytes = 56;

    // 1. Root file F.TXT -> leaf path "F.TXT", canonical times_path "/disk/0/F.TXT".
    u8 hbuf[16]{};
    make_handle(5, 12, hbuf);
    g_bound_fd = {};
    EXPECT_EQ(DoOpenByHandleAt(0, reinterpret_cast<u64>(hbuf), 0), 3);
    EXPECT_EQ(g_bound_fd.vfs_backing, core::Process::kLinuxFdBackingFat32);
    EXPECT_EQ(g_bound_fd.vfs_volume, 0u);
    EXPECT_TRUE(std::strcmp(g_bound_fd.path, "F.TXT") == 0);
    EXPECT_TRUE(std::strcmp(g_bound_fd.times_path, "/disk/0/F.TXT") == 0);

    // Timestamp stored under "/disk/0/F.TXT" reads back through the handle-opened fd!
    LinuxFileTimesNoteWrite(&g_proc, "/disk/0/F.TXT", kUnix2023Ft + 777);
    u8 st[144]{};
    EXPECT_TRUE(LinuxFillStatFromSnapshot(&g_proc, g_bound_fd, st));
    EXPECT_EQ(LinuxStatGetTimes(st).last_write, kUnix2023Ft + 777);
    LinuxFileTimesForget(&g_proc, "/disk/0/F.TXT");

    // 2. Nested file inside 100-char dir (> old 64-byte cap) resolves cleanly without truncation.
    make_handle(11, 34, hbuf);
    g_bound_fd = {};
    EXPECT_EQ(DoOpenByHandleAt(0, reinterpret_cast<u64>(hbuf), 0), 3);
    EXPECT_EQ(std::strlen(g_bound_fd.path), 100u + 1u + 8u);
    EXPECT_EQ(std::strlen(g_bound_fd.times_path), 7u + 1u + 100u + 1u + 8u);
    EXPECT_TRUE(std::strncmp(g_bound_fd.times_path, "/disk/0/", 8) == 0);

    // 3. Overflowing path (>= 256 bytes with "/disk/0" prefix) fails -ENAMETOOLONG.
    make_handle(21, 56, hbuf);
    EXPECT_EQ(DoOpenByHandleAt(0, reinterpret_cast<u64>(hbuf), 0), kENAMETOOLONG);
}

} // namespace

int main()
{
    g_proc.pid = 1;
    g_other_root.pid = 2;
    g_other_root.root = reinterpret_cast<const fs::RamfsNode*>(0x1000);
    TestConversions();
    TestStatTimeFields();
    TestRequests();
    TestKeys();
    TestStoreRequestKeepsOmitted();
    TestCaseSensitiveAndRootScoped();
    TestWriteAndCreate();
    TestRename();
    TestCapacity();
    TestStatxCopiesTimes();
    TestStatWrappersReadOverlay();
    TestFatEntryReportsWriteTime();
    TestOpenByHandleAtTimesPathAndOverflow();
    return duetos_host_test::finish_main("linux_stat_times_l10");
}
