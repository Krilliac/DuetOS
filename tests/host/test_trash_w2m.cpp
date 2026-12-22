// Hosted test for the Files trash (kernel/apps/trash.cpp) over the real
// FAT32 driver on an in-memory disk. Wave-2 lane w2m.
//
//   E-B6: the streamed copy (files > 64 KiB, or when the rename fast path
//         fails) wrote zeros into /TRASH (the stream's chunk pointer is the
//         volume scratch, which the nested FAT32 create zeroes) and then
//         deleted the original. The trash copy must hold the source bytes,
//         and the source must survive any failed or unverified copy.
//   E-B7: after a failed destination create, cleanup deleted the
//         destination BY NAME, i.e. a file some other writer had just
//         created. Only a destination this operation created may go.
//   E-B9: TrashMove must act on the file at the full path it is given
//         ("/SUB/A.TXT"), not on a same-named root file.
//   Lock rule (fat32.cpp): no diagnostic output while a FAT32 volume
//         mutex is held. The SerialWrite shim probes the volume lock and
//         counts every line written under it.

#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "mm/kheap.h"

#include "apps/trash.h"

// L05 fix cycle 4: the restore-target screen is run with the REAL matchers
// (kernel/security/canary.cpp is linked into this test) through the real
// Files predicates (FatTargetProtected, TreeScreenNewPath, cut from
// kernel/apps/files.cpp by tests/host/CMakeLists.txt).
#include "diag/runtime_checker.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/canary.h"
#include "security/event_ring.h"
#include "security/ir_runbook.h"
#include "util/random.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace
{

constexpr duetos::u32 kSectorBytes = 512u;
constexpr duetos::u64 kFormatSectors = 70000ull;

std::vector<duetos::u8> g_disk;
duetos::u64 g_sectors = 0;

// Re-entrant "racer": when armed, the first read of `g_race_lba` (the
// source file's first data sector, read by the streamed copy) creates
// `g_race_path` on the same thread before the read completes. The FAT32
// volume guard is owner-recursive, so this models another writer taking
// the destination name between TrashMove's collision check and its create.
bool g_race_armed = false;
duetos::u64 g_race_lba = 0;
const char* g_race_path = nullptr;
const duetos::fs::fat32::Volume* g_race_vol = nullptr;

// Write corrupter: when armed, the first write whose leading bytes equal
// `g_corrupt_match` lands on disk with one byte flipped (a silent media /
// transport error on exactly one destination data cluster).
bool g_corrupt_armed = false;
bool g_corrupt_fired = false;
std::vector<duetos::u8> g_corrupt_match;

// Write fault: every write is counted; when armed, `g_write_budget` more
// writes succeed and every one after that fails (the device went away in
// the middle of an operation).
duetos::u64 g_writes = 0;
bool g_write_fail_armed = false;
duetos::u64 g_write_budget = 0;

// Read fault: when armed, every read that covers sector `g_read_fail_lba`
// fails (an unreadable directory cluster).
bool g_read_fail_armed = false;
duetos::u64 g_read_fail_lba = 0;
// One-shot refinement: let the first `g_read_fail_skip` covering reads
// through and fail only the next one (then disarm). `g_read_fail_once`
// selects it; `g_read_fail_fired` records that the fault actually hit.
bool g_read_fail_once = false;
duetos::u32 g_read_fail_skip = 0;
bool g_read_fail_fired = false;

std::vector<duetos::u8> Pattern(std::size_t len, duetos::u8 seed)
{
    std::vector<duetos::u8> out(len);
    for (std::size_t i = 0; i < len; ++i)
        out[i] = static_cast<duetos::u8>(((i * 131u) ^ (i >> 8)) + seed + 1u);
    return out;
}

} // namespace

namespace duetos::drivers::storage
{

u32 BlockDeviceCount()
{
    return 1u;
}
u32 BlockDeviceSectorSize(u32 handle)
{
    return handle == 0 ? kSectorBytes : 0u;
}
u64 BlockDeviceSectorCount(u32 handle)
{
    return handle == 0 ? g_sectors : 0u;
}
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
    return handle == 0 && g_sectors > 0;
}
void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}

i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    if (handle != 0 || buf == nullptr || lba > g_sectors || count > g_sectors - lba)
        return -1;
    if (g_read_fail_armed && g_read_fail_lba >= lba && g_read_fail_lba < lba + count)
    {
        if (!g_read_fail_once)
            return -1;
        if (g_read_fail_skip == 0)
        {
            g_read_fail_armed = false;
            g_read_fail_fired = true;
            return -1;
        }
        --g_read_fail_skip;
    }
    if (g_race_armed && lba == g_race_lba)
    {
        g_race_armed = false;
        const char other[] = "OTHER-WRITER";
        (void)fs::fat32::Fat32CreateAtPath(g_race_vol, g_race_path, other, sizeof(other) - 1);
    }
    std::memcpy(buf, &g_disk[static_cast<std::size_t>(lba) * kSectorBytes], std::size_t(count) * kSectorBytes);
    return 0;
}

i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (handle != 0 || buf == nullptr || lba > g_sectors || count > g_sectors - lba)
        return -1;
    ++g_writes;
    if (g_write_fail_armed)
    {
        if (g_write_budget == 0)
            return -1;
        --g_write_budget;
    }
    const std::size_t bytes = std::size_t(count) * kSectorBytes;
    std::memcpy(&g_disk[static_cast<std::size_t>(lba) * kSectorBytes], buf, bytes);
    if (g_corrupt_armed && bytes >= g_corrupt_match.size() &&
        std::memcmp(buf, g_corrupt_match.data(), g_corrupt_match.size()) == 0)
    {
        g_corrupt_armed = false;
        g_corrupt_fired = true;
        g_disk[static_cast<std::size_t>(lba) * kSectorBytes + 3u] ^= 0xFFu;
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

namespace
{
// Volume whose lock the SerialWrite shim probes (set by FreshVolume).
const duetos::fs::fat32::Volume* g_probe_vol = nullptr;
int g_logged_under_hold = 0;
// Count only the trash's own lines (each starts with a "[trash] " write).
// Set for the calls that inject a device fault, where the real FAT32
// driver compiled into this test may report the I/O error itself.
bool g_probe_trash_only = false;
} // namespace

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    if (g_probe_vol == nullptr)
        return;
    // BestEffort refuses (false) when THIS thread already holds the
    // volume mutex; otherwise it takes it, and we give it straight back.
    if (duetos::fs::fat32::Fat32BeginBestEffortForVolume(g_probe_vol, 0))
    {
        duetos::fs::fat32::Fat32EndBestEffortForVolume(g_probe_vol);
        return;
    }
    if (g_probe_trash_only && std::strncmp(s, "[trash]", 7) != 0)
        return;
    ++g_logged_under_hold;
    std::fprintf(stderr, "logged under FAT32 volume hold: %s", s);
}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogAWithString(LogLevel, LogArea, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogAWith2Values(LogLevel, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
}
} // namespace duetos::core

// ---- Host shims for the kernel symbols canary.cpp references. ----

namespace duetos::arch
{
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem ? subsystem : "?", message ? message : "?");
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64 value)
{
    std::fprintf(stderr, "PANIC %s: %s (0x%llx)\n", subsystem ? subsystem : "?", message ? message : "?",
                 static_cast<unsigned long long>(value));
    std::abort();
}
void RuntimeCheckerNoteCanaryFileTouched() {}
void RuntimeCheckerNotePersistenceDrop() {}
Process* CurrentProcess()
{
    return nullptr;
}
u64 RandomU64()
{
    return 0x0123456789ABCDEFULL;
}
} // namespace duetos::core

namespace duetos::sched
{
void FlagCurrentForKill(KillReason, u32) {}
} // namespace duetos::sched

namespace duetos::security
{
void EventRingPublishKind(EventKind, u32, u64, u64, const char*) {}
void IrRunbookEmit(EventKind, u32) {}
} // namespace duetos::security

// The real Files predicates, as the Files worker hands them to the trash.
namespace duetos::apps::files
{
bool FatTargetProtected(const char* path);
#include "l05_fc4_files_screen_new.inc"
#include "l05_fc4_files_fat_protected.inc"
} // namespace duetos::apps::files

namespace
{

using namespace duetos;
using namespace duetos::fs::fat32;
namespace trash = duetos::apps::trash;

const Volume* FreshVolume()
{
    g_probe_vol = nullptr;
    g_probe_trash_only = false;
    (void)Fat32Shutdown();
    g_disk.assign(static_cast<std::size_t>(kFormatSectors) * kSectorBytes, 0u);
    g_sectors = kFormatSectors;
    EXPECT_TRUE(Fat32Format(0u, kFormatSectors));
    u32 idx = 99u;
    EXPECT_TRUE(Fat32Probe(0u, &idx));
    const Volume* v = Fat32Volume(idx);
    EXPECT_TRUE(v != nullptr);
    g_probe_vol = v;
    return v;
}

// Whole-file read-back; empty vector when the path is missing.
std::vector<u8> ReadAll(const Volume* v, const char* path, bool* found)
{
    DirEntry e{};
    *found = Fat32LookupPath(v, path, &e);
    if (!*found)
        return {};
    std::vector<u8> out(e.size_bytes + 1u, 0u);
    const i64 got = Fat32ReadFile(v, &e, out.data(), out.size());
    out.resize(got < 0 ? 0u : static_cast<std::size_t>(got));
    return out;
}

void TestStreamedMoveKeepsBytes()
{
    const Volume* v = FreshVolume();
    const std::vector<u8> payload = Pattern(100u * 1024u + 37u, 0x21u); // > 64 KiB: streamed path
    EXPECT_EQ(Fat32CreateAtPath(v, "BIG.BIN", payload.data(), payload.size()), static_cast<i64>(payload.size()));

    EXPECT_TRUE(trash::TrashMove(v, "BIG.BIN") == trash::MoveResult::Ok);
    bool found = true;
    (void)ReadAll(v, "BIG.BIN", &found);
    EXPECT_FALSE(found); // source moved
    const std::vector<u8> in_trash = ReadAll(v, "TRASH/BIG.BIN", &found);
    EXPECT_TRUE(found);
    EXPECT_TRUE(in_trash == payload); // pre-fix: all zeros

    // Restore streams back (same size class) and must keep the bytes too.
    EXPECT_TRUE(trash::TrashRestore(v, "BIG.BIN"));
    const std::vector<u8> restored = ReadAll(v, "BIG.BIN", &found);
    EXPECT_TRUE(found);
    EXPECT_TRUE(restored == payload);
    (void)ReadAll(v, "TRASH/BIG.BIN", &found);
    EXPECT_FALSE(found);
}

void TestFailedCreateKeepsOtherWritersFile()
{
    const Volume* v = FreshVolume();
    const std::vector<u8> payload = Pattern(80u * 1024u, 0x5Au);
    EXPECT_EQ(Fat32CreateAtPath(v, "SRC.BIN", payload.data(), payload.size()), static_cast<i64>(payload.size()));
    EXPECT_TRUE(Fat32MkdirAtPath(v, "TRASH"));
    DirEntry src{};
    EXPECT_TRUE(Fat32LookupPath(v, "SRC.BIN", &src));

    g_race_vol = v;
    g_race_path = "TRASH/SRC.BIN";
    g_race_lba = u64(v->data_start_sector) + u64(src.first_cluster - 2u) * u64(v->sectors_per_cluster);
    g_race_armed = true;

    EXPECT_TRUE(trash::TrashMove(v, "SRC.BIN") == trash::MoveResult::Failed);
    EXPECT_FALSE(g_race_armed); // the racer really ran

    bool found = false;
    const std::vector<u8> other = ReadAll(v, "TRASH/SRC.BIN", &found);
    EXPECT_TRUE(found); // pre-fix: deleted by name
    const char want[] = "OTHER-WRITER";
    EXPECT_TRUE(other.size() == sizeof(want) - 1 && std::memcmp(other.data(), want, sizeof(want) - 1) == 0);
    const std::vector<u8> source = ReadAll(v, "SRC.BIN", &found);
    EXPECT_TRUE(found);
    EXPECT_TRUE(source == payload); // source untouched
}

void TestSubdirectoryPathMovesThatFile()
{
    const Volume* v = FreshVolume();
    EXPECT_TRUE(Fat32MkdirAtPath(v, "SUB"));
    const char root_body[] = "root-file";
    const char sub_body[] = "subdir-file-body";
    EXPECT_EQ(Fat32CreateAtPath(v, "A.TXT", root_body, sizeof(root_body) - 1), static_cast<i64>(sizeof(root_body) - 1));
    EXPECT_EQ(Fat32CreateAtPath(v, "SUB/A.TXT", sub_body, sizeof(sub_body) - 1),
              static_cast<i64>(sizeof(sub_body) - 1));

    // Files passes the full path of the browsed entry, leading slash and all.
    EXPECT_TRUE(trash::TrashMove(v, "/SUB/A.TXT") == trash::MoveResult::Ok);

    bool found = false;
    const std::vector<u8> root_now = ReadAll(v, "A.TXT", &found);
    EXPECT_TRUE(found);
    EXPECT_TRUE(root_now.size() == sizeof(root_body) - 1 &&
                std::memcmp(root_now.data(), root_body, sizeof(root_body) - 1) == 0);
    (void)ReadAll(v, "SUB/A.TXT", &found);
    EXPECT_FALSE(found);
    const std::vector<u8> trashed = ReadAll(v, "TRASH/A.TXT", &found);
    EXPECT_TRUE(found);
    EXPECT_TRUE(trashed.size() == sizeof(sub_body) - 1 &&
                std::memcmp(trashed.data(), sub_body, sizeof(sub_body) - 1) == 0);

    // A second same-leaf item collides instead of overwriting.
    EXPECT_TRUE(trash::TrashMove(v, "A.TXT") == trash::MoveResult::Collision);
    (void)ReadAll(v, "A.TXT", &found);
    EXPECT_TRUE(found);
}

// E-B6 follow-up: the verify-before-delete step must catch a copy that
// reached the disk wrong. One destination data write is corrupted; the
// move must fail, keep the source byte-identical and remove the bad copy.
void TestCorruptedCopyKeepsSourceAndDropsCopy()
{
    const Volume* v = FreshVolume();
    const std::vector<u8> payload = Pattern(100u * 1024u, 0x33u); // streamed path
    EXPECT_EQ(Fat32CreateAtPath(v, "VER.BIN", payload.data(), payload.size()), static_cast<i64>(payload.size()));

    const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);
    const std::size_t at = static_cast<std::size_t>(5u * cluster_bytes); // an appended (not first) chunk
    EXPECT_TRUE(at + 32u < payload.size());
    g_corrupt_match.assign(payload.begin() + static_cast<std::ptrdiff_t>(at),
                           payload.begin() + static_cast<std::ptrdiff_t>(at + 32u));
    g_corrupt_fired = false;
    g_corrupt_armed = true;

    EXPECT_TRUE(trash::TrashMove(v, "VER.BIN") == trash::MoveResult::Failed);
    EXPECT_TRUE(g_corrupt_fired); // the corruption really hit a write
    g_corrupt_armed = false;

    bool found = false;
    const std::vector<u8> source = ReadAll(v, "VER.BIN", &found);
    EXPECT_TRUE(found);
    EXPECT_TRUE(source == payload);
    (void)ReadAll(v, "TRASH/VER.BIN", &found);
    EXPECT_FALSE(found); // the unverified copy was removed
}

// Item 1 follow-up: a Files path built from a truncated folder name can
// resolve to a sibling folder's same-named file. With the listed entry's
// identity passed in, TrashMove refuses and touches neither file.
void TestIdentityMismatchRefusesSiblingFile()
{
    const Volume* v = FreshVolume();
    EXPECT_TRUE(Fat32MkdirAtPath(v, "LONGFOLDERNAME12345"));
    EXPECT_TRUE(Fat32MkdirAtPath(v, "LONGFOLDERNAME1")); // the 15-char truncation of the first
    const char want_body[] = "listed-file";
    const char sib_body[] = "sibling-file";
    EXPECT_EQ(Fat32CreateAtPath(v, "LONGFOLDERNAME12345/A.TXT", want_body, sizeof(want_body) - 1),
              static_cast<i64>(sizeof(want_body) - 1));
    EXPECT_EQ(Fat32CreateAtPath(v, "LONGFOLDERNAME1/A.TXT", sib_body, sizeof(sib_body) - 1),
              static_cast<i64>(sizeof(sib_body) - 1));
    DirEntry listed{};
    EXPECT_TRUE(Fat32LookupPath(v, "LONGFOLDERNAME12345/A.TXT", &listed));
    EXPECT_NE(listed.slot_pos, 0u);

    // The truncated path names the sibling's file: refused, nothing moved.
    EXPECT_TRUE(trash::TrashMove(v, "/LONGFOLDERNAME1/A.TXT", &listed) == trash::MoveResult::Failed);
    bool found = false;
    const std::vector<u8> sib = ReadAll(v, "LONGFOLDERNAME1/A.TXT", &found);
    EXPECT_TRUE(found);
    EXPECT_TRUE(sib.size() == sizeof(sib_body) - 1 && std::memcmp(sib.data(), sib_body, sizeof(sib_body) - 1) == 0);
    (void)ReadAll(v, "TRASH/A.TXT", &found);
    EXPECT_FALSE(found);

    // The full path of the listed entry is accepted and moves that file.
    EXPECT_TRUE(trash::TrashMove(v, "/LONGFOLDERNAME12345/A.TXT", &listed) == trash::MoveResult::Ok);
    const std::vector<u8> trashed = ReadAll(v, "TRASH/A.TXT", &found);
    EXPECT_TRUE(found);
    EXPECT_TRUE(trashed.size() == sizeof(want_body) - 1 &&
                std::memcmp(trashed.data(), want_body, sizeof(want_body) - 1) == 0);
    (void)ReadAll(v, "LONGFOLDERNAME1/A.TXT", &found);
    EXPECT_TRUE(found);
}

// L05: an item trashed from a subfolder restores into that folder (it used
// to land in the volume root), via its TRASH/META origin record.
void TestRestoreReturnsToOriginalFolder()
{
    const Volume* v = FreshVolume();
    EXPECT_TRUE(Fat32MkdirAtPath(v, "SUB"));
    const char body[] = "from-sub";
    EXPECT_EQ(Fat32CreateAtPath(v, "SUB/A.TXT", body, sizeof(body) - 1), static_cast<i64>(sizeof(body) - 1));
    EXPECT_TRUE(trash::TrashMove(v, "/SUB/A.TXT") == trash::MoveResult::Ok);

    // The record is not a trash item: TrashList never shows META.
    DirEntry listed[8];
    EXPECT_EQ(trash::TrashList(v, listed, 8), 1u);
    EXPECT_EQ(std::strcmp(listed[0].name, "A.TXT"), 0);

    EXPECT_TRUE(trash::TrashRestore(v, "A.TXT"));
    bool found = false;
    const std::vector<u8> back = ReadAll(v, "SUB/A.TXT", &found);
    EXPECT_TRUE(found);
    EXPECT_TRUE(back.size() == sizeof(body) - 1 && std::memcmp(back.data(), body, sizeof(body) - 1) == 0);
    (void)ReadAll(v, "A.TXT", &found);
    EXPECT_FALSE(found); // not in the volume root
    (void)ReadAll(v, "TRASH/A.TXT", &found);
    EXPECT_FALSE(found);
    // The record went with the item.
    EXPECT_EQ(trash::TrashList(v, listed, 8), 0u);
    DirEntry meta{};
    EXPECT_TRUE(Fat32LookupPath(v, "TRASH/META", &meta));
    DirEntry kids[4];
    EXPECT_EQ(Fat32ListDirByCluster(v, meta.first_cluster, kids, 4), 0u);
}

// A restore never overwrites, and falls back to the root when the original
// folder is gone; a later same-named item never inherits a stale record.
void TestRestoreCollisionAndFallback()
{
    const Volume* v = FreshVolume();
    EXPECT_TRUE(Fat32MkdirAtPath(v, "SUB"));
    EXPECT_EQ(Fat32CreateAtPath(v, "SUB/B.TXT", "one", 3), static_cast<i64>(3));
    EXPECT_TRUE(trash::TrashMove(v, "SUB/B.TXT") == trash::MoveResult::Ok);

    // Someone recreated SUB/B.TXT: the restore is refused, the item stays.
    EXPECT_EQ(Fat32CreateAtPath(v, "SUB/B.TXT", "two", 3), static_cast<i64>(3));
    EXPECT_FALSE(trash::TrashRestore(v, "B.TXT"));
    bool found = false;
    std::vector<u8> now = ReadAll(v, "SUB/B.TXT", &found);
    EXPECT_TRUE(found && now.size() == 3 && std::memcmp(now.data(), "two", 3) == 0);
    now = ReadAll(v, "TRASH/B.TXT", &found);
    EXPECT_TRUE(found && now.size() == 3 && std::memcmp(now.data(), "one", 3) == 0);

    // The original folder is removed: restore lands in the root.
    EXPECT_TRUE(Fat32DeleteAtPath(v, "SUB/B.TXT"));
    EXPECT_TRUE(trash::DirRemoveIfEmpty(v, "SUB", nullptr) == trash::MoveResult::Ok);
    EXPECT_TRUE(trash::TrashRestore(v, "B.TXT"));
    now = ReadAll(v, "B.TXT", &found);
    EXPECT_TRUE(found && now.size() == 3 && std::memcmp(now.data(), "one", 3) == 0);

    // Trash it again from the root, drop it for good, then trash a same-named
    // file from another folder: it restores to ITS folder, not the root.
    EXPECT_TRUE(trash::TrashMove(v, "B.TXT") == trash::MoveResult::Ok);
    EXPECT_TRUE(trash::TrashPermDelete(v, "B.TXT"));
    EXPECT_TRUE(Fat32MkdirAtPath(v, "OTHER"));
    EXPECT_EQ(Fat32CreateAtPath(v, "OTHER/B.TXT", "new", 3), static_cast<i64>(3));
    EXPECT_TRUE(trash::TrashMove(v, "OTHER/B.TXT") == trash::MoveResult::Ok);
    EXPECT_TRUE(trash::TrashRestore(v, "B.TXT"));
    (void)ReadAll(v, "OTHER/B.TXT", &found);
    EXPECT_TRUE(found);
    (void)ReadAll(v, "B.TXT", &found);
    EXPECT_FALSE(found);

    // TrashEmpty drops the records with the items.
    EXPECT_TRUE(trash::TrashMove(v, "OTHER/B.TXT") == trash::MoveResult::Ok);
    EXPECT_EQ(trash::TrashEmpty(v), 1u);
    DirEntry meta{};
    EXPECT_TRUE(Fat32LookupPath(v, "TRASH/META", &meta));
    DirEntry kids[4];
    EXPECT_EQ(Fat32ListDirByCluster(v, meta.first_cluster, kids, 4), 0u);
}

// Files COPY / CUT + PASTE and folder DELETE: verified copy keeps the
// source, a move leaves none, nothing is overwritten, only the listed
// incarnation is touched, and only an empty folder is removed.
void TestCopyMoveAndEmptyFolderRemove()
{
    const Volume* v = FreshVolume();
    EXPECT_TRUE(Fat32MkdirAtPath(v, "DST"));
    std::vector<u8> big(200u * 1024u); // > 64 KiB: the streamed path
    for (std::size_t i = 0; i < big.size(); ++i)
        big[i] = static_cast<u8>(i * 7u + 3u);
    EXPECT_EQ(Fat32CreateAtPath(v, "BIG.BIN", big.data(), big.size()), static_cast<i64>(big.size()));

    EXPECT_TRUE(trash::FileCopy(v, "BIG.BIN", nullptr, "DST/BIG.BIN") == trash::MoveResult::Ok);
    bool found = false;
    std::vector<u8> got = ReadAll(v, "DST/BIG.BIN", &found);
    EXPECT_TRUE(found && got == big);
    got = ReadAll(v, "BIG.BIN", &found);
    EXPECT_TRUE(found && got == big); // source untouched
    EXPECT_TRUE(trash::FileCopy(v, "BIG.BIN", nullptr, "DST/BIG.BIN") == trash::MoveResult::Collision);
    EXPECT_TRUE(trash::FileMove(v, "BIG.BIN", nullptr, "DST/BIG.BIN") == trash::MoveResult::Collision);
    EXPECT_TRUE(trash::FileCopy(v, "NOPE.BIN", nullptr, "DST/N.BIN") == trash::MoveResult::Failed);
    EXPECT_TRUE(trash::FileCopy(v, "DST", nullptr, "DST2") == trash::MoveResult::Failed); // folders refused

    EXPECT_TRUE(trash::FileMove(v, "BIG.BIN", nullptr, "DST/MOVED.BIN") == trash::MoveResult::Ok);
    got = ReadAll(v, "DST/MOVED.BIN", &found);
    EXPECT_TRUE(found && got == big);
    (void)ReadAll(v, "BIG.BIN", &found);
    EXPECT_FALSE(found);

    // A stale listing (the file was replaced since) is refused.
    EXPECT_EQ(Fat32CreateAtPath(v, "S.TXT", "old", 3), static_cast<i64>(3));
    DirEntry listed{};
    EXPECT_TRUE(Fat32LookupPath(v, "S.TXT", &listed));
    EXPECT_TRUE(Fat32DeleteAtPath(v, "S.TXT"));
    EXPECT_EQ(Fat32CreateAtPath(v, "PAD.TXT", "pad", 3), static_cast<i64>(3));
    EXPECT_EQ(Fat32CreateAtPath(v, "S.TXT", "new", 3), static_cast<i64>(3));
    DirEntry cur{};
    EXPECT_TRUE(Fat32LookupPath(v, "S.TXT", &cur));
    if (cur.slot_pos != listed.slot_pos || cur.slot_gen != listed.slot_gen)
    {
        EXPECT_TRUE(trash::FileMove(v, "S.TXT", &listed, "DST/S.TXT") == trash::MoveResult::Failed);
        (void)ReadAll(v, "DST/S.TXT", &found);
        EXPECT_FALSE(found);
    }

    // Folders: one with entries is refused and keeps them; a file is not a
    // folder; an empty folder goes.
    EXPECT_TRUE(trash::DirRemoveIfEmpty(v, "DST", nullptr) == trash::MoveResult::NotEmpty);
    (void)ReadAll(v, "DST/MOVED.BIN", &found);
    EXPECT_TRUE(found);
    EXPECT_TRUE(trash::DirRemoveIfEmpty(v, "S.TXT", nullptr) == trash::MoveResult::Failed);
    EXPECT_TRUE(Fat32MkdirAtPath(v, "EMPTY"));
    EXPECT_TRUE(trash::DirRemoveIfEmpty(v, "EMPTY", nullptr) == trash::MoveResult::Ok);
    DirEntry gone{};
    EXPECT_FALSE(Fat32LookupPath(v, "EMPTY", &gone));
}

// ---- L05 folder trees: copy / move (rename) / delete of whole folders ----

bool Exists(const Volume* v, const char* path)
{
    DirEntry e{};
    return Fat32LookupPath(v, path, &e);
}

void Put(const Volume* v, const char* path, const std::vector<u8>& body)
{
    EXPECT_EQ(Fat32CreateAtPath(v, path, body.data(), body.size()), static_cast<i64>(body.size()));
}

bool Holds(const Volume* v, const char* path, const std::vector<u8>& body)
{
    bool found = false;
    const std::vector<u8> got = ReadAll(v, path, &found);
    return found && got == body;
}

// SRC/{A.TXT, BIG.BIN (streamed), EMPTY/, SUB/{B.TXT, DEEP/C.TXT}}
struct Tree
{
    std::vector<u8> a = Pattern(11u, 1u);
    std::vector<u8> big = Pattern(90u * 1024u + 5u, 2u);
    std::vector<u8> b = Pattern(300u, 3u);
    std::vector<u8> c = Pattern(4097u, 4u);
};

Tree PlantTree(const Volume* v)
{
    Tree t;
    EXPECT_TRUE(Fat32MkdirAtPath(v, "SRC"));
    EXPECT_TRUE(Fat32MkdirAtPath(v, "SRC/EMPTY"));
    EXPECT_TRUE(Fat32MkdirAtPath(v, "SRC/SUB"));
    EXPECT_TRUE(Fat32MkdirAtPath(v, "SRC/SUB/DEEP"));
    Put(v, "SRC/A.TXT", t.a);
    Put(v, "SRC/BIG.BIN", t.big);
    Put(v, "SRC/SUB/B.TXT", t.b);
    Put(v, "SRC/SUB/DEEP/C.TXT", t.c);
    return t;
}

bool TreeAt(const Volume* v, const char* root, const Tree& t)
{
    const std::string r(root);
    DirEntry e{};
    return Holds(v, (r + "/A.TXT").c_str(), t.a) && Holds(v, (r + "/BIG.BIN").c_str(), t.big) &&
           Holds(v, (r + "/SUB/B.TXT").c_str(), t.b) && Holds(v, (r + "/SUB/DEEP/C.TXT").c_str(), t.c) &&
           Fat32LookupPath(v, (r + "/EMPTY").c_str(), &e) && (e.attributes & 0x10) != 0;
}

std::vector<std::string> g_screen_seen;
const char* g_screen_veto = nullptr; // refuse when a source path ends with this

bool ScreenCb(const char* src, const char* dst, void*)
{
    g_screen_seen.push_back(std::string(src) + " -> " + (dst != nullptr ? dst : "(none)"));
    if (g_screen_veto == nullptr)
        return false;
    const std::size_t n = std::strlen(src);
    const std::size_t m = std::strlen(g_screen_veto);
    return n >= m && std::strcmp(src + (n - m), g_screen_veto) == 0;
}

bool Seen(const char* line)
{
    for (const std::string& s : g_screen_seen)
    {
        if (s == line)
            return true;
    }
    return false;
}

// A folder with files, a streamed file, an empty folder and nested folders
// is copied whole and byte for byte; the source stays; nothing is
// overwritten; a folder cannot be copied into itself.
void TestFolderCopyCopiesWholeTree()
{
    const Volume* v = FreshVolume();
    const Tree t = PlantTree(v);
    EXPECT_TRUE(Fat32MkdirAtPath(v, "DST"));

    g_screen_seen.clear();
    g_screen_veto = nullptr;
    EXPECT_TRUE(trash::DirCopy(v, "/SRC", nullptr, "/DST/SRC", ScreenCb, nullptr) == trash::MoveResult::Ok);
    EXPECT_TRUE(TreeAt(v, "DST/SRC", t));
    EXPECT_TRUE(TreeAt(v, "SRC", t)); // source untouched
    // The screen saw the folder and every entry, with the path each would get.
    EXPECT_EQ(g_screen_seen.size(), static_cast<std::size_t>(8));
    EXPECT_TRUE(Seen("/SRC -> /DST/SRC"));
    EXPECT_TRUE(Seen("/SRC/SUB/DEEP/C.TXT -> /DST/SRC/SUB/DEEP/C.TXT"));

    EXPECT_TRUE(trash::DirCopy(v, "SRC", nullptr, "DST/SRC") == trash::MoveResult::Collision);
    EXPECT_TRUE(trash::DirCopy(v, "SRC", nullptr, "SRC") == trash::MoveResult::IntoItself);
    EXPECT_TRUE(trash::DirCopy(v, "SRC", nullptr, "SRC/SUB/DEEP/IN") == trash::MoveResult::IntoItself);
    EXPECT_TRUE(trash::DirMove(v, "SRC", nullptr, "SRC/SUB/IN") == trash::MoveResult::IntoItself);
    EXPECT_FALSE(Exists(v, "SRC/SUB/DEEP/IN"));
    EXPECT_FALSE(Exists(v, "SRC/SUB/IN"));
    EXPECT_TRUE(trash::DirCopy(v, "SRC/A.TXT", nullptr, "DST/X") == trash::MoveResult::Failed); // not a folder
    EXPECT_TRUE(trash::DirCopy(v, "NOPE", nullptr, "DST/X") == trash::MoveResult::Failed);
    EXPECT_TRUE(trash::DirCopy(v, "SRC", nullptr, "NOPARENT/X") == trash::MoveResult::Failed);
    EXPECT_FALSE(Exists(v, "DST/X"));
    EXPECT_TRUE(TreeAt(v, "SRC", t));
}

// Move to another folder, then rename in place (a move within one parent):
// the whole tree arrives, the source is gone, and only the listed
// incarnation is moved.
void TestFolderMoveAndRename()
{
    const Volume* v = FreshVolume();
    const Tree t = PlantTree(v);
    EXPECT_TRUE(Fat32MkdirAtPath(v, "DST"));
    DirEntry listed{};
    EXPECT_TRUE(Fat32LookupPath(v, "SRC", &listed));

    EXPECT_TRUE(trash::DirMove(v, "/SRC", &listed, "/DST/SRC") == trash::MoveResult::Ok);
    EXPECT_TRUE(TreeAt(v, "DST/SRC", t));
    EXPECT_FALSE(Exists(v, "SRC"));

    EXPECT_TRUE(trash::DirMove(v, "/DST/SRC", nullptr, "/DST/RENAMED") == trash::MoveResult::Ok);
    EXPECT_TRUE(TreeAt(v, "DST/RENAMED", t));
    EXPECT_FALSE(Exists(v, "DST/SRC"));

    // A folder recreated under the old name is not the listed one.
    EXPECT_TRUE(Fat32MkdirAtPath(v, "PAD"));
    EXPECT_TRUE(Fat32MkdirAtPath(v, "SRC"));
    Put(v, "SRC/NEW.TXT", t.a);
    DirEntry cur{};
    EXPECT_TRUE(Fat32LookupPath(v, "SRC", &cur));
    EXPECT_TRUE(cur.slot_pos != listed.slot_pos || cur.slot_gen != listed.slot_gen);
    EXPECT_TRUE(trash::DirMove(v, "SRC", &listed, "MOVED") == trash::MoveResult::Failed);
    EXPECT_TRUE(trash::DirRemoveTree(v, "SRC", &listed) == trash::MoveResult::Failed);
    EXPECT_TRUE(Holds(v, "SRC/NEW.TXT", t.a));
    EXPECT_FALSE(Exists(v, "MOVED"));
}

// DELETE on a folder with entries removes the whole tree; /TRASH and
// non-folders are refused.
void TestFolderRemoveTree()
{
    const Volume* v = FreshVolume();
    const Tree t = PlantTree(v);
    Put(v, "KEEP.TXT", t.b);
    EXPECT_TRUE(trash::TrashMove(v, "KEEP.TXT") == trash::MoveResult::Ok); // makes /TRASH + its record

    EXPECT_TRUE(trash::DirRemoveTree(v, "/SRC", nullptr) == trash::MoveResult::Ok);
    EXPECT_FALSE(Exists(v, "SRC"));
    EXPECT_TRUE(trash::DirRemoveTree(v, "/SRC", nullptr) == trash::MoveResult::Failed); // gone

    EXPECT_TRUE(trash::DirRemoveTree(v, "TRASH", nullptr) == trash::MoveResult::Blocked);
    EXPECT_TRUE(trash::DirMove(v, "/TRASH", nullptr, "/BIN2") == trash::MoveResult::Blocked);
    EXPECT_TRUE(Holds(v, "TRASH/KEEP.TXT", t.b));
    EXPECT_FALSE(Exists(v, "BIN2"));
    EXPECT_TRUE(trash::TrashRestore(v, "KEEP.TXT"));
    EXPECT_TRUE(trash::DirRemoveTree(v, "KEEP.TXT", nullptr) == trash::MoveResult::Failed); // a file
    EXPECT_TRUE(Holds(v, "KEEP.TXT", t.b));

    // An empty folder goes the same way.
    EXPECT_TRUE(Fat32MkdirAtPath(v, "EMPTY"));
    EXPECT_TRUE(trash::DirRemoveTree(v, "EMPTY", nullptr) == trash::MoveResult::Ok);
    EXPECT_FALSE(Exists(v, "EMPTY"));
}

// One refused entry anywhere in the tree refuses the whole verb before
// anything is changed.
void TestFolderScreenVetoChangesNothing()
{
    const Volume* v = FreshVolume();
    const Tree t = PlantTree(v);
    g_screen_veto = "/DEEP/C.TXT";
    EXPECT_TRUE(trash::DirCopy(v, "SRC", nullptr, "COPY", ScreenCb, nullptr) == trash::MoveResult::Blocked);
    EXPECT_TRUE(trash::DirMove(v, "SRC", nullptr, "MOVED", ScreenCb, nullptr) == trash::MoveResult::Blocked);
    EXPECT_TRUE(trash::DirRemoveTree(v, "SRC", nullptr, ScreenCb, nullptr) == trash::MoveResult::Blocked);
    EXPECT_FALSE(Exists(v, "COPY"));
    EXPECT_FALSE(Exists(v, "MOVED"));
    EXPECT_TRUE(TreeAt(v, "SRC", t));
    g_screen_veto = "SRC"; // the folder itself
    EXPECT_TRUE(trash::DirRemoveTree(v, "SRC", nullptr, ScreenCb, nullptr) == trash::MoveResult::Blocked);
    EXPECT_TRUE(TreeAt(v, "SRC", t));
    g_screen_veto = nullptr;
}

// Lets `path` through the first time it is asked about (the check pass),
// refuses it from then on: an entry the check pass did not get to see.
struct LateVeto
{
    const char* path;
    int asked;
};

bool LateVetoCb(const char* src, const char*, void* ctx)
{
    auto* late = static_cast<LateVeto*>(ctx);
    if (std::strcmp(src, late->path) != 0)
        return false;
    return late->asked++ != 0;
}

// An unreadable folder is never "empty": the emptiness probe and the tree
// verbs fail closed (Failed) and the folder survives.
//
// Discriminating design: Fat32RmdirAtPath refuses a non-empty folder and one
// whose chain it cannot read, so a persistent fault (or a non-empty folder)
// ends in Failed even when the listing error is misread as "empty". The two
// versions only differ for a genuinely EMPTY folder whose directory cluster
// fails on the listing read alone: the legacy listing returned 0 on error,
// so the probe took the "empty" path and the following rmdir (cluster
// readable again) removed the folder and answered Ok. The fault is therefore
// one-shot and swept over every covering read k = 0, 1, ...: whichever read
// is the listing, the answer must not be Ok and the folder must survive.
void TestUnreadableFolderIsNotTakenForEmpty()
{
    // Persistent fault on a non-empty folder: never Ok, contents survive.
    {
        const Volume* v = FreshVolume();
        EXPECT_TRUE(Fat32MkdirAtPath(v, "SUB"));
        const std::vector<u8> body = Pattern(40u, 3u);
        Put(v, "SUB/A.TXT", body);
        DirEntry sub{};
        EXPECT_TRUE(Fat32LookupPath(v, "SUB", &sub));
        g_read_fail_lba = u64(v->data_start_sector) + u64(sub.first_cluster - 2u) * v->sectors_per_cluster;
        g_read_fail_once = false;
        g_read_fail_armed = true;
        EXPECT_TRUE(trash::DirRemoveIfEmpty(v, "SUB", nullptr) == trash::MoveResult::Failed);
        EXPECT_TRUE(trash::DirRemoveTree(v, "SUB", nullptr, ScreenCb, nullptr) != trash::MoveResult::Ok);
        g_read_fail_armed = false;
        EXPECT_TRUE(Holds(v, "SUB/A.TXT", body));
    }
    // One-shot fault swept over the covering reads of an EMPTY folder.
    for (int verb = 0; verb < 2; ++verb)
    {
        u32 fired_count = 0;
        for (u32 k = 0; k < 16u; ++k)
        {
            const Volume* v = FreshVolume();
            EXPECT_TRUE(Fat32MkdirAtPath(v, "SUB"));
            DirEntry sub{};
            EXPECT_TRUE(Fat32LookupPath(v, "SUB", &sub));
            g_read_fail_lba = u64(v->data_start_sector) + u64(sub.first_cluster - 2u) * v->sectors_per_cluster;
            g_read_fail_once = true;
            g_read_fail_skip = k;
            g_read_fail_fired = false;
            g_read_fail_armed = true;
            const trash::MoveResult r = verb == 0 ? trash::DirRemoveIfEmpty(v, "SUB", nullptr)
                                                  : trash::DirRemoveTree(v, "SUB", nullptr, ScreenCb, nullptr);
            const bool fired = g_read_fail_fired;
            g_read_fail_armed = false;
            g_read_fail_once = false;
            if (!fired)
                break; // fewer than k+1 covering reads: the sweep is complete
            ++fired_count;
            EXPECT_TRUE(r != trash::MoveResult::Ok);
            EXPECT_TRUE(Exists(v, "SUB"));
        }
        EXPECT_TRUE(fired_count >= 1u);
    }
}

// L05 fix cycle 1: a delete has no copy to compare against, so every entry
// is offered to the screen once more at the moment it is removed, and a
// refusal there keeps it (and its folders) and reports Partial. Pre-fix the remove pass asked
// nobody: the file was deleted and the verb said Ok.
void TestFolderRemoveScreensAgainAtRemoval()
{
    const Volume* v = FreshVolume();
    const Tree t = PlantTree(v);
    LateVeto late{"SRC/SUB/DEEP/C.TXT", 0};
    EXPECT_TRUE(trash::DirRemoveTree(v, "SRC", nullptr, LateVetoCb, &late) == trash::MoveResult::Partial);
    EXPECT_TRUE(late.asked >= 2); // seen by the check pass, refused at removal
    EXPECT_TRUE(Holds(v, "SRC/SUB/DEEP/C.TXT", t.c));
    // The same for a folder (SUB/DEEP: SRC/EMPTY has gone by then).
    v = FreshVolume();
    (void)PlantTree(v);
    LateVeto late_dir{"SRC/SUB/DEEP", 0};
    EXPECT_TRUE(trash::DirRemoveTree(v, "SRC", nullptr, LateVetoCb, &late_dir) == trash::MoveResult::Partial);
    EXPECT_TRUE(Exists(v, "SRC/SUB/DEEP"));
    EXPECT_FALSE(Exists(v, "SRC/EMPTY"));
    // L05 fix cycle 2: SRC/EMPTY is the first entry the remove pass
    // reaches. Refused there, nothing has been removed: the whole tree is
    // still in place and the answer is Blocked ("nothing changed"), not
    // Partial - Files would say part of the folder is left and drop the
    // user to the root for nothing. Pre-fix this was Partial.
    v = FreshVolume();
    const Tree whole = PlantTree(v);
    LateVeto late_first{"SRC/EMPTY", 0};
    EXPECT_TRUE(trash::DirRemoveTree(v, "SRC", nullptr, LateVetoCb, &late_first) == trash::MoveResult::Blocked);
    EXPECT_TRUE(late_first.asked >= 2);
    EXPECT_TRUE(TreeAt(v, "SRC", whole));
    // With nothing refused the tree goes whole.
    EXPECT_TRUE(trash::DirRemoveTree(v, "SRC", nullptr, ScreenCb, nullptr) == trash::MoveResult::Ok);
    EXPECT_FALSE(Exists(v, "SRC"));
}

// L05 fix cycle 3: the restore target comes from the origin record, not
// from the caller, so the caller's veto is asked about it under the hold
// that then moves the item. A refusal leaves the item and its record in the
// trash; the root fallback is screened the same way.
std::string g_restore_src;
std::string g_restore_dst;
bool g_restore_veto = false;

bool RestoreScreenCb(const char* src, const char* dst, void*)
{
    g_restore_src = src;
    g_restore_dst = (dst != nullptr) ? dst : "(none)";
    return g_restore_veto;
}

bool EndsWith(const std::string& s, const char* tail)
{
    const std::size_t n = std::strlen(tail);
    return s.size() >= n && s.compare(s.size() - n, n, tail) == 0;
}

void TestRestoreTargetIsScreened()
{
    const Volume* v = FreshVolume();
    EXPECT_TRUE(Fat32MkdirAtPath(v, "SUB"));
    const std::vector<u8> body = Pattern(40u, 9u);
    Put(v, "SUB/A.TXT", body);
    EXPECT_TRUE(trash::TrashMove(v, "/SUB/A.TXT") == trash::MoveResult::Ok);

    // Refused: nothing moves, and the record still says where it came from.
    g_restore_veto = true;
    g_restore_src.clear();
    g_restore_dst.clear();
    EXPECT_TRUE(trash::TrashRestoreScreened(v, "A.TXT", RestoreScreenCb) == trash::MoveResult::Blocked);
    EXPECT_TRUE(EndsWith(g_restore_src, "TRASH/A.TXT"));
    EXPECT_TRUE(EndsWith(g_restore_dst, "SUB/A.TXT")); // the record's folder, not the root
    EXPECT_TRUE(Holds(v, "TRASH/A.TXT", body));
    EXPECT_FALSE(Exists(v, "SUB/A.TXT"));
    EXPECT_FALSE(Exists(v, "A.TXT"));

    // Allowed: it goes back to its folder (the refusal kept the record).
    g_restore_veto = false;
    EXPECT_TRUE(trash::TrashRestoreScreened(v, "A.TXT", RestoreScreenCb) == trash::MoveResult::Ok);
    EXPECT_TRUE(Holds(v, "SUB/A.TXT", body));
    EXPECT_FALSE(Exists(v, "A.TXT"));
    EXPECT_FALSE(Exists(v, "TRASH/A.TXT"));

    // The root fallback (the original folder is gone) is screened too.
    EXPECT_TRUE(trash::TrashMove(v, "SUB/A.TXT") == trash::MoveResult::Ok);
    EXPECT_TRUE(trash::DirRemoveIfEmpty(v, "SUB", nullptr) == trash::MoveResult::Ok);
    g_restore_veto = true;
    g_restore_dst.clear();
    EXPECT_TRUE(trash::TrashRestoreScreened(v, "A.TXT", RestoreScreenCb) == trash::MoveResult::Blocked);
    EXPECT_EQ(g_restore_dst, std::string("A.TXT"));
    EXPECT_TRUE(Holds(v, "TRASH/A.TXT", body));
    EXPECT_FALSE(Exists(v, "A.TXT"));
    g_restore_veto = false;

    // A collision is told apart from a refusal; the unscreened verb is unchanged.
    Put(v, "A.TXT", Pattern(3u, 1u));
    EXPECT_TRUE(trash::TrashRestoreScreened(v, "A.TXT", RestoreScreenCb) == trash::MoveResult::Collision);
    EXPECT_FALSE(trash::TrashRestore(v, "A.TXT"));
    EXPECT_TRUE(Fat32DeleteAtPath(v, "A.TXT"));
    EXPECT_TRUE(trash::TrashRestore(v, "A.TXT"));
    EXPECT_TRUE(Holds(v, "A.TXT", body));
}

// L05 fix cycle 4: the restore target the trash hands the screen has no
// leading '/' (trash_origin.h DecodeRecord strips it; the root fallback is
// the bare name), while the canary / persistence registries name folders
// from the volume root ("/canary/", "/etc/init.d/", "/init.cfg"). The real
// predicate over the real matchers must refuse that spelling too: before
// the fix every '/'-anchored rule let the restore through.
bool RealRestoreScreenCb(const char* src, const char* dst, void* ctx)
{
    g_restore_src = src;
    g_restore_dst = (dst != nullptr) ? dst : "(none)";
    return duetos::apps::files::TreeScreenNewPath(src, dst, ctx);
}

void TestRestoreScreenRefusesAnchoredProtectedPaths()
{
    namespace sec = duetos::security;
    using duetos::apps::files::FatTargetProtected;
    const Volume* v = FreshVolume();
    const std::vector<u8> body = Pattern(40u, 11u);
    EXPECT_EQ(sec::PersistenceModeRead(), sec::PersistenceMode::Advisory);

    // The predicate gives one answer for every spelling of a volume path.
    static const char* const kPersist[] = {
        "etc/init.d/X.TXT",       "etc/rc.d/X.TXT", "etc/systemd/X.TXT", ".duetos/autostart/RUN.CFG",
        ".duetos/services/S.CFG", "init.cfg",       "INIT.CFG",          "duetos/run/A.TXT",
        "ETC/INIT.D/X.TXT",
    };
    static const char* const kCanary[] = {"canary/A.TXT", "CANARY/A.TXT", "canary/SUB/B.TXT", "SUB/DUETOS_CANARY.DAT"};
    static const char* const kPlain[] = {"A.TXT", "SUB/A.TXT", "ETC/A.TXT", "CANARYX/A.TXT", "INITX.CFG"};
    for (int deny = 0; deny < 2; ++deny)
    {
        sec::PersistenceSetMode(deny != 0 ? sec::PersistenceMode::Deny : sec::PersistenceMode::Advisory);
        for (const char* bare : kPersist)
        {
            const std::string led = std::string("/") + bare;
            const std::string back = std::string("\\") + bare;
            EXPECT_EQ(FatTargetProtected(bare), deny != 0);
            EXPECT_EQ(FatTargetProtected(led.c_str()), deny != 0);
            EXPECT_EQ(FatTargetProtected(back.c_str()), deny != 0);
        }
        for (const char* bare : kCanary)
        {
            const std::string led = std::string("/") + bare;
            EXPECT_TRUE(FatTargetProtected(bare));
            EXPECT_TRUE(FatTargetProtected(led.c_str()));
        }
        for (const char* bare : kPlain)
        {
            const std::string led = std::string("/") + bare;
            EXPECT_FALSE(FatTargetProtected(bare));
            EXPECT_FALSE(FatTargetProtected(led.c_str()));
        }
    }
    EXPECT_FALSE(FatTargetProtected(nullptr));
    EXPECT_FALSE(FatTargetProtected(""));
    // A path too long for the matchers to judge whole is refused.
    EXPECT_TRUE(FatTargetProtected(std::string(1100u, 'A').c_str()));
    EXPECT_FALSE(FatTargetProtected(std::string(1000u, 'A').c_str()));

    // Subfolder record -> a persistence path. Trashed while the rule was
    // Advisory; the restore is asked for under Deny.
    sec::PersistenceSetMode(sec::PersistenceMode::Advisory);
    EXPECT_TRUE(Fat32MkdirAtPath(v, "ETC"));
    EXPECT_TRUE(Fat32MkdirAtPath(v, "ETC/INIT.D"));
    Put(v, "ETC/INIT.D/X.TXT", body);
    EXPECT_TRUE(trash::TrashMove(v, "/ETC/INIT.D/X.TXT") == trash::MoveResult::Ok);
    sec::PersistenceSetMode(sec::PersistenceMode::Deny);
    g_restore_dst.clear();
    EXPECT_TRUE(trash::TrashRestoreScreened(v, "X.TXT", RealRestoreScreenCb) == trash::MoveResult::Blocked);
    EXPECT_EQ(g_restore_dst, std::string("ETC/INIT.D/X.TXT")); // the exact, slash-less string
    EXPECT_TRUE(Holds(v, "TRASH/X.TXT", body));
    EXPECT_FALSE(Exists(v, "ETC/INIT.D/X.TXT"));
    // The rule is the paste rule: only while the mode is Deny. The refusal
    // kept the record, so the item still goes back to its folder.
    sec::PersistenceSetMode(sec::PersistenceMode::Advisory);
    EXPECT_TRUE(trash::TrashRestoreScreened(v, "X.TXT", RealRestoreScreenCb) == trash::MoveResult::Ok);
    EXPECT_TRUE(Holds(v, "ETC/INIT.D/X.TXT", body));

    // Subfolder record -> the canary folder: refused in every mode.
    EXPECT_TRUE(Fat32MkdirAtPath(v, "CANARY"));
    Put(v, "CANARY/C.TXT", body);
    EXPECT_TRUE(trash::TrashMove(v, "CANARY/C.TXT") == trash::MoveResult::Ok);
    g_restore_dst.clear();
    EXPECT_TRUE(trash::TrashRestoreScreened(v, "C.TXT", RealRestoreScreenCb) == trash::MoveResult::Blocked);
    EXPECT_EQ(g_restore_dst, std::string("CANARY/C.TXT"));
    EXPECT_TRUE(Holds(v, "TRASH/C.TXT", body));
    EXPECT_FALSE(Exists(v, "CANARY/C.TXT"));

    // Root fallback (the original folder is gone): the target is the bare
    // name, here a protected root file.
    EXPECT_TRUE(Fat32MkdirAtPath(v, "SUB"));
    Put(v, "SUB/INIT.CFG", body);
    EXPECT_TRUE(trash::TrashMove(v, "SUB/INIT.CFG") == trash::MoveResult::Ok);
    EXPECT_TRUE(trash::DirRemoveIfEmpty(v, "SUB", nullptr) == trash::MoveResult::Ok);
    sec::PersistenceSetMode(sec::PersistenceMode::Deny);
    g_restore_dst.clear();
    EXPECT_TRUE(trash::TrashRestoreScreened(v, "INIT.CFG", RealRestoreScreenCb) == trash::MoveResult::Blocked);
    EXPECT_EQ(g_restore_dst, std::string("INIT.CFG"));
    EXPECT_TRUE(Holds(v, "TRASH/INIT.CFG", body));
    EXPECT_FALSE(Exists(v, "INIT.CFG"));

    // An ordinary item still restores under Deny (origin and root fallback).
    EXPECT_TRUE(Fat32MkdirAtPath(v, "SUB"));
    Put(v, "SUB/P.TXT", body);
    EXPECT_TRUE(trash::TrashMove(v, "SUB/P.TXT") == trash::MoveResult::Ok);
    EXPECT_TRUE(trash::TrashRestoreScreened(v, "P.TXT", RealRestoreScreenCb) == trash::MoveResult::Ok);
    EXPECT_EQ(g_restore_dst, std::string("SUB/P.TXT"));
    EXPECT_TRUE(Holds(v, "SUB/P.TXT", body));
    EXPECT_TRUE(trash::TrashMove(v, "SUB/P.TXT") == trash::MoveResult::Ok);
    EXPECT_TRUE(trash::DirRemoveIfEmpty(v, "SUB", nullptr) == trash::MoveResult::Ok);
    EXPECT_TRUE(trash::TrashRestoreScreened(v, "P.TXT", RealRestoreScreenCb) == trash::MoveResult::Ok);
    EXPECT_EQ(g_restore_dst, std::string("P.TXT"));
    EXPECT_TRUE(Holds(v, "P.TXT", body));

    sec::PersistenceSetMode(sec::PersistenceMode::Advisory);
}

// L05 fix cycle 1: a folder delete that stops part-way has changed the disk
// (entries are gone). That is MoveResult::Partial, not the Failed of a refusal
// that touched nothing, so Files lists again and says what is left. A folder
// move is one record: when the device dies in the middle of it, the folder is
// whole under the old name, the new name or both, and only "both" is Partial.
void TestFolderRemoveStoppedPartWayIsPartial()
{
    const Volume* v = FreshVolume();
    Tree t = PlantTree(v);
    g_writes = 0;
    EXPECT_TRUE(trash::DirMove(v, "SRC", nullptr, "OUT") == trash::MoveResult::Ok);
    const u64 move_writes = g_writes;
    EXPECT_TRUE(move_writes >= 2u && move_writes <= 8u); // no copy
    u32 partials = 0;
    for (u64 budget = 0; budget < move_writes; ++budget)
    {
        v = FreshVolume();
        t = PlantTree(v);
        // The under-hold probe is about the trash's own logging: with a device
        // fault injected only the trash's line counts.
        g_probe_trash_only = true;
        g_write_budget = budget;
        g_write_fail_armed = true;
        const trash::MoveResult moved = trash::DirMove(v, "SRC", nullptr, "OUT");
        g_write_fail_armed = false;
        const bool old_name = TreeAt(v, "SRC", t);
        const bool new_name = Exists(v, "OUT") && TreeAt(v, "OUT", t);
        EXPECT_TRUE(old_name || new_name);
        if (moved == trash::MoveResult::Partial)
        {
            ++partials;
            EXPECT_TRUE(old_name && new_name);
            // A delete through one name would empty the other.
            EXPECT_TRUE(trash::DirRemoveTree(v, "SRC", nullptr) != trash::MoveResult::Ok);
            EXPECT_TRUE(TreeAt(v, "OUT", t));
        }
        else
        {
            EXPECT_TRUE(moved == (new_name ? trash::MoveResult::Ok : trash::MoveResult::Failed));
        }
    }
    EXPECT_TRUE(partials != 0u);

    // A delete stopped part-way.
    v = FreshVolume();
    t = PlantTree(v);
    g_writes = 0;
    EXPECT_TRUE(trash::DirRemoveTree(v, "SRC", nullptr) == trash::MoveResult::Ok);
    const u64 remove_writes = g_writes;
    EXPECT_TRUE(remove_writes >= 4u);
    v = FreshVolume();
    t = PlantTree(v);
    g_probe_trash_only = true;
    g_write_budget = remove_writes / 2u;
    g_write_fail_armed = true;
    const trash::MoveResult removed = trash::DirRemoveTree(v, "SRC", nullptr);
    g_write_fail_armed = false;
    EXPECT_TRUE(removed == trash::MoveResult::Partial);

    // A refusal before anything changed is still not Partial.
    v = FreshVolume();
    t = PlantTree(v);
    EXPECT_TRUE(trash::DirRemoveTree(v, "NOPE", nullptr) == trash::MoveResult::Failed);
    EXPECT_TRUE(trash::DirMove(v, "SRC", nullptr, "SRC/SUB/IN") == trash::MoveResult::IntoItself);
    EXPECT_TRUE(TreeAt(v, "SRC", t));
}

// A copy that reaches the disk wrong deep in the tree fails the whole
// verb: the partial copy is removed and the source keeps every byte.
void TestFolderCopyFailureRollsBack()
{
    const Volume* v = FreshVolume();
    const Tree t = PlantTree(v);
    const u64 cluster_bytes = u64(v->sectors_per_cluster) * u64(v->bytes_per_sector);
    const std::size_t at = static_cast<std::size_t>(3u * cluster_bytes);
    EXPECT_TRUE(at + 32u < t.big.size());
    g_corrupt_match.assign(t.big.begin() + static_cast<std::ptrdiff_t>(at),
                           t.big.begin() + static_cast<std::ptrdiff_t>(at + 32u));
    g_corrupt_fired = false;
    g_corrupt_armed = true;
    EXPECT_TRUE(trash::DirCopy(v, "SRC", nullptr, "OUT") == trash::MoveResult::Failed);
    EXPECT_TRUE(g_corrupt_fired);
    g_corrupt_armed = false;
    EXPECT_FALSE(Exists(v, "OUT"));
    EXPECT_TRUE(TreeAt(v, "SRC", t));
}

// Bounds are checked before anything is changed: a tree deeper than
// kTreeMaxDepth or a folder with kTreeListCap entries is refused whole.
void TestFolderBoundsRefuseBeforeChanging()
{
    const Volume* v = FreshVolume();
    const std::vector<u8> body = Pattern(9u, 7u);
    std::string path = "D0";
    EXPECT_TRUE(Fat32MkdirAtPath(v, path.c_str()));
    for (u32 i = 1; i < trash::kTreeMaxDepth; ++i) // D0 + 15 nested = kTreeMaxDepth levels
    {
        path += "/N";
        EXPECT_TRUE(Fat32MkdirAtPath(v, path.c_str()));
    }
    Put(v, (path + "/LEAF.TXT").c_str(), body);
    EXPECT_TRUE(trash::DirCopy(v, "D0", nullptr, "D0COPY") == trash::MoveResult::Ok);
    std::string copy_leaf = "D0COPY" + path.substr(2) + "/LEAF.TXT";
    EXPECT_TRUE(Holds(v, copy_leaf.c_str(), body));

    EXPECT_TRUE(Fat32MkdirAtPath(v, (path + "/N").c_str())); // one level too deep
    EXPECT_TRUE(trash::DirCopy(v, "D0", nullptr, "D0DEEP") == trash::MoveResult::TooBig);
    EXPECT_TRUE(trash::DirRemoveTree(v, "D0", nullptr) == trash::MoveResult::TooBig);
    EXPECT_FALSE(Exists(v, "D0DEEP"));
    EXPECT_TRUE(Holds(v, (path + "/LEAF.TXT").c_str(), body));

    EXPECT_TRUE(Fat32MkdirAtPath(v, "WIDE"));
    for (u32 i = 0; i + 1 < trash::kTreeListCap; ++i)
    {
        char name[32];
        std::snprintf(name, sizeof(name), "WIDE/F%03u.TXT", i);
        Put(v, name, body);
    }
    EXPECT_TRUE(trash::DirCopy(v, "WIDE", nullptr, "WIDE2") == trash::MoveResult::Ok); // kTreeListCap - 1 fits
    EXPECT_TRUE(Holds(v, "WIDE2/F126.TXT", body));
    Put(v, "WIDE/LAST.TXT", body); // kTreeListCap entries: the listing may be cut
    EXPECT_TRUE(trash::DirCopy(v, "WIDE", nullptr, "WIDE3") == trash::MoveResult::TooBig);
    EXPECT_TRUE(trash::DirRemoveTree(v, "WIDE", nullptr) == trash::MoveResult::TooBig);
    EXPECT_FALSE(Exists(v, "WIDE3"));

    // A move changes one record, so neither bound applies. Its screen still
    // sees every entry: a folder is listed in pages, across subfolders.
    for (u32 i = 0; i < 300u; ++i)
    {
        char name[32];
        std::snprintf(name, sizeof(name), "WIDE/G%03u.TXT", i);
        Put(v, name, body);
        if (i % 50u == 0u)
        {
            std::snprintf(name, sizeof(name), "WIDE/S%03u", i);
            EXPECT_TRUE(Fat32MkdirAtPath(v, name));
            Put(v, (std::string(name) + "/IN.TXT").c_str(), body);
        }
    }
    struct Seen
    {
        std::vector<std::string> src;
        std::string veto;
    } seen;
    const auto screen = [](const char* src, const char* dst, void* cx) -> bool
    {
        auto* s = static_cast<Seen*>(cx);
        s->src.push_back(std::string(src) + ">" + dst);
        return s->veto == src;
    };
    seen.veto = "WIDE/G299.TXT"; // on the last page
    EXPECT_TRUE(trash::DirMove(v, "WIDE", nullptr, "WIDE4", screen, &seen) == trash::MoveResult::Blocked);
    EXPECT_FALSE(Exists(v, "WIDE4"));
    seen.veto = "WIDE/S250/IN.TXT";
    EXPECT_TRUE(trash::DirMove(v, "WIDE", nullptr, "WIDE4", screen, &seen) == trash::MoveResult::Blocked);
    seen.veto.clear();
    seen.src.clear();
    EXPECT_TRUE(trash::DirMove(v, "WIDE", nullptr, "WIDE4", screen, &seen) == trash::MoveResult::Ok);
    std::sort(seen.src.begin(), seen.src.end());
    EXPECT_TRUE(std::adjacent_find(seen.src.begin(), seen.src.end()) == seen.src.end()); // each entry once
    EXPECT_EQ(seen.src.size(), std::size_t(1u + 128u + 300u + 2u * 6u));                 // and every one
    EXPECT_FALSE(Exists(v, "WIDE"));
    EXPECT_TRUE(Holds(v, "WIDE4/S250/IN.TXT", body));

    seen.src.clear();
    EXPECT_TRUE(trash::DirMove(v, "D0", nullptr, "D0DEEP", screen, &seen) == trash::MoveResult::Ok);
    EXPECT_EQ(seen.src.size(), std::size_t(trash::kTreeMaxDepth + 2u));
    EXPECT_TRUE(Holds(v, ("D0DEEP" + path.substr(2) + "/LEAF.TXT").c_str(), body));
    EXPECT_TRUE(Holds(v, "WIDE4/F000.TXT", body));
    EXPECT_TRUE(Holds(v, "WIDE4/LAST.TXT", body));
}

// A folder moves without its entries being touched, so nothing else would
// notice that they land under a folder path the FAT32 calls cannot take: they
// would show, but could not be appended to, deleted or removed any more. Such
// a move or copy is refused before anything is written; one byte less works.
void TestMoveKeepsEveryEntryChangeable()
{
    const Volume* v = FreshVolume();
    const std::vector<u8> body = Pattern(9u, 7u);
    const std::string a(100, 'a');
    const std::string b(100, 'b');
    const std::string inner = "/" + a + "/" + b; // 202 bytes
    EXPECT_TRUE(Fat32MkdirAtPath(v, "SRC"));
    EXPECT_TRUE(Fat32MkdirAtPath(v, ("SRC/" + a).c_str()));
    EXPECT_TRUE(Fat32MkdirAtPath(v, ("SRC" + inner).c_str()));
    Put(v, ("SRC" + inner + "/F.TXT").c_str(), body);
    const std::string far(100, 'd');
    const std::string over(50, 'e'); // folder of F.TXT: 50 + 4 + 202 = 256 bytes
    const std::string fits(49, 'f'); // 255 bytes, the longest that works
    for (const std::string& d : {far, over, fits})
        EXPECT_TRUE(Fat32MkdirAtPath(v, d.c_str()));

    const std::vector<u8> before = g_disk;
    for (const std::string& d : {far, over})
    {
        for (const char* lead : {"", "/"})
        {
            const std::string dst = lead + d + "/SRC";
            for (const trash::TreeScreenFn screen : {trash::TreeScreenFn{nullptr}, trash::TreeScreenFn{ScreenCb}})
            {
                g_screen_veto = nullptr;
                const u64 writes = g_writes;
                EXPECT_TRUE(trash::DirMove(v, "SRC", nullptr, dst.c_str(), screen) == trash::MoveResult::PathTooLong);
                EXPECT_TRUE(trash::DirCopy(v, "SRC", nullptr, dst.c_str(), screen) == trash::MoveResult::PathTooLong);
                EXPECT_EQ(g_writes, writes);
                EXPECT_TRUE(Holds(v, ("SRC" + inner + "/F.TXT").c_str(), body));
            }
        }
    }
    EXPECT_TRUE(g_disk == before);

    const std::string file = fits + "/SRC" + inner + "/F.TXT";
    EXPECT_TRUE(trash::DirMove(v, "SRC", nullptr, ("/" + fits + "/SRC").c_str()) == trash::MoveResult::Ok);
    EXPECT_TRUE(Holds(v, file.c_str(), body));
    EXPECT_EQ(Fat32AppendAtPath(v, file.c_str(), "x", 1), i64{1});
    EXPECT_TRUE(Fat32DeleteAtPath(v, file.c_str()));
    EXPECT_TRUE(trash::DirRemoveTree(v, (fits + "/SRC").c_str(), nullptr) == trash::MoveResult::Ok);

    // The same limit for the moved folder itself: its parent has 255 bytes.
    const std::string p1(126, 'p');
    const std::string p2 = p1 + "/" + std::string(126, 'q');
    const std::string parent = p2 + "/r";
    for (const std::string& d : {p1, p2, parent, std::string("LONE")})
        EXPECT_TRUE(Fat32MkdirAtPath(v, d.c_str()));
    EXPECT_EQ(parent.size(), std::size_t(255));
    EXPECT_TRUE(trash::DirMove(v, "LONE", nullptr, ("/" + parent + "/LONE").c_str()) == trash::MoveResult::Ok);
    EXPECT_TRUE(Exists(v, (parent + "/LONE").c_str()));
    EXPECT_TRUE(trash::DirRemoveTree(v, (parent + "/LONE").c_str(), nullptr) == trash::MoveResult::Ok);
}

} // namespace

int main()
{
    TestStreamedMoveKeepsBytes();
    TestFailedCreateKeepsOtherWritersFile();
    TestSubdirectoryPathMovesThatFile();
    TestCorruptedCopyKeepsSourceAndDropsCopy();
    TestIdentityMismatchRefusesSiblingFile();
    TestRestoreReturnsToOriginalFolder();
    TestRestoreCollisionAndFallback();
    TestRestoreTargetIsScreened();
    TestRestoreScreenRefusesAnchoredProtectedPaths();
    TestCopyMoveAndEmptyFolderRemove();
    TestFolderCopyCopiesWholeTree();
    TestFolderMoveAndRename();
    TestFolderRemoveTree();
    TestFolderScreenVetoChangesNothing();
    TestUnreadableFolderIsNotTakenForEmpty();
    TestFolderRemoveScreensAgainAtRemoval();
    TestFolderRemoveStoppedPartWayIsPartial();
    TestFolderCopyFailureRollsBack();
    TestFolderBoundsRefuseBeforeChanging();
    TestMoveKeepsEveryEntryChangeable();
    // Every failure path above logs; none of it may run under the hold.
    EXPECT_EQ(g_logged_under_hold, 0);
    return ::duetos_host_test::finish_main("trash_w2m");
}
