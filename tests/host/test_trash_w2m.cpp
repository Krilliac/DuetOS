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

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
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

namespace
{

using namespace duetos;
using namespace duetos::fs::fat32;
namespace trash = duetos::apps::trash;

const Volume* FreshVolume()
{
    g_probe_vol = nullptr;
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

} // namespace

int main()
{
    TestStreamedMoveKeepsBytes();
    TestFailedCreateKeepsOtherWritersFile();
    TestSubdirectoryPathMovesThatFile();
    TestCorruptedCopyKeepsSourceAndDropsCopy();
    TestIdentityMismatchRefusesSiblingFile();
    // Every failure path above logs; none of it may run under the hold.
    EXPECT_EQ(g_logged_under_hold, 0);
    return ::duetos_host_test::finish_main("trash_w2m");
}
