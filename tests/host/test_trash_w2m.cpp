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

#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "mm/kheap.h"

#include "apps/trash.h"

#include <cstdint>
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
    std::memcpy(&g_disk[static_cast<std::size_t>(lba) * kSectorBytes], buf, std::size_t(count) * kSectorBytes);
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
    (void)Fat32Shutdown();
    g_disk.assign(static_cast<std::size_t>(kFormatSectors) * kSectorBytes, 0u);
    g_sectors = kFormatSectors;
    EXPECT_TRUE(Fat32Format(0u, kFormatSectors));
    u32 idx = 99u;
    EXPECT_TRUE(Fat32Probe(0u, &idx));
    const Volume* v = Fat32Volume(idx);
    EXPECT_TRUE(v != nullptr);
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

} // namespace

int main()
{
    TestStreamedMoveKeepsBytes();
    TestFailedCreateKeepsOtherWritersFile();
    TestSubdirectoryPathMovesThatFile();
    return ::duetos_host_test::finish_main("trash_w2m");
}
