// Screenshot capture file handling (kernel/apps/screenshot.cpp) over the real
// FAT32 driver on an in-memory disk. Lane LG-apps-screenshot-calc.
//
//   E-B8:  the SHOTNNNN index scan listed only the first 32 root entries, so a
//          capture past them reused an index that was already taken; the
//          failed create was then "cleaned up" by deleting the name, i.e. the
//          existing capture. The scan must cover the whole root, a directory
//          that cannot be read must refuse the capture, and a capture must
//          never delete a file it did not create.
//   E-U37: the boot self-test's round trip compared only the file size. The
//          read-back must compare the header and every pixel byte.
//
// The production functions are cut from screenshot.cpp by
// tests/host/CMakeLists.txt (host_kernel_function / fuvm_extract_span).

#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "mm/kheap.h"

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

// Read fault: when armed, every read that covers sector `g_read_fail_lba`
// fails (an unreadable directory cluster).
bool g_read_fail_armed = false;
duetos::u64 g_read_fail_lba = 0;
duetos::u32 g_read_fail_hits = 0;

// Write fault: writes are counted; when armed, write number `g_write_fail_at`
// (1-based, counted from arming) fails once (a transient device error in the
// middle of a streamed capture).
bool g_write_fail_armed = false;
duetos::u64 g_write_fail_at = 0;
duetos::u64 g_writes = 0;
bool g_write_fail_fired = false;

} // namespace

namespace duetos::drivers::storage
{
u32 BlockDeviceCount()
{
    return 1u;
}
u32 BlockDeviceSectorSize(u32 handle)
{
    return handle == 0u ? kSectorBytes : 0u;
}
u64 BlockDeviceSectorCount(u32 handle)
{
    return handle == 0u ? g_sectors : 0u;
}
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
    return handle == 0u && g_sectors > 0;
}
void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}
i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    if (handle != 0u || buf == nullptr || lba > g_sectors || count > g_sectors - lba)
        return -1;
    if (g_read_fail_armed && g_read_fail_lba >= lba && g_read_fail_lba - lba < count)
    {
        ++g_read_fail_hits;
        return -1;
    }
    std::memcpy(buf, &g_disk[static_cast<std::size_t>(lba) * kSectorBytes], std::size_t(count) * kSectorBytes);
    return 0;
}
i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (handle != 0u || buf == nullptr || lba > g_sectors || count > g_sectors - lba)
        return -1;
    if (g_write_fail_armed && ++g_writes == g_write_fail_at)
    {
        g_write_fail_armed = false;
        g_write_fail_fired = true;
        return -1;
    }
    std::memcpy(&g_disk[static_cast<std::size_t>(lba) * kSectorBytes], buf, std::size_t(count) * kSectorBytes);
    return 0;
}
i32 BlockDeviceFlush(u32 handle)
{
    return handle == 0u ? 0 : -1;
}
bool BlockDeviceSupportsDiscard(u32)
{
    return false;
}
i32 BlockDeviceDiscard(u32, u64, u32)
{
    return -1;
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

// The production capture helpers, verbatim.
namespace duetos::apps::screenshot
{
namespace
{
#include "lg_shot_scratch_bytes.inc"
#include "lg_shot_types.inc"

#include "lg_shot_format_name.inc"

#include "lg_shot_parse_name.inc"

#include "lg_shot_next_index.inc"

#include "lg_shot_allow_if_same.inc"

#include "lg_shot_create_file.inc"

#include "lg_shot_stream_rows.inc"

#include "lg_shot_file_matches.inc"
} // namespace
} // namespace duetos::apps::screenshot

namespace
{

using namespace duetos;
using namespace duetos::fs::fat32;
using namespace duetos::apps::screenshot;

#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            EXPECT_TRUE(cond);                                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

const Volume* FreshVolume()
{
    (void)Fat32Shutdown();
    g_read_fail_armed = false;
    g_read_fail_hits = 0;
    g_write_fail_armed = false;
    g_write_fail_fired = false;
    g_writes = 0;
    g_disk.assign(static_cast<std::size_t>(kFormatSectors) * kSectorBytes, 0u);
    g_sectors = kFormatSectors;
    if (!Fat32Format(0u, kFormatSectors))
        return nullptr;
    u32 idx = 99u;
    if (!Fat32Probe(0u, &idx))
        return nullptr;
    return Fat32Volume(idx);
}

u64 ClusterLba(const Volume* v, u32 cluster)
{
    return u64(v->data_start_sector) + u64(cluster - 2u) * u64(v->sectors_per_cluster);
}

// `count` small root files FILL0000.TXT.., so later entries sit past the old
// 32-entry listing.
bool AddFillers(const Volume* v, u32 count)
{
    for (u32 i = 0; i < count; ++i)
    {
        char name[24]; // fits any u32 index (GCC -Wformat-truncation)
        std::snprintf(name, sizeof(name), "FILL%04u.TXT", i);
        const u8 body[2] = {static_cast<u8>('a' + i % 26u), '\n'};
        if (Fat32CreateAtPath(v, name, body, sizeof(body)) != static_cast<i64>(sizeof(body)))
            return false;
    }
    return true;
}

std::vector<u8> ReadWhole(const Volume* v, const char* path)
{
    DirEntry e{};
    std::vector<u8> out;
    if (!Fat32LookupPath(v, path, &e))
        return out;
    out.assign(static_cast<std::size_t>(e.size_bytes) + 1u, 0xCC);
    if (e.size_bytes != 0 && Fat32ReadFile(v, &e, out.data(), e.size_bytes) != static_cast<i64>(e.size_bytes))
        out.clear();
    else
        out.resize(e.size_bytes);
    return out;
}

// A synthetic framebuffer: `h` rows of `w` 32-bpp pixels, no zero bytes.
struct Frame
{
    u32 w;
    u32 h;
    std::vector<u8> px;
    std::vector<const u8*> rows;
};

Frame MakeFrame(u32 w, u32 h, u8 seed)
{
    Frame f{w, h, {}, {}};
    f.px.resize(static_cast<std::size_t>(w) * h * 4u);
    for (std::size_t i = 0; i < f.px.size(); ++i)
        f.px[i] = static_cast<u8>((((i * 131u) ^ (i >> 7)) + seed) | 1u);
    for (u32 y = 0; y < h; ++y)
        f.rows.push_back(&f.px[static_cast<std::size_t>(y) * w * 4u]);
    return f;
}

// StreamRows treats the header as opaque bytes, so the test uses its own
// 54-byte (BMP-sized) header derived from the frame shape instead of linking
// util/bmp.cpp and its Rust metadata dependency.
constexpr u64 kHeaderBytes = 54;

void FillHeader(u8* out, const Frame& f)
{
    for (u64 i = 0; i < kHeaderBytes; ++i)
        out[i] = static_cast<u8>((i * 7u + f.w * 3u + f.h) | 0x80u);
    out[0] = 'B';
    out[1] = 'M';
}

// The capture's write path: header laid into a fresh scratch, then
// StreamRows (which frees the scratch).
bool WriteBmp(const Volume* v, const char* path, const Frame& f)
{
    u8* scratch = static_cast<u8*>(mm::KMalloc(kScratchBytes));
    if (scratch == nullptr)
        return false;
    FillHeader(scratch, f);
    return StreamRows(v, path, f.w, f.h, scratch, kHeaderBytes, f.rows.data());
}

bool Matches(const Volume* v, const char* path, const Frame& f)
{
    u8 header[kHeaderBytes];
    FillHeader(header, f);
    return ShotFileMatches(v, path, header, kHeaderBytes, f.w, f.h, f.rows.data());
}

void TestParseShotName()
{
    u32 n = 0;
    EXPECT_TRUE(ParseShotName("SHOT0007.BMP", &n));
    EXPECT_EQ(n, 7u);
    EXPECT_TRUE(ParseShotName("SHOT9999.TGA", &n));
    EXPECT_EQ(n, 9999u);
    // FAT32 lookup is case-insensitive, so a long-name "shot0012.bmp" takes
    // the SHOT0012.BMP slot too.
    EXPECT_TRUE(ParseShotName("shot0012.bmp", &n));
    EXPECT_EQ(n, 12u);
    EXPECT_FALSE(ParseShotName("SHOTTEST.BMP", &n));
    EXPECT_FALSE(ParseShotName("SHOT0007.PNG", &n));
    EXPECT_FALSE(ParseShotName("SHOT0007.BMPX", &n));
    EXPECT_FALSE(ParseShotName("SHOT007.BMP", &n));
    EXPECT_FALSE(ParseShotName("SHOT0007", &n));
    EXPECT_FALSE(ParseShotName("SHO", &n));
    EXPECT_FALSE(ParseShotName("", &n));
}

// E-B8: a SHOT file past the 32nd root entry is seen by the index scan.
void TestIndexScanSeesWholeRoot()
{
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    u32 idx = 0;
    EXPECT_TRUE(NextShotIndex(v, &idx) == ShotIndexStatus::Ok);
    EXPECT_EQ(idx, 1u); // empty root

    REQUIRE(AddFillers(v, 40));
    const Frame old_shot = MakeFrame(4, 4, 9);
    REQUIRE(WriteBmp(v, "SHOT0007.BMP", old_shot)); // root entry 41
    idx = 0;
    EXPECT_TRUE(NextShotIndex(v, &idx) == ShotIndexStatus::Ok);
    EXPECT_EQ(idx, 8u);

    // The capture sequence the kernel runs: scan, name, stream.
    char path[16];
    FormatShotName(path, idx, 'B', 'M', 'P');
    EXPECT_STREQ(path, "SHOT0008.BMP");
    const Frame shot = MakeFrame(8, 4, 3);
    EXPECT_TRUE(WriteBmp(v, path, shot));
    EXPECT_TRUE(Matches(v, path, shot));
    // The earlier capture is untouched.
    EXPECT_TRUE(Matches(v, "SHOT0007.BMP", old_shot));

    // Mixed formats share the counter.
    const u8 tga[4] = {1, 2, 3, 4};
    REQUIRE(Fat32CreateAtPath(v, "SHOT0031.TGA", tga, sizeof(tga)) == 4);
    EXPECT_TRUE(NextShotIndex(v, &idx) == ShotIndexStatus::Ok);
    EXPECT_EQ(idx, 32u);

    // Index 9999 taken: exhausted, no recycle.
    REQUIRE(Fat32CreateAtPath(v, "SHOT9999.BMP", tga, sizeof(tga)) == 4);
    idx = 77;
    EXPECT_TRUE(NextShotIndex(v, &idx) == ShotIndexStatus::Exhausted);
}

// E-B8: a root directory that cannot be read refuses the capture instead of
// handing out an index from a partial scan.
void TestIndexScanFailsClosedOnReadError()
{
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    const Frame f = MakeFrame(4, 4, 1);
    REQUIRE(WriteBmp(v, "SHOT0005.BMP", f));
    g_read_fail_lba = ClusterLba(v, v->root_cluster);
    g_read_fail_armed = true;
    u32 idx = 0;
    const ShotIndexStatus st = NextShotIndex(v, &idx);
    g_read_fail_armed = false;
    EXPECT_TRUE(g_read_fail_hits > 0);
    EXPECT_TRUE(st == ShotIndexStatus::WalkFailed);
    // And with the disk readable again the scan is right.
    EXPECT_TRUE(NextShotIndex(v, &idx) == ShotIndexStatus::Ok);
    EXPECT_EQ(idx, 6u);
}

// E-B8: writing to a name that is taken fails and leaves that file alone.
void TestCollisionKeepsExistingFile()
{
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    const Frame existing = MakeFrame(4, 4, 5);
    REQUIRE(WriteBmp(v, "SHOT0001.BMP", existing));
    DirEntry before{};
    REQUIRE(Fat32LookupPath(v, "SHOT0001.BMP", &before));

    const Frame other = MakeFrame(16, 8, 77);
    EXPECT_FALSE(WriteBmp(v, "SHOT0001.BMP", other));

    DirEntry after{};
    EXPECT_TRUE(Fat32LookupPath(v, "SHOT0001.BMP", &after));
    EXPECT_EQ(after.slot_pos, before.slot_pos);
    EXPECT_EQ(after.slot_gen, before.slot_gen);
    EXPECT_TRUE(Matches(v, "SHOT0001.BMP", existing));
}

// A capture larger than one 64 KiB chunk: create + identity appends.
void TestMultiChunkRoundTrip()
{
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    const Frame f = MakeFrame(1024, 40, 11); // 163840 pixel bytes: 3 chunks
    EXPECT_TRUE(WriteBmp(v, "SHOT0001.BMP", f));
    const std::vector<u8> all = ReadWhole(v, "SHOT0001.BMP");
    REQUIRE(all.size() == kHeaderBytes + f.px.size());
    EXPECT_EQ(std::memcmp(all.data() + kHeaderBytes, f.px.data(), f.px.size()), 0);
    EXPECT_TRUE(Matches(v, "SHOT0001.BMP", f));
}

// A device error in a later chunk removes the partial file this capture
// created, and nothing else.
void TestFailedAppendRemovesOwnPartialFile()
{
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    const Frame keep = MakeFrame(4, 4, 2);
    REQUIRE(WriteBmp(v, "SHOT0001.BMP", keep));

    // Measure the writes of a clean 3-chunk capture, then fail one near the
    // end of an identical capture (inside the last append).
    const Frame f = MakeFrame(1024, 40, 21);
    g_writes = 0;
    g_write_fail_at = ~u64{0};
    g_write_fail_armed = true;
    REQUIRE(WriteBmp(v, "SHOT0002.BMP", f));
    g_write_fail_armed = false;
    const u64 clean_writes = g_writes;
    REQUIRE(clean_writes > 8);
    REQUIRE(Fat32DeleteAtPath(v, "SHOT0002.BMP"));

    g_writes = 0;
    g_write_fail_at = clean_writes - 4;
    g_write_fail_armed = true;
    const bool wrote = WriteBmp(v, "SHOT0002.BMP", f);
    g_write_fail_armed = false;
    REQUIRE(g_write_fail_fired);
    if (!wrote)
    {
        DirEntry e{};
        EXPECT_FALSE(Fat32LookupPath(v, "SHOT0002.BMP", &e));
    }
    else
    {
        // The driver absorbed the fault (a retried or redundant write): the
        // file must then be complete.
        EXPECT_TRUE(Matches(v, "SHOT0002.BMP", f));
    }
    EXPECT_TRUE(Matches(v, "SHOT0001.BMP", keep));
}

// E-U37: the read-back check sees a corrupted pixel byte and a corrupted
// header byte, not just the size.
void TestReadBackComparesBytes()
{
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    const Frame f = MakeFrame(4, 4, 7); // the self-test's 4x4 shape: 118 bytes
    REQUIRE(WriteBmp(v, "SHOTTEST.BMP", f));
    EXPECT_TRUE(Matches(v, "SHOTTEST.BMP", f));

    DirEntry e{};
    REQUIRE(Fat32LookupPath(v, "SHOTTEST.BMP", &e));
    REQUIRE(e.size_bytes == kHeaderBytes + 64u && e.first_cluster >= 2);
    const std::size_t base = static_cast<std::size_t>(ClusterLba(v, e.first_cluster)) * kSectorBytes;

    // One pixel byte flipped on the media: same size, different image.
    const std::size_t pixel_off = base + kHeaderBytes + 37u;
    g_disk[pixel_off] ^= 0x40u;
    DirEntry same{};
    REQUIRE(Fat32LookupPath(v, "SHOTTEST.BMP", &same));
    EXPECT_EQ(same.size_bytes, e.size_bytes);
    EXPECT_FALSE(Matches(v, "SHOTTEST.BMP", f));
    g_disk[pixel_off] ^= 0x40u;
    EXPECT_TRUE(Matches(v, "SHOTTEST.BMP", f));

    // One header byte flipped.
    g_disk[base + 20u] ^= 0x01u;
    EXPECT_FALSE(Matches(v, "SHOTTEST.BMP", f));
    g_disk[base + 20u] ^= 0x01u;

    // A different frame of the same size does not match either.
    const Frame g = MakeFrame(4, 4, 8);
    EXPECT_FALSE(Matches(v, "SHOTTEST.BMP", g));
    // A missing file does not match.
    EXPECT_FALSE(Matches(v, "SHOTNONE.BMP", f));
}

} // namespace

int main()
{
    TestParseShotName();
    TestIndexScanSeesWholeRoot();
    TestIndexScanFailsClosedOnReadError();
    TestCollisionKeepsExistingFile();
    TestMultiChunkRoundTrip();
    TestFailedAppendRemovesOwnPartialFile();
    TestReadBackComparesBytes();
    (void)Fat32Shutdown();
    return duetos_host_test::finish_main("lg_apps_screenshot");
}
