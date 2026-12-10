// Hosted ASan + UBSan tests for the page-cache identity of FAT32 files
// (Fix A3): kernel/mm/page_cache.cpp compiled verbatim against a fake frame
// world, the real kernel/fs/fat32_{dir,lookup,read,write,create}.cpp over a
// RAM disk, and fs/page_cache_identity.h. A FAT32 file is keyed by its
// directory-slot position + slot generation; keying by (volume, first
// cluster) aliased a file whose chain was freed (truncate to 0, delete) with
// whichever file reused the cluster, and re-keyed an empty file when its
// first write allocated a chain.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "core/panic.h"
#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "fs/win32_fat32_holds.h"
#include "fs/win32_file_access.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/page_cache.h"
#include "mm/page_cache_core.h"
#include "mm/page_ref.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <utility>
#include <vector>

using namespace duetos;

namespace
{
constexpr u32 kSectorBytes = 512;

struct RamDisk
{
    std::vector<u8> bytes;
    u32 sector_count = 0;
};
RamDisk g_disk;
std::recursive_mutex g_fat32_mutex;

struct FrameWorld
{
    std::map<u64, std::unique_ptr<u8[]>> frames;
    std::map<u64, u32> sharers;
    u64 next = 0x100000;
};
FrameWorld g_frames;

void PutLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}
} // namespace

// ---------------------------------------------------------------------------
// Shims: block device, heap, log, panic, scheduler mutex, frames, page refs,
// FAT32 internal helpers (as tests/host/test_fat32_lfn_mkdir.cpp).
// ---------------------------------------------------------------------------

namespace duetos::drivers::storage
{
i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    if (handle != 0 || buf == nullptr || lba > g_disk.sector_count || count > g_disk.sector_count - lba)
        return -1;
    std::memcpy(buf, &g_disk.bytes[static_cast<std::size_t>(lba) * kSectorBytes],
                static_cast<std::size_t>(count) * kSectorBytes);
    return 0;
}
i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (handle != 0 || buf == nullptr || lba > g_disk.sector_count || count > g_disk.sector_count - lba)
        return -1;
    std::memcpy(&g_disk.bytes[static_cast<std::size_t>(lba) * kSectorBytes], buf,
                static_cast<std::size_t>(count) * kSectorBytes);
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

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "PANIC %s: %s\n", sub, msg);
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64 val)
{
    std::fprintf(stderr, "PANIC %s: %s %llx\n", sub, msg, static_cast<unsigned long long>(val));
    std::abort();
}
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

namespace duetos::sched
{
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
} // namespace duetos::sched

// fs/win32_fat32_holds.cpp's leaf spinlock.
std::mutex g_spin_backing;
namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_spin_backing.lock();
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_spin_backing.unlock();
}
} // namespace duetos::sync

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::calloc(1, static_cast<std::size_t>(bytes == 0 ? 1 : bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
core::Result<PhysAddr> AllocateFrame()
{
    const u64 pa = g_frames.next;
    g_frames.next += kPageSize;
    g_frames.frames[pa] = std::make_unique<u8[]>(kPageSize);
    g_frames.sharers[pa] = 0;
    return pa;
}
void FreeFrame(PhysAddr frame)
{
    g_frames.frames.erase(frame);
    g_frames.sharers.erase(frame);
}
void* PhysToVirt(PhysAddr phys)
{
    auto it = g_frames.frames.find(phys & ~(kPageSize - 1));
    return it == g_frames.frames.end() ? nullptr : it->second.get() + (phys & (kPageSize - 1));
}
bool PageRefShare(PhysAddr frame)
{
    ++g_frames.sharers[frame];
    return true;
}
void PageRefRelease(PhysAddr frame)
{
    auto it = g_frames.sharers.find(frame);
    if (it == g_frames.sharers.end())
        return;
    if (it->second == 0)
    {
        FreeFrame(frame);
        return;
    }
    --it->second;
}
u32 PageRefSharers(PhysAddr frame)
{
    auto it = g_frames.sharers.find(frame);
    return it == g_frames.sharers.end() ? 0u : it->second;
}
} // namespace duetos::mm

namespace duetos::fs::fat32::internal
{
u8 g_scratch[4096] = {};

Fat32Guard::Fat32Guard() : owns_(true)
{
    g_fat32_mutex.lock();
}
Fat32Guard::~Fat32Guard()
{
    if (owns_)
        g_fat32_mutex.unlock();
}
void VZero(void* p, u64 n)
{
    std::memset(p, 0, static_cast<std::size_t>(n));
}
void CopyEntry(DirEntry& dst, const DirEntry& src)
{
    std::memcpy(&dst, &src, sizeof(DirEntry));
}
u16 LeU16(const u8* p)
{
    return static_cast<u16>(p[0] | (static_cast<u16>(p[1]) << 8));
}
u32 LeU32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}
bool ReadSector(u32 handle, u64 lba)
{
    return drivers::storage::BlockDeviceRead(handle, lba, 1, g_scratch) == 0;
}
bool ReadCluster(const Volume& v, u32 cluster)
{
    if (cluster < 2)
        return false;
    const u64 lba = static_cast<u64>(v.data_start_sector) + static_cast<u64>(cluster - 2) * v.sectors_per_cluster;
    return drivers::storage::BlockDeviceRead(v.block_handle, lba, v.sectors_per_cluster, g_scratch) == 0;
}
void Fat32InvalidateFatCache()
{
    Fat32InvalidateClusterCursorCache();
}
u32 ReadFatEntry(const Volume& v, u32 cluster)
{
    const u64 byte_off = static_cast<u64>(cluster) * 4;
    const u64 lba = static_cast<u64>(v.reserved_sectors) + byte_off / v.bytes_per_sector;
    if (!ReadSector(v.block_handle, lba))
        return 0x0FFFFFFFu;
    return LeU32(g_scratch + byte_off % v.bytes_per_sector) & 0x0FFFFFFFu;
}
} // namespace duetos::fs::fat32::internal

#include "../../kernel/mm/page_cache.cpp"

// Included after the page cache so its inline note helpers see the real
// PageCacheNoteFile* definitions.
#include "page_cache_identity_probe.h"

namespace
{
using namespace duetos::mm;
namespace fat32 = duetos::fs::fat32;

constexpr u32 kVolumeIndex = 0;

// A clean FAT32 volume of `data_clusters` 512-byte clusters on g_disk.
fat32::Volume MakeVolume(u32 data_clusters)
{
    constexpr u32 kReserved = 32;
    constexpr u32 kNumFats = 2;
    constexpr u32 kRootCluster = 2;
    const u32 fat_size_sectors = ((data_clusters + 2) * 4 + kSectorBytes - 1) / kSectorBytes;
    const u32 data_start = kReserved + kNumFats * fat_size_sectors;
    const u32 total_sectors = data_start + data_clusters;
    g_disk.bytes.assign(static_cast<std::size_t>(total_sectors) * kSectorBytes, 0);
    g_disk.sector_count = total_sectors;
    for (u32 copy = 0; copy < kNumFats; ++copy)
    {
        const std::size_t fat_off = static_cast<std::size_t>(kReserved + copy * fat_size_sectors) * kSectorBytes;
        PutLe32(&g_disk.bytes[fat_off + 0], 0x0FFFFFF8u);
        PutLe32(&g_disk.bytes[fat_off + 4], 0x0FFFFFFFu);
        PutLe32(&g_disk.bytes[fat_off + kRootCluster * 4], 0x0FFFFFFFu);
    }
    fat32::Volume v{};
    v.block_handle = 0;
    v.bytes_per_sector = kSectorBytes;
    v.sectors_per_cluster = 1;
    v.reserved_sectors = kReserved;
    v.num_fats = kNumFats;
    v.fat_size_sectors = fat_size_sectors;
    v.total_sectors = total_sectors;
    v.root_cluster = kRootCluster;
    v.data_start_sector = data_start;
    v.volume_id = fat32::kDuetOsVolumeId;
    std::memcpy(v.volume_label, "DUETOS     ", 12);
    v.read_only = false;
    v.root_entry_count = 0;
    fat32::internal::Fat32InvalidateFatCache();
    fat32::internal::Fat32InvalidatePathCache();
    return v;
}

// Mapping backend: reads the file the path names NOW (as the kernel's
// FileCtxRead does after its live-entry check).
struct MapCtx
{
    const fat32::Volume* v;
    const char* path;
};

template <typename... Extra> i64 MapRead(void* ctx, u64 off, void* dst, u64 len, Extra...)
{
    auto* c = static_cast<MapCtx*>(ctx);
    fat32::DirEntry e{};
    if (!fat32::Fat32LookupPath(c->v, c->path, &e))
        return 0;
    return fat32::Fat32ReadAt(c->v, &e, off, dst, len);
}

template <typename... Extra> i64 MapWrite(void*, u64, const void*, u64 len, Extra...)
{
    return static_cast<i64>(len);
}

void MapDestroy(void*) {}

constexpr PageCacheFileOps kMapOps = {&MapRead, &MapWrite, &MapDestroy};

// First byte of page 0 of `f`, or -1 if the page cannot be mapped.
int FirstByte(PageCacheFile* f, PhysAddr* frame_out)
{
    bool cached = false;
    PhysAddr frame = kNullFrame;
    if (PageCacheGetPage(f, 0, true, &frame, &cached) != PageCacheGetStatus::Ok)
        return -1;
    *frame_out = frame;
    const auto* p = static_cast<const u8*>(PhysToVirt(frame));
    return p == nullptr ? -1 : p[0];
}

bool CreateFilled(const fat32::Volume& v, const char* path, u8 fill, u64 len)
{
    std::vector<u8> buf(len, fill);
    return fat32::Fat32CreateAtPath(&v, path, buf.data(), len) >= 0;
}

// Truncate-to-0 frees the chain; another file then gets the same cluster.
// The mapping of the new file must read the new bytes, never the first
// file's cached page.
void TestTruncateToZeroThenClusterReuse()
{
    // Clusters 2..9: root dir + A + six fillers fill the volume, so the
    // cluster A frees is the only one B can get.
    fat32::Volume v = MakeVolume(8);
    EXPECT_TRUE(CreateFilled(v, "/A.BIN", 'A', kSectorBytes));
    char filler[] = "/F0.BIN";
    for (char i = '1'; i <= '6'; ++i)
    {
        filler[2] = i;
        EXPECT_TRUE(CreateFilled(v, filler, 'F', kSectorBytes));
    }
    fat32::DirEntry a{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/A.BIN", &a));

    static MapCtx a_ctx{&v, "/A.BIN"};
    const PageCacheFileIdentity a_id = a3probe::Fat32Id(kVolumeIndex, a, "/A.BIN");
    PageCacheFile* fa = PageCacheFileOpen(a_id, a.size_bytes, &kMapOps, &a_ctx);
    EXPECT_TRUE(fa != nullptr);
    PhysAddr fa_page = kNullFrame;
    EXPECT_EQ(FirstByte(fa, &fa_page), static_cast<int>('A')); // A stays mapped

    EXPECT_TRUE(fat32::Fat32TruncateAtPath(&v, "/A.BIN", 0) >= 0);
    a3probe::Fat32NoteTruncate(kVolumeIndex, a, "/A.BIN", 0);

    EXPECT_TRUE(CreateFilled(v, "/B.BIN", 'B', kSectorBytes));
    fat32::DirEntry b{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/B.BIN", &b));
    EXPECT_EQ(b.first_cluster, a.first_cluster); // precondition: cluster reused

    static MapCtx b_ctx{&v, "/B.BIN"};
    const PageCacheFileIdentity b_id = a3probe::Fat32Id(kVolumeIndex, b, "/B.BIN");
    EXPECT_FALSE(a3probe::IdEq(a_id, b_id));
    PageCacheFile* fb = PageCacheFileOpen(b_id, b.size_bytes, &kMapOps, &b_ctx);
    EXPECT_TRUE(fb != nullptr);
    EXPECT_TRUE(fb != fa);
    PhysAddr fb_page = kNullFrame;
    EXPECT_EQ(FirstByte(fb, &fb_page), static_cast<int>('B'));

    if (fb_page != kNullFrame)
        PageRefRelease(fb_page);
    if (fb != nullptr)
        PageCacheFileRelease(fb);
    if (fa_page != kNullFrame)
        PageRefRelease(fa_page);
    if (fa != nullptr)
        PageCacheFileRelease(fa);
}

// Delete + create reuses both the directory slot and the cluster: the slot
// generation tells the two incarnations apart.
void TestDeleteRecreateSameSlotAndCluster()
{
    // Clusters 2..4: root dir + C + G.
    fat32::Volume v = MakeVolume(3);
    EXPECT_TRUE(CreateFilled(v, "/C.BIN", 'C', kSectorBytes));
    EXPECT_TRUE(CreateFilled(v, "/G.BIN", 'G', kSectorBytes));
    fat32::DirEntry c{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/C.BIN", &c));

    static MapCtx c_ctx{&v, "/C.BIN"};
    const PageCacheFileIdentity c_id = a3probe::Fat32Id(kVolumeIndex, c, "/C.BIN");
    PageCacheFile* fc = PageCacheFileOpen(c_id, c.size_bytes, &kMapOps, &c_ctx);
    EXPECT_TRUE(fc != nullptr);
    PhysAddr fc_page = kNullFrame;
    EXPECT_EQ(FirstByte(fc, &fc_page), static_cast<int>('C'));

    EXPECT_TRUE(fat32::Fat32DeleteAtPath(&v, "/C.BIN"));
    EXPECT_TRUE(CreateFilled(v, "/D.BIN", 'D', kSectorBytes));
    fat32::DirEntry d{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/D.BIN", &d));
    EXPECT_EQ(d.first_cluster, c.first_cluster); // precondition: cluster reused
#if defined(DUETOS_PAGE_CACHE_IDENTITY_GENERATIONS)
    EXPECT_EQ(d.slot_pos, c.slot_pos); // precondition: directory slot reused
    EXPECT_TRUE(d.slot_gen != c.slot_gen);
#endif

    static MapCtx d_ctx{&v, "/D.BIN"};
    const PageCacheFileIdentity d_id = a3probe::Fat32Id(kVolumeIndex, d, "/D.BIN");
    EXPECT_FALSE(a3probe::IdEq(c_id, d_id));
    PageCacheFile* fd = PageCacheFileOpen(d_id, d.size_bytes, &kMapOps, &d_ctx);
    EXPECT_TRUE(fd != nullptr);
    EXPECT_TRUE(fd != fc);
    PhysAddr fd_page = kNullFrame;
    EXPECT_EQ(FirstByte(fd, &fd_page), static_cast<int>('D'));

    if (fd_page != kNullFrame)
        PageRefRelease(fd_page);
    if (fd != nullptr)
        PageCacheFileRelease(fd);
    if (fc_page != kNullFrame)
        PageRefRelease(fc_page);
    if (fc != nullptr)
        PageCacheFileRelease(fc);
}

// An empty file (no first cluster) is mapped, then grown by write(2): the
// write allocates its chain, and the write note must still reach the
// mapping (one identity for the file across the growth).
void TestEmptyFileGrowsWhileMapped()
{
    fat32::Volume v = MakeVolume(16);
    EXPECT_TRUE(fat32::Fat32CreateAtPath(&v, "/E.BIN", nullptr, 0) >= 0);
    fat32::DirEntry e0{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/E.BIN", &e0));
    EXPECT_EQ(e0.first_cluster, 0u); // precondition: empty, no chain

    static MapCtx e_ctx{&v, "/E.BIN"};
    const PageCacheFileIdentity e_id = a3probe::Fat32Id(kVolumeIndex, e0, "/E.BIN");
    PageCacheFile* fe = PageCacheFileOpen(e_id, 0, &kMapOps, &e_ctx);
    EXPECT_TRUE(fe != nullptr);

    const char hello[] = "HELLO";
    EXPECT_EQ(fat32::Fat32WriteAtPath(&v, "/E.BIN", 0, hello, 5), 5);
    fat32::DirEntry e1{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/E.BIN", &e1));
    EXPECT_TRUE(e1.first_cluster >= 2u); // the write allocated the chain
    // The write path names the file by its post-write entry.
    a3probe::Fat32NoteWrite(kVolumeIndex, e1, "/E.BIN", 0, hello, 5);

    EXPECT_TRUE(a3probe::IdEq(e_id, a3probe::Fat32Id(kVolumeIndex, e1, "/E.BIN")));
    if (fe != nullptr)
    {
        EXPECT_EQ(PageCacheFileSize(fe), 5u);
        PhysAddr page = kNullFrame;
        EXPECT_EQ(FirstByte(fe, &page), static_cast<int>('H'));
        if (page != kNullFrame)
            PageRefRelease(page);
        PageCacheFileRelease(fe);
    }
}

#if defined(DUETOS_PAGE_CACHE_IDENTITY_GENERATIONS)
// Log rotation (`: > file` / O_TRUNC while a writer holds another fd):
// truncate to 0 keeps the file's identity. A second description and an
// existing mapping keep working and see the new size and bytes -- never
// EIO -- while the freed cluster goes to another file and the file regrows
// into a new chain. The other file never aliases it.
void TestTruncateToZeroKeepsOtherDescriptionsAndRegrows()
{
    // Clusters 2..4: root dir + L (log) + one filler fill the volume, so the
    // cluster L frees is the only one another file can get.
    fat32::Volume v = MakeVolume(3);
    EXPECT_TRUE(CreateFilled(v, "/L.LOG", 'O', kSectorBytes));
    EXPECT_TRUE(CreateFilled(v, "/H.BIN", 'H', kSectorBytes));
    fat32::DirEntry at_open{}; // what both fds recorded at open
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/L.LOG", &at_open));

    static MapCtx l_ctx{&v, "/L.LOG"};
    const PageCacheFileIdentity l_id = a3probe::Fat32Id(kVolumeIndex, at_open, "/L.LOG");
    PageCacheFile* fl = PageCacheFileOpen(l_id, at_open.size_bytes, &kMapOps, &l_ctx);
    EXPECT_TRUE(fl != nullptr);
    PhysAddr fl_page = kNullFrame;
    EXPECT_EQ(FirstByte(fl, &fl_page), static_cast<int>('O'));
    if (fl_page != kNullFrame)
        PageRefRelease(fl_page);

    // fd 1: O_TRUNC / ftruncate(0).
    EXPECT_TRUE(fat32::Fat32TruncateAtPath(&v, "/L.LOG", 0) >= 0);
    a3probe::Fat32NoteTruncate(kVolumeIndex, at_open, "/L.LOG", 0);
    // Another file takes the freed cluster.
    EXPECT_TRUE(CreateFilled(v, "/G.BIN", 'G', kSectorBytes));
    fat32::DirEntry g{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/G.BIN", &g));
    EXPECT_EQ(g.first_cluster, at_open.first_cluster); // precondition: cluster reused

    // fd 2 (the other description) after the truncate: same file, size 0.
    fat32::DirEntry fd2{};
    EXPECT_TRUE(duetos::fs::Fat32LiveEntryFor(&v, "/L.LOG", at_open.slot_pos, at_open.slot_gen, &fd2));
    EXPECT_EQ(fd2.size_bytes, 0u);

    // The log writer regrows the file into a new chain (its old cluster went
    // to G; free the filler's so there is room).
    EXPECT_TRUE(fat32::Fat32DeleteAtPath(&v, "/H.BIN"));
    std::vector<u8> fresh(100, 'N');
    EXPECT_EQ(fat32::Fat32WriteAtPath(&v, "/L.LOG", 0, fresh.data(), fresh.size()), 100);
    fat32::DirEntry grown{};
    EXPECT_TRUE(duetos::fs::Fat32LiveEntryFor(&v, "/L.LOG", at_open.slot_pos, at_open.slot_gen, &grown));
    a3probe::Fat32NoteWrite(kVolumeIndex, grown, "/L.LOG", 0, fresh.data(), fresh.size());
    EXPECT_TRUE(grown.first_cluster >= 2u && grown.first_cluster != g.first_cluster);

    // fd 2 reads the new content through the live chain, no EIO.
    u8 buf[100] = {};
    EXPECT_EQ(fat32::Fat32ReadAt(&v, &grown, 0, buf, sizeof(buf)), 100);
    EXPECT_EQ(buf[0], static_cast<u8>('N'));
    EXPECT_EQ(buf[99], static_cast<u8>('N'));

    // One identity across truncate + regrow; G is another file.
    EXPECT_TRUE(a3probe::IdEq(l_id, a3probe::Fat32Id(kVolumeIndex, grown, "/L.LOG")));
    const PageCacheFileIdentity g_id = a3probe::Fat32Id(kVolumeIndex, g, "/G.BIN");
    EXPECT_FALSE(a3probe::IdEq(l_id, g_id));
    if (fl != nullptr)
    {
        // The existing mapping follows the file: new size, new bytes.
        EXPECT_EQ(PageCacheFileSize(fl), 100u);
        PhysAddr page = kNullFrame;
        EXPECT_EQ(FirstByte(fl, &page), static_cast<int>('N'));
        if (page != kNullFrame)
            PageRefRelease(page);
    }
    static MapCtx g_ctx{&v, "/G.BIN"};
    PageCacheFile* fg = PageCacheFileOpen(g_id, g.size_bytes, &kMapOps, &g_ctx);
    EXPECT_TRUE(fg != nullptr && fg != fl);
    PhysAddr fg_page = kNullFrame;
    EXPECT_EQ(FirstByte(fg, &fg_page), static_cast<int>('G'));
    if (fg_page != kNullFrame)
        PageRefRelease(fg_page);
    if (fg != nullptr)
        PageCacheFileRelease(fg);
    if (fl != nullptr)
        PageCacheFileRelease(fl);
}
#endif

// Review cycle 3 F1: ftruncate / O_TRUNC check the file identity and truncate
// under ONE volume hold (Fat32TruncateChecked). Before, a caller checked
// identity, released the volume, then truncated by path: a delete + recreate
// in that gap truncated the replacement, and the caller then reported EIO
// for a truncate that had already been applied.
void TestTruncateCheckedIdentity()
{
    using fat32::Fat32CheckedStatus;
    fat32::Volume v = MakeVolume(8);
    EXPECT_TRUE(CreateFilled(v, "/T.BIN", 'T', kSectorBytes));
    EXPECT_TRUE(fat32::Fat32MkdirAtPath(&v, "/SUB"));
    fat32::DirEntry opened{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/T.BIN", &opened));

    // Identity matches: applied, with the pre- and post-truncate entries.
    fat32::DirEntry before{};
    fat32::DirEntry after{};
    EXPECT_TRUE(fat32::Fat32TruncateChecked(&v, "/T.BIN", opened.slot_pos, opened.slot_gen, 100, &before, &after) ==
                Fat32CheckedStatus::Ok);
    EXPECT_EQ(before.size_bytes, kSectorBytes);
    EXPECT_EQ(after.size_bytes, 100u);
    EXPECT_EQ(after.slot_pos, opened.slot_pos);
    EXPECT_EQ(after.slot_gen, opened.slot_gen);
    fat32::DirEntry live{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/T.BIN", &live));
    EXPECT_EQ(live.size_bytes, 100u);

    // The file the descriptor names is deleted and another file takes its
    // name and directory slot: Stale, and the replacement is NOT truncated.
    EXPECT_TRUE(fat32::Fat32DeleteAtPath(&v, "/T.BIN"));
    EXPECT_TRUE(CreateFilled(v, "/T.BIN", 'R', kSectorBytes));
    fat32::DirEntry repl{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/T.BIN", &repl));
    EXPECT_EQ(repl.slot_pos, opened.slot_pos); // precondition: slot reused
    EXPECT_TRUE(repl.slot_gen != opened.slot_gen);
    fat32::DirEntry untouched_out{};
    untouched_out.size_bytes = 0xABCDu;
    EXPECT_TRUE(fat32::Fat32TruncateChecked(&v, "/T.BIN", opened.slot_pos, opened.slot_gen, 0, nullptr,
                                            &untouched_out) == Fat32CheckedStatus::Stale);
    EXPECT_EQ(untouched_out.size_bytes, 0xABCDu); // no post-state on Stale
    fat32::DirEntry still{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/T.BIN", &still));
    EXPECT_EQ(still.size_bytes, kSectorBytes);
    u8 first = 0;
    EXPECT_EQ(fat32::Fat32ReadAt(&v, &still, 0, &first, 1), 1);
    EXPECT_EQ(first, static_cast<u8>('R'));

    // A missing path or a directory is Stale (caller maps to ENOENT/EISDIR).
    EXPECT_TRUE(fat32::Fat32TruncateChecked(&v, "/NONE.BIN", 0, 0, 0, nullptr, nullptr) == Fat32CheckedStatus::Stale);
    EXPECT_TRUE(fat32::Fat32TruncateChecked(&v, "/SUB", 0, 0, 0, nullptr, nullptr) == Fat32CheckedStatus::Stale);

    // slot_pos == 0 (path-based truncate(2)): no identity check.
    EXPECT_TRUE(fat32::Fat32TruncateChecked(&v, "/T.BIN", 0, 0, 0, nullptr, &after) == Fat32CheckedStatus::Ok);
    EXPECT_EQ(after.size_bytes, 0u);
    EXPECT_EQ(after.first_cluster, 0u);
}

// Review cycle 3 F2: POSIX semantics for FAT32 files open across rename /
// unlink. Holders are discovered through an identity probe; this one stands
// in for the kernel's (Linux open file descriptions + mappings).
std::vector<std::pair<u64, u64>> g_held;

bool TestHeldProbe(u64 pos, u64 gen)
{
    for (const auto& h : g_held)
        if (h.first == pos && h.second == gen)
            return true;
    return false;
}

// rename(2) of an open file: the open description keeps working on the SAME
// file under its new name (reads, appends, truncates by identity; no path
// walk), a new file at the old name is a different file, and the forward is
// dropped once nothing holds the old identity.
void TestRenameRetargetsOpenDescription()
{
    EXPECT_TRUE(fat32::Fat32RegisterIdentityProbe(&TestHeldProbe));
    fat32::Volume v = MakeVolume(16);
    EXPECT_TRUE(CreateFilled(v, "/R.BIN", 'R', 600)); // two clusters
    fat32::DirEntry opened{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/R.BIN", &opened));
    g_held.assign(1, {opened.slot_pos, opened.slot_gen});

    EXPECT_TRUE(fat32::Fat32RenameAtPath(&v, "/R.BIN", "/S.BIN"));
    fat32::DirEntry gone{};
    EXPECT_FALSE(fat32::Fat32LookupPath(&v, "/R.BIN", &gone));
    fat32::DirEntry renamed{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/S.BIN", &renamed));
    EXPECT_EQ(renamed.size_bytes, 600u);
    EXPECT_EQ(renamed.first_cluster, opened.first_cluster); // chain moved, not copied

    // The descriptor resolves its file by identity (what read/write use),
    // even though its open-time path names nothing now.
    fat32::DirEntry live{};
    EXPECT_TRUE(duetos::fs::Fat32LiveEntryFor(&v, "/R.BIN", opened.slot_pos, opened.slot_gen, &live));
    EXPECT_EQ(live.size_bytes, 600u);
    EXPECT_EQ(live.first_cluster, opened.first_cluster);
    EXPECT_EQ(live.slot_pos, opened.slot_pos); // holders keep one identity
    u8 b = 0;
    EXPECT_EQ(fat32::Fat32ReadAt(&v, &live, 599, &b, 1), 1);
    EXPECT_EQ(b, static_cast<u8>('R'));

    // Append + truncate through the descriptor land on the renamed file.
    EXPECT_EQ(fat32::Fat32AppendAtSlot(&v, opened.slot_pos, opened.slot_gen, "XYZ", 3), 3);
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/S.BIN", &renamed));
    EXPECT_EQ(renamed.size_bytes, 603u);
    u8 tail[3] = {};
    EXPECT_EQ(fat32::Fat32ReadAt(&v, &renamed, 600, tail, 3), 3);
    EXPECT_EQ(tail[2], static_cast<u8>('Z'));
    EXPECT_EQ(fat32::Fat32TruncateAtSlot(&v, opened.slot_pos, opened.slot_gen, 10), 10);
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/S.BIN", &renamed));
    EXPECT_EQ(renamed.size_bytes, 10u);

    // A new file at the old name is another file: the descriptor still names
    // the renamed one.
    EXPECT_TRUE(CreateFilled(v, "/R.BIN", 'N', 5));
    EXPECT_TRUE(fat32::Fat32EntryAtSlot(&v, opened.slot_pos, opened.slot_gen, &live));
    EXPECT_EQ(live.size_bytes, 10u);

    // A second rename while still open keeps it resolvable (single hop).
    EXPECT_TRUE(fat32::Fat32RenameAtPath(&v, "/S.BIN", "/T.BIN"));
    EXPECT_TRUE(fat32::Fat32EntryAtSlot(&v, opened.slot_pos, opened.slot_gen, &live));
    EXPECT_EQ(live.size_bytes, 10u);

    // Last holder gone: the forward is dropped; T.BIN itself is intact.
    g_held.clear();
    fat32::Fat32ReapUnreferenced(&v);
    EXPECT_FALSE(fat32::Fat32EntryAtSlot(&v, opened.slot_pos, opened.slot_gen, &live));
    fat32::DirEntry t{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/T.BIN", &t));
    EXPECT_EQ(t.size_bytes, 10u);
    EXPECT_TRUE(fat32::Fat32EntryAtSlot(&v, t.slot_pos, t.slot_gen, &live));
}

// unlink(2) of an open file: the record goes, the chain stays (an orphan)
// until the last holder is gone; the descriptor keeps reading / resizing
// it, nobody else can get its clusters meanwhile, and the reaper frees them
// after the last close.
void TestUnlinkKeepsOpenFileUntilLastClose()
{
    EXPECT_TRUE(fat32::Fat32RegisterIdentityProbe(&TestHeldProbe));
    // Clusters 2..5: root dir + U + two free.
    fat32::Volume v = MakeVolume(4);
    EXPECT_TRUE(CreateFilled(v, "/U.BIN", 'U', kSectorBytes));
    fat32::DirEntry opened{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/U.BIN", &opened));
    g_held.assign(1, {opened.slot_pos, opened.slot_gen});

    EXPECT_TRUE(fat32::Fat32DeleteAtPath(&v, "/U.BIN"));
    fat32::DirEntry gone{};
    EXPECT_FALSE(fat32::Fat32LookupPath(&v, "/U.BIN", &gone));
    fat32::DirEntry live{};
    EXPECT_TRUE(duetos::fs::Fat32LiveEntryFor(&v, "/U.BIN", opened.slot_pos, opened.slot_gen, &live));
    EXPECT_EQ(live.size_bytes, kSectorBytes);
    EXPECT_EQ(live.first_cluster, opened.first_cluster);
    u8 b = 0;
    EXPECT_EQ(fat32::Fat32ReadAt(&v, &live, 0, &b, 1), 1);
    EXPECT_EQ(b, static_cast<u8>('U'));

    // The two free clusters go to A; U's cluster is NOT free, so B fails.
    EXPECT_TRUE(CreateFilled(v, "/A.BIN", 'A', 2 * kSectorBytes));
    EXPECT_FALSE(CreateFilled(v, "/B.BIN", 'B', kSectorBytes));
    // The orphan still resizes through its descriptor.
    EXPECT_EQ(fat32::Fat32TruncateAtSlot(&v, opened.slot_pos, opened.slot_gen, 100), 100);
    EXPECT_TRUE(fat32::Fat32EntryAtSlot(&v, opened.slot_pos, opened.slot_gen, &live));
    EXPECT_EQ(live.size_bytes, 100u);

    // Last close: the chain is freed and the identity is gone.
    g_held.clear();
    fat32::Fat32ReapUnreferenced(&v);
    EXPECT_FALSE(fat32::Fat32EntryAtSlot(&v, opened.slot_pos, opened.slot_gen, &live));
    EXPECT_TRUE(CreateFilled(v, "/B.BIN", 'B', kSectorBytes));

    // Not referenced at unlink: freed at once (no orphan).
    fat32::DirEntry bb{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/B.BIN", &bb));
    EXPECT_TRUE(fat32::Fat32DeleteAtPath(&v, "/B.BIN"));
    EXPECT_FALSE(fat32::Fat32EntryAtSlot(&v, bb.slot_pos, bb.slot_gen, &live));
    EXPECT_TRUE(CreateFilled(v, "/C.BIN", 'C', kSectorBytes));
}

// ---------------------------------------------------------------------------
// Win32 handles as FAT32 holders (fs/win32_fat32_holds.h). The publish /
// detach choke points of the per-process Win32 file table call
// Win32Fat32HoldAcquire / Release with the row's identity and share mode;
// DeleteFile / MoveFile route through Win32Fat32{Delete,Rename}Checked.
// Before the fix Win32 handles were not probed: a file held only by them was
// deleted / moved outright and the handles failed closed, and no share mode
// was honoured.
// ---------------------------------------------------------------------------

namespace win32fs = duetos::fs;
using win32fs::Win32Fat32MutateResult;

constexpr u32 kShareReadWrite = win32fs::kWin32FileShareTracked | win32fs::kFileShareRead | win32fs::kFileShareWrite;
constexpr u32 kShareAll = kShareReadWrite | win32fs::kFileShareDelete;

void RegisterWin32Probe()
{
    EXPECT_TRUE(fat32::Fat32RegisterIdentityProbe(&win32fs::Win32Fat32HeldByHandle));
}

// SYS_FILE_OPEN decode: rsi bit 30 says r10 carries dwShareMode.
void TestWin32ShareModeDecode()
{
    EXPECT_EQ(win32fs::Win32FileShareFromOpenArgs(12, 7), 0u); // legacy: untracked
    EXPECT_EQ(win32fs::Win32FileShareFromOpenArgs(12 | win32fs::kFileOpenShareModePresent, 0x107),
              win32fs::kWin32FileShareTracked | 7u); // undefined bits dropped
    EXPECT_EQ(win32fs::Win32FileShareFromOpenArgs(win32fs::kFileOpenShareModePresent, 0),
              win32fs::kWin32FileShareTracked);
    EXPECT_TRUE(win32fs::Win32FileShareAllowsDelete(0));
    EXPECT_FALSE(win32fs::Win32FileShareAllowsDelete(kShareReadWrite));
    EXPECT_TRUE(win32fs::Win32FileShareAllowsDelete(kShareAll));
    EXPECT_FALSE(win32fs::Win32FileShareAllowsDelete(win32fs::kWin32FileShareTracked));
    const u64 rsi = 42 | win32fs::kFileOpenAccessPresent | win32fs::kFileOpenShareModePresent;
    EXPECT_EQ(win32fs::Win32FileOpenPathCap(rsi), 42u);
}

// DeleteFile / MoveFile of a file with a Win32 handle lacking
// FILE_SHARE_DELETE fail with a sharing violation and change nothing; after
// the handle closes they succeed.
void TestWin32NoShareDeleteRefusesDeleteAndMove()
{
    RegisterWin32Probe();
    fat32::Volume v = MakeVolume(16);
    EXPECT_TRUE(CreateFilled(v, "/W.BIN", 'W', 600));
    EXPECT_TRUE(CreateFilled(v, "/O.BIN", 'O', 10));
    fat32::DirEntry opened{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/W.BIN", &opened));
    EXPECT_TRUE(win32fs::Win32Fat32HoldAcquire(opened.slot_pos, opened.slot_gen, kShareReadWrite));

    EXPECT_TRUE(win32fs::Win32Fat32DeleteChecked(&v, "/W.BIN") == Win32Fat32MutateResult::SharingViolation);
    EXPECT_TRUE(win32fs::Win32Fat32RenameChecked(&v, "/W.BIN", "/X.BIN") == Win32Fat32MutateResult::SharingViolation);
    // Replacing it as a MoveFileEx destination is refused too.
    EXPECT_TRUE(win32fs::Win32Fat32RenameChecked(&v, "/O.BIN", "/W.BIN") == Win32Fat32MutateResult::SharingViolation);
    fat32::DirEntry still{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/W.BIN", &still));
    EXPECT_EQ(still.size_bytes, 600u);
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/O.BIN", &still));
    fat32::DirEntry none{};
    EXPECT_FALSE(fat32::Fat32LookupPath(&v, "/X.BIN", &none));

    // A second handle that does share delete does not lift the refusal.
    EXPECT_TRUE(win32fs::Win32Fat32HoldAcquire(opened.slot_pos, opened.slot_gen, kShareAll));
    EXPECT_TRUE(win32fs::Win32Fat32DeleteChecked(&v, "/W.BIN") == Win32Fat32MutateResult::SharingViolation);
    win32fs::Win32Fat32HoldRelease(opened.slot_pos, opened.slot_gen, kShareAll);

    // Missing file: an ordinary failure, not a sharing violation.
    EXPECT_TRUE(win32fs::Win32Fat32DeleteChecked(&v, "/NONE.BIN") == Win32Fat32MutateResult::Failed);

    // Last handle closed: the delete goes through and frees the chain.
    win32fs::Win32Fat32HoldRelease(opened.slot_pos, opened.slot_gen, kShareReadWrite);
    EXPECT_EQ(win32fs::Win32Fat32HoldCount(), 0u);
    EXPECT_TRUE(win32fs::Win32Fat32DeleteChecked(&v, "/W.BIN") == Win32Fat32MutateResult::Ok);
    EXPECT_FALSE(fat32::Fat32LookupPath(&v, "/W.BIN", &none));
    fat32::DirEntry live{};
    EXPECT_FALSE(fat32::Fat32EntryAtSlot(&v, opened.slot_pos, opened.slot_gen, &live));
}

// With FILE_SHARE_DELETE (or a legacy share-everything handle) DeleteFile
// unlinks the name at once and the handle keeps the file as an orphan until
// it closes; nobody else gets its clusters meanwhile.
void TestWin32ShareDeleteKeepsOrphanUntilLastClose()
{
    RegisterWin32Probe();
    // Clusters 2..5: root dir + D + two free.
    fat32::Volume v = MakeVolume(4);
    EXPECT_TRUE(CreateFilled(v, "/D.BIN", 'D', kSectorBytes));
    fat32::DirEntry opened{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/D.BIN", &opened));
    EXPECT_TRUE(win32fs::Win32Fat32HoldAcquire(opened.slot_pos, opened.slot_gen, kShareAll));
    EXPECT_TRUE(win32fs::Win32Fat32HoldAcquire(opened.slot_pos, opened.slot_gen, 0)); // legacy row

    EXPECT_TRUE(win32fs::Win32Fat32DeleteChecked(&v, "/D.BIN") == Win32Fat32MutateResult::Ok);
    fat32::DirEntry gone{};
    EXPECT_FALSE(fat32::Fat32LookupPath(&v, "/D.BIN", &gone));
    fat32::DirEntry live{};
    EXPECT_TRUE(fat32::Fat32EntryAtSlot(&v, opened.slot_pos, opened.slot_gen, &live));
    EXPECT_EQ(live.size_bytes, kSectorBytes);
    u8 b = 0;
    EXPECT_EQ(fat32::Fat32ReadAt(&v, &live, 0, &b, 1), 1);
    EXPECT_EQ(b, static_cast<u8>('D'));
    // The orphan's cluster stays allocated: only two clusters are free.
    EXPECT_TRUE(CreateFilled(v, "/A.BIN", 'A', 2 * kSectorBytes));
    EXPECT_FALSE(CreateFilled(v, "/B.BIN", 'B', kSectorBytes));
    // A new file at the old name is a different file.
    EXPECT_TRUE(fat32::Fat32DeleteAtPath(&v, "/A.BIN"));
    EXPECT_TRUE(CreateFilled(v, "/D.BIN", 'N', 4));
    EXPECT_TRUE(fat32::Fat32EntryAtSlot(&v, opened.slot_pos, opened.slot_gen, &live));
    EXPECT_EQ(live.size_bytes, kSectorBytes);

    // One handle closes: still held. The last one closes: the chain is freed
    // (CloseForProcess reaps after Detach releases the hold).
    win32fs::Win32Fat32HoldRelease(opened.slot_pos, opened.slot_gen, 0);
    fat32::Fat32ReapUnreferenced(&v);
    EXPECT_TRUE(fat32::Fat32EntryAtSlot(&v, opened.slot_pos, opened.slot_gen, &live));
    win32fs::Win32Fat32HoldRelease(opened.slot_pos, opened.slot_gen, kShareAll);
    fat32::Fat32ReapUnreferenced(&v);
    EXPECT_FALSE(fat32::Fat32EntryAtSlot(&v, opened.slot_pos, opened.slot_gen, &live));
    EXPECT_TRUE(CreateFilled(v, "/B.BIN", 'B', kSectorBytes));
}

// MoveFile with FILE_SHARE_DELETE: the handle follows the file to its new
// name (forward table). A handle without it, whose file was moved by a
// non-Win32 rename, still blocks DeleteFile of the new name.
void TestWin32HandleFollowsRename()
{
    RegisterWin32Probe();
    fat32::Volume v = MakeVolume(16);
    EXPECT_TRUE(CreateFilled(v, "/M.BIN", 'M', 600));
    fat32::DirEntry opened{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/M.BIN", &opened));
    EXPECT_TRUE(win32fs::Win32Fat32HoldAcquire(opened.slot_pos, opened.slot_gen, kShareAll));

    EXPECT_TRUE(win32fs::Win32Fat32RenameChecked(&v, "/M.BIN", "/N.BIN") == Win32Fat32MutateResult::Ok);
    fat32::DirEntry live{};
    EXPECT_TRUE(fat32::Fat32EntryAtSlot(&v, opened.slot_pos, opened.slot_gen, &live));
    EXPECT_EQ(live.size_bytes, 600u);
    EXPECT_EQ(live.first_cluster, opened.first_cluster);
    EXPECT_EQ(fat32::Fat32AppendAtSlot(&v, opened.slot_pos, opened.slot_gen, "QQ", 2), 2);
    fat32::DirEntry renamed{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/N.BIN", &renamed));
    EXPECT_EQ(renamed.size_bytes, 602u);
    win32fs::Win32Fat32HoldRelease(opened.slot_pos, opened.slot_gen, kShareAll);
    fat32::Fat32ReapUnreferenced(&v);
    EXPECT_FALSE(fat32::Fat32EntryAtSlot(&v, opened.slot_pos, opened.slot_gen, &live));

    // No FILE_SHARE_DELETE, moved by a POSIX-path rename: the handle is known
    // only by its old identity, and still blocks DeleteFile of the new name.
    EXPECT_TRUE(CreateFilled(v, "/P.BIN", 'P', 10));
    fat32::DirEntry held{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/P.BIN", &held));
    EXPECT_TRUE(win32fs::Win32Fat32HoldAcquire(held.slot_pos, held.slot_gen, kShareReadWrite));
    EXPECT_TRUE(fat32::Fat32RenameAtPath(&v, "/P.BIN", "/Q.BIN"));
    EXPECT_TRUE(fat32::Fat32EntryAtSlot(&v, held.slot_pos, held.slot_gen, &live));
    EXPECT_TRUE(win32fs::Win32Fat32DeleteChecked(&v, "/Q.BIN") == Win32Fat32MutateResult::SharingViolation);
    win32fs::Win32Fat32HoldRelease(held.slot_pos, held.slot_gen, kShareReadWrite);
    EXPECT_TRUE(win32fs::Win32Fat32DeleteChecked(&v, "/Q.BIN") == Win32Fat32MutateResult::Ok);
}

// The registry is bounded; a full table refuses the open (the caller does
// not publish the handle) and frees up again as handles close.
void TestWin32HoldRegistryBounded()
{
    for (u64 i = 0; i < win32fs::kWin32Fat32HoldCap; ++i)
        EXPECT_TRUE(win32fs::Win32Fat32HoldAcquire(0x1000 + i * 32, 77, kShareAll));
    EXPECT_FALSE(win32fs::Win32Fat32HoldAcquire(0x900000, 77, kShareAll));
    EXPECT_TRUE(win32fs::Win32Fat32HoldAcquire(0x1000, 77, kShareAll)); // same identity: refcount
    EXPECT_TRUE(win32fs::Win32Fat32HoldAcquire(0, 0, 0));               // no identity: nothing to track
    EXPECT_EQ(win32fs::Win32Fat32HoldCount(), win32fs::kWin32Fat32HoldCap);
    win32fs::Win32Fat32HoldRelease(0x1000, 77, kShareAll);
    for (u64 i = 0; i < win32fs::kWin32Fat32HoldCap; ++i)
        win32fs::Win32Fat32HoldRelease(0x1000 + i * 32, 77, kShareAll);
    EXPECT_EQ(win32fs::Win32Fat32HoldCount(), 0u);
    EXPECT_FALSE(win32fs::Win32Fat32HeldByHandle(0x1000, 77));
}

} // namespace

int main()
{
    TestTruncateToZeroThenClusterReuse();
    TestDeleteRecreateSameSlotAndCluster();
    TestEmptyFileGrowsWhileMapped();
#if defined(DUETOS_PAGE_CACHE_IDENTITY_GENERATIONS)
    TestTruncateToZeroKeepsOtherDescriptionsAndRegrows();
#endif
    TestTruncateCheckedIdentity();
    TestRenameRetargetsOpenDescription();
    TestUnlinkKeepsOpenFileUntilLastClose();
    TestWin32ShareModeDecode();
    TestWin32NoShareDeleteRefusesDeleteAndMove();
    TestWin32ShareDeleteKeepsOrphanUntilLastClose();
    TestWin32HandleFollowsRename();
    TestWin32HoldRegistryBounded();
    return duetos_host_test::finish_main("fs_fat32_page_cache_identity_wave26");
}
