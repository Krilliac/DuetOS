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
#include "proc/linux_ofd_pool.h"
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
// Outermost-hold depth of the FAT32 guard (changed only with the mutex held)
// and a one-shot hook run at every outermost hold boundary (just before an
// outermost acquire, just after an outermost release): lets a test put
// another task's operation exactly between two guard holds of one call.
int g_fat32_depth = 0;
void (*g_outer_boundary_hook)() = nullptr;

void RunOuterBoundaryHook()
{
    if (g_outer_boundary_hook == nullptr)
        return;
    void (*hook)() = g_outer_boundary_hook;
    g_outer_boundary_hook = nullptr;
    hook();
}
// Leaf-spinlock acquisitions (the Win32 hold registry's lock): marks when a
// share-mode check has run.
unsigned long g_spin_acquires = 0;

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
    ++g_spin_acquires;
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

// Host tests drive FAT32 from one thread, so the depth read before locking
// is this thread's own.
Fat32Guard::Fat32Guard() : owns_(true)
{
    if (g_fat32_depth == 0)
        RunOuterBoundaryHook();
    g_fat32_mutex.lock();
    ++g_fat32_depth;
}
Fat32Guard::~Fat32Guard()
{
    if (!owns_)
        return;
    const bool outermost = --g_fat32_depth == 0;
    g_fat32_mutex.unlock();
    if (outermost)
        RunOuterBoundaryHook();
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

// Stub of fat32.cpp's ReadFatLink over this file's FAT reader: the same
// classification (End / Next / Error for a failed read, free, reserved, bad
// or out-of-range link).
FatLink ReadFatLink(const Volume& v, u32 cluster, u32* out_next)
{
    const u64 cluster_end = (static_cast<u64>(v.total_sectors) - v.data_start_sector) / v.sectors_per_cluster + 2u;
    if (cluster < 2 || cluster >= cluster_end)
        return FatLink::Error;
    const u64 byte_off = static_cast<u64>(cluster) * 4;
    const u64 lba = static_cast<u64>(v.reserved_sectors) + byte_off / v.bytes_per_sector;
    if (!ReadSector(v.block_handle, lba))
        return FatLink::Error;
    const u32 entry = LeU32(g_scratch + byte_off % v.bytes_per_sector) & 0x0FFFFFFFu;
    if (entry >= 0x0FFFFFF8u)
        return FatLink::End;
    if (entry < 2 || entry >= cluster_end)
        return FatLink::Error;
    *out_next = entry;
    return FatLink::Next;
}
} // namespace duetos::fs::fat32::internal

// The kernel's FAT32 volume registry (fat32.cpp) is not linked here; the OFD
// release funnel resolves its volume index through this one.
const duetos::fs::fat32::Volume* g_registered_volume = nullptr;
namespace duetos::fs
{
void RamVolNodeRelease(u64) {} // FAT32 files only: ram_node_ref stays 0
} // namespace duetos::fs

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32 index)
{
    return index == 0 ? g_registered_volume : nullptr;
}
} // namespace duetos::fs::fat32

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

// Free data clusters per FAT copy 0 (one-sector clusters, see MakeVolume).
u32 FreeClusters(const fat32::Volume& v)
{
    const u32 data_clusters = v.total_sectors - v.data_start_sector;
    const std::size_t fat = static_cast<std::size_t>(v.reserved_sectors) * kSectorBytes;
    u32 n = 0;
    for (u32 c = 2; c < data_clusters + 2; ++c)
    {
        const u8* e = &g_disk.bytes[fat + static_cast<std::size_t>(c) * 4];
        const u32 val = static_cast<u32>(e[0]) | (static_cast<u32>(e[1]) << 8) | (static_cast<u32>(e[2]) << 16) |
                        (static_cast<u32>(e[3]) << 24);
        n += (val & 0x0FFFFFFFu) == 0 ? 1u : 0u;
    }
    return n;
}

// First byte of the file incarnation (`pos`, `gen`) or -1 if it is gone.
int ByteAtSlot(const fat32::Volume& v, u64 pos, u64 gen, u64 off)
{
    fat32::DirEntry live{};
    if (!fat32::Fat32EntryAtSlot(&v, pos, gen, &live))
        return -1;
    u8 b = 0;
    return fat32::Fat32ReadAt(&v, &live, off, &b, 1) == 1 ? b : -1;
}

int ByteAtPath(const fat32::Volume& v, const char* path, u64 off)
{
    fat32::DirEntry e{};
    if (!fat32::Fat32LookupPath(&v, path, &e))
        return -1;
    u8 b = 0;
    return fat32::Fat32ReadAt(&v, &e, off, &b, 1) == 1 ? b : -1;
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

// ---------------------------------------------------------------------------
// Fix lane H.
// ---------------------------------------------------------------------------

// Linux open file descriptions as FAT32 holders, through the kernel's OFD
// pool primitives (proc/linux_ofd_pool.h) on a test-owned pool.
namespace ofdpool = duetos::core::linux_ofd;
using Proc = duetos::core::Process;
constexpr u32 kTestOfdCap = 8;
ofdpool::OpenFileDescription g_test_ofds[kTestOfdCap] = {};
duetos::sync::SpinLock g_test_ofd_lock{};

bool TestOfdProbe(u64 pos, u64 gen)
{
    duetos::sync::SpinLockGuard guard(g_test_ofd_lock);
    return ofdpool::OfdReferencesFat32IdentityLocked(g_test_ofds, kTestOfdCap, pos, gen);
}

// open(2): a fresh description of `e` on backing `backing`, volume 0.
u16 TestOpenDescription(const fat32::DirEntry& e, u8 backing)
{
    Proc::LinuxFd fd{};
    fd.state = 2;
    fd.vfs_backing = backing;
    fd.vfs_volume = 0;
    fd.first_cluster = e.first_cluster;
    fd.size = e.size_bytes;
    fd.vfs_object = e.slot_pos;
    fd.vfs_generation = e.slot_gen;
    duetos::sync::SpinLockGuard guard(g_test_ofd_lock);
    return ofdpool::OfdAllocLocked(g_test_ofds, kTestOfdCap, 0, 0, fd.flags, fd.first_cluster, fd.size, fd.vfs_object,
                                   fd.vfs_generation, ofdpool::Fat32VolumeTag(fd));
}

// A process opens a file, unlinks it, writes it (growing the orphan), and
// exits WITHOUT close(): its fd table is torn down, every descriptor dropping
// its description reference through the release funnel (the path exit,
// close-on-exec, LinuxFdClose and dup2 displacement all take). The chain must
// be freed once the last reference is gone. Before the fix only close(2) of
// fd >= 3 reaped, so the chain stayed allocated until some unrelated close /
// unlink / rename on the volume.
//
// Why the funnel and not the real exit teardown: process exit closes each fd
// through ProcessRelease -> LinuxFdClose -> LinuxFdUnbind /
// LinuxFdDetachSlotLocked -> LinuxFdDetachedRelease, which also releases the
// fd's KObject handle (ipc handle table), devpts and POSIX message-queue
// state before it reaches LinuxFdReleaseOfd (a one-line call of
// ofdpool::OfdReleaseAndReap on the kernel-wide pool). None of those
// subsystems has a host fake, and no host test compiles process.cpp whole, so
// this test drives the shared header implementation every release path ends
// in (proc/linux_ofd_pool.h) with the real FAT32 code underneath.
void TestProcessExitWithoutCloseFreesUnlinkedChain()
{
    EXPECT_TRUE(fat32::Fat32RegisterIdentityProbe(&TestOfdProbe));
    // Clusters 2..6: root dir + E + three free.
    fat32::Volume v = MakeVolume(5);
    g_registered_volume = &v;
    EXPECT_TRUE(CreateFilled(v, "/E.BIN", 'E', kSectorBytes));
    fat32::DirEntry e{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/E.BIN", &e));
    const u16 d = TestOpenDescription(e, Proc::kLinuxFdBackingFat32);
    EXPECT_TRUE(d != 0);
    {
        duetos::sync::SpinLockGuard guard(g_test_ofd_lock);
        EXPECT_TRUE(ofdpool::OfdRetainLocked(g_test_ofds, kTestOfdCap, d)); // dup(fd): two fds, one description
    }
    EXPECT_EQ(FreeClusters(v), 3u);

    EXPECT_TRUE(fat32::Fat32DeleteAtPath(&v, "/E.BIN"));
    EXPECT_EQ(ByteAtSlot(v, e.slot_pos, e.slot_gen, 0), 'E');
    std::vector<u8> more(kSectorBytes, 'W');
    EXPECT_EQ(fat32::Fat32AppendAtSlot(&v, e.slot_pos, e.slot_gen, more.data(), more.size()),
              static_cast<i64>(kSectorBytes));
    EXPECT_EQ(ByteAtSlot(v, e.slot_pos, e.slot_gen, kSectorBytes), 'W');
    EXPECT_EQ(FreeClusters(v), 2u);

    // Exit: the first descriptor goes; the dup still holds the file.
    ofdpool::OfdReleaseAndReap(g_test_ofds, kTestOfdCap, g_test_ofd_lock, d);
    EXPECT_EQ(ByteAtSlot(v, e.slot_pos, e.slot_gen, 0), 'E');
    EXPECT_EQ(FreeClusters(v), 2u);
    // The last one: both clusters of the orphan are free again, no later
    // close / unlink / rename needed.
    ofdpool::OfdReleaseAndReap(g_test_ofds, kTestOfdCap, g_test_ofd_lock, d);
    EXPECT_EQ(ByteAtSlot(v, e.slot_pos, e.slot_gen, 0), -1);
    EXPECT_EQ(FreeClusters(v), 4u);
    g_registered_volume = nullptr;
}

// Only FAT32 descriptions hold FAT32 files: a description of another backing
// whose object id / generation happen to equal a FAT32 identity (NTFS MFT
// reference, DuetFS node, ...) must not keep an unlinked FAT32 file alive.
void TestNonFat32DescriptionDoesNotHoldFat32File()
{
    EXPECT_TRUE(fat32::Fat32RegisterIdentityProbe(&TestOfdProbe));
    fat32::Volume v = MakeVolume(4);
    g_registered_volume = &v;
    EXPECT_TRUE(CreateFilled(v, "/N.BIN", 'N', kSectorBytes));
    fat32::DirEntry e{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/N.BIN", &e));
    const u16 d = TestOpenDescription(e, Proc::kLinuxFdBackingNtfs);
    EXPECT_TRUE(d != 0);
    EXPECT_FALSE(TestOfdProbe(e.slot_pos, e.slot_gen));
    const u32 free_before = FreeClusters(v);
    EXPECT_TRUE(fat32::Fat32DeleteAtPath(&v, "/N.BIN"));
    EXPECT_EQ(ByteAtSlot(v, e.slot_pos, e.slot_gen, 0), -1);
    EXPECT_EQ(FreeClusters(v), free_before + 1);
    ofdpool::OfdReleaseAndReap(g_test_ofds, kTestOfdCap, g_test_ofd_lock, d);
    g_registered_volume = nullptr;
}

// Writable unmount frees the chains of unlinked files whose last holder went
// away without a reap point since; a still-referenced one is left alone. A
// fresh mount drops leftover rows without freeing anything (they would name
// another volume's clusters).
void TestUnmountFreesUnreferencedOrphanChains()
{
    EXPECT_TRUE(fat32::Fat32RegisterIdentityProbe(&TestHeldProbe));
    // Clusters 2..7: root dir + A + B(2) + two free.
    fat32::Volume v = MakeVolume(6);
    EXPECT_TRUE(CreateFilled(v, "/A.BIN", 'A', kSectorBytes));
    EXPECT_TRUE(CreateFilled(v, "/B.BIN", 'B', 2 * kSectorBytes));
    fat32::DirEntry a{};
    fat32::DirEntry b{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/A.BIN", &a));
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/B.BIN", &b));
    g_held = {{a.slot_pos, a.slot_gen}, {b.slot_pos, b.slot_gen}};
    EXPECT_TRUE(fat32::Fat32DeleteAtPath(&v, "/A.BIN"));
    EXPECT_TRUE(fat32::Fat32DeleteAtPath(&v, "/B.BIN"));
    EXPECT_EQ(FreeClusters(v), 2u);
    // B's holder goes away; nothing reaps before the unmount.
    g_held = {{a.slot_pos, a.slot_gen}};
    {
        fat32::internal::Fat32VolumeGuard guard(&v);
        fat32::internal::Fat32SlotGenerationReset(&v, /*unmount=*/true);
    }
    EXPECT_EQ(FreeClusters(v), 4u); // B's two clusters; A (still open) is not freed
    g_held.clear();

    // Clusters 2..4: root dir + C + one free.
    fat32::Volume w = MakeVolume(3);
    EXPECT_TRUE(CreateFilled(w, "/C.BIN", 'C', kSectorBytes));
    fat32::DirEntry c{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&w, "/C.BIN", &c));
    g_held = {{c.slot_pos, c.slot_gen}};
    EXPECT_TRUE(fat32::Fat32DeleteAtPath(&w, "/C.BIN"));
    g_held.clear();
    {
        fat32::internal::Fat32VolumeGuard guard(&w);
        fat32::internal::Fat32SlotGenerationReset(&w, /*unmount=*/false);
    }
    EXPECT_EQ(FreeClusters(w), 1u);
    EXPECT_EQ(ByteAtSlot(w, c.slot_pos, c.slot_gen, 0), -1); // row dropped
    fat32::Fat32ReapUnreferenced(&w);
    EXPECT_EQ(FreeClusters(w), 1u);
}

// Fat32WriteInPlace TOCTOU: a handle's DirEntry snapshot is taken under an
// earlier guard hold. Another holder truncates the file to 0 and another file
// reuses the freed cluster; the handle's in-place write must never land in
// that other file. Once the file regrows, the same snapshot writes the file's
// live chain.
void TestWriteInPlaceNeverWritesAReusedChain()
{
    // Clusters 2..4: root dir + F + H (full).
    fat32::Volume v = MakeVolume(3);
    EXPECT_TRUE(CreateFilled(v, "/F.BIN", 'F', kSectorBytes));
    EXPECT_TRUE(CreateFilled(v, "/H.BIN", 'H', kSectorBytes));
    fat32::DirEntry stale{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/F.BIN", &stale));

    EXPECT_EQ(fat32::Fat32TruncateAtSlot(&v, stale.slot_pos, stale.slot_gen, 0), 0);
    EXPECT_TRUE(CreateFilled(v, "/G.BIN", 'G', kSectorBytes));
    fat32::DirEntry g{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/G.BIN", &g));
    EXPECT_EQ(g.first_cluster, stale.first_cluster); // F's old cluster

    EXPECT_EQ(fat32::Fat32WriteInPlace(&v, &stale, 0, "XX", 2), -1);
    EXPECT_EQ(ByteAtPath(v, "/G.BIN", 0), 'G');
    EXPECT_EQ(ByteAtPath(v, "/G.BIN", 1), 'G');

    // F regrows through the other holder onto H's freed cluster.
    EXPECT_TRUE(fat32::Fat32DeleteAtPath(&v, "/H.BIN"));
    std::vector<u8> regrow(kSectorBytes, 'f');
    EXPECT_EQ(fat32::Fat32AppendAtSlot(&v, stale.slot_pos, stale.slot_gen, regrow.data(), regrow.size()),
              static_cast<i64>(kSectorBytes));
    EXPECT_EQ(fat32::Fat32WriteInPlace(&v, &stale, 0, "XX", 2), 2);
    EXPECT_EQ(ByteAtSlot(v, stale.slot_pos, stale.slot_gen, 0), 'X');
    EXPECT_EQ(ByteAtSlot(v, stale.slot_pos, stale.slot_gen, 2), 'f');
    EXPECT_EQ(ByteAtPath(v, "/G.BIN", 0), 'G');
}

// M5: orphan table overflow. Every unlinked-while-open file past the table's
// capacity is deleted outright: its chain goes back to the pool (no chain is
// ever kept without a row), its holders fail closed, and the rows that did
// fit are reaped normally.
void TestOrphanTableOverflowFreesChain()
{
    EXPECT_TRUE(fat32::Fat32RegisterIdentityProbe(&TestHeldProbe));
    constexpr u32 kFiles = 17; // orphan table holds 16
    fat32::Volume v = MakeVolume(40);
    std::vector<fat32::DirEntry> files(kFiles);
    char name[16];
    for (u32 i = 0; i < kFiles; ++i)
    {
        std::snprintf(name, sizeof(name), "/O%02u.BIN", i);
        EXPECT_TRUE(CreateFilled(v, name, static_cast<u8>('a' + i), kSectorBytes));
        EXPECT_TRUE(fat32::Fat32LookupPath(&v, name, &files[i]));
    }
    g_held.clear();
    for (const auto& f : files)
        g_held.emplace_back(f.slot_pos, f.slot_gen);
    const u32 free_created = FreeClusters(v);
    for (u32 i = 0; i < kFiles; ++i)
    {
        std::snprintf(name, sizeof(name), "/O%02u.BIN", i);
        EXPECT_TRUE(fat32::Fat32DeleteAtPath(&v, name));
    }
    for (u32 i = 0; i + 1 < kFiles; ++i)
        EXPECT_EQ(ByteAtSlot(v, files[i].slot_pos, files[i].slot_gen, 0), static_cast<int>('a' + i));
    EXPECT_EQ(ByteAtSlot(v, files[kFiles - 1].slot_pos, files[kFiles - 1].slot_gen, 0), -1);
    EXPECT_EQ(FreeClusters(v), free_created + 1);

    g_held.clear();
    fat32::Fat32ReapUnreferenced(&v);
    for (const auto& f : files)
        EXPECT_EQ(ByteAtSlot(v, f.slot_pos, f.slot_gen, 0), -1);
    EXPECT_EQ(FreeClusters(v), free_created + kFiles);
}

// M5: an orphan-table overflow also gives back the forward row of the file
// it deleted outright, so a later rename of another open file can still be
// followed.
void TestOrphanOverflowReleasesForwardRow()
{
    EXPECT_TRUE(fat32::Fat32RegisterIdentityProbe(&TestHeldProbe));
    constexpr u32 kRows = 16; // both tables
    fat32::Volume v = MakeVolume(80);
    char a[16];
    char b[16];
    g_held.clear();
    for (u32 i = 0; i < kRows; ++i)
    {
        std::snprintf(a, sizeof(a), "/O%02u.BIN", i);
        EXPECT_TRUE(CreateFilled(v, a, 'o', kSectorBytes));
        fat32::DirEntry e{};
        EXPECT_TRUE(fat32::Fat32LookupPath(&v, a, &e));
        g_held.emplace_back(e.slot_pos, e.slot_gen);
        EXPECT_TRUE(fat32::Fat32DeleteAtPath(&v, a)); // orphan table: full
    }
    std::vector<fat32::DirEntry> moved(kRows);
    for (u32 i = 0; i < kRows; ++i)
    {
        std::snprintf(a, sizeof(a), "/F%02u.BIN", i);
        std::snprintf(b, sizeof(b), "/G%02u.BIN", i);
        EXPECT_TRUE(CreateFilled(v, a, 'f', kSectorBytes));
        EXPECT_TRUE(fat32::Fat32LookupPath(&v, a, &moved[i]));
        g_held.emplace_back(moved[i].slot_pos, moved[i].slot_gen);
        EXPECT_TRUE(fat32::Fat32RenameAtPath(&v, a, b)); // forward table: full
    }
    // Unlinking a renamed open file overflows the orphan table: it goes
    // outright (its holder fails closed) and its forward row is released.
    EXPECT_TRUE(fat32::Fat32DeleteAtPath(&v, "/G15.BIN"));
    EXPECT_EQ(ByteAtSlot(v, moved[kRows - 1].slot_pos, moved[kRows - 1].slot_gen, 0), -1);
    // So the next renamed open file is still followed.
    EXPECT_TRUE(CreateFilled(v, "/P.BIN", 'p', kSectorBytes));
    fat32::DirEntry pe{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/P.BIN", &pe));
    g_held.emplace_back(pe.slot_pos, pe.slot_gen);
    EXPECT_TRUE(fat32::Fat32RenameAtPath(&v, "/P.BIN", "/Q.BIN"));
    EXPECT_EQ(ByteAtSlot(v, pe.slot_pos, pe.slot_gen, 0), 'p');

    g_held.clear();
    fat32::Fat32ReapUnreferenced(&v);
    EXPECT_EQ(ByteAtSlot(v, pe.slot_pos, pe.slot_gen, 0), -1);
    EXPECT_EQ(ByteAtSlot(v, moved[0].slot_pos, moved[0].slot_gen, 0), -1);
}

// M5: forward table overflow. A renamed open file past the forward table's
// capacity is unreachable through its holder's old identity (fail closed),
// its data stays intact under the new name, and the holder pins no chain:
// unlinking the new name frees it at once.
void TestForwardTableOverflowFailsClosed()
{
    EXPECT_TRUE(fat32::Fat32RegisterIdentityProbe(&TestHeldProbe));
    constexpr u32 kFiles = 17; // forward table holds 16
    fat32::Volume v = MakeVolume(48);
    std::vector<fat32::DirEntry> files(kFiles);
    char src[16];
    char dst[16];
    for (u32 i = 0; i < kFiles; ++i)
    {
        std::snprintf(src, sizeof(src), "/F%02u.BIN", i);
        EXPECT_TRUE(CreateFilled(v, src, static_cast<u8>('a' + i), kSectorBytes));
        EXPECT_TRUE(fat32::Fat32LookupPath(&v, src, &files[i]));
    }
    g_held.clear();
    for (const auto& f : files)
        g_held.emplace_back(f.slot_pos, f.slot_gen);
    for (u32 i = 0; i < kFiles; ++i)
    {
        std::snprintf(src, sizeof(src), "/F%02u.BIN", i);
        std::snprintf(dst, sizeof(dst), "/G%02u.BIN", i);
        EXPECT_TRUE(fat32::Fat32RenameAtPath(&v, src, dst));
    }
    for (u32 i = 0; i + 1 < kFiles; ++i)
        EXPECT_EQ(ByteAtSlot(v, files[i].slot_pos, files[i].slot_gen, 0), static_cast<int>('a' + i));
    const fat32::DirEntry& last = files[kFiles - 1];
    EXPECT_EQ(ByteAtSlot(v, last.slot_pos, last.slot_gen, 0), -1);
    EXPECT_EQ(ByteAtPath(v, "/G16.BIN", 0), static_cast<int>('a' + kFiles - 1));

    const u32 free_before = FreeClusters(v);
    EXPECT_TRUE(fat32::Fat32DeleteAtPath(&v, "/G16.BIN"));
    EXPECT_EQ(FreeClusters(v), free_before + 1);
    EXPECT_EQ(ByteAtSlot(v, last.slot_pos, last.slot_gen, 0), -1);

    g_held.clear();
    fat32::Fat32ReapUnreferenced(&v);
    EXPECT_EQ(ByteAtSlot(v, files[0].slot_pos, files[0].slot_gen, 0), -1);
    EXPECT_EQ(ByteAtPath(v, "/G00.BIN", 0), 'a');
    EXPECT_EQ(ByteAtPath(v, "/G15.BIN", 0), static_cast<int>('a' + 15));
    EXPECT_EQ(FreeClusters(v), free_before + 1); // forwards never held chains
}

// M8: atomic save of a file another task has open. The editor renames the
// old file aside, writes the new one, renames it into place and unlinks the
// backup; then a second save replaces the file by rename-over. Every open fd
// keeps reading the contents it opened, and the replaced chains are freed
// when the fds go.
void TestAtomicSaveKeepsOpenFileReadable()
{
    EXPECT_TRUE(fat32::Fat32RegisterIdentityProbe(&TestHeldProbe));
    fat32::Volume v = MakeVolume(16);
    EXPECT_TRUE(CreateFilled(v, "/DOC.TXT", 'A', 600));
    fat32::DirEntry first{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/DOC.TXT", &first));
    g_held.assign(1, {first.slot_pos, first.slot_gen});

    EXPECT_TRUE(fat32::Fat32RenameAtPath(&v, "/DOC.TXT", "/DOC.BAK"));
    EXPECT_TRUE(CreateFilled(v, "/DOC.TMP", 'B', 100));
    EXPECT_TRUE(fat32::Fat32RenameAtPath(&v, "/DOC.TMP", "/DOC.TXT"));
    EXPECT_TRUE(fat32::Fat32DeleteAtPath(&v, "/DOC.BAK"));
    fat32::DirEntry live{};
    EXPECT_TRUE(fat32::Fat32EntryAtSlot(&v, first.slot_pos, first.slot_gen, &live));
    EXPECT_EQ(live.size_bytes, 600u);
    EXPECT_EQ(ByteAtSlot(v, first.slot_pos, first.slot_gen, 599), 'A');
    EXPECT_EQ(ByteAtPath(v, "/DOC.TXT", 0), 'B');

    fat32::DirEntry second{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/DOC.TXT", &second));
    g_held.emplace_back(second.slot_pos, second.slot_gen);
    EXPECT_TRUE(CreateFilled(v, "/DOC.NEW", 'C', 50));
    EXPECT_TRUE(fat32::Fat32RenameAtPathOverwrite(&v, "/DOC.NEW", "/DOC.TXT"));
    EXPECT_TRUE(fat32::Fat32EntryAtSlot(&v, second.slot_pos, second.slot_gen, &live));
    EXPECT_EQ(live.size_bytes, 100u);
    EXPECT_EQ(ByteAtSlot(v, second.slot_pos, second.slot_gen, 99), 'B');
    EXPECT_EQ(ByteAtSlot(v, first.slot_pos, first.slot_gen, 0), 'A');
    EXPECT_EQ(ByteAtPath(v, "/DOC.TXT", 0), 'C');

    const u32 free_before = FreeClusters(v);
    g_held.clear();
    fat32::Fat32ReapUnreferenced(&v);
    EXPECT_EQ(ByteAtSlot(v, first.slot_pos, first.slot_gen, 0), -1);
    EXPECT_EQ(ByteAtSlot(v, second.slot_pos, second.slot_gen, 0), -1);
    EXPECT_EQ(FreeClusters(v), free_before + 3); // 600 B (2 clusters) + 100 B
}

// M6: mixed share modes on one file. Closing the handle that lacks
// FILE_SHARE_DELETE while a share-delete handle stays open lifts the
// refusal: DeleteFile / MoveFile then succeed and the open handle keeps the
// file.
void TestWin32MixedShareModesOnOneFile()
{
    RegisterWin32Probe();
    fat32::Volume v = MakeVolume(8);
    EXPECT_TRUE(CreateFilled(v, "/S.BIN", 'S', kSectorBytes));
    EXPECT_TRUE(CreateFilled(v, "/T.BIN", 'T', kSectorBytes));
    fat32::DirEntry s{};
    fat32::DirEntry t{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/S.BIN", &s));
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/T.BIN", &t));
    EXPECT_TRUE(win32fs::Win32Fat32HoldAcquire(s.slot_pos, s.slot_gen, kShareReadWrite));
    EXPECT_TRUE(win32fs::Win32Fat32HoldAcquire(s.slot_pos, s.slot_gen, kShareAll));
    EXPECT_TRUE(win32fs::Win32Fat32HoldAcquire(t.slot_pos, t.slot_gen, kShareAll));
    EXPECT_TRUE(win32fs::Win32Fat32HoldAcquire(t.slot_pos, t.slot_gen, kShareReadWrite));
    EXPECT_TRUE(win32fs::Win32Fat32DeleteChecked(&v, "/S.BIN") == Win32Fat32MutateResult::SharingViolation);
    EXPECT_TRUE(win32fs::Win32Fat32RenameChecked(&v, "/T.BIN", "/U.BIN") == Win32Fat32MutateResult::SharingViolation);

    win32fs::Win32Fat32HoldRelease(s.slot_pos, s.slot_gen, kShareReadWrite);
    win32fs::Win32Fat32HoldRelease(t.slot_pos, t.slot_gen, kShareReadWrite);
    EXPECT_TRUE(win32fs::Win32Fat32DeleteShared(s.slot_pos, s.slot_gen));
    EXPECT_TRUE(win32fs::Win32Fat32DeleteChecked(&v, "/S.BIN") == Win32Fat32MutateResult::Ok);
    EXPECT_TRUE(win32fs::Win32Fat32RenameChecked(&v, "/T.BIN", "/U.BIN") == Win32Fat32MutateResult::Ok);
    EXPECT_EQ(ByteAtPath(v, "/S.BIN", 0), -1);
    EXPECT_EQ(ByteAtSlot(v, s.slot_pos, s.slot_gen, 0), 'S'); // orphan held by the share-delete handle
    EXPECT_EQ(ByteAtSlot(v, t.slot_pos, t.slot_gen, 0), 'T'); // followed the move
    EXPECT_EQ(ByteAtPath(v, "/U.BIN", 0), 'T');

    win32fs::Win32Fat32HoldRelease(s.slot_pos, s.slot_gen, kShareAll);
    win32fs::Win32Fat32HoldRelease(t.slot_pos, t.slot_gen, kShareAll);
    fat32::Fat32ReapUnreferenced(&v);
    EXPECT_EQ(ByteAtSlot(v, s.slot_pos, s.slot_gen, 0), -1);
    EXPECT_EQ(win32fs::Win32Fat32HoldCount(), 0u);
}

// DeleteFile / MoveFile vs a concurrent CreateFile(no FILE_SHARE_DELETE).
// The racing open runs at the first outermost guard boundary (acquire or
// release) after the share check, i.e. between the check and the unlink if
// they are not one guard hold. Either the open lands before the check (refusal) or
// after the mutation (the file is gone, the open fails); it never ends up
// holding, without FILE_SHARE_DELETE, a file the call deleted / moved.
const fat32::Volume* g_race_volume = nullptr;
const char* g_race_path = nullptr;
unsigned long g_race_spin_mark = 0;
bool g_race_opened = false;
fat32::DirEntry g_race_entry{};

void RacingOpenNoShareDelete()
{
    if (g_spin_acquires == g_race_spin_mark)
    {
        g_outer_boundary_hook = &RacingOpenNoShareDelete; // check not reached yet
        return;
    }
    fat32::DirEntry e{};
    if (fat32::Fat32LookupPath(g_race_volume, g_race_path, &e) &&
        win32fs::Win32Fat32HoldAcquire(e.slot_pos, e.slot_gen, kShareReadWrite))
    {
        g_race_opened = true;
        g_race_entry = e;
    }
}

void ArmRacingOpen(const fat32::Volume& v, const char* path)
{
    g_race_volume = &v;
    g_race_path = path;
    g_race_opened = false;
    g_race_entry = fat32::DirEntry{};
    g_race_spin_mark = g_spin_acquires;
    g_outer_boundary_hook = &RacingOpenNoShareDelete;
}

void TestWin32ShareCheckAndMutationAreAtomic()
{
    RegisterWin32Probe();
    fat32::Volume v = MakeVolume(8);
    EXPECT_TRUE(CreateFilled(v, "/R.BIN", 'R', kSectorBytes));
    fat32::DirEntry opened{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/R.BIN", &opened));
    EXPECT_TRUE(win32fs::Win32Fat32HoldAcquire(opened.slot_pos, opened.slot_gen, kShareAll));

    ArmRacingOpen(v, "/R.BIN");
    const Win32Fat32MutateResult del = win32fs::Win32Fat32DeleteChecked(&v, "/R.BIN");
    g_outer_boundary_hook = nullptr;
    EXPECT_FALSE(g_race_opened && del == Win32Fat32MutateResult::Ok);
    if (g_race_opened)
        win32fs::Win32Fat32HoldRelease(g_race_entry.slot_pos, g_race_entry.slot_gen, kShareReadWrite);
    win32fs::Win32Fat32HoldRelease(opened.slot_pos, opened.slot_gen, kShareAll);
    fat32::Fat32ReapUnreferenced(&v);

    EXPECT_TRUE(CreateFilled(v, "/M.BIN", 'M', kSectorBytes));
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/M.BIN", &opened));
    EXPECT_TRUE(win32fs::Win32Fat32HoldAcquire(opened.slot_pos, opened.slot_gen, kShareAll));
    ArmRacingOpen(v, "/M.BIN");
    const Win32Fat32MutateResult mv = win32fs::Win32Fat32RenameChecked(&v, "/M.BIN", "/MM.BIN");
    g_outer_boundary_hook = nullptr;
    EXPECT_FALSE(g_race_opened && mv == Win32Fat32MutateResult::Ok);
    if (g_race_opened)
        win32fs::Win32Fat32HoldRelease(g_race_entry.slot_pos, g_race_entry.slot_gen, kShareReadWrite);
    win32fs::Win32Fat32HoldRelease(opened.slot_pos, opened.slot_gen, kShareAll);
    fat32::Fat32ReapUnreferenced(&v);
    EXPECT_EQ(win32fs::Win32Fat32HoldCount(), 0u);
}

} // namespace

// Renaming a file onto itself is a successful no-op, with or without
// overwrite: the "existing destination" must never be the source record.
// This driver does not resolve an LFN file's 8.3 alias by name, so that
// spelling is only checked to be non-destructive; the path-string variants
// below do resolve to the same record and used to unlink the source.
void TestRenameOntoSelfIsNoOp()
{
    fat32::Volume v = MakeVolume(32);
    EXPECT_TRUE(CreateFilled(v, "/LongFileName.txt", 'L', kSectorBytes));
    fat32::DirEntry orig{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/LongFileName.txt", &orig));

    (void)fat32::Fat32RenameAtPath(&v, "/LongFileName.txt", "/LONGFI~1.TXT");
    (void)fat32::Fat32RenameAtPathOverwrite(&v, "/LongFileName.txt", "/LONGFI~1.TXT");
    EXPECT_EQ(ByteAtPath(v, "/LongFileName.txt", 0), static_cast<int>('L'));

    EXPECT_TRUE(fat32::Fat32MkdirAtPath(&v, "/Some Dir"));
    EXPECT_TRUE(CreateFilled(v, "/Some Dir/Inner Long Name.txt", 'I', kSectorBytes));
    fat32::DirEntry inner{};
    EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/Some Dir/Inner Long Name.txt", &inner));

    const char* const same[] = {"/Some Dir//Inner Long Name.txt", "/Some Dir/./Inner Long Name.txt",
                                "/SOME DIR/inner long name.txt"};
    for (const char* dst : same)
    {
        fat32::DirEntry probe{};
        if (!fat32::Fat32LookupPath(&v, dst, &probe) || probe.slot_pos != inner.slot_pos)
            continue; // spelling not resolved by this driver: not the same-entry case
        EXPECT_TRUE(fat32::Fat32RenameAtPath(&v, "/Some Dir/Inner Long Name.txt", dst));
        EXPECT_TRUE(fat32::Fat32RenameAtPathOverwrite(&v, "/Some Dir/Inner Long Name.txt", dst));
        EXPECT_EQ(ByteAtPath(v, "/Some Dir/Inner Long Name.txt", 0), static_cast<int>('I'));
        fat32::DirEntry after{};
        EXPECT_TRUE(fat32::Fat32LookupPath(&v, "/Some Dir/Inner Long Name.txt", &after));
        EXPECT_EQ(after.size_bytes, static_cast<u32>(kSectorBytes));
        EXPECT_EQ(after.first_cluster, inner.first_cluster);
    }
}

int main()
{
    TestRenameOntoSelfIsNoOp();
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
    TestProcessExitWithoutCloseFreesUnlinkedChain();
    TestNonFat32DescriptionDoesNotHoldFat32File();
    TestUnmountFreesUnreferencedOrphanChains();
    TestWriteInPlaceNeverWritesAReusedChain();
    TestOrphanTableOverflowFreesChain();
    TestForwardTableOverflowFailsClosed();
    TestOrphanOverflowReleasesForwardRow();
    TestAtomicSaveKeepsOpenFileReadable();
    TestWin32MixedShareModesOnOneFile();
    TestWin32ShareCheckAndMutationAreAtomic();
    return duetos_host_test::finish_main("fs_fat32_page_cache_identity_wave26");
}
