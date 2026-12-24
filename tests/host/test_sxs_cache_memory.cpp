// Hosted test for the file cache of the side-by-side DLL loader
// (kernel/loader/sxs_dll.cpp ReadCached) when the kernel heap has no run left
// for the next file. Files no program uses any more stay cached as a warm hit;
// they must go before a DLL is refused. The extracted functions run against a
// heap of a fixed size and a volume of files named by their size in KiB.
// The volume can also be replaced by another one in the same slot: the cached
// files of the old one must not stand for files of the new one.
#include "fs/fat32.h"
#include "host_test_helper.h"
#include "loader/sxs_dll.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "mm/reclaim.h"
#include "sync/spinlock.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>

namespace
{
using namespace duetos;

u64 g_heap_limit = 0;
u64 g_heap_used = 0;
std::map<void*, u64> g_blocks;
u32 g_file_reads = 0;
u64 g_incarnation = 1; // of the mounted volume; its files hold the byte below
char g_fill = 'D';
alignas(fs::fat32::Volume) unsigned char g_volume[sizeof(fs::fat32::Volume)] = {};
} // namespace

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    if (bytes > g_heap_limit - g_heap_used)
        return nullptr;
    void* p = std::malloc(bytes);
    g_blocks[p] = bytes;
    g_heap_used += bytes;
    return p;
}
void KFree(void* p)
{
    g_heap_used -= g_blocks.at(p);
    g_blocks.erase(p);
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
[[noreturn]] void Panic(const char*, const char* message)
{
    std::fprintf(stderr, "panic: %s\n", message);
    std::abort();
}
} // namespace duetos::core

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32 index)
{
    return index == 0 ? reinterpret_cast<const Volume*>(g_volume) : nullptr;
}
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    *out = DirEntry{};
    out->attributes = 0x20;
    out->mount_incarnation = g_incarnation;
    out->size_bytes = static_cast<u32>(std::strtoul(path + 1, nullptr, 10)) * 1024u;
    return out->size_bytes != 0;
}
i64 Fat32ReadFile(const Volume*, const DirEntry* e, void* out, u64 max)
{
    ++g_file_reads;
    std::memset(out, g_fill, max);
    return static_cast<i64>(e->size_bytes);
}
} // namespace duetos::fs::fat32

namespace duetos::loader
{
namespace
{
namespace fat = duetos::fs::fat32;

bool NameCiEqual(const char* a, const char* b)
{
    return std::strcmp(a, b) == 0;
}
constexpr u32 kCacheSlots = 48;
struct CacheEntry
{
    u32 volume;
    u64 mount_incarnation;
    char path[128];
    u8* bytes;
    u64 len;
    u32 ref_count;
    u64 last_used_seq;
};
constinit sync::SpinLock g_sxs_cache_lock = {};
CacheEntry g_cache[kCacheSlots];
u64 g_cache_bytes = 0;
u64 g_cache_seq = 0;

#include "sxs_cache_detach_one.inc"
#include "sxs_cache_detach_room.inc"
#include "sxs_cache_find.inc"
#include "sxs_cache_free_detached.inc"
#include "sxs_cache_place.inc"
#include "sxs_cache_read_cached.inc"
} // namespace

#include "sxs_cache_evict_unused.inc"
#include "sxs_cache_release.inc"
#include "sxs_cache_unused_bytes.inc"
} // namespace duetos::loader

// What the kernel's own KMallocReclaim (mm/reclaim.cpp, linked in) asks of the
// heap and the frame allocator. The DLL cache is the only cache here.
namespace duetos::mm
{
void KernelHeapDrainBins() {}
void FrameAllocatorDrainPools() {}
KernelHeapStats KernelHeapStatsRead()
{
    KernelHeapStats stats{};
    stats.pool_bytes = g_heap_used;
    return stats;
}
u64 KernelHeapLimitBytes()
{
    return g_heap_limit;
}
u64 LowTotalFrames()
{
    return 0;
}
u64 LowFreeFramesCount()
{
    return 0;
}
u64 FreeFramesCount()
{
    return 0;
}
u64 UserFramesLeft()
{
    return 0;
}
void FrameAllocatorSetUserReclaim(void (*)()) {}
} // namespace duetos::mm

namespace
{

const u8* Load(const char* path, u64 incarnation = g_incarnation)
{
    const u8* bytes = nullptr;
    u64 len = 0;
    return loader::ReadCached(0, incarnation, path, &bytes, &len) ? bytes : nullptr;
}

} // namespace

int main()
{
    using loader::SxsCacheEvictUnused;
    using loader::SxsCacheRelease;

    mm::ReclaimRegister({"dll-cache", &loader::SxsCacheUnusedBytes, &loader::SxsCacheEvictUnused});

    // 40 KiB of heap, 30 KiB of it files no program uses any more.
    g_heap_limit = 40u * 1024u;
    const u8* a = Load("/10A.DLL");
    const u8* b = Load("/20B.DLL");
    EXPECT_TRUE(a != nullptr && b != nullptr);
    SxsCacheRelease(a);
    SxsCacheRelease(b);
    EXPECT_TRUE(Load("/20B.DLL") == b); // still a warm hit
    EXPECT_EQ(g_file_reads, 2u);
    SxsCacheRelease(b);
    const u8* c = Load("/28C.DLL");
    EXPECT_TRUE(c != nullptr);
    EXPECT_EQ(g_heap_used, 28u * 1024u);

    // A file that is in use stays, and then there is no room to make.
    EXPECT_TRUE(Load("/13D.DLL") == nullptr);
    EXPECT_EQ(g_heap_used, 28u * 1024u);
    EXPECT_TRUE(Load("/28C.DLL") == c);

    SxsCacheRelease(c);
    SxsCacheRelease(c);
    (void)SxsCacheEvictUnused({~0ULL, false});
    EXPECT_EQ(g_heap_used, 0u);

    // Another disk takes the slot; it has a DLL of the same name.
    const u8* old_disk = Load("/10A.DLL");
    EXPECT_TRUE(old_disk != nullptr);
    g_incarnation = 2;
    g_fill = 'E';
    const u8* new_disk = Load("/10A.DLL");
    EXPECT_TRUE(new_disk != nullptr && new_disk[0] == 'E');
    EXPECT_TRUE(old_disk[0] == 'D'); // a program still has it mapped
    // A program started from the old disk finds nothing on the new one.
    EXPECT_TRUE(Load("/11F.DLL", 1) == nullptr);
    EXPECT_TRUE(Load("/11F.DLL", 0) == nullptr);
    SxsCacheRelease(new_disk);
    SxsCacheRelease(old_disk);
    (void)SxsCacheEvictUnused({~0ULL, false});
    EXPECT_EQ(g_heap_used, 0u);
    return ::duetos_host_test::finish_main("sxs_cache_memory");
}
