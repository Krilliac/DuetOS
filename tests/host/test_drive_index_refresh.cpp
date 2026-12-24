// Hosted test for the kernel half of the main-drive name index
// (kernel/drivers/video/drive_index.cpp). The UI ticker calls it every second
// for as long as the system runs: it must read the volume only when something
// was written since the last walk, and must never miss a change.
#include "drivers/video/drive_index.h"
#include "drivers/video/widget.h"
#include "fs/duetfs.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "mm/kheap.h"

#include <cstdlib>
#include <cstring>
#include <initializer_list>

namespace
{

using namespace duetos;

bool g_mounted = true;
u64 g_cache_id = 0;
u64 g_writes = 7;
u32 g_reads = 0;
u32 g_names = 1; // files in the root directory
bool g_fail = false;
bool g_add_during_walk = false;
bool g_long_names = false; // names too long for a row: the walk lists none of them

u32 g_blocks = 0; // heap blocks in use

void AddName()
{
    ++g_names;
    ++g_writes;
}

} // namespace

namespace duetos::drivers::video
{
void CompositorLock() {}
void CompositorUnlock() {}
} // namespace duetos::drivers::video

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    ++g_blocks;
    return std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* p)
{
    --g_blocks;
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::fs::duetfs
{
bool IsBootMounted()
{
    return g_mounted;
}
u32 BootHandle()
{
    return kBootHandleSentinel;
}
Device DeviceForMountHandle(u32)
{
    Device d{};
    d.cache_id = g_cache_id;
    return d;
}
u64 DeviceWriteCount()
{
    return g_writes;
}
extern "C" u32 duetfs_readdir(const Device*, u32, u32 start, DirEntry* out, usize max, usize* produced)
{
    ++g_reads;
    *produced = 0;
    if (g_fail)
        return 1;
    for (u32 i = start; i < g_names && *produced < max; ++i)
    {
        DirEntry& e = out[(*produced)++];
        e = DirEntry{};
        e.node_id = i + 1u;
        e.kind = kKindFile;
        e.name_len = 2;
        e.name[0] = 'f';
        e.name[1] = static_cast<u8>('a' + i);
        if (g_long_names)
        {
            e.name_len = kNameMax;
            std::memset(e.name, 'x', kNameMax);
        }
    }
    if (g_add_during_walk && start + *produced >= g_names)
    {
        // Another task creates a file once this directory was read to its end.
        g_add_during_walk = false;
        AddName();
    }
    return kStatusOk;
}
} // namespace duetos::fs::duetfs

namespace
{

using drivers::video::DriveIndexPublished;
using drivers::video::DriveIndexRefresh;

// Device reads one refresh costs, and the names listed after it.
void Expect(bool walks, u32 names)
{
    g_reads = 0;
    DriveIndexRefresh();
    EXPECT_EQ(g_reads != 0, walks);
    EXPECT_EQ(DriveIndexPublished().count, names);
    EXPECT_EQ(g_blocks, 0u);
}

} // namespace

int main()
{
    Expect(true, 1);
    for (u32 i = 0; i < 5u; ++i)
        Expect(false, 1);
    AddName();
    Expect(true, 2);
    Expect(false, 2);

    // A name added while the walk runs is found by the next one.
    ++g_writes;
    g_add_during_walk = true;
    Expect(true, 2);
    Expect(true, 3);
    Expect(false, 3);

    // A walk that could not read the drive is not the last word.
    g_fail = true;
    ++g_writes;
    Expect(true, 0);
    Expect(true, 0);
    g_fail = false;
    Expect(true, 3);
    Expect(false, 3);

    // Another medium, and a drive that goes away and comes back.
    g_cache_id = 0x300000001ull;
    Expect(true, 3);
    g_mounted = false;
    Expect(false, 0);
    g_mounted = true;
    Expect(true, 3);
    Expect(false, 3);

    // Every call reads the whole directory, so a folder costs one, however
    // much it holds and even when no row fills the table. 29,008 is the most
    // entries a DuetFS directory holds.
    g_long_names = true;
    for (const u32 names : {0u, 1u, 255u, 256u, 257u, 29008u})
    {
        g_names = names;
        ++g_writes;
        Expect(true, 0);
        EXPECT_EQ(g_reads, 1u);
        EXPECT_EQ(DriveIndexPublished().complete, names == 0u);
    }
    return ::duetos_host_test::finish_main("drive_index_refresh");
}
