// Hosted ASan + UBSan tests for the page-cache backend callbacks of
// kernel/subsystems/linux/linux_file_mmap.cpp (FileCtxRead / FileCtxWrite,
// compiled verbatim via host_kernel_function against fake FAT32 / RamVol /
// DuetFS backends). Review K2: a FAT32 mapping must read and write back the
// bytes of the file as it is NOW -- grown by write(2) after the mmap,
// truncated, or replaced -- never clamp to the size snapshotted at mmap,
// and never touch clusters that no longer belong to the mapped file.
// FileCtxDestroy (the page cache's teardown after the last munmap) is a
// FAT32 reap point: a mapping holds its file, so dropping the last one
// must reap the volume (fs/fat32 Fat32ReapUnreferenced) after the context
// is gone. RamVol (w2h2): a mapping fills and writes back by node id, so an
// unlinked / replaced file is never read from or written to through its old
// name (EIO on write and on read -- SIGBUS, never zeros: the mapping holds
// a node reference, so "gone" means the page cannot be served), and
// FileCtxDestroy drops that reference (RamVolNodeRelease).

#include "host_test_helper.h"

#include "fs/duetfs/include/duetfs.h"
#include "fs/fat32.h"
#include "fs/tmpfs.h"
#include "mm/kheap.h"
#include "proc/process.h"

#include <cstdlib>
#include <cstring>
#include <new>
#include <vector>

using namespace duetos;

namespace
{
struct FakeFat
{
    fs::fat32::Volume vol{};
    bool read_only = false;
    // The on-disk file: chain head + live directory-entry size + bytes.
    u32 first_cluster = 7;
    u32 dir_size = 0;
    bool path_exists = true;
    // Slot identity of the file incarnation (Fat32EntryAtSlot); resolvable
    // while `identity_live` (also after a rename / unlink-while-open).
    u64 slot_pos = 0x1234;
    u64 slot_gen = 7;
    bool identity_live = true;
    std::vector<u8> data;
    u32 last_read_entry_size = 0;
    u32 last_write_entry_size = 0;
    // Another holder truncates the file to this size just before the next
    // backend write runs (after FileCtxWrite read the live entry): the race
    // the identity writeback must clip instead of failing. ~0u = no truncate.
    u32 truncate_before_write = ~0u;
    int slot_writes = 0;
    duetos::fs::fat32::Fat32SlotWriteMode last_slot_mode = duetos::fs::fat32::Fat32SlotWriteMode::ExtendWithHole;
};
FakeFat g_fat;

void ApplyPendingTruncate()
{
    if (g_fat.truncate_before_write != ~0u)
    {
        g_fat.dir_size = g_fat.truncate_before_write;
        g_fat.truncate_before_write = ~0u;
    }
}

struct FakeRamVol
{
    std::vector<u8> data;
    u64 node = 41;    // node id of the live file at the path
    bool live = true; // false: unlinked (the id is retired)
    int node_writes = 0;
};
FakeRamVol g_ramvol;

// FileCtxDestroy's two effects, in order.
struct DestroyLog
{
    int frees = 0;
    const void* last_freed = nullptr;
    int reaps = 0;
    const duetos::fs::fat32::Volume* reaped = nullptr;
    int frees_at_reap = -1; // frees already done when the reap ran
    int ram_releases = 0;
    u64 ram_released = 0;
    int frees_at_ram_release = -1;
};
DestroyLog g_destroy;
} // namespace

namespace duetos::mm
{
void KFree(void* ptr)
{
    ++g_destroy.frees;
    g_destroy.last_freed = ptr;
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32 index)
{
    return index == 0 ? &g_fat.vol : nullptr;
}
bool Fat32VolumeIsReadOnly(const Volume*)
{
    return g_fat.read_only;
}
bool Fat32LookupPath(const Volume*, const char*, DirEntry* out)
{
    if (!g_fat.path_exists)
        return false;
    *out = DirEntry{};
    out->first_cluster = g_fat.first_cluster;
    out->size_bytes = g_fat.dir_size;
    return true;
}
bool Fat32EntryAtSlot(const Volume*, u64 slot_pos, u64 slot_gen, DirEntry* out)
{
    if (!g_fat.identity_live || slot_pos != g_fat.slot_pos || slot_gen != g_fat.slot_gen)
        return false;
    *out = DirEntry{};
    out->first_cluster = g_fat.first_cluster;
    out->size_bytes = g_fat.dir_size;
    out->slot_pos = slot_pos;
    out->slot_gen = slot_gen;
    return true;
}
i64 Fat32ReadAt(const Volume*, const DirEntry* e, u64 offset, void* out, u64 len)
{
    g_fat.last_read_entry_size = e->size_bytes;
    if (e->first_cluster != g_fat.first_cluster)
        return -1;
    if (offset >= e->size_bytes)
        return 0;
    const u64 n = (e->size_bytes - offset < len) ? (e->size_bytes - offset) : len;
    std::memcpy(out, g_fat.data.data() + offset, n);
    return static_cast<i64>(n);
}
void Fat32ReapUnreferenced(const Volume* v)
{
    ++g_destroy.reaps;
    g_destroy.reaped = v;
    g_destroy.frees_at_reap = g_destroy.frees;
}
// Like the real call: an identified entry (slot_pos != 0) is re-resolved and
// bounded by the LIVE size (-1 past it, never a clip); an entry without an
// identity is trusted as given.
i64 Fat32WriteInPlace(const Volume*, const DirEntry* e, u64 offset, const void* buf, u64 len)
{
    ApplyPendingTruncate();
    g_fat.last_write_entry_size = e->size_bytes;
    if (e->slot_pos != 0 && (!g_fat.identity_live || e->slot_pos != g_fat.slot_pos || e->slot_gen != g_fat.slot_gen ||
                             offset + len > g_fat.dir_size))
        return -1;
    if (e->first_cluster != g_fat.first_cluster || offset + len > e->size_bytes)
        return -1;
    std::memcpy(g_fat.data.data() + offset, buf, len);
    return static_cast<i64>(len);
}
// Identity-addressed writeback (Fat32SlotWriteMode::InPlaceClip): resolves the
// LIVE size itself and clips, so a stale caller-side size never fails the write.
i64 Fat32WriteAtSlot(const Volume*, u64 slot_pos, u64 slot_gen, u64 offset, const void* buf, u64 len,
                     Fat32SlotWriteMode mode, u64*, DirEntry*)
{
    ApplyPendingTruncate();
    ++g_fat.slot_writes;
    g_fat.last_slot_mode = mode;
    if (!g_fat.identity_live || slot_pos != g_fat.slot_pos || slot_gen != g_fat.slot_gen)
        return -1;
    g_fat.last_write_entry_size = g_fat.dir_size;
    if (offset >= g_fat.dir_size)
        return 0;
    const u64 room = g_fat.dir_size - offset;
    const u64 n = (len < room) ? len : room;
    std::memcpy(g_fat.data.data() + offset, buf, n);
    return static_cast<i64>(n);
}
} // namespace duetos::fs::fat32

namespace duetos::fs::duetfs
{
extern "C" u32 duetfs_write_in_place(const Device*, u32, u32, const void*, usize, usize* out_written)
{
    if (out_written != nullptr)
        *out_written = 0;
    return 1; // not kStatusOk: DuetFS writes are not exercised here (Rust test covers the clamp)
}
// Node generation of a DuetFS node id (fs/duetfs.h); every node is at its
// first incarnation here.
u64 DuetFsNodeGeneration(u32, u32)
{
    return 0;
}
u32 DuetFsWriteInPlaceTracked(const Device* dev, u32 mount_handle, u32 node_id, u64 generation, u32 offset,
                              const void* src, usize src_max, usize* out_written)
{
    if (out_written != nullptr)
        *out_written = 0;
    if (DuetFsNodeGeneration(mount_handle, node_id) != generation)
        return kStatusIo;
    return duetfs_write_in_place(dev, node_id, offset, src, src_max, out_written);
}
} // namespace duetos::fs::duetfs

namespace duetos::fs
{
i64 RamVolWrite(const char*, u64 offset, const void* buf, u64 len)
{
    if (g_ramvol.data.size() < offset + len)
        g_ramvol.data.resize(offset + len);
    std::memcpy(g_ramvol.data.data() + offset, buf, len);
    return static_cast<i64>(len);
}
// Node-addressed I/O: in place, never past the live size, refused once the
// id is retired.
i64 RamVolWriteNode(const char*, u64 node_id, u64 offset, const void* buf, u64 len)
{
    if (!g_ramvol.live || node_id != g_ramvol.node)
        return kRamVolNodeGone;
    ++g_ramvol.node_writes;
    if (offset >= g_ramvol.data.size())
        return 0;
    if (len > g_ramvol.data.size() - offset)
        len = g_ramvol.data.size() - offset;
    std::memcpy(g_ramvol.data.data() + offset, buf, len);
    return static_cast<i64>(len);
}
i64 RamVolReadNode(const char*, u64 node_id, u64 offset, void* buf, u64 len)
{
    if (!g_ramvol.live || node_id != g_ramvol.node)
        return kRamVolNodeGone;
    if (offset >= g_ramvol.data.size())
        return 0;
    if (len > g_ramvol.data.size() - offset)
        len = g_ramvol.data.size() - offset;
    std::memcpy(buf, g_ramvol.data.data() + offset, len);
    return static_cast<i64>(len);
}
u64 RamVolNodeAcquire(const char*)
{
    return g_ramvol.live ? g_ramvol.node : 0;
}
void RamVolNodeRelease(u64 node_id)
{
    ++g_destroy.ram_releases;
    g_destroy.ram_released = node_id;
    g_destroy.frees_at_ram_release = g_destroy.frees;
}
namespace routing
{
bool IsKernelPrivateRamVolPathFake(const char*)
{
    return false;
}
} // namespace routing
} // namespace duetos::fs

namespace duetos::subsystems::linux::internal
{

[[maybe_unused]] constexpr i64 kENOENT = -2;
constexpr i64 kEIO = -5;
constexpr i64 kEACCES = -13;
constexpr i64 kEROFS = -30;

i64 LinuxReadRegularVfsBytes(core::Process*, const core::Process::LinuxFd&, u64, void*, u64)
{
    return 0;
}

namespace
{
// `fs::` as seen by the extracted callbacks: the real fs namespace, with the
// RamVol private-path probe (an inline in fs/file_route.h the fixture does
// not include) redirected to the fake above.
namespace fs
{
using namespace ::duetos::fs;
namespace routing
{
inline bool IsKernelPrivateRamVolPath(const char* p)
{
    return ::duetos::fs::routing::IsKernelPrivateRamVolPathFake(p);
}
} // namespace routing
namespace fat32 = ::duetos::fs::fat32;
namespace duetfs = ::duetos::fs::duetfs;
} // namespace fs

struct FileCtx
{
    core::Process::LinuxFd snap;
};

bool DuetFsDevice(const core::Process::LinuxFd&, ::duetos::fs::duetfs::Device*)
{
    return false;
}

#include "lfm_live_fat32_entry.inc"
#include "lfm_file_ctx_read.inc"
#include "lfm_file_ctx_write.inc"
#include "lfm_file_ctx_destroy.inc"

} // namespace

} // namespace duetos::subsystems::linux::internal

namespace
{

using duetos::subsystems::linux::internal::FileCtx;
using duetos::subsystems::linux::internal::FileCtxDestroy;
using duetos::subsystems::linux::internal::FileCtxRead;
using duetos::subsystems::linux::internal::FileCtxWrite;

// Adaptive calls: the callbacks gained the cache's live file size.
template <typename C> i64 Read(C* ctx, u64 off, void* dst, u64 len, u64 live)
{
    if constexpr (requires { FileCtxRead(ctx, off, dst, len, live); })
        return FileCtxRead(ctx, off, dst, len, live);
    else
        return FileCtxRead(ctx, off, dst, len);
}

template <typename C> i64 Write(C* ctx, u64 off, const void* src, u64 len, u64 live)
{
    if constexpr (requires { FileCtxWrite(ctx, off, src, len, live); })
        return FileCtxWrite(ctx, off, src, len, live);
    else
        return FileCtxWrite(ctx, off, src, len);
}

FileCtx MakeFatCtx(u32 mmap_time_size)
{
    FileCtx ctx{};
    ctx.snap.vfs_backing = core::Process::kLinuxFdBackingFat32;
    ctx.snap.vfs_volume = 0;
    ctx.snap.first_cluster = g_fat.first_cluster;
    ctx.snap.size = mmap_time_size;
    std::strncpy(ctx.snap.path, "SUB/FILE.BIN", sizeof(ctx.snap.path) - 1);
    return ctx;
}

void TestFat32ReadSeesGrowthAfterMmap()
{
    g_fat = FakeFat{};
    g_fat.data.assign(8192, 0x44);
    g_fat.dir_size = 4096;
    FileCtx ctx = MakeFatCtx(4096); // mmap time: one page
    // write(2) grew the file to two pages since.
    g_fat.dir_size = 8192;
    u8 page[4096] = {};
    const i64 got = Read(&ctx, 4096, page, 4096, 8192);
    EXPECT_EQ(got, 4096);
    EXPECT_EQ(page[0], 0x44u);
    EXPECT_EQ(page[4095], 0x44u);
}

void TestFat32WritebackPastMmapSize()
{
    g_fat = FakeFat{};
    g_fat.data.assign(8192, 0x00);
    g_fat.dir_size = 4096;
    FileCtx ctx = MakeFatCtx(4096);
    g_fat.dir_size = 8192; // grown by write(2)
    u8 page[4096];
    std::memset(page, 0x77, sizeof(page));
    EXPECT_EQ(Write(&ctx, 4096, page, 4096, 8192), 4096);
    EXPECT_EQ(g_fat.data[4096], 0x77u);
    EXPECT_EQ(g_fat.data[8191], 0x77u);
}

void TestFat32TruncatedOrReplacedFileIsNotTouched()
{
    g_fat = FakeFat{};
    g_fat.data.assign(8192, 0x55);
    g_fat.dir_size = 8192;
    FileCtx ctx = MakeFatCtx(8192);
    // Truncated to 100 bytes since the mmap: a stale dirty page must not
    // write past the live end.
    g_fat.dir_size = 100;
    u8 page[4096];
    std::memset(page, 0x66, sizeof(page));
    const i64 wrote = Write(&ctx, 0, page, 4096, 8192);
    EXPECT_EQ(wrote, 100);
    EXPECT_EQ(g_fat.data[100], 0x55u);
    // Re-created under the same path with another cluster chain (O_TRUNC /
    // delete + create): the old mapping must not read or write it.
    g_fat.dir_size = 8192;
    g_fat.first_cluster = 99;
    u8 rd[4096];
    std::memset(rd, 0xEE, sizeof(rd));
    EXPECT_EQ(Read(&ctx, 0, rd, 4096, 8192), 0);
    EXPECT_TRUE(Write(&ctx, 0, page, 4096, 8192) < 0);
}

// Review cycle 3 F2: a mapping keyed by the file's slot identity keeps
// reading / writing the file after it was renamed away from (or unlinked
// at) its mmap-time path, and fails closed once the incarnation is gone.
void TestFat32MappingFollowsFileByIdentity()
{
    g_fat = FakeFat{};
    g_fat.data.assign(4096, 0x3C);
    g_fat.dir_size = 4096;
    FileCtx ctx = MakeFatCtx(4096);
    ctx.snap.vfs_object = g_fat.slot_pos;
    ctx.snap.vfs_generation = g_fat.slot_gen;
    g_fat.path_exists = false; // renamed / unlinked while mapped
    u8 page[4096] = {};
    EXPECT_EQ(Read(&ctx, 0, page, 4096, 4096), 4096);
    EXPECT_EQ(page[0], 0x3Cu);
    u8 dirty[4096];
    std::memset(dirty, 0x5A, sizeof(dirty));
    EXPECT_EQ(Write(&ctx, 0, dirty, 4096, 4096), 4096);
    EXPECT_EQ(g_fat.data[4095], 0x5Au);
    g_fat.identity_live = false; // last holder gone, chain freed
    EXPECT_EQ(Read(&ctx, 0, page, 4096, 4096), 0);
    EXPECT_TRUE(Write(&ctx, 0, dirty, 4096, 4096) < 0);
}

// L26 item 5 (FL-61): a truncate by another holder that lands after
// FileCtxWrite read the live entry but before the write must clip the
// writeback (short count, bytes past the new EOF untouched), not fail it with
// EIO, and must never regrow the file.
void TestFat32TruncateDuringWritebackClips()
{
    g_fat = FakeFat{};
    g_fat.data.assign(8192, 0x11);
    g_fat.dir_size = 8192;
    FileCtx ctx = MakeFatCtx(8192);
    ctx.snap.vfs_object = g_fat.slot_pos;
    ctx.snap.vfs_generation = g_fat.slot_gen;
    g_fat.truncate_before_write = 100;
    u8 page[4096];
    std::memset(page, 0x99, sizeof(page));
    EXPECT_EQ(Write(&ctx, 0, page, 4096, 8192), 100);
    EXPECT_EQ(g_fat.slot_writes, 1);
    EXPECT_TRUE(g_fat.last_slot_mode == duetos::fs::fat32::Fat32SlotWriteMode::InPlaceClip);
    EXPECT_EQ(g_fat.dir_size, 100u);
    EXPECT_EQ(g_fat.data[99], 0x99u);
    EXPECT_EQ(g_fat.data[100], 0x11u);
    // A writeback that starts past the new EOF writes nothing.
    g_fat.truncate_before_write = 50;
    std::memset(page, 0x77, sizeof(page));
    EXPECT_EQ(Write(&ctx, 64, page, 16, 8192), 0);
    EXPECT_EQ(g_fat.dir_size, 50u);
    EXPECT_EQ(g_fat.data[64], 0x99u);
}

void TestRamVolWritebackNeverRegrowsTruncatedFile()
{
    g_ramvol = FakeRamVol{};
    g_ramvol.data.assign(10, 0x00); // truncated to 10 bytes after the page dirtied
    FileCtx ctx{};
    ctx.snap.vfs_backing = core::Process::kLinuxFdBackingRamVol;
    ctx.snap.vfs_object = g_ramvol.node; // set by the mmap
    std::strncpy(ctx.snap.path, "/tmp/x", sizeof(ctx.snap.path) - 1);
    u8 page[4096];
    std::memset(page, 0x12, sizeof(page));
    // The cache's live size is 10 bytes too.
    const i64 wrote = Write(&ctx, 0, page, 4096, 10);
    EXPECT_EQ(wrote, 10);
    EXPECT_EQ(g_ramvol.data.size(), 10u);
    EXPECT_EQ(g_ramvol.node_writes, 1);
}

// The mapping's file was unlinked and the name reused by a new file (a new
// node id; unreachable while the mapping holds its reference): the
// writeback is an I/O error and never touches the new file; a fill is an
// I/O error (SIGBUS), never zeros.
void TestRamVolRetiredNodeIsNeverTouched()
{
    g_ramvol = FakeRamVol{};
    g_ramvol.data.assign(4096, 0x77);
    FileCtx ctx{};
    ctx.snap.vfs_backing = core::Process::kLinuxFdBackingRamVol;
    ctx.snap.vfs_object = g_ramvol.node;
    std::strncpy(ctx.snap.path, "/tmp/x", sizeof(ctx.snap.path) - 1);
    u8 page[4096];
    EXPECT_EQ(Read(&ctx, 0, page, 4096, 4096), 4096);
    EXPECT_EQ(page[0], 0x77u);
    g_ramvol.node = 42; // unlink + create under the same name
    std::memset(page, 0x12, sizeof(page));
    EXPECT_EQ(Write(&ctx, 0, page, 4096, 4096), -5); // EIO
    EXPECT_EQ(g_ramvol.data[0], 0x77u);
    EXPECT_EQ(g_ramvol.node_writes, 0);
    std::memset(page, 0xAB, sizeof(page));
    EXPECT_EQ(Read(&ctx, 0, page, 4096, 4096), -5); // EIO
}

// The page cache owns the context as a heap block (KMalloc) and hands it to
// FileCtxDestroy once the file object is off its list.
FileCtx* HeapCtx(const FileCtx& init)
{
    void* mem = std::malloc(sizeof(FileCtx));
    return new (mem) FileCtx(init);
}

// Review NIT (munmap reap path): unmapping the last mapping of a FAT32 file
// that was unlinked while mapped must free its orphan chain then and there.
// The context is freed first, so the reap's holder probe no longer sees the
// mapping; a mapping without a slot identity, another backing, or no
// context at all reaps nothing.
void TestLastFat32MunmapReapsVolume()
{
    g_fat = FakeFat{};
    g_destroy = DestroyLog{};
    FileCtx init = MakeFatCtx(4096);
    init.snap.vfs_object = g_fat.slot_pos;
    init.snap.vfs_generation = g_fat.slot_gen;
    FileCtx* ctx = HeapCtx(init);
    FileCtxDestroy(ctx);
    EXPECT_EQ(g_destroy.frees, 1);
    EXPECT_TRUE(g_destroy.last_freed == ctx);
    EXPECT_EQ(g_destroy.reaps, 1);
    EXPECT_TRUE(g_destroy.reaped == &g_fat.vol);
    EXPECT_EQ(g_destroy.frees_at_reap, 1);

    g_destroy = DestroyLog{};
    FileCtxDestroy(HeapCtx(MakeFatCtx(4096))); // no slot identity: not a tracked holder
    EXPECT_EQ(g_destroy.frees, 1);
    EXPECT_EQ(g_destroy.reaps, 0);

    g_destroy = DestroyLog{};
    FileCtx ram{};
    ram.snap.vfs_backing = core::Process::kLinuxFdBackingRamVol;
    ram.snap.vfs_object = 5;
    FileCtxDestroy(HeapCtx(ram));
    EXPECT_EQ(g_destroy.frees, 1);
    EXPECT_EQ(g_destroy.reaps, 0);
    // The mapping's node reference goes with the context (after its free).
    EXPECT_EQ(g_destroy.ram_releases, 1);
    EXPECT_EQ(g_destroy.ram_released, 5u);
    EXPECT_EQ(g_destroy.frees_at_ram_release, 1);

    g_destroy = DestroyLog{};
    FileCtxDestroy(nullptr);
    EXPECT_EQ(g_destroy.reaps, 0);
}

} // namespace

int main()
{
    TestFat32ReadSeesGrowthAfterMmap();
    TestFat32WritebackPastMmapSize();
    TestFat32TruncatedOrReplacedFileIsNotTouched();
    TestRamVolWritebackNeverRegrowsTruncatedFile();
    TestRamVolRetiredNodeIsNeverTouched();
    TestFat32MappingFollowsFileByIdentity();
    TestFat32TruncateDuringWritebackClips();
    TestLastFat32MunmapReapsVolume();
    return duetos_host_test::finish_main("linux_file_mmap_live_size_wave26");
}
