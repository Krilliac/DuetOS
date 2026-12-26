// The side-by-side DLL cache (kernel/loader/sxs_dll.cpp, whole) over the real
// FAT32 driver: whatever changes a file, the next load gets the file's bytes
// and not the copy read before. The driver never updates a write time, so a
// rewrite that keeps the size leaves no trace in the directory entry.
#include "fat32_sparse_volume.h"

#include "arch/x86_64/serial.h"
#include "fs/system_reserved.h"
#include "loader/pe_exports.h"
#include "loader/pe_loader.h"
#include "loader/sxs_dll.h"
#include "security/guard.h"
#include "sync/spinlock.h"

#include <atomic>
#include <functional>
#include <string>
#include <thread>

namespace fat = duetos::fs::fat32;
using namespace duetos;

namespace
{
// Runs once, just before the n-th point (from 0) at which the loader takes the
// cache's lock or asks for memory: another CPU's write lands there.
std::function<void()> g_inject;
int g_inject_at = -1;

void InjectionPoint()
{
    if (g_inject_at < 0 || g_inject_at-- != 0)
        return;
    const std::function<void()> run = std::move(g_inject);
    g_inject = nullptr;
    run();
}
} // namespace

namespace duetos::arch
{
void SerialWriteHex(u64) {}
SerialLineGuard::SerialLineGuard() : m_flags(0), m_owned(false) {}
SerialLineGuard::~SerialLineGuard() {}
} // namespace duetos::arch

namespace duetos::mm
{
void* KMallocReclaim(u64 bytes)
{
    InjectionPoint();
    return KMalloc(bytes);
}
u64 KernelHeapLimitBytes()
{
    return kKernelHeapMinLimitBytes;
}
} // namespace duetos::mm

namespace duetos::sync
{
std::mutex g_cache_lock; // the cache has one lock
IrqFlags SpinLockAcquire(SpinLock&)
{
    InjectionPoint();
    g_cache_lock.lock();
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_cache_lock.unlock();
}
} // namespace duetos::sync

namespace duetos::security
{
bool Gate(const ImageDescriptor&)
{
    return true;
}
bool GuardAdmitDllImage(const ExploitGuardHostId&, const char*, const u8*, u64)
{
    return true;
}
} // namespace duetos::security

namespace duetos::core
{
bool PeIsPe32(const u8*, u64)
{
    return false;
}
bool IsApiSetContract(const char*)
{
    return false;
}
const char* DllLoadStatusName(DllLoadStatus)
{
    return "";
}
bool PeResolveImportsForLoadedImage(const u8*, u64, mm::AddressSpace*, u64, const DllImage*, u64)
{
    return true;
}
u32 PeEnumImportDlls(const u8*, u64, PeImportDllFn, void*)
{
    return 0;
}
PeExportStatus PeParseExports(const u8* file, u64 len, PeExports& out)
{
    out = {};
    out.file = file;
    out.file_len = len;
    return PeExportStatus::Ok;
}
const char* PeExportsDllName(const PeExports&)
{
    return nullptr;
}
DllPlacement DllLoadAtFreeBase(const u8* file, u64 len, mm::AddressSpace*, const DllImage*, u64, loader::DllBaseRange,
                               loader::DllRollShape)
{
    DllPlacement placed{};
    placed.load.status = DllLoadStatus::Ok;
    placed.load.image.file = file;
    placed.load.image.file_len = len;
    placed.load.image.base_va = 0x10000000;
    return placed;
}
} // namespace duetos::core

#include "../../kernel/loader/sxs_dll.cpp"

namespace
{
constexpr u64 kSectors = 1024u * 1024u;
constexpr u64 kSize = 9000; // three clusters of 4 KiB, the last one partly used

const fat::Volume* g_vol = nullptr;

struct Loaded
{
    const u8* file = nullptr;
    u64 len = 0;
};

Loaded Load(const char* name)
{
    static int dummy_as = 0;
    core::DllImage images[1]{};
    u64 count = 0;
    loader::SxsSource src{};
    src.valid = true;
    src.volume = 0;
    src.mount_incarnation = fat::Fat32VolumeMountIncarnation(g_vol);
    src.dir[0] = '/';
    const u64 base =
        loader::SxsLoadNamed(src, name, reinterpret_cast<mm::AddressSpace*>(&dummy_as), {images, &count, 1});
    return base != 0 && count == 1 ? Loaded{images[0].file, images[0].file_len} : Loaded{};
}

std::vector<u8> Fill(u8 value, u64 size = kSize)
{
    return std::vector<u8>(size, value);
}

bool Is(const Loaded& l, const std::vector<u8>& want)
{
    return l.file != nullptr && l.len == want.size() && std::memcmp(l.file, want.data(), want.size()) == 0;
}

fat::DirEntry Entry(const char* path)
{
    fat::DirEntry e{};
    EXPECT_TRUE(fat::Fat32LookupPath(g_vol, path, &e));
    return e;
}

bool FreshDll()
{
    g_vol = fat32_sparse::FreshVolume(kSectors, 8);
    const std::vector<u8> old = Fill('A');
    return g_vol != nullptr && fat::Fat32CreateAtPath(g_vol, "/P.DLL", old.data(), old.size()) == i64(kSize);
}

struct Change
{
    const char* what;
    std::function<std::vector<u8>()> apply; // returns what the file holds afterwards
};

std::vector<Change> Changes()
{
    const auto whole = Fill('B');
    std::vector<Change> all;
    all.push_back({"write at path", [=]
                   {
                       EXPECT_EQ(fat::Fat32WriteAtPath(g_vol, "/P.DLL", 0, whole.data(), kSize), i64(kSize));
                       return whole;
                   }});
    all.push_back({"one byte in place", [=]
                   {
                       const fat::DirEntry e = Entry("/P.DLL");
                       const u8 b = 'B';
                       EXPECT_EQ(fat::Fat32WriteInPlace(g_vol, &e, kSize - 1, &b, 1), i64(1));
                       auto now = Fill('A');
                       now.back() = 'B';
                       return now;
                   }});
    all.push_back({"in place without an identity", [=]
                   {
                       fat::DirEntry e = Entry("/P.DLL");
                       e.slot_pos = 0;
                       e.slot_gen = 0;
                       const fs::SystemFileWriteScope system(g_vol); // others are refused
                       EXPECT_EQ(fat::Fat32WriteInPlace(g_vol, &e, 0, whole.data(), kSize), i64(kSize));
                       return whole;
                   }});
    all.push_back({"write at slot", [=]
                   {
                       const fat::DirEntry e = Entry("/P.DLL");
                       EXPECT_EQ(fat::Fat32WriteAtSlot(g_vol, e.slot_pos, e.slot_gen, 0, whole.data(), kSize,
                                                       fat::Fat32SlotWriteMode::ExtendNoHole, nullptr, nullptr),
                                 i64(kSize));
                       return whole;
                   }});
    all.push_back({"truncate to 0 and append", [=]
                   {
                       EXPECT_EQ(fat::Fat32TruncateAtPath(g_vol, "/P.DLL", 0), i64(0));
                       EXPECT_EQ(fat::Fat32AppendAtPath(g_vol, "/P.DLL", whole.data(), kSize), i64(kSize));
                       return whole;
                   }});
    all.push_back({"shrink and grow again", [=]
                   {
                       EXPECT_EQ(fat::Fat32TruncateAtPath(g_vol, "/P.DLL", 5000), i64(5000));
                       EXPECT_EQ(fat::Fat32AppendAtPath(g_vol, "/P.DLL", whole.data(), kSize - 5000),
                                 i64(kSize - 5000));
                       auto now = Fill('A');
                       std::fill(now.begin() + 5000, now.end(), u8{'B'});
                       return now;
                   }});
    all.push_back({"shrink", [=]
                   {
                       EXPECT_EQ(fat::Fat32TruncateAtPath(g_vol, "/P.DLL", 5000), i64(5000));
                       return Fill('A', 5000);
                   }});
    all.push_back({"append", [=]
                   {
                       EXPECT_EQ(fat::Fat32AppendAtPath(g_vol, "/P.DLL", whole.data(), 1), i64(1));
                       auto now = Fill('A');
                       now.push_back('B');
                       return now;
                   }});
    all.push_back({"delete and create", [=]
                   {
                       EXPECT_TRUE(fat::Fat32DeleteAtPath(g_vol, "/P.DLL"));
                       EXPECT_EQ(fat::Fat32CreateAtPath(g_vol, "/P.DLL", whole.data(), kSize), i64(kSize));
                       return whole;
                   }});
    all.push_back({"rename over it", [=]
                   {
                       EXPECT_EQ(fat::Fat32CreateAtPath(g_vol, "/N.TMP", whole.data(), kSize), i64(kSize));
                       EXPECT_TRUE(fat::Fat32RenameAtPathOverwrite(g_vol, "/N.TMP", "/P.DLL"));
                       return whole;
                   }});
    all.push_back({"rename it away", [=]
                   {
                       EXPECT_TRUE(fat::Fat32RenameAtPath(g_vol, "/P.DLL", "/OLD.DLL"));
                       EXPECT_EQ(fat::Fat32CreateAtPath(g_vol, "/P.DLL", whole.data(), kSize), i64(kSize));
                       return whole;
                   }});
    return all;
}

void Report(const char* what, bool ok)
{
    if (!ok)
        std::fprintf(stderr, "  stale after: %s\n", what);
    EXPECT_TRUE(ok);
}

void TestEveryChangeIsSeen()
{
    for (const Change& change : Changes())
    {
        for (const bool in_use : {false, true})
        {
            REQUIRE(FreshDll());
            const Loaded first = Load("P.DLL");
            EXPECT_TRUE(Is(first, Fill('A')));
            const Loaded again = Load("P.DLL");
            EXPECT_TRUE(again.file == first.file); // unchanged: one copy
            loader::SxsCacheRelease(again.file);
            if (!in_use)
                loader::SxsCacheRelease(first.file);

            const std::vector<u8> now = change.apply();
            // A copy nobody uses goes at once; one in use stays for its users.
            EXPECT_EQ(loader::SxsCacheEntryCount(), in_use ? 1u : 0u);
            const Loaded next = Load("P.DLL");
            Report(change.what, Is(next, now));
            if (in_use)
            {
                EXPECT_TRUE(Is(first, Fill('A')));
                loader::SxsCacheRelease(first.file);
            }
            loader::SxsCacheRelease(next.file);
            (void)loader::SxsCacheEvictUnused({~0ULL, false});
            EXPECT_EQ(loader::SxsCacheEntryCount(), 0u);
            EXPECT_EQ(loader::SxsCacheBytes(), 0u);
        }
    }
}

// Writes elsewhere on the volume (logs, settings) leave a cached DLL alone.
void TestOtherFilesDoNotMatter()
{
    REQUIRE(FreshDll());
    const auto other = Fill('Z', 100);
    EXPECT_EQ(fat::Fat32CreateAtPath(g_vol, "/A.LOG", other.data(), 100), i64(100));
    const Loaded first = Load("P.DLL");
    EXPECT_EQ(fat::Fat32WriteAtPath(g_vol, "/A.LOG", 0, other.data(), 100), i64(100));
    EXPECT_EQ(fat::Fat32AppendAtPath(g_vol, "/A.LOG", other.data(), 100), i64(100));
    EXPECT_EQ(fat::Fat32TruncateAtPath(g_vol, "/A.LOG", 0), i64(0));
    EXPECT_TRUE(fat::Fat32DeleteAtPath(g_vol, "/A.LOG"));
    const Loaded again = Load("P.DLL");
    EXPECT_TRUE(again.file == first.file);
    loader::SxsCacheRelease(again.file);
    loader::SxsCacheRelease(first.file);
    (void)loader::SxsCacheEvictUnused({~0ULL, false});
}

// Point the record of root file `name11` at cluster `first`, behind the driver.
void PokeFirstCluster(const char* name11, u32 first)
{
    const fat32_sparse::RawVolume raw(fat32_sparse::g_disk.media);
    for (u32 s = 0; s < raw.spc; ++s)
    {
        u8 b[fat32_sparse::kSectorBytes];
        const u64 lba = raw.ClusterLba(raw.root) + s;
        fat32_sparse::LoadSector(fat32_sparse::g_disk.media, lba, b);
        for (u32 off = 0; off < sizeof(b); off += 32)
        {
            if (std::memcmp(b + off, name11, 11) != 0)
                continue;
            fat32_sparse::PutLe(b + off + 20, first >> 16, 2);
            fat32_sparse::PutLe(b + off + 26, first & 0xFFFF, 2);
            fat32_sparse::StoreSector(fat32_sparse::g_disk.media, lba, b);
            return;
        }
    }
    EXPECT_TRUE(false); // no such record
}

// A damaged volume: two files own one chain, so writing one changes the other.
void TestCrossLinkedFile()
{
    REQUIRE(FreshDll());
    const auto twin = Fill('Q', kSize - 1);
    EXPECT_EQ(fat::Fat32CreateAtPath(g_vol, "/Q.DAT", twin.data(), twin.size()), i64(kSize - 1));
    const u32 shared = Entry("/P.DLL").first_cluster;
    EXPECT_TRUE(fat::Fat32ForgetVolume(0));
    PokeFirstCluster("Q       DAT", shared);
    // Not shut down cleanly: the mount looks for such damage.
    fat32_sparse::PokeFat(1, fat32_sparse::RawVolume(fat32_sparse::g_disk.media).Fat(1) & ~0x08000000u);
    g_vol = fat32_sparse::Mount();
    REQUIRE(g_vol != nullptr);
    const Loaded first = Load("P.DLL");
    EXPECT_TRUE(Is(first, Fill('A')));
    loader::SxsCacheRelease(first.file);
    EXPECT_EQ(fat::Fat32WriteAtPath(g_vol, "/Q.DAT", 0, twin.data(), 100), i64(100));
    auto now = Fill('A');
    std::fill(now.begin(), now.begin() + 100, u8{'Q'});
    const Loaded next = Load("P.DLL");
    Report("a write to a cross-linked file", Is(next, now));
    loader::SxsCacheRelease(next.file);
    (void)loader::SxsCacheEvictUnused({~0ULL, false});
}

// The file changes in the middle of a load, at each step in turn. The change is
// over before the load is, so the load gets the file as it is now: whole, never
// the old bytes and never the first part of a longer file.
void TestAChangeDuringALoad()
{
    const auto resize = [](u64 size)
    {
        const auto bytes = Fill('B', size);
        EXPECT_EQ(fat::Fat32TruncateAtPath(g_vol, "/P.DLL", 0), i64(0));
        EXPECT_EQ(fat::Fat32AppendAtPath(g_vol, "/P.DLL", bytes.data(), size), i64(size));
        return bytes;
    };
    const std::vector<Change> changes = {
        {"rewrite of equal size",
         [&]
         {
             const auto bytes = Fill('B');
             EXPECT_EQ(fat::Fat32WriteAtPath(g_vol, "/P.DLL", 0, bytes.data(), kSize), i64(kSize));
             return bytes;
         }},
        {"a much longer file", [&] { return resize(20000); }},
        {"one byte longer", [&] { return resize(kSize + 1); }},
        {"one byte shorter", [&] { return resize(kSize - 1); }},
        {"a single byte", [&] { return resize(1); }},
        {"shrink",
         []
         {
             EXPECT_EQ(fat::Fat32TruncateAtPath(g_vol, "/P.DLL", 5000), i64(5000));
             return Fill('A', 5000);
         }},
        {"delete and create",
         []
         {
             const auto bytes = Fill('B', 20000);
             EXPECT_TRUE(fat::Fat32DeleteAtPath(g_vol, "/P.DLL"));
             EXPECT_EQ(fat::Fat32CreateAtPath(g_vol, "/P.DLL", bytes.data(), bytes.size()), i64(20000));
             return bytes;
         }},
    };
    for (const Change& change : changes)
    {
        int ran = 0;
        for (int at = 0; at < 12; ++at)
        {
            REQUIRE(FreshDll());
            std::vector<u8> now = Fill('A');
            g_inject = [&]
            {
                ++ran;
                now = change.apply();
            };
            g_inject_at = at;
            const Loaded during = Load("P.DLL");
            g_inject = nullptr;
            g_inject_at = -1;
            Report((std::string("during the load: ") + change.what).c_str(), Is(during, now));
            const Loaded next = Load("P.DLL");
            Report((std::string("the load after: ") + change.what).c_str(), Is(next, now));
            loader::SxsCacheRelease(during.file);
            loader::SxsCacheRelease(next.file);
            (void)loader::SxsCacheEvictUnused({~0ULL, false});
            EXPECT_EQ(loader::SxsCacheEntryCount(), 0u);
        }
        EXPECT_TRUE(ran >= 6); // every lock hold and the allocation of a load
    }
}

// One CPU rewrites the file, another loads it: never a mix, never older than
// the last write that had finished when the load began. With `resize` each
// content has a length of its own, so a cut-off copy shows.
void TestTwoCpus(bool resize)
{
    REQUIRE(FreshDll());
    std::atomic<u32> finished{0};
    std::atomic<bool> stop{false};
    std::thread writer(
        [&]
        {
            for (u32 i = 1; i <= 120; ++i)
            {
                const auto bytes = Fill(static_cast<u8>('A' + i), kSize + (resize ? i : 0));
                if (resize)
                {
                    EXPECT_EQ(fat::Fat32TruncateAtPath(g_vol, "/P.DLL", 0), i64(0));
                    EXPECT_EQ(fat::Fat32AppendAtPath(g_vol, "/P.DLL", bytes.data(), bytes.size()), i64(bytes.size()));
                }
                else
                {
                    EXPECT_EQ(fat::Fat32WriteAtPath(g_vol, "/P.DLL", 0, bytes.data(), kSize), i64(kSize));
                }
                finished.store(i);
            }
            stop.store(true);
        });
    u32 bad = 0;
    u32 loads = 0;
    while (!stop.load() || loads == 0)
    {
        const u32 floor = finished.load();
        const Loaded l = Load("P.DLL");
        if (l.file == nullptr)
            continue; // rewritten faster than it can be read
        ++loads;
        const bool whole = Is(l, Fill(l.file[0], kSize + (resize ? l.file[0] - 'A' : 0)));
        bad += whole && l.file[0] >= 'A' + floor ? 0u : 1u;
        loader::SxsCacheRelease(l.file);
    }
    writer.join();
    EXPECT_EQ(bad, 0u);
    (void)loader::SxsCacheEvictUnused({~0ULL, false});
    EXPECT_EQ(loader::SxsCacheEntryCount(), 0u);
}

} // namespace

int main()
{
    TestEveryChangeIsSeen();
    TestOtherFilesDoNotMatter();
    TestCrossLinkedFile();
    TestAChangeDuringALoad();
    TestTwoCpus(false);
    TestTwoCpus(true);
    return duetos_host_test::finish_main("sxs_cache_fat32");
}
