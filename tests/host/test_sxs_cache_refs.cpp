// Who holds a file in the cache of the side-by-side DLL loader
// (kernel/loader/sxs_dll.cpp), and for how long: the cache has 128 places for
// the whole system, so a DLL that no program has loaded any more must make way
// for another, and a file that changed on the disk must not be served from the
// copy read before. The shipping file runs whole.
#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "fs/fat32.h"
#include "loader/pe_exports.h"
#include "loader/pe_loader.h"
#include "loader/sxs_dll.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "security/guard.h"
#include "sync/spinlock.h"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace
{
using namespace duetos;

struct File
{
    std::string path;
    std::string export_name;
    u64 slot_gen = 1;
    u32 bytes = 0; // 0 = as long as the name
};
std::vector<File> g_files;
std::atomic<fs::fat32::Fat32FileChangedFn> g_file_changed{nullptr};
bool g_hook_free = true;
u64 g_heap_limit = mm::kKernelHeapMinLimitBytes;
alignas(fs::fat32::Volume) unsigned char g_volume[sizeof(fs::fat32::Volume)] = {};
} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
SerialLineGuard::SerialLineGuard() : m_flags(0), m_owned(false) {}
SerialLineGuard::~SerialLineGuard() {}
} // namespace duetos::arch

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(bytes);
}
void* KMallocReclaim(u64 bytes)
{
    return std::malloc(bytes);
}
void KFree(void* p)
{
    std::free(p);
}
u64 KernelHeapLimitBytes()
{
    return g_heap_limit;
}
} // namespace duetos::mm

namespace duetos::sync
{
std::mutex g_lock; // the file has one lock
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_lock.lock();
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_lock.unlock();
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

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32)
{
    return reinterpret_cast<const Volume*>(g_volume);
}
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    for (u32 i = 0; i < g_files.size(); ++i)
    {
        if (g_files[i].path != path)
            continue;
        *out = DirEntry{};
        out->attributes = 0x20;
        out->mount_incarnation = 1;
        out->slot_pos = i + 1;
        out->slot_gen = g_files[i].slot_gen;
        out->first_cluster = i + 2;
        out->size_bytes =
            g_files[i].bytes != 0 ? g_files[i].bytes : static_cast<u32>(g_files[i].export_name.size()) + 1;
        return true;
    }
    return false;
}
bool Fat32EntryAtSlot(const Volume* v, u64 slot_pos, u64 slot_gen, DirEntry* out)
{
    return slot_pos - 1 < g_files.size() && Fat32LookupPath(v, g_files[slot_pos - 1].path.c_str(), out) &&
           out->slot_gen == slot_gen;
}
i64 Fat32ReadFile(const Volume*, const DirEntry* e, void* out, u64 max)
{
    const std::string& name = g_files[e->slot_pos - 1].export_name;
    std::memcpy(out, name.c_str(), name.size() + 1); // the rest of a large file stays untouched
    return static_cast<i64>(max);
}
bool Fat32RegisterFileChangedHook(Fat32FileChangedFn fn)
{
    g_file_changed = fn;
    return g_hook_free;
}
Fat32PinnedVolumeGuard::Fat32PinnedVolumeGuard(const Volume*, u32, u32, u64) : m_slot(0), m_owns(false), m_valid(true)
{
}
Fat32PinnedVolumeGuard::~Fat32PinnedVolumeGuard() {}
bool Fat32ListDirByClusterChecked(const Volume*, u32, DirEntry*, u32, u32*)
{
    return false;
}
} // namespace duetos::fs::fat32

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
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
const char* PeExportsDllName(const PeExports& e)
{
    return reinterpret_cast<const char*>(e.file);
}
DllPlacement DllLoadAtFreeBase(const u8* file, u64 len, mm::AddressSpace*, const DllImage*, u64 count,
                               loader::DllBaseRange, loader::DllRollShape)
{
    DllPlacement placed{};
    placed.load.status = DllLoadStatus::Ok;
    placed.load.image.file = file;
    placed.load.image.file_len = len;
    placed.load.image.base_va = 0x10000000 + count * 0x100000;
    placed.load.image.has_exports = PeParseExports(file, len, placed.load.image.exports) == PeExportStatus::Ok;
    return placed;
}
} // namespace duetos::core

#include "../../kernel/loader/sxs_dll.cpp"

namespace
{

const u8* LoadOne(const std::string& name)
{
    core::DllImage images[1]{};
    u64 count = 0;
    loader::SxsSource src{};
    src.valid = true;
    src.mount_incarnation = 1;
    src.dir[0] = '/';
    const u64 base =
        loader::SxsLoadNamed(src, name.c_str(), reinterpret_cast<mm::AddressSpace*>(g_volume), {images, &count, 1});
    return base != 0 && count == 1 ? images[0].file : nullptr;
}

std::string NameOf(const u8* file)
{
    return file == nullptr ? "" : reinterpret_cast<const char*>(file);
}

void FillVolume(u32 files)
{
    g_files.clear();
    for (u32 i = 0; i < files; ++i)
    {
        const std::string name = "D" + std::to_string(i) + ".DLL";
        g_files.push_back({"/" + name, name});
    }
}

// More DLLs than the cache has places, one after the other.
void TestAReleasedPlaceIsFree()
{
    FillVolume(130);
    for (u32 i = 0; i < 130; ++i)
    {
        const u8* file = LoadOne("D" + std::to_string(i) + ".DLL");
        EXPECT_TRUE(NameOf(file) == "D" + std::to_string(i) + ".DLL");
        loader::SxsCacheRelease(file);
    }
    // All places in use: the next DLL is refused, and loads when one is given back.
    std::vector<const u8*> held;
    for (u32 i = 0; i < 128; ++i)
        held.push_back(LoadOne("D" + std::to_string(i) + ".DLL"));
    EXPECT_TRUE(LoadOne("D128.DLL") == nullptr);
    loader::SxsCacheRelease(held.back());
    held.pop_back();
    const u8* late = LoadOne("D128.DLL");
    EXPECT_TRUE(NameOf(late) == "D128.DLL");
    loader::SxsCacheRelease(late);
    for (const u8* f : held)
        loader::SxsCacheRelease(f);
    (void)loader::SxsCacheEvictUnused({~0ULL, false});
    EXPECT_EQ(loader::SxsCacheEntryCount(), 0u);
    EXPECT_EQ(loader::SxsCacheBytes(), 0u);
}

// The file changes while its old copy is held: the driver reports it, or another
// file has the directory slot, or the length differs. Each alone is enough.
void TestAChangedFileIsReadAgain()
{
    for (const int change : {0, 1, 2})
    {
        g_files = {{"/P.DLL", "p.dll"}};
        const u8* before = LoadOne("P.DLL");
        EXPECT_TRUE(NameOf(before) == "p.dll");
        const u8* again = LoadOne("P.DLL");
        EXPECT_TRUE(again == before); // unchanged: shared
        loader::SxsCacheRelease(again);
        g_file_changed.load()(1, 9); // another file
        g_file_changed.load()(2, 1); // another mount
        again = LoadOne("P.DLL");
        EXPECT_TRUE(again == before);
        loader::SxsCacheRelease(again);

        g_files[0].export_name = change == 2 ? "p" : "P.DLL";
        if (change == 0)
            g_file_changed.load()(1, 1);
        if (change == 1)
            g_files[0].slot_gen = 2;
        const u8* now = LoadOne("P.DLL");
        EXPECT_TRUE(NameOf(now) == g_files[0].export_name);
        EXPECT_TRUE(NameOf(before) == "p.dll"); // still mapped by somebody
        loader::SxsCacheRelease(now);
        loader::SxsCacheRelease(before);
        // Deleted: a cached copy does not bring it back.
        g_files.clear();
        EXPECT_TRUE(LoadOne("P.DLL") == nullptr);
        g_file_changed.load()(1, 0); // slot 0: any file of the mount
        EXPECT_EQ(loader::SxsCacheEntryCount(), 0u);
    }
    // Without the driver's reports nothing is cached, so nothing is loaded.
    g_files = {{"/P.DLL", "p.dll"}};
    g_hook_free = false;
    EXPECT_TRUE(LoadOne("P.DLL") == nullptr);
    g_hook_free = true;
}

// One process with the DLLs it has loaded.
struct Program
{
    std::vector<core::DllImage> images = std::vector<core::DllImage>(96);
    u64 count = 0;

    bool Load(const std::string& name)
    {
        loader::SxsSource src{};
        src.valid = true;
        src.mount_incarnation = 1;
        src.dir[0] = '/';
        return loader::SxsLoadNamed(src, name.c_str(), reinterpret_cast<mm::AddressSpace*>(g_volume),
                                    {images.data(), &count, images.size()}) != 0;
    }
    void UnloadLast() { loader::SxsCacheRelease(images[--count].file); }
    ~Program()
    {
        while (count > 0)
            UnloadLast();
        (void)loader::SxsCacheEvictUnused({~0ULL, false});
    }
};

// A program that loads all it can and keeps it leaves room for the others: in
// places, and in bytes.
void TestOneProgramCannotFillTheCache()
{
    FillVolume(100);
    {
        Program hog;
        Program other;
        u32 next = 0;
        while (next < 90 && hog.Load("D" + std::to_string(next) + ".DLL"))
            ++next;
        EXPECT_EQ(next, 48u); // as many as one start may load side by side
        EXPECT_TRUE(other.Load("D95.DLL"));
        EXPECT_TRUE(other.Load("D0.DLL")); // shared with the first one
        EXPECT_FALSE(hog.Load("D95.DLL")); // also when the file is cached already
        hog.UnloadLast();
        EXPECT_TRUE(hog.Load("D90.DLL"));
        EXPECT_FALSE(hog.Load("D91.DLL"));
    }
    EXPECT_EQ(loader::SxsCacheEntryCount(), 0u);

    constexpr u32 kMiB = 1024u * 1024u;
    g_files[0].bytes = 40 * kMiB;
    g_files[1].bytes = 24 * kMiB;
    g_files[2].bytes = 24 * kMiB + 1;
    g_files[3].bytes = 16 * kMiB;
    g_files[4].bytes = 64 * kMiB;
    g_files[5].bytes = 64 * kMiB + 1;
    {
        Program hog;
        Program other;
        EXPECT_TRUE(hog.Load("D0.DLL"));
        EXPECT_FALSE(hog.Load("D2.DLL")); // one byte past the share
        EXPECT_TRUE(hog.Load("D1.DLL"));  // exactly the share
        EXPECT_FALSE(hog.Load("D6.DLL"));
        EXPECT_TRUE(other.Load("D3.DLL")); // what is left for the others
    }
    {
        Program big;
        EXPECT_FALSE(big.Load("D5.DLL")); // too large for any program
        EXPECT_TRUE(big.Load("D4.DLL"));  // the largest there may be
    }
    EXPECT_EQ(loader::SxsCacheBytes(), 0u);
}

// The share grows with the machine, so that a program with many large DLLs runs
// where there is memory for them; a fifth of the cache stays for the others.
void TestTheShareGrowsWithTheMachine()
{
    constexpr u32 kMiB = 1024u * 1024u;
    struct
    {
        u64 heap_limit_mib; // a quarter of the machine's memory, at least 128
        u32 share_mib;
        u32 rest_mib;
    } const machines[] = {{0, 64, 16}, {128, 64, 16}, {160, 80, 20}, {512, 256, 64}, {1u << 20, 256, 64}};
    for (const auto& m : machines)
    {
        g_heap_limit = m.heap_limit_mib * kMiB;
        FillVolume(20);
        u32 left = m.share_mib;
        u32 files = 0;
        for (; left != 0; ++files)
        {
            const u32 mib = left < 40 ? left : 40;
            g_files[files].bytes = mib * kMiB;
            left -= mib;
        }
        g_files[18].bytes = m.rest_mib * kMiB;
        {
            Program big;
            Program other;
            for (u32 i = 0; i < files; ++i)
                EXPECT_TRUE(big.Load("D" + std::to_string(i) + ".DLL"));
            EXPECT_FALSE(big.Load("D19.DLL")); // a few bytes past the share
            EXPECT_TRUE(other.Load("D18.DLL"));
        }
        EXPECT_EQ(loader::SxsCacheBytes(), 0u);
    }
    g_heap_limit = mm::kKernelHeapMinLimitBytes;
}

// Two CPUs load and give back overlapping sets.
void TestTwoCpus()
{
    FillVolume(60);
    const auto run = [](u32 first)
    {
        u32 bad = 0;
        for (u32 i = 0; i < 400; ++i)
        {
            const std::string name = "D" + std::to_string((first + i * 7) % 60) + ".DLL";
            const u8* file = LoadOne(name);
            bad += NameOf(file) == name ? 0u : 1u;
            loader::SxsCacheRelease(file);
        }
        return bad;
    };
    u32 other_bad = 0;
    std::thread other([&] { other_bad = run(0); });
    const u32 bad = run(3);
    other.join();
    EXPECT_EQ(bad, 0u);
    EXPECT_EQ(other_bad, 0u);
    (void)loader::SxsCacheEvictUnused({~0ULL, false});
    EXPECT_EQ(loader::SxsCacheEntryCount(), 0u);
}

} // namespace

int main()
{
    TestAReleasedPlaceIsFree();
    TestAChangedFileIsReadAgain();
    TestOneProgramCannotFillTheCache();
    TestTheShareGrowsWithTheMachine();
    TestTwoCpus();
    return duetos_host_test::finish_main("sxs_cache_refs");
}
