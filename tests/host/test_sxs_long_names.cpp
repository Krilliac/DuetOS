// Hosted test for how the side-by-side DLL loader (kernel/loader/sxs_dll.cpp)
// tells two DLLs apart by name. Names come from the import table of a program
// and from its folder, and are much longer than 63 characters when somebody
// wants them to be. The shipping file runs whole against a volume of files
// that hold nothing but their export-directory name.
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

#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace
{
using namespace duetos;

struct File
{
    std::string path;
    std::string export_name;
};
std::vector<File> g_files;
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
u64 KernelHeapLimitBytes()
{
    return kKernelHeapMinLimitBytes;
}
void* KMallocReclaim(u64 bytes)
{
    return std::malloc(bytes);
}
void KFree(void* p)
{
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
DirEntry g_looked_up;
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    for (u32 i = 0; i < g_files.size(); ++i)
    {
        if (g_files[i].path != path)
            continue;
        *out = DirEntry{};
        out->attributes = 0x20;
        out->mount_incarnation = 1;
        out->first_cluster = i;
        out->slot_pos = i + 1;
        out->size_bytes = static_cast<u32>(g_files[i].export_name.size()) + 1;
        g_looked_up = *out;
        return true;
    }
    return false;
}
bool Fat32EntryAtSlot(const Volume*, u64, u64, DirEntry* out)
{
    *out = g_looked_up; // the files here do not change
    return true;
}
i64 Fat32ReadFile(const Volume*, const DirEntry* e, void* out, u64 max)
{
    std::memcpy(out, g_files[e->first_cluster].export_name.c_str(), max);
    return static_cast<i64>(max);
}
Fat32PinnedVolumeGuard::Fat32PinnedVolumeGuard(const Volume*, u32, u32, u64) : m_slot(0), m_owns(false), m_valid(true)
{
}
Fat32PinnedVolumeGuard::~Fat32PinnedVolumeGuard() {}
bool Fat32ListDirByClusterChecked(const Volume*, u32, DirEntry*, u32, u32*)
{
    return false;
}
bool Fat32RegisterFileChangedHook(Fat32FileChangedFn)
{
    return true; // the files here do not change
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

/// The DLLs one process has loaded from the root of the volume.
struct Program
{
    core::DllImage images[8]{};
    u64 count = 0;

    /// The export name of the DLL that `name` was bound to, "" for none.
    std::string Load(const std::string& name)
    {
        loader::SxsSource src{};
        src.valid = true;
        src.mount_incarnation = 1;
        src.dir[0] = '/';
        const u64 base =
            loader::SxsLoadNamed(src, name.c_str(), reinterpret_cast<mm::AddressSpace*>(g_volume), {images, &count, 8});
        for (u64 i = 0; i < count; ++i)
            if (images[i].base_va == base)
                return core::PeExportsDllName(images[i].exports);
        return "";
    }
    ~Program()
    {
        while (count > 0)
            loader::SxsCacheRelease(images[--count].file);
        (void)loader::SxsCacheEvictUnused({~0ULL, false});
    }
};

void TestNamesThatDifferAtTheEnd()
{
    // 126 characters is the longest name that fits the loader's path buffer.
    for (const u32 same : {1u, 57u, 58u, 59u, 60u, 62u, 63u, 64u, 65u, 100u, 121u})
    {
        const std::string stem(same, 'A');
        const std::string first = stem + "1.DLL";
        const std::string second = stem + "2.DLL";
        g_files = {{"/" + first, first}, {"/" + second, second}, {"/" + stem + ".DLL", stem + ".DLL"}};
        Program p;
        EXPECT_TRUE(p.Load(first) == first);
        EXPECT_TRUE(p.Load(second) == second);
        EXPECT_TRUE(p.Load(stem + ".DLL") == stem + ".DLL");
        EXPECT_TRUE(p.count == 3);
        // Loaded already: with or without the suffix, in any case.
        EXPECT_TRUE(p.Load(stem + "2") == second);
        EXPECT_TRUE(p.Load(std::string(same, 'a') + "1.dll") == first);
        EXPECT_TRUE(p.count == 3);
    }

    const std::string too_long = std::string(123, 'A') + ".DLL";
    g_files = {{"/" + too_long, too_long}, {"/" + too_long.substr(0, 126), "cut"}};
    Program p;
    EXPECT_TRUE(p.Load(too_long).empty());
}

/// A volume that kept only the 8.3 names: the export name says which file is
/// the one that was asked for.
void TestShortNamesAreToldApartByExportName()
{
    for (const u32 same : {8u, 59u, 62u, 63u, 64u, 100u})
    {
        const std::string first = std::string(same, 'A') + "1.DLL";
        const std::string second = std::string(same, 'A') + "2.DLL";
        g_files = {{"/AAAAAA~1.DLL", first}, {"/AAAAAA~2.DLL", second}};
        Program p;
        EXPECT_TRUE(p.Load(second) == second);
        EXPECT_TRUE(p.Load(first) == first);
    }
}

} // namespace

int main()
{
    TestNamesThatDifferAtTheEnd();
    TestShortNamesAreToldApartByExportName();
    EXPECT_TRUE(loader::SxsCacheEntryCount() == 0);
    return duetos_host_test::finish_main("sxs_long_names");
}
