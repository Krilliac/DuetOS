// Hosted tests for the side-by-side DLL loader (the real loader/sxs_dll.cpp
// against a fake volume and a fake mapper):
//   - a DLL that is being unloaded satisfies neither a load nor an import of its
//     name: its pages are about to go, and the binder does not bind to it;
//   - a discarded LoadLibrary gives back exactly the files of the rows it staged,
//     each once (who else holds a cached file: test_sxs_cache_refs.cpp);
//   - an import of a built-in DLL's name is not read from the program's folder;
//   - a built-in DLL staged by LoadLibrary is placed clear of the EXE and of the
//     rows staged so far, and each refusal sets its own last error.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "fs/fat32.h"
#include "loader/pe_exports.h"
#include "loader/pe_loader.h"
#include "loader/sxs_dll.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "proc/process.h"
#include "proc/spawn.h"
#include "sched/sched.h"
#include "security/guard.h"
#include "sync/spinlock.h"

#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace
{

using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::core::DllImage;
using duetos::core::DllLifecycleState;

// One file on the volume. Its content is its index in g_files, so whatever reads
// a DLL's bytes after they were freed reads freed memory, which ASan reports.
struct FakeFile
{
    std::string name;
    std::vector<std::string> imports;
};
std::vector<FakeFile> g_files;
u64 g_next_base = 0x20000000;

// What the stand-ins below answer, and what StageBuiltinDll asked them.
bool g_guard_admits = true;
std::string g_guard_path;
enum class Placement
{
    Maps,
    NoBase,
    BadImage,
    MapFailed
} g_placement = Placement::Maps;
u64 g_place_calls = 0;
u64 g_place_rows = 0;
duetos::loader::DllBaseRange g_place_exe{};
u64 g_place_roll_slots = 0;
u32 g_last_error = 0;

const FakeFile& FileOf(const u8* bytes)
{
    u32 index = 0;
    std::memcpy(&index, bytes, sizeof(index));
    return g_files.at(index);
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
SerialLineGuard::SerialLineGuard() : m_flags(0), m_owned(false) {}
SerialLineGuard::~SerialLineGuard() {}
} // namespace duetos::arch

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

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
void KFree(void* ptr)
{
    std::free(ptr);
}
u64 KernelHeapLimitBytes()
{
    return kKernelHeapMinLimitBytes;
}
} // namespace duetos::mm

namespace duetos::security
{
bool Gate(const ImageDescriptor&)
{
    return true;
}
bool GuardAdmitDllImage(const ExploitGuardHostId&, const char* name, const u8*, u64)
{
    g_guard_path = name;
    return g_guard_admits;
}
} // namespace duetos::security

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32 index)
{
    static Volume volume{};
    return index == 0 ? &volume : nullptr;
}
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    if (std::strcmp(path, "/LIB") == 0) // the same files, as a directory
    {
        *out = DirEntry{};
        out->mount_incarnation = 1;
        out->attributes = 0x10;
        return true;
    }
    if (std::strncmp(path, "/LIB/", 5) == 0)
        path += 4;
    for (u32 i = 0; i < g_files.size(); ++i)
    {
        if ("/" + g_files[i].name == path)
        {
            *out = DirEntry{};
            out->mount_incarnation = 1;
            out->slot_pos = i + 1;
            out->slot_gen = 1;
            out->first_cluster = i;
            out->size_bytes = sizeof(u32);
            return true;
        }
    }
    return false;
}
bool Fat32EntryAtSlot(const Volume* v, u64 slot_pos, u64 slot_gen, DirEntry* out)
{
    return slot_pos - 1 < g_files.size() && Fat32LookupPath(v, ("/" + g_files[slot_pos - 1].name).c_str(), out) &&
           out->slot_gen == slot_gen;
}
bool Fat32RegisterFileChangedHook(Fat32FileChangedFn)
{
    return true;
}
Fat32PinnedVolumeGuard::Fat32PinnedVolumeGuard(const Volume*, u32, u32, u64) : m_slot(0), m_owns(false), m_valid(true)
{
}
Fat32PinnedVolumeGuard::~Fat32PinnedVolumeGuard() {}
i64 Fat32ReadFile(const Volume*, const DirEntry* e, void* out, u64)
{
    std::memcpy(out, &e->first_cluster, sizeof(u32));
    return sizeof(u32);
}
bool Fat32ListDirByClusterChecked(const Volume*, u32, DirEntry* out, u32 cap, u32* count)
{
    *count = 0;
    for (u32 i = 0; i < g_files.size() && i < cap; ++i)
    {
        out[i] = DirEntry{};
        out[i].mount_incarnation = 1;
        std::strncpy(out[i].name, g_files[i].name.c_str(), sizeof(out[i].name) - 1);
        ++*count;
    }
    return true;
}
} // namespace duetos::fs::fat32

namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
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
PeExportStatus PeParseExports(const u8* file, u64 file_len, PeExports& out)
{
    out = PeExports{};
    out.file = file;
    out.file_len = file_len;
    return PeExportStatus::Ok;
}
const char* PeExportStatusName(PeExportStatus)
{
    return "";
}
const char* PeExportsDllName(const PeExports& exports)
{
    return FileOf(exports.file).name.c_str();
}
u32 PeEnumImportDlls(const u8* file, u64, PeImportDllFn fn, void* ctx)
{
    u32 seen = 0;
    for (const std::string& name : FileOf(file).imports)
    {
        ++seen;
        if (!fn(name.c_str(), ctx))
            break;
    }
    return seen;
}
DllPlacement DllLoadAtFreeBase(const u8* file, u64 file_len, duetos::mm::AddressSpace*, const DllImage*, u64 rows,
                               loader::DllBaseRange exe, loader::DllRollShape roll)
{
    ++g_place_calls;
    g_place_rows = rows;
    g_place_exe = exe;
    g_place_roll_slots = roll.slots;
    DllPlacement placed{};
    if (g_placement != Placement::Maps)
    {
        placed.no_base = g_placement == Placement::NoBase;
        placed.load.status =
            g_placement == Placement::BadImage ? DllLoadStatus::HeaderParseFailed : DllLoadStatus::MapFailed;
        return placed;
    }
    placed.load.status = DllLoadStatus::Ok;
    placed.load.image.file = file;
    placed.load.image.file_len = file_len;
    placed.load.image.base_va = g_next_base;
    placed.load.image.size = 0x1000;
    placed.load.image.has_exports = true;
    (void)PeParseExports(file, file_len, placed.load.image.exports);
    g_next_base += 0x10000;
    return placed;
}
// What DiscardStagedDlls undid, in order: T(ls) and U(nmap) with the row's base.
std::string g_undone;
void PeRollbackRuntimeDllTls(Process*, DllImage& image)
{
    g_undone += "T" + std::to_string(image.base_va) + " ";
}
bool DllUnload(duetos::mm::AddressSpace*, const DllImage& image)
{
    (void)FileOf(image.file); // the real one reads the section table
    g_undone += "U" + std::to_string(image.base_va) + " ";
    loader::SxsCacheRelease(image.file);
    return true;
}
namespace
{
#include "sxs_dll_discard_staged.inc"
#include "sxs_dll_stage_builtin.inc"
} // namespace
} // namespace duetos::core

namespace duetos::sched
{
u32 SetCurrentTaskWin32LastError(u32 error)
{
    const u32 before = g_last_error;
    g_last_error = error;
    return before;
}
} // namespace duetos::sched

namespace
{

using namespace duetos::loader;

// The DLL table of one process.
struct FakeProcess
{
    DllImage images[64] = {};
    u64 count = 0;
    DllSet set{images, &count, 64};
    SxsSource source{};

    FakeProcess()
    {
        source.valid = true;
        source.mount_incarnation = 1; // 0 names no mount
        source.dir[0] = '/';
    }
    static duetos::mm::AddressSpace* Space() { return reinterpret_cast<duetos::mm::AddressSpace*>(0x1000); }
    u64 Load(const char* name) { return SxsLoadNamed(source, name, Space(), set); }
    u32 ResolveImportsOf(u64 row)
    {
        return SxsResolveImports(source, images[row].file, images[row].file_len, Space(), set, 1);
    }
    void ReleaseAll()
    {
        while (count != 0)
            SxsCacheRelease(images[--count].file);
    }
};

// Drop every cached file that no row uses. Returns how many there were.
u64 EvictUnusedFiles()
{
    return SxsCacheEvictUnused({~0ULL, false}) / sizeof(u32); // the size of a fake file
}

void TestAnUnloadingDllIsNotPresent()
{
    g_files = {{"PLUG.DLL", {"DEP.DLL"}}, {"DEP.DLL", {}}};
    FakeProcess process;
    const u64 plug = process.Load("PLUG.DLL");
    EXPECT_TRUE(plug != 0);
    EXPECT_EQ(process.ResolveImportsOf(0), 1U);
    EXPECT_EQ(process.count, 2U);
    const u64 dep = process.images[1].base_va;

    // Both present: nothing is loaded twice.
    EXPECT_EQ(process.Load("plug"), plug);
    EXPECT_EQ(process.Load("dep.dll"), dep);
    EXPECT_EQ(process.ResolveImportsOf(0), 0U);
    EXPECT_EQ(process.count, 2U);

    // FreeLibrary of the plugin took its dependency along, and the plugin's
    // DLL_PROCESS_DETACH loads the plugin again.
    process.images[0].state = DllLifecycleState::Unloading;
    process.images[1].state = DllLifecycleState::Unloading;
    const u64 again = process.Load("PLUG.DLL");
    EXPECT_TRUE(again != 0 && again != plug);
    EXPECT_EQ(process.count, 3U);
    EXPECT_EQ(process.ResolveImportsOf(2), 1U); // a fresh DEP.DLL
    EXPECT_EQ(process.count, 4U);
    EXPECT_TRUE(process.images[3].base_va != dep);
    EXPECT_EQ(process.ResolveImportsOf(2), 0U); // which is found from now on
    process.ReleaseAll();
}

void TestABuiltInNameIsNotReadFromTheFolder()
{
    (void)EvictUnusedFiles();
    g_files = {{"PLUG.DLL", {"OLEAUT32.DLL", "DEP.DLL"}}, {"OLEAUT32.DLL", {}}, {"DEP.DLL", {"OLEAUT32.DLL"}}};
    const auto built_in = [](const char* name, const void* initial) -> bool
    { return (name[0] | 0x20) == *static_cast<const char*>(initial); };

    // Neither the plugin's own import nor one of its dependency takes the copy
    // in the folder; the caller maps the built-in DLL afterwards.
    FakeProcess process;
    process.set.built_in = built_in;
    process.set.built_in_ctx = "o";
    EXPECT_TRUE(process.Load("PLUG.DLL") != 0);
    EXPECT_EQ(process.ResolveImportsOf(0), 1U);
    EXPECT_EQ(process.count, 2U);
    EXPECT_TRUE(FileOf(process.images[1].file).name == "DEP.DLL");
    // Asked for by path (LoadLibrary("sub/oleaut32.dll")), the file is meant.
    EXPECT_TRUE(process.Load("OLEAUT32.DLL") != 0);

    // The operator's /LIB adds DLLs and does not replace built-in ones.
    FakeProcess launch;
    launch.set.built_in = built_in;
    launch.set.built_in_ctx = "o";
    EXPECT_EQ(SxsLoadDirectory(0, "/LIB", FakeProcess::Space(), launch.set), 2U);
    EXPECT_EQ(launch.count, 2U);
    process.ReleaseAll();
    launch.ReleaseAll();

    // Without a table every file counts.
    FakeProcess plain;
    EXPECT_EQ(SxsLoadDirectory(0, "/LIB", FakeProcess::Space(), plain.set), 3U);
    plain.ReleaseAll();
}

// Load A.DLL to D.DLL, each with one reference, into `rows`.
void LoadFour(DllImage* rows)
{
    (void)EvictUnusedFiles();
    EXPECT_EQ(SxsCacheEntryCount(), 0U);
    g_files = {{"A.DLL", {}}, {"B.DLL", {}}, {"C.DLL", {}}, {"D.DLL", {}}};
    FakeProcess loader;
    for (u64 i = 0; i < 4; ++i)
    {
        EXPECT_TRUE(loader.Load(g_files[i].name.c_str()) != 0);
        rows[i] = loader.images[i];
    }
}

void TestADiscardedLoadGivesItsFilesBack()
{
    auto process = std::make_unique<duetos::core::Process>();
    DllImage rows[4] = {};
    LoadFour(rows);
    for (u64 i = 0; i < 4; ++i)
        rows[i].base_va = i;
    rows[2].has_static_tls = true;

    // Another process has the staged files mapped too.
    FakeProcess other;
    EXPECT_TRUE(other.Load("C.DLL") != 0 && other.Load("D.DLL") != 0);

    // Rows 0 and 1 are the process's own; nothing new was staged.
    duetos::core::g_undone.clear();
    duetos::core::DiscardStagedDlls(process.get(), rows, 2, 2);
    EXPECT_TRUE(duetos::core::g_undone.empty());
    EXPECT_EQ(EvictUnusedFiles(), 0U);

    duetos::core::DiscardStagedDlls(process.get(), rows, 2, 4);
    EXPECT_TRUE(duetos::core::g_undone == "U3 T2 U2 ");
    EXPECT_EQ(EvictUnusedFiles(), 0U); // a second release would free the other process's files
    EXPECT_TRUE(FileOf(other.images[0].file).name == "C.DLL" && FileOf(other.images[1].file).name == "D.DLL");
    other.ReleaseAll();
    EXPECT_EQ(EvictUnusedFiles(), 2U);
    EXPECT_TRUE(FileOf(rows[0].file).name == "A.DLL" && FileOf(rows[1].file).name == "B.DLL");

    duetos::core::DiscardStagedDlls(process.get(), rows, 0, 2); // the first load of a process
    EXPECT_EQ(EvictUnusedFiles(), 2U);
}

// LoadLibrary of a built-in DLL: StageBuiltinDll from syscall.cpp.
void TestABuiltInDllIsStagedClearOfTheExe()
{
    g_files = {{"A.DLL", {}}};
    const u32 file_index = 0;
    u8 blob[sizeof(u32)];
    std::memcpy(blob, &file_index, sizeof(blob));
    const duetos::core::PreloadEntry entry{"oleaut32.dll", blob, sizeof(blob), false};
    auto process = std::make_unique<duetos::core::Process>();
    process->as = FakeProcess::Space();

    DllImage rows[3] = {};
    u64 count = 1; // one row is the process's own
    SxsLoadFailure failure = SxsLoadFailure::None;
    const DllSet set{rows, &count, 3, {0x400000, 0x9000}, &failure};

    // Mapped: appended unbound, placed with the EXE's range and the rows so far.
    g_placement = Placement::Maps;
    g_guard_admits = true;
    g_place_calls = 0;
    g_last_error = 0;
    const u64 base = duetos::core::StageBuiltinDll(process.get(), entry, set);
    EXPECT_TRUE(base != 0);
    EXPECT_EQ(count, 2ULL);
    EXPECT_EQ(rows[1].base_va, base);
    EXPECT_TRUE(rows[1].file == blob);
    EXPECT_EQ(g_place_calls, 1ULL);
    EXPECT_EQ(g_place_rows, 1ULL);
    EXPECT_EQ(g_place_exe.base, 0x400000ULL);
    EXPECT_EQ(g_place_exe.size, 0x9000ULL);
    EXPECT_EQ(g_place_roll_slots, duetos::loader::kDllRollBuiltin.slots);
    EXPECT_TRUE(g_guard_path == "/lib/oleaut32.dll");
    EXPECT_EQ(g_last_error, 0U);

    // The second one sees the first as taken.
    EXPECT_TRUE(duetos::core::StageBuiltinDll(process.get(), entry, set) != 0);
    EXPECT_EQ(g_place_rows, 2ULL);
    EXPECT_EQ(count, 3ULL);

    // A full table: refused before the guard or the mapper is asked.
    g_place_calls = 0;
    g_guard_path.clear();
    EXPECT_EQ(duetos::core::StageBuiltinDll(process.get(), entry, set), 0ULL);
    EXPECT_EQ(g_last_error, 8U); // ERROR_NOT_ENOUGH_MEMORY
    EXPECT_EQ(g_place_calls, 0ULL);
    EXPECT_TRUE(g_guard_path.empty());
    EXPECT_EQ(count, 3ULL);

    // The guard says no: nothing is mapped.
    count = 1;
    g_guard_admits = false;
    g_last_error = 0;
    EXPECT_EQ(duetos::core::StageBuiltinDll(process.get(), entry, set), 0ULL);
    EXPECT_EQ(g_last_error, 577U); // ERROR_INVALID_IMAGE_HASH
    EXPECT_EQ(g_place_calls, 0ULL);
    EXPECT_EQ(count, 1ULL);
    g_guard_admits = true;

    // No room, a failed map, an image that is none: each its own error, no row.
    const struct
    {
        Placement placement;
        u32 error;
    } refusals[] = {{Placement::NoBase, 8}, {Placement::MapFailed, 8}, {Placement::BadImage, 193}};
    for (const auto& refusal : refusals)
    {
        g_placement = refusal.placement;
        g_last_error = 0;
        EXPECT_EQ(duetos::core::StageBuiltinDll(process.get(), entry, set), 0ULL);
        EXPECT_EQ(g_last_error, refusal.error);
        EXPECT_EQ(count, 1ULL);
    }
    g_placement = Placement::Maps;
    EXPECT_TRUE(failure == SxsLoadFailure::None); // that note is the side-by-side loader's
}

} // namespace

int main()
{
    TestABuiltInDllIsStagedClearOfTheExe();
    TestAnUnloadingDllIsNotPresent();
    TestABuiltInNameIsNotReadFromTheFolder();
    TestADiscardedLoadGivesItsFilesBack();
    return ::duetos_host_test::finish_main("sxs_dll");
}
