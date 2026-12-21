/*
 * tests/host/test_engine_loader_launchers.cpp
 *
 * Host unit tests for Wave 5 (`feat/game-engines-native-render`) loader &
 * native launcher changes:
 *   - `kernel/loader/pe_loader.h` (`CanonicalizeDllAlias`,
 *     `PeSectionMappedBytes`, `PeSectionCopyBytes`, `kPeStreamHeaderMaxBytes`)
 *   - `kernel/proc/spawn.h` (`kSpawnPeMaxFileBytes`,
 *     `kSpawnPeStreamThresholdBytes`, `ShouldStreamPeFromFat32`)
 *   - `kernel/drivers/video/start_menu_apps.cpp` (`args=` parsing, control-char
 *     rejection, 512-byte manifests, `StartMenuAppsResolveLaunchEx`)
 *   - Source-level wiring & SEC-008 invariants across `pe_loader.cpp`,
 *     `exec_meta_rust`, `spawn.cpp`, `process.cpp`, `syscall.cpp`,
 *     `boot_bringup.cpp`, `shell_exec.cpp`, `files.cpp`, `menu_dispatch.cpp`
 *   - Multi-threaded TSan sweep across pure loader/policy helpers.
 */

#include "host_test_helper.h"

#include "drivers/video/start_menu_apps.h"
#include "fs/fat32.h"
#include "loader/pe_loader.h"
#include "log/klog.h"
#include "proc/process.h"
#include "proc/spawn.h"

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifndef DUETOS_SOURCE_DIR
#define DUETOS_SOURCE_DIR "."
#endif

namespace
{

struct FakeManifestFile
{
    std::string name;
    std::string body;
};

std::vector<FakeManifestFile> g_fake_apps_files;
duetos::fs::fat32::Volume g_fake_fat_vol{};
std::string g_last_serial_text;

std::string ReadRepoFile(const char* rel_path)
{
    const std::string full_path = std::string(DUETOS_SOURCE_DIR) + "/" + rel_path;
    std::ifstream ifs(full_path, std::ios::binary);
    EXPECT_TRUE(ifs.good());
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

void CopyBoundedCString(char* dst, std::size_t cap, const char* src)
{
    if (dst == nullptr || cap == 0)
        return;
    const std::size_t src_len = (src != nullptr) ? std::strlen(src) : 0;
    const std::size_t copy_len = src_len < cap - 1 ? src_len : cap - 1;
    if (copy_len > 0)
        std::memcpy(dst, src, copy_len);
    dst[copy_len] = '\0';
}

} // namespace

// Minimal host stubs required to compile `kernel/drivers/video/start_menu_apps.cpp`.
namespace duetos::arch
{

void SerialWrite(const char* s)
{
    if (s != nullptr)
        g_last_serial_text += s;
}

} // namespace duetos::arch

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
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}

} // namespace duetos::core

namespace duetos::fs::fat32
{

const Volume* Fat32Volume(u32 index)
{
    return (index == 0) ? &g_fake_fat_vol : nullptr;
}

bool Fat32LookupPath(const Volume* v, const char* path, DirEntry* out)
{
    if (v == nullptr || path == nullptr || out == nullptr)
        return false;
    std::string p(path);
    if (p == "APPS" || p == "/APPS")
    {
        std::memset(out, 0, sizeof(*out));
        CopyBoundedCString(out->name, sizeof(out->name), "APPS");
        out->attributes = 0x10;
        out->first_cluster = 2;
        return true;
    }
    if (p == "APPS/SAMPLE.MNF")
    {
        std::memset(out, 0, sizeof(*out));
        CopyBoundedCString(out->name, sizeof(out->name), "SAMPLE.MNF");
        out->attributes = 0x20;
        out->first_cluster = 3;
        out->size_bytes = 1;
        return true;
    }
    return false;
}

bool Fat32MkdirAtPath(const Volume*, const char*)
{
    return true;
}

i64 Fat32CreateAtPath(const Volume*, const char*, const void*, u64 len)
{
    return static_cast<i64>(len);
}

u32 Fat32ListDirByCluster(const Volume* v, u32, DirEntry* out, u32 cap)
{
    if (v == nullptr || out == nullptr)
        return 0;
    u32 n = 0;
    for (size_t i = 0; i < g_fake_apps_files.size() && n < cap; ++i)
    {
        std::memset(&out[n], 0, sizeof(out[n]));
        CopyBoundedCString(out[n].name, sizeof(out[n].name), g_fake_apps_files[i].name.c_str());
        out[n].attributes = 0x20;
        out[n].first_cluster = static_cast<u32>(100 + i);
        out[n].size_bytes = static_cast<u32>(g_fake_apps_files[i].body.size());
        ++n;
    }
    return n;
}

i64 Fat32ReadAt(const Volume* v, const DirEntry* e, u64 offset, void* out, u64 len)
{
    if (v == nullptr || e == nullptr || out == nullptr || e->first_cluster < 100)
        return -1;
    const size_t idx = static_cast<size_t>(e->first_cluster - 100);
    if (idx >= g_fake_apps_files.size())
        return -1;
    const std::string& body = g_fake_apps_files[idx].body;
    if (offset >= body.size())
        return 0;
    const size_t avail = body.size() - static_cast<size_t>(offset);
    const size_t copy = (len < avail) ? static_cast<size_t>(len) : avail;
    std::memcpy(out, body.data() + offset, copy);
    return static_cast<i64>(copy);
}

} // namespace duetos::fs::fat32

namespace
{

void TestCanonicalDllAliases()
{
    using duetos::core::CanonicalizeDllAlias;

    EXPECT_EQ(std::string(CanonicalizeDllAlias("msvcp140d.dll")), "msvcp140.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("MSVCP140D.DLL")), "msvcp140.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("msvcp140d")), "msvcp140.dll");

    EXPECT_EQ(std::string(CanonicalizeDllAlias("vcruntime140d.dll")), "vcruntime140.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("VCRUNTIME140D")), "vcruntime140.dll");

    EXPECT_EQ(std::string(CanonicalizeDllAlias("vcruntime140_1d.dll")), "vcruntime140_1.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("VCRUNTIME140_1D.DLL")), "vcruntime140_1.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("vcruntime140_1d")), "vcruntime140_1.dll");

    EXPECT_EQ(std::string(CanonicalizeDllAlias("ucrtbased.dll")), "ucrtbase.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("UCRTBASED")), "ucrtbase.dll");

    EXPECT_EQ(std::string(CanonicalizeDllAlias("wsock32.dll")), "ws2_32.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("WSOCK32.DLL")), "ws2_32.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("WSOCK32")), "ws2_32.dll");

    EXPECT_EQ(std::string(CanonicalizeDllAlias("sspicli.dll")), "secur32.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("SSPICLI.DLL")), "secur32.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("sspicli")), "secur32.dll");

    // Wave-6 DirectX / XAudio2 / XInput / D3DCompiler runtime version aliases.
    EXPECT_EQ(std::string(CanonicalizeDllAlias("xaudio2_9.dll")), "xaudio2_8.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("XAudio2_9.DLL")), "xaudio2_8.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("xaudio2_9")), "xaudio2_8.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("xaudio2_9redist.dll")), "xaudio2_8.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("XAUDIO2_9REDIST")), "xaudio2_8.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("xaudio2_7.dll")), "xaudio2_8.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("XAUDIO2_7.DLL")), "xaudio2_8.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("xaudio2_7")), "xaudio2_8.dll");

    EXPECT_EQ(std::string(CanonicalizeDllAlias("xinput9_1_0.dll")), "xinput1_4.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("XINPUT9_1_0.DLL")), "xinput1_4.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("xinput9_1_0")), "xinput1_4.dll");

    EXPECT_EQ(std::string(CanonicalizeDllAlias("d3dcompiler_43.dll")), "d3dcompiler_47.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("D3DCOMPILER_43.DLL")), "d3dcompiler_47.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("d3dcompiler_43")), "d3dcompiler_47.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("d3dcompiler_46.dll")), "d3dcompiler_47.dll");
    EXPECT_EQ(std::string(CanonicalizeDllAlias("D3DCompiler_46")), "d3dcompiler_47.dll");

    // Non-aliased names must pass through verbatim without mutation.
    const char* unchanged[] = {
        "kernel32.dll",
        "msvcp140.dll",
        "vcruntime140.dll",
        "vcruntime140_1.dll",
        "ucrtbase.dll",
        "ws2_32.dll",
        "secur32.dll",
        "xaudio2_8.dll",
        "xinput1_4.dll",
        "xinput1_3.dll",
        "d3dcompiler_47.dll",
        "d3dcompiler.dll",
        "shcore.dll",
        "avrt.dll",
        "imm32.dll",
        "wininet.dll",
        "uiautomationcore.dll",
        "",
    };
    for (const char* name : unchanged)
    {
        EXPECT_EQ(CanonicalizeDllAlias(name), name);
    }
    EXPECT_EQ(CanonicalizeDllAlias(nullptr), nullptr);
}

void TestGodotPckSectionBounds()
{
    using duetos::u64;
    using duetos::core::PeSectionCopyBytes;
    using duetos::core::PeSectionMappedBytes;

    // Exact measured Godot 4 `material_maker.exe` section [11] (`pck`):
    // VirtualAddress=0x06996000, VirtualSize=8, SizeOfRawData=45.76 MiB,
    // SizeOfImage=0x06997000. Only 8 bytes are mapped and copied!
    constexpr u64 kGodotImageSize = 0x06997000ULL;
    const u64 pck_mapped = PeSectionMappedBytes(/*virt_size=*/0x8u, /*raw_size=*/0x02dc3408u,
                                                /*virt_addr=*/0x06996000u, kGodotImageSize);
    EXPECT_EQ(pck_mapped, 8ULL);
    EXPECT_EQ(PeSectionCopyBytes(0x02dc3408u, pck_mapped), 8ULL);

    // Unmapped trailing payload section with VirtualSize == 0 at/past SizeOfImage.
    EXPECT_EQ(PeSectionMappedBytes(0u, 0x02dc3408u, 0x06997000u, kGodotImageSize), 0ULL);
    EXPECT_EQ(PeSectionMappedBytes(0u, 0x02dc3408u, 0x07000000u, kGodotImageSize), 0ULL);
    EXPECT_EQ(PeSectionCopyBytes(0x02dc3408u, 0ULL), 0ULL);

    // Legacy section with VirtualSize == 0 inside SizeOfImage maps SizeOfRawData.
    const u64 legacy_mapped = PeSectionMappedBytes(0u, 0x2000u, 0x1000u, 0x10000u);
    EXPECT_EQ(legacy_mapped, 0x2000ULL);
    EXPECT_EQ(PeSectionCopyBytes(0x2000u, legacy_mapped), 0x2000ULL);

    // Standard padded `.text` where FileAlignment pads SizeOfRawData > VirtualSize.
    const u64 text_mapped = PeSectionMappedBytes(0x3A10u, 0x4000u, 0x1000u, 0x10000u);
    EXPECT_EQ(text_mapped, 0x3A10ULL);
    EXPECT_EQ(PeSectionCopyBytes(0x4000u, text_mapped), 0x3A10ULL);

    // `.data` + `.bss` tail where VirtualSize > SizeOfRawData (zero-filled tail).
    const u64 data_mapped = PeSectionMappedBytes(0x8000u, 0x1000u, 0x5000u, 0x20000u);
    EXPECT_EQ(data_mapped, 0x8000ULL);
    EXPECT_EQ(PeSectionCopyBytes(0x1000u, data_mapped), 0x1000ULL);

    // Pure `.bss` section (SizeOfRawData == 0).
    const u64 bss_mapped = PeSectionMappedBytes(0x4000u, 0u, 0x10000u, 0x20000u);
    EXPECT_EQ(bss_mapped, 0x4000ULL);
    EXPECT_EQ(PeSectionCopyBytes(0u, bss_mapped), 0ULL);
}

void TestStreamingSpawnPolicy()
{
    using duetos::u64;
    using duetos::core::kPeStreamHeaderMaxBytes;
    using duetos::core::kSpawnPeMaxFileBytes;
    using duetos::core::kSpawnPeStreamThresholdBytes;
    using duetos::core::ShouldStreamPeFromFat32;

    EXPECT_EQ(kPeStreamHeaderMaxBytes, 64ULL * 1024);
    EXPECT_EQ(kSpawnPeStreamThresholdBytes, 16ULL * 1024 * 1024);
    EXPECT_EQ(kSpawnPeMaxFileBytes, 512ULL * 1024 * 1024);

    // <= 16 MiB prefers RAM buffer (with OOM fallback to streaming).
    EXPECT_FALSE(ShouldStreamPeFromFat32(0));
    EXPECT_FALSE(ShouldStreamPeFromFat32(4096));
    EXPECT_FALSE(ShouldStreamPeFromFat32(6ULL * 1024 * 1024));
    EXPECT_FALSE(ShouldStreamPeFromFat32(kSpawnPeStreamThresholdBytes));

    // > 16 MiB .. <= 512 MiB streams directly from FAT32.
    EXPECT_TRUE(ShouldStreamPeFromFat32(kSpawnPeStreamThresholdBytes + 1));
    EXPECT_TRUE(ShouldStreamPeFromFat32(24ULL * 1024 * 1024));  // Unity/Unreal EXE
    EXPECT_TRUE(ShouldStreamPeFromFat32(150ULL * 1024 * 1024)); // Godot material_maker.exe
    EXPECT_TRUE(ShouldStreamPeFromFat32(kSpawnPeMaxFileBytes));

    // > 512 MiB rejected.
    EXPECT_FALSE(ShouldStreamPeFromFat32(kSpawnPeMaxFileBytes + 1));
    EXPECT_FALSE(ShouldStreamPeFromFat32(~u64{0}));
}

int TestStartMenuAppsArgsAndExtendedResolve()
{
    using namespace duetos::drivers::video;

    const std::string long_manifest = "; Game engine launcher with flags exceeding the old 256-byte cap\n"
                                      "; Comment padding...................................................\n"
                                      "; More comment padding..............................................\n"
                                      "name=Spark Blank3D\n"
                                      "kind=pe\n"
                                      "path=APPS/SPARK/SPARKGAME.EXE\n"
                                      "args=-game Blank3D.dll --resolution 1280x720 --renderer d3d11\n";
    EXPECT_TRUE(long_manifest.size() > 256u && long_manifest.size() <= 512u);

    g_fake_apps_files = {
        {"WOW.MNF", "name=Classic WoW\nkind=pe\npath=APPS/WOW/WOW.EXE\nargs=-opengl -windowed\n"},
        {"SPARK.MNF", long_manifest},
        {"NOARGS.MNF", "name=Raylib Demo\nkind=pe path=APPS/RAYLIB/DEMO.EXE\n"},
        {"CALC.MNF", "name=Quick Calc\ntarget=calculator\n"},
        {"BADARGS.MNF", "name=CtrlArgs\nkind=pe\npath=APPS/A.EXE\nargs=-ok\x07"
                        "bad\n"},
        {"BADESC.MNF", "name=EscArgs\nkind=pe\npath=APPS/A.EXE\nargs=\x1b[31mred\n"},
        {"TRAV.MNF", "name=Escape\nkind=pe path=APPS/../BOOT/KERNEL.ELF\n"},
        {"GARBAGE.MNF", "name=Junk\nkind=pe extra=1\npath=APPS/A.EXE\n"},
    };

    StartMenuAppsScan();

    MenuItem items[8]{};
    duetos::u32 count = 0;
    StartMenuAppsAppendTo(items, &count, 8);
    // Exactly 4 valid manifests; BADARGS, BADESC, TRAV, GARBAGE must all be rejected.
    ASSERT_TRUE(count == 4u);

    ShortcutKind kind{};
    ThemeRole role{};
    const char* path = nullptr;
    const char* label = nullptr;
    const char* args = nullptr;

    ASSERT_TRUE(StartMenuAppsResolveLaunchEx(items[0].action_id, &kind, &role, &path, &label, &args));
    EXPECT_EQ(kind, ShortcutKind::Pe);
    EXPECT_EQ(std::string(path), "APPS/WOW/WOW.EXE");
    EXPECT_EQ(std::string(label), "CLASSIC WOW");
    EXPECT_EQ(std::string(args), "-opengl -windowed");

    // 4-arg legacy resolver must stay consistent with extended resolver.
    ShortcutKind kind4{};
    ThemeRole role4{};
    const char* path4 = nullptr;
    ASSERT_TRUE(StartMenuAppsResolveLaunch(items[0].action_id, &kind4, &role4, &path4));
    EXPECT_EQ(kind4, ShortcutKind::Pe);
    EXPECT_EQ(std::string(path4), "APPS/WOW/WOW.EXE");

    ASSERT_TRUE(StartMenuAppsResolveLaunchEx(items[1].action_id, &kind, &role, &path, &label, &args));
    EXPECT_EQ(kind, ShortcutKind::Pe);
    EXPECT_EQ(std::string(path), "APPS/SPARK/SPARKGAME.EXE");
    EXPECT_EQ(std::string(label), "SPARK BLANK3D");
    EXPECT_EQ(std::string(args), "-game Blank3D.dll --resolution 1280x720 --renderer d3d11");

    ASSERT_TRUE(StartMenuAppsResolveLaunchEx(items[2].action_id, &kind, &role, &path, &label, &args));
    EXPECT_EQ(kind, ShortcutKind::Pe);
    EXPECT_EQ(std::string(path), "APPS/RAYLIB/DEMO.EXE");
    EXPECT_EQ(std::string(args), "");

    ASSERT_TRUE(StartMenuAppsResolveLaunchEx(items[3].action_id, &kind, &role, &path, &label, &args));
    EXPECT_EQ(kind, ShortcutKind::Role);
    EXPECT_EQ(role, ThemeRole::Calculator);
    EXPECT_EQ(std::string(args), "");

    // Out-of-band action ids fail closed.
    EXPECT_FALSE(StartMenuAppsResolveLaunchEx(0, &kind, &role, &path, &label, &args));
    EXPECT_FALSE(
        StartMenuAppsResolveLaunchEx(kStartMenuAppsActionBase + kStartMenuAppsMax, &kind, &role, &path, &label, &args));
    return 0;
}

void TestSourceWiringAndSec008Contracts()
{
    const std::string rust_lib = ReadRepoFile("kernel/loader/exec_meta_rust/src/lib.rs");
    const std::string rust_hdr = ReadRepoFile("kernel/loader/exec_meta_rust/include/exec_meta_rust.h");
    const std::string pe_loader = ReadRepoFile("kernel/loader/pe_loader.cpp");
    const std::string spawn_cpp = ReadRepoFile("kernel/proc/spawn.cpp");
    const std::string proc_cpp = ReadRepoFile("kernel/proc/process.cpp");
    const std::string syscall_cpp = ReadRepoFile("kernel/syscall/syscall.cpp");
    const std::string boot_cpp = ReadRepoFile("kernel/core/boot_bringup.cpp");
    const std::string shell_cpp = ReadRepoFile("kernel/shell/shell_exec.cpp");
    const std::string files_cpp = ReadRepoFile("kernel/apps/files.cpp");
    const std::string menu_cpp = ReadRepoFile("kernel/core/menu_dispatch.cpp");

    // Rust streaming header validator FFI symmetry.
    EXPECT_TRUE(rust_lib.find("fn duetos_exec_meta_pe_validate_headers(") != std::string::npos);
    EXPECT_TRUE(rust_hdr.find("duetos_exec_meta_pe_validate_headers(") != std::string::npos);
    EXPECT_TRUE(pe_loader.find("duetos_exec_meta_pe_validate_headers(") != std::string::npos);

    // PE loader Godot pck fix + streaming loader + canonical aliases.
    EXPECT_TRUE(pe_loader.find("PeSectionMappedBytes(") != std::string::npos);
    EXPECT_TRUE(pe_loader.find("PeSectionCopyBytes(") != std::string::npos);
    EXPECT_TRUE(pe_loader.find("CanonicalizeDllAlias(") != std::string::npos);
    EXPECT_TRUE(pe_loader.find("PeLoadStream(") != std::string::npos);
    EXPECT_TRUE(pe_loader.find("MapSectionsStream(") != std::string::npos);
    EXPECT_TRUE(pe_loader.find("PeImportsDllOrAlias(") != std::string::npos);

    // Spawn registers all 5 new Wave-5 DLLs + streaming + alias demand-load.
    EXPECT_TRUE(spawn_cpp.find("\"shcore.dll\"") != std::string::npos);
    EXPECT_TRUE(spawn_cpp.find("\"avrt.dll\"") != std::string::npos);
    EXPECT_TRUE(spawn_cpp.find("\"uiautomationcore.dll\"") != std::string::npos);
    EXPECT_TRUE(spawn_cpp.find("kBinImm32_32DllBytes") != std::string::npos);
    EXPECT_TRUE(spawn_cpp.find("kBinWininet_32DllBytes") != std::string::npos);
    EXPECT_TRUE(spawn_cpp.find("PeImportsDllOrAlias(") != std::string::npos);
    EXPECT_TRUE(spawn_cpp.find("PeLoadStream(") != std::string::npos);
    EXPECT_TRUE(spawn_cpp.find("u64 SpawnPeFromFat32(") != std::string::npos);

    // Runtime DLL lookup & LoadLibrary alias wiring (literal-first, case-folded
    // /lib/ lookup, then canonical alias fallback across pe_loader/process/syscall).
    EXPECT_TRUE(pe_loader.find("if (try_target(dll_name))") != std::string::npos);
    EXPECT_TRUE(proc_cpp.find("CanonicalizeDllAlias(") != std::string::npos);
    EXPECT_TRUE(syscall_cpp.find("CanonicalizeDllAlias(") != std::string::npos);
    EXPECT_TRUE(syscall_cpp.find("lookup_lib(lower_leaf)") != std::string::npos);

    // All 4 launchers use SpawnPeFromFat32.
    EXPECT_TRUE(boot_cpp.find("SpawnPeFromFat32(") != std::string::npos);
    EXPECT_TRUE(shell_cpp.find("SpawnPeFromFat32(") != std::string::npos);
    EXPECT_TRUE(files_cpp.find("SpawnPeFromFat32(") != std::string::npos);
    EXPECT_TRUE(menu_cpp.find("SpawnPeFromFat32(") != std::string::npos);

    // Shell CmdPeexec accepts ImportsPresent & TlsPresent and enforces SEC-008.
    EXPECT_TRUE(shell_cpp.find("PeStatus::ImportsPresent") != std::string::npos);
    EXPECT_TRUE(shell_cpp.find("PeStatus::TlsPresent") != std::string::npos);
    EXPECT_TRUE(shell_cpp.find("CapSetUserLaunch()") != std::string::npos);
    EXPECT_TRUE(shell_cpp.find("RamfsSandboxRoot()") != std::string::npos);

    // Files & Start Menu lift the 512-frame cap to 16384 while keeping SEC-008.
    EXPECT_TRUE(files_cpp.find("kUserLaunchFrames = 16384;") != std::string::npos);
    EXPECT_TRUE(files_cpp.find("CapSetUserLaunch()") != std::string::npos);
    EXPECT_TRUE(files_cpp.find("RamfsSandboxRoot()") != std::string::npos);
    EXPECT_TRUE(menu_cpp.find("kAppsLaunchFrames = 16384;") != std::string::npos);
    EXPECT_TRUE(menu_cpp.find("StartMenuAppsResolveLaunchEx(") != std::string::npos);
    EXPECT_TRUE(menu_cpp.find("CapSetUserLaunch()") != std::string::npos);
    EXPECT_TRUE(menu_cpp.find("RamfsSandboxRoot()") != std::string::npos);

    // SEC-008: CapSetUserLaunch never includes kCapJitCode, kCapDebug, or kCapDiag.
    const auto user_caps = duetos::core::CapSetUserLaunch();
    EXPECT_TRUE(duetos::core::CapSetHas(user_caps, duetos::core::kCapSerialConsole));
    EXPECT_TRUE(duetos::core::CapSetHas(user_caps, duetos::core::kCapFsRead));
    EXPECT_TRUE(duetos::core::CapSetHas(user_caps, duetos::core::kCapSpawnThread));
    EXPECT_FALSE(duetos::core::CapSetHas(user_caps, duetos::core::kCapJitCode));
    EXPECT_FALSE(duetos::core::CapSetHas(user_caps, duetos::core::kCapDebug));
    EXPECT_FALSE(duetos::core::CapSetHas(user_caps, duetos::core::kCapDiag));
}

using ::duetos::u32;
using ::duetos::u64;
using ::duetos::u8;
using ::duetos::core::PeStatus;

#include "ell_pe_status_from_exec_meta.inc"

void TestPeStatusExecMetaBijection()
{
    static_assert(static_cast<u8>(PeStatus::Ok) == 0u);
    static_assert(static_cast<u8>(PeStatus::SectionOutOfBounds) == 11u);
    static_assert(static_cast<u8>(PeStatus::ImageBaseOutOfRange) == 16u);
    static_assert(static_cast<u8>(PeStatus::Pe32ExecutionNotReady) == 17u);
    static_assert(static_cast<u8>(PeStatus::ManagedClrImage) == 18u);

    EXPECT_TRUE(PeStatusFromExecMeta(0u) == PeStatus::Ok);
    EXPECT_TRUE(PeStatusFromExecMeta(1u) == PeStatus::TooSmall);
    EXPECT_TRUE(PeStatusFromExecMeta(2u) == PeStatus::BadDosMagic);
    EXPECT_TRUE(PeStatusFromExecMeta(3u) == PeStatus::BadLfanewBounds);
    EXPECT_TRUE(PeStatusFromExecMeta(4u) == PeStatus::BadNtSignature);
    EXPECT_TRUE(PeStatusFromExecMeta(5u) == PeStatus::BadMachine);
    EXPECT_TRUE(PeStatusFromExecMeta(6u) == PeStatus::NotPe32Plus);
    EXPECT_TRUE(PeStatusFromExecMeta(7u) == PeStatus::SectionAlignUnsup);
    EXPECT_TRUE(PeStatusFromExecMeta(8u) == PeStatus::FileAlignUnsup);
    EXPECT_TRUE(PeStatusFromExecMeta(9u) == PeStatus::SectionCountZero);
    EXPECT_TRUE(PeStatusFromExecMeta(10u) == PeStatus::OptHeaderOutOfBounds);
    EXPECT_TRUE(PeStatusFromExecMeta(11u) == PeStatus::SectionOutOfBounds);
    EXPECT_TRUE(PeStatusFromExecMeta(16u) == PeStatus::ImageBaseOutOfRange);

    // Wire values not emitted by exec_meta_rust (e.g. stale 17 = Pe32ExecutionNotReady,
    // 18 = ManagedClrImage, or out-of-range values) must fail closed and never
    // alias Pe32ExecutionNotReady or Ok.
    EXPECT_TRUE(PeStatusFromExecMeta(17u) != PeStatus::Ok);
    EXPECT_TRUE(PeStatusFromExecMeta(17u) != PeStatus::Pe32ExecutionNotReady);
    EXPECT_TRUE(PeStatusFromExecMeta(18u) != PeStatus::ManagedClrImage);
    EXPECT_TRUE(PeStatusFromExecMeta(0xFFFFu) == PeStatus::OptHeaderOutOfBounds);
}

void TestConcurrentPureHelpersTsan()
{
    std::atomic<bool> failed{false};
    std::vector<std::thread> workers;
    workers.reserve(4);
    for (int t = 0; t < 4; ++t)
    {
        workers.emplace_back(
            [&failed, t]()
            {
                static constexpr const char* kInputs[] = {
                    "VCRUNTIME140_1D.DLL", "WSOCK32.dll",     "XAudio2_9.dll",      "xaudio2_9redist",
                    "XAUDIO2_7.DLL",       "xinput9_1_0.dll", "D3DCompiler_43.dll", "d3dcompiler_46",
                };
                static constexpr const char* kExpected[] = {
                    "vcruntime140_1.dll", "ws2_32.dll",    "xaudio2_8.dll",      "xaudio2_8.dll",
                    "xaudio2_8.dll",      "xinput1_4.dll", "d3dcompiler_47.dll", "d3dcompiler_47.dll",
                };
                for (int iter = 0; iter < 5000; ++iter)
                {
                    const int slot = (iter + t) & 7;
                    const char* alias = duetos::core::CanonicalizeDllAlias(kInputs[slot]);
                    if (std::strcmp(alias, kExpected[slot]) != 0)
                        failed.store(true, std::memory_order_relaxed);
                    if (duetos::core::PeSectionMappedBytes(8u, 0x02dc3408u, 0x06996000u, 0x06997000u) != 8ULL)
                        failed.store(true, std::memory_order_relaxed);
                    if (!duetos::core::ShouldStreamPeFromFat32(150ULL * 1024 * 1024))
                        failed.store(true, std::memory_order_relaxed);
                }
            });
    }
    for (auto& w : workers)
        w.join();
    EXPECT_FALSE(failed.load());
}

} // namespace

int main()
{
    TestCanonicalDllAliases();
    TestGodotPckSectionBounds();
    TestStreamingSpawnPolicy();
    if (const int rc = TestStartMenuAppsArgsAndExtendedResolve(); rc != 0)
        return rc;
    TestSourceWiringAndSec008Contracts();
    TestPeStatusExecMetaBijection();
    TestConcurrentPureHelpersTsan();
    return ::duetos_host_test::finish_main("test_engine_loader_launchers");
}
