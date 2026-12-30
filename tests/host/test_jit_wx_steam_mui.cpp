/*
 * tests/host/test_jit_wx_steam_mui.cpp
 *
 * Host unit tests for PR #4 (`feat/jit-wx-steamworks-pe32-mui`):
 *   1. Capability-gated temporal-W^X JIT PTE invariants (`kernel/mm/address_space.h`,
 *      `kernel/proc/process.h`, `kernel/core/boot_bringup.cpp`,
 *      `kernel/core/service_manifest.cpp`):
 *      - `kPageUserJit` (bit 10) disjoint from `kPageUserEverWritable` (bit 9)
 *        and all architectural PTE / frame bits.
 *      - `UserPteFlagsForJitFlip` strictly alternates RW+NX <-> RX with ZERO
 *        simultaneous W+X and clears `kPageGlobal`.
 *      - `UserPteFlagsForFork` strips `kPageUserJit` and forces NX + sticky
 *        ever-writable so forked children never inherit JIT privileges.
 *      - `kCapJitCode` (13) withheld from `CapSetEmpty()`, `CapSetUserLaunch()`,
 *        authenticated service manifests, and default `peexec=`/`elfexec=` boots.
 *   2. Steamworks `steam_shim=1` vs default (`steam_shim=0`) loader policy
 *      (`kernel/proc/spawn.h`, `kernel/proc/spawn.cpp`):
 *      - `IsSteamShimDllName`, `ShouldPreloadCuratedEntryBeforeSxs`, and
 *        `ShouldDemandLoadCuratedEntryPostSxs` across all combinations.
 *   3. PE32 `.mui` satellite candidate path builder
 *      (`userland/libs/user32_32/user32_32_mui_paths.h`).
 *   4. Clean-room Steamworks `steam_appid.txt` parser & Steam Cloud path
 *      sanitizer (`userland/libs/steam_api/steam_appid_parse.h`).
 *   5. Multi-threaded TSan sweep across all pure helpers.
 */

#include "host_test_helper.h"

#include "mm/address_space.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "proc/spawn.h"

#include "steam_appid_parse.h"
#include "user32_32_mui_paths.h"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifndef DUETOS_SOURCE_DIR
#define DUETOS_SOURCE_DIR "."
#endif

namespace
{

constexpr duetos::u64 kRxFlags = duetos::mm::kPagePresent | duetos::mm::kPageUser;
constexpr duetos::u64 kRoNxFlags = duetos::mm::kPagePresent | duetos::mm::kPageUser | duetos::mm::kPageNoExecute;
constexpr duetos::u64 kRwNxFlags =
    duetos::mm::kPagePresent | duetos::mm::kPageUser | duetos::mm::kPageWritable | duetos::mm::kPageNoExecute;

std::string ReadRepoFile(const char* rel_path)
{
    const std::string full_path = std::string(DUETOS_SOURCE_DIR) + "/" + rel_path;
    std::ifstream ifs(full_path, std::ios::binary);
    EXPECT_TRUE(ifs.good());
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

void TestTemporalWxJitInvariants()
{
    using namespace duetos::mm;
    using duetos::u64;

    // Bit 10 must sit cleanly in x86-64 software-available PTE bits, disjoint
    // from physical frame bits [12..51], Sticky W^X bit 9, and architectural bits.
    constexpr u64 kFrameAddrMask = 0x000FFFFFFFFFF000ULL;
    constexpr u64 kArchBits = kPagePresent | kPageWritable | kPageUser | kPageWriteThru | kPageCacheDisable |
                              kPageAccessed | kPageDirty | kPageHugeOrPat | kPageGlobal | kPageNoExecute;
    EXPECT_EQ(kPageUserJit, (1ULL << 10));
    EXPECT_EQ(kPageUserJit & kPageUserEverWritable, 0ULL);
    EXPECT_EQ(kPageUserJit & kFrameAddrMask, 0ULL);
    EXPECT_EQ(kPageUserJit & kArchBits, 0ULL);

    // UserPteIsJit requires Present + User + kPageUserJit simultaneously.
    constexpr u64 kSampleFrame = 0x0000'0000'1234'5000ULL;
    EXPECT_FALSE(UserPteIsJit(0ULL));
    EXPECT_FALSE(UserPteIsJit(kSampleFrame | kRwNxFlags));
    EXPECT_FALSE(UserPteIsJit(kSampleFrame | kPagePresent | kPageUserJit));
    EXPECT_FALSE(UserPteIsJit(kSampleFrame | kPageUser | kPageUserJit));
    EXPECT_TRUE(UserPteIsJit(kSampleFrame | kRwNxFlags | kPageUserJit));
    EXPECT_TRUE(UserPteIsJit(kSampleFrame | kRxFlags | kPageUserJit));

    // Temporal W^X flip: RW+NX -> RX -> RW+NX -> RX, never simultaneous W+X.
    const u64 jit_rw_init = kSampleFrame | kRwNxFlags | kPageUserJit | kPageUserEverWritable | kPageGlobal;
    const u64 jit_rx = UserPteFlagsForJitFlip(jit_rw_init, /*to_exec=*/true);
    EXPECT_EQ(jit_rx & kFrameAddrMask, kSampleFrame);
    EXPECT_TRUE(UserPteIsJit(jit_rx));
    EXPECT_TRUE(UserPteEverWritable(jit_rx));
    EXPECT_EQ(jit_rx & kPageWritable, 0ULL);
    EXPECT_EQ(jit_rx & kPageNoExecute, 0ULL);
    EXPECT_EQ(jit_rx & kPageGlobal, 0ULL);

    const u64 jit_rw = UserPteFlagsForJitFlip(jit_rx, /*to_exec=*/false);
    EXPECT_EQ(jit_rw & kFrameAddrMask, kSampleFrame);
    EXPECT_TRUE(UserPteIsJit(jit_rw));
    EXPECT_TRUE(UserPteEverWritable(jit_rw));
    EXPECT_NE(jit_rw & kPageWritable, 0ULL);
    EXPECT_NE(jit_rw & kPageNoExecute, 0ULL);
    EXPECT_EQ(jit_rw & kPageGlobal, 0ULL);

    // Even if a malicious/corrupt caller passes W+!NX in, the flip helper MUST
    // sanitize to strictly W^X in both directions.
    const u64 corrupt_wx = kSampleFrame | kPagePresent | kPageUser | kPageWritable | kPageUserJit;
    const u64 clean_rx = UserPteFlagsForJitFlip(corrupt_wx, true);
    EXPECT_EQ(clean_rx & kPageWritable, 0ULL);
    EXPECT_EQ(clean_rx & kPageNoExecute, 0ULL);
    const u64 clean_rw = UserPteFlagsForJitFlip(corrupt_wx, false);
    EXPECT_NE(clean_rw & kPageWritable, 0ULL);
    EXPECT_NE(clean_rw & kPageNoExecute, 0ULL);

    // Fork MUST strip kPageUserJit and lock the inherited page NX + EverWritable
    // so a forked child can neither execute nor flip it back to RX.
    const u64 forked_from_rx = UserPteFlagsForFork(jit_rx);
    EXPECT_EQ(forked_from_rx & kFrameAddrMask, kSampleFrame);
    EXPECT_EQ(forked_from_rx & kPageUserJit, 0ULL);
    EXPECT_FALSE(UserPteIsJit(forked_from_rx));
    EXPECT_NE(forked_from_rx & kPageNoExecute, 0ULL);
    EXPECT_TRUE(UserPteEverWritable(forked_from_rx));
    EXPECT_TRUE(UserProtectGrantsExecOnEverWritable(forked_from_rx, kRxFlags));

    const u64 forked_from_rw = UserPteFlagsForFork(jit_rw);
    EXPECT_EQ(forked_from_rw & kPageUserJit, 0ULL);
    EXPECT_FALSE(UserPteIsJit(forked_from_rw));
    EXPECT_NE(forked_from_rw & kPageNoExecute, 0ULL);
    EXPECT_TRUE(UserPteEverWritable(forked_from_rw));

    // Ordinary non-JIT pages pass through UserPteFlagsForFork unchanged.
    const u64 normal_rx = kSampleFrame | kRxFlags;
    const u64 normal_rw = kSampleFrame | UserPteStickyFlagsForMap(kRwNxFlags);
    EXPECT_EQ(UserPteFlagsForFork(normal_rx), normal_rx);
    EXPECT_EQ(UserPteFlagsForFork(normal_rw), normal_rw);

    // Default Sticky W^X remains unbroken for non-JIT pages (both direct W->X
    // and two-step RW->RO->RX bypasses stay refused).
    EXPECT_EQ(normal_rw & kPageUserJit, 0ULL);
    EXPECT_TRUE(UserProtectGrantsExecOnEverWritable(normal_rw, kRxFlags));
    const u64 downgraded_ro = UserPteMergedFlagsForProtect(normal_rw, kRoNxFlags);
    EXPECT_TRUE(UserPteEverWritable(downgraded_ro));
    EXPECT_TRUE(UserProtectGrantsExecOnEverWritable(downgraded_ro, kRxFlags));
}

void TestJitCapabilityAndBootWiringContract()
{
    using namespace duetos::core;

    EXPECT_EQ(static_cast<duetos::u32>(kCapJitCode), 13u);
    EXPECT_EQ(static_cast<duetos::u32>(kCapAudioCapture), 14u);
    EXPECT_EQ(static_cast<duetos::u32>(kCapCount), 15u);
    EXPECT_EQ(Process::kMaxJitPagesPerProcess, 16384u);

    // Default / sandbox / user-launch capability sets MUST NOT grant kCapJitCode.
    EXPECT_FALSE(CapSetHas(CapSetEmpty(), kCapJitCode));
    EXPECT_FALSE(CapSetHas(CapSetUserLaunch(), kCapJitCode));

    // Scoped grant/strip preserves all other bits cleanly.
    CapSet scoped = CapSetTrusted();
    CapSetRemove(scoped, kCapJitCode);
    EXPECT_FALSE(CapSetHas(scoped, kCapJitCode));
    EXPECT_TRUE(CapSetHas(scoped, kCapSerialConsole));
    EXPECT_TRUE(CapSetHas(scoped, kCapFsRead));
    CapSetAdd(scoped, kCapJitCode);
    EXPECT_TRUE(CapSetHas(scoped, kCapJitCode));

    // Fresh Process defaults to JIT disabled with zero pages and zero flips.
    auto proc = std::make_unique<Process>();
    EXPECT_FALSE(proc->jit_wx_enabled);
    EXPECT_EQ(proc->jit_pages_used, 0u);
    EXPECT_EQ(proc->jit_wx_flip_count, 0u);

    // Source contracts: boot cmdline defaults off, scoped grant on peexec/elfexec,
    // authenticated service manifest excludes kCapJitCode, steam_shim defaults off.
    const std::string boot_src = ReadRepoFile("kernel/core/boot_bringup.cpp");
    EXPECT_TRUE(boot_src.find("constinit bool g_jit_enabled = false;") != std::string::npos);
    EXPECT_TRUE(boot_src.find("constinit bool g_steam_shim_enabled = false;") != std::string::npos);
    EXPECT_TRUE(boot_src.find("CmdlineMatches(cmdline, \"jit\", \"1\")") != std::string::npos);
    EXPECT_TRUE(boot_src.find("CmdlineMatches(cmdline, \"steam_shim\", \"1\")") != std::string::npos);
    EXPECT_TRUE(boot_src.find("duetos::core::CapSetRemove(spawn_caps, duetos::core::kCapJitCode);") !=
                std::string::npos);
    EXPECT_TRUE(boot_src.find("child->jit_wx_enabled = true;") != std::string::npos);
    EXPECT_TRUE(boot_src.find("[jit] temporal-W^X enabled pid=") != std::string::npos);
    EXPECT_TRUE(boot_src.find("duetos::core::SetSteamShimPreferred(g_steam_shim_enabled);") != std::string::npos);

    const std::string manifest_src = ReadRepoFile("kernel/core/service_manifest.cpp");
    EXPECT_TRUE(manifest_src.find("kCapJitCode") != std::string::npos);

    const std::string spawn_src = ReadRepoFile("kernel/proc/spawn.cpp");
    EXPECT_TRUE(spawn_src.find("constinit bool g_steam_shim_preferred = false;") != std::string::npos);
    EXPECT_TRUE(spawn_src.find("\"steam_api64.dll\"") != std::string::npos);
    EXPECT_TRUE(spawn_src.find("\"steam_api.dll\"") != std::string::npos);
}

void TestSteamShimLoadPolicy()
{
    using namespace duetos::core;

    // Name recognition: case-insensitive, `.dll`-suffix-tolerant, strict stem match.
    EXPECT_TRUE(IsSteamShimDllName("steam_api64.dll"));
    EXPECT_TRUE(IsSteamShimDllName("STEAM_API64.DLL"));
    EXPECT_TRUE(IsSteamShimDllName("Steam_Api64.Dll"));
    EXPECT_TRUE(IsSteamShimDllName("steam_api64"));
    EXPECT_TRUE(IsSteamShimDllName("steam_api.dll"));
    EXPECT_TRUE(IsSteamShimDllName("STEAM_API.DLL"));
    EXPECT_TRUE(IsSteamShimDllName("steam_api"));

    EXPECT_FALSE(IsSteamShimDllName(nullptr));
    EXPECT_FALSE(IsSteamShimDllName(""));
    EXPECT_FALSE(IsSteamShimDllName(".dll"));
    EXPECT_FALSE(IsSteamShimDllName("steam_api64.dll.bak"));
    EXPECT_FALSE(IsSteamShimDllName("steam_api64_o.dll"));
    EXPECT_FALSE(IsSteamShimDllName("steam_api32.dll"));
    EXPECT_FALSE(IsSteamShimDllName("steamclient64.dll"));
    EXPECT_FALSE(IsSteamShimDllName("kernel32.dll"));

    // Pre-SxS policy for Steamworks DLLs:
    //   - `steam_shim=1`: ALWAYS preload before SxS (even under emulator trim
    //     and even if not statically imported by the EXE, so runtime LoadLibrary
    //     hits our built-in shim instead of an on-disk proprietary DLL).
    //   - `steam_shim=0` (default): NEVER preload before SxS (even on bare metal
    //     and even if statically imported), keeping SxS search order unchanged.
    for (const char* steam_dll : {"steam_api64.dll", "steam_api.dll"})
    {
        for (bool emu : {false, true})
        {
            for (bool direct_imp : {false, true})
            {
                EXPECT_TRUE(ShouldPreloadCuratedEntryBeforeSxs(steam_dll, /*essential=*/false, emu,
                                                               /*steam_shim_preferred=*/true, direct_imp));
                EXPECT_FALSE(ShouldPreloadCuratedEntryBeforeSxs(steam_dll, /*essential=*/false, emu,
                                                                /*steam_shim_preferred=*/false, direct_imp));
            }
        }
    }

    // Pre-SxS policy for ordinary curated DLLs stays unchanged.
    EXPECT_TRUE(ShouldPreloadCuratedEntryBeforeSxs("kernel32.dll", true, true, false, false));
    EXPECT_TRUE(ShouldPreloadCuratedEntryBeforeSxs("opengl32.dll", false, false, false, false));
    EXPECT_FALSE(ShouldPreloadCuratedEntryBeforeSxs("opengl32.dll", false, true, false, false));
    EXPECT_TRUE(ShouldPreloadCuratedEntryBeforeSxs("opengl32.dll", false, true, false, true));
    // The customdll fixtures are ordinary rows: the trim applies on every
    // machine, and ring3-customdll-test imports them on bare metal.
    EXPECT_TRUE(ShouldPreloadCuratedEntryBeforeSxs("customdll.dll", false, true, false, true));
    EXPECT_FALSE(ShouldPreloadCuratedEntryBeforeSxs("customdll2.dll", false, true, false, false));
    EXPECT_FALSE(ShouldPreloadCuratedEntryBeforeSxs(nullptr, true, false, true, true));

    // Post-SxS fallback policy for Steamworks DLLs:
    //   - Default (`steam_shim=0`), SxS already loaded an on-disk copy -> skip built-in.
    //   - Default (`steam_shim=0`), absent from SxS -> load built-in iff EXE or SxS imports it.
    //   - `steam_shim=1` -> already handled pre-SxS -> never retry post-SxS.
    for (const char* steam_dll : {"steam_api64.dll", "steam_api.dll"})
    {
        for (bool emu : {false, true})
        {
            EXPECT_FALSE(ShouldDemandLoadCuratedEntryPostSxs(steam_dll, false, emu, false, /*already_loaded=*/true,
                                                             /*imported_by_exe=*/true, /*imported_by_sxs=*/true));
            EXPECT_FALSE(ShouldDemandLoadCuratedEntryPostSxs(steam_dll, false, emu, false, /*already_loaded=*/false,
                                                             /*imported_by_exe=*/false, /*imported_by_sxs=*/false));
            EXPECT_TRUE(ShouldDemandLoadCuratedEntryPostSxs(steam_dll, false, emu, false, /*already_loaded=*/false,
                                                            /*imported_by_exe=*/true, /*imported_by_sxs=*/false));
            EXPECT_TRUE(ShouldDemandLoadCuratedEntryPostSxs(steam_dll, false, emu, false, /*already_loaded=*/false,
                                                            /*imported_by_exe=*/false, /*imported_by_sxs=*/true));
            EXPECT_FALSE(ShouldDemandLoadCuratedEntryPostSxs(steam_dll, false, emu, /*steam_shim_preferred=*/true,
                                                             false, true, true));
        }
    }

    // Post-SxS demand-load policy for ordinary non-essential DLLs stays unchanged.
    EXPECT_TRUE(ShouldDemandLoadCuratedEntryPostSxs("opengl32.dll", false, true, false, false, false, true));
    EXPECT_FALSE(ShouldDemandLoadCuratedEntryPostSxs("opengl32.dll", false, true, false, true, false, true));
    EXPECT_FALSE(ShouldDemandLoadCuratedEntryPostSxs("opengl32.dll", false, false, false, false, false, true));
    EXPECT_FALSE(ShouldDemandLoadCuratedEntryPostSxs("kernel32.dll", true, true, false, false, false, true));
    EXPECT_TRUE(ShouldDemandLoadCuratedEntryPostSxs("customdll.dll", false, true, false, false, true, true));
}

void TestPe32MuiCandidatePaths()
{
    char out[DUET32_MUI_MAX_CANDIDATES][DUET32_MUI_PATH_CAP]{};

    // 1. Bare executable name -> 4 root / en-US candidates.
    unsigned n = Duet32BuildMuiCandidatePaths("winver.exe", 0, out);
    EXPECT_EQ(n, 4u);
    EXPECT_EQ(std::string(out[0]), "/disk/0/winver.exe.mui");
    EXPECT_EQ(std::string(out[1]), "/disk/0/en-US/winver.exe.mui");
    EXPECT_EQ(std::string(out[2]), "/disk/0/winver.MUI");
    EXPECT_EQ(std::string(out[3]), "/disk/0/en-US/winver.mui");

    // 2. Subdirectory under /disk/0 -> dir-local + dir/en-US first, then /disk/0 fallbacks.
    n = Duet32BuildMuiCandidatePaths("/disk/0/apps/winver.exe", 0, out);
    EXPECT_EQ(n, 6u);
    EXPECT_EQ(std::string(out[0]), "/disk/0/apps/winver.exe.mui");
    EXPECT_EQ(std::string(out[1]), "/disk/0/apps/en-US/winver.exe.mui");
    EXPECT_EQ(std::string(out[2]), "/disk/0/winver.exe.mui");
    EXPECT_EQ(std::string(out[3]), "/disk/0/en-US/winver.exe.mui");
    EXPECT_EQ(std::string(out[4]), "/disk/0/winver.MUI");
    EXPECT_EQ(std::string(out[5]), "/disk/0/en-US/winver.mui");

    // 3. Windows X:\ drive prefix with backslashes -> normalized to /disk/0/...
    n = Duet32BuildMuiCandidatePaths("X:\\Sys32\\calc.exe", 0, out);
    EXPECT_EQ(n, 6u);
    EXPECT_EQ(std::string(out[0]), "/disk/0/Sys32/calc.exe.mui");
    EXPECT_EQ(std::string(out[1]), "/disk/0/Sys32/en-US/calc.exe.mui");
    EXPECT_EQ(std::string(out[2]), "/disk/0/calc.exe.mui");

    // 4. Quoted full command line with trailing flags + leading whitespace.
    n = Duet32BuildMuiCandidatePaths("  \"x:\\tools\\my app.exe\" /silent --foo", 1, out);
    EXPECT_EQ(n, 6u);
    EXPECT_EQ(std::string(out[0]), "/disk/0/tools/my app.exe.mui");
    EXPECT_EQ(std::string(out[1]), "/disk/0/tools/en-US/my app.exe.mui");

    n = Duet32BuildMuiCandidatePaths("   winver.exe /arg1", 1, out);
    EXPECT_EQ(n, 4u);
    EXPECT_EQ(std::string(out[0]), "/disk/0/winver.exe.mui");

    // R4-I1: the kernel's program path has no quotes; a blank in it is part of it.
    n = Duet32BuildMuiCandidatePaths("X:\\Program Files\\app\\my run.exe", 0, out);
    EXPECT_EQ(n, 6u);
    EXPECT_EQ(std::string(out[0]), "/disk/0/Program Files/app/my run.exe.mui");
    EXPECT_EQ(std::string(out[1]), "/disk/0/Program Files/app/en-US/my run.exe.mui");
    EXPECT_EQ(std::string(out[2]), "/disk/0/my run.exe.mui");
    n = Duet32BuildMuiCandidatePaths("  X:\\Program Files\\run.exe", 1, out); // a command line is cut there
    EXPECT_EQ(std::string(n ? out[0] : ""), "/disk/0/Program.mui");
    // R4-N4: a program on another disk, in a folder or in the root of the disk.
    n = Duet32BuildMuiCandidatePaths("D:\\app\\run.exe", 0, out);
    EXPECT_EQ(n, 6u);
    EXPECT_EQ(std::string(out[0]), "/disk/1/app/run.exe.mui");
    EXPECT_EQ(std::string(out[1]), "/disk/1/app/en-US/run.exe.mui");
    n = Duet32BuildMuiCandidatePaths("d:\\run.exe", 0, out);
    EXPECT_EQ(n, 6u);
    EXPECT_EQ(std::string(out[0]), "/disk/1/run.exe.mui");
    n = Duet32BuildMuiCandidatePaths("M:\\app\\run.exe", 0, out);
    EXPECT_EQ(std::string(n ? out[0] : ""), "/disk/10/app/run.exe.mui");
    n = Duet32BuildMuiCandidatePaths("C:\\app\\run.exe", 0, out);
    EXPECT_EQ(std::string(n ? out[0] : ""), "/disk/0/app/run.exe.mui");
    EXPECT_EQ(Duet32BuildMuiCandidatePaths("X:\\run.exe", 0, out), 4u);
    EXPECT_EQ(Duet32BuildMuiCandidatePaths("A:\\app\\run.exe", 0, out), 4u); // no such disk
    // The longest path the kernel hands out keeps its file name.
    const std::string deep = "X:\\" + std::string(244, 'd') + "\\run.exe";
    EXPECT_EQ(deep.size(), 255u);
    n = Duet32BuildMuiCandidatePaths(deep.c_str(), 0, out);
    EXPECT_EQ(std::string(n ? out[0] : ""), "/disk/0/run.exe.mui");

    // 5. Security / invalid input rejection.
    EXPECT_EQ(Duet32BuildMuiCandidatePaths(nullptr, 0, out), 0u);
    EXPECT_EQ(Duet32BuildMuiCandidatePaths("winver.exe", 0, nullptr), 0u);
    EXPECT_EQ(Duet32BuildMuiCandidatePaths("", 0, out), 0u);
    EXPECT_EQ(Duet32BuildMuiCandidatePaths("   ", 1, out), 0u);
    EXPECT_EQ(Duet32BuildMuiCandidatePaths("../winver.exe", 0, out), 0u);
    EXPECT_EQ(Duet32BuildMuiCandidatePaths("/disk/0/../etc/winver.exe", 0, out), 0u);
    EXPECT_EQ(Duet32BuildMuiCandidatePaths("X:\\a\\..\\b.exe", 0, out), 0u);
    EXPECT_EQ(Duet32BuildMuiCandidatePaths("/disk/0/", 0, out), 0u);

    // Overlong leaf (> 60 bytes) is rejected cleanly.
    const std::string long_leaf(65, 'a');
    EXPECT_EQ(Duet32BuildMuiCandidatePaths(long_leaf.c_str(), 0, out), 0u);
}

void TestSteamAppIdParserAndCloudSanitizer()
{
    // AppID parsing: valid cases (Spacewar 480, Black Ice 311800, UTF-8 BOM, whitespace, max u32).
    const char kSimple[] = "480";
    EXPECT_EQ(DuetSteamParseAppIdText(kSimple, static_cast<unsigned int>(std::strlen(kSimple))), 480u);

    const char kBlackIce[] = "  \t311800\r\n ";
    EXPECT_EQ(DuetSteamParseAppIdText(kBlackIce, static_cast<unsigned int>(std::strlen(kBlackIce))), 311800u);

    const char kBom[] = "\xEF\xBB\xBF"
                        "311800\n";
    EXPECT_EQ(DuetSteamParseAppIdText(kBom, static_cast<unsigned int>(std::strlen(kBom))), 311800u);

    const char kMaxU32[] = "4294967295";
    EXPECT_EQ(DuetSteamParseAppIdText(kMaxU32, static_cast<unsigned int>(std::strlen(kMaxU32))), 0xFFFFFFFFu);

    const char kTrailingNul[8] = {'4', '8', '0', '\n', '\0', '\0', '\0', '\0'};
    EXPECT_EQ(DuetSteamParseAppIdText(kTrailingNul, 8u), 480u);

    // AppID parsing: rejected cases (null, empty, zero, signed, overflow, junk).
    EXPECT_EQ(DuetSteamParseAppIdText(nullptr, 4u), 0u);
    EXPECT_EQ(DuetSteamParseAppIdText("", 0u), 0u);
    EXPECT_EQ(DuetSteamParseAppIdText("   \r\n", 5u), 0u);
    EXPECT_EQ(DuetSteamParseAppIdText("0", 1u), 0u);
    EXPECT_EQ(DuetSteamParseAppIdText("0000", 4u), 0u);
    EXPECT_EQ(DuetSteamParseAppIdText("-480", 4u), 0u);
    EXPECT_EQ(DuetSteamParseAppIdText("+480", 4u), 0u);
    EXPECT_EQ(DuetSteamParseAppIdText("4294967296", 10u), 0u);
    EXPECT_EQ(DuetSteamParseAppIdText("99999999999999999999", 20u), 0u);
    EXPECT_EQ(DuetSteamParseAppIdText("480abc", 6u), 0u);
    EXPECT_EQ(DuetSteamParseAppIdText("480 481", 7u), 0u);
    EXPECT_EQ(DuetSteamParseAppIdText("\xEF\xBB\xBF", 3u), 0u);

    // Steam Cloud path sanitizer: valid flat and nested paths.
    char buf[128]{};
    unsigned int len = DuetSteamSanitizeCloudPath("save.dat", buf, sizeof(buf));
    EXPECT_EQ(len, static_cast<unsigned int>(std::strlen("/disk/0/steam_cloud/save.dat")));
    EXPECT_EQ(std::string(buf), "/disk/0/steam_cloud/save.dat");

    len = DuetSteamSanitizeCloudPath("saves/slot1.dat", buf, sizeof(buf));
    EXPECT_EQ(std::string(buf), "/disk/0/steam_cloud/saves%2Fslot1.dat");
    EXPECT_EQ(len, static_cast<unsigned int>(std::strlen(buf)));

    char buf_under[128]{};
    EXPECT_TRUE(DuetSteamSanitizeCloudPath("saves_slot1.dat", buf_under, sizeof(buf_under)) > 0u);
    EXPECT_NE(std::string(buf), std::string(buf_under));

    len = DuetSteamSanitizeCloudPath("profiles\\p1\\settings.json", buf, sizeof(buf));
    EXPECT_EQ(std::string(buf), "/disk/0/steam_cloud/profiles%5Cp1%5Csettings.json");

    len = DuetSteamSanitizeCloudPathForApp(480u, "saves/slot1.dat", buf, sizeof(buf));
    EXPECT_EQ(std::string(buf), "/disk/0/steam_cloud/480_saves%2Fslot1.dat");
    EXPECT_EQ(len, static_cast<unsigned int>(std::strlen(buf)));

    // Steam Cloud path sanitizer: security / boundary rejections.
    EXPECT_EQ(DuetSteamSanitizeCloudPath(nullptr, buf, sizeof(buf)), 0u);
    EXPECT_EQ(DuetSteamSanitizeCloudPath("save.dat", nullptr, sizeof(buf)), 0u);
    EXPECT_EQ(DuetSteamSanitizeCloudPath("", buf, sizeof(buf)), 0u);
    EXPECT_EQ(DuetSteamSanitizeCloudPath("/abs.dat", buf, sizeof(buf)), 0u);
    EXPECT_EQ(DuetSteamSanitizeCloudPath("\\abs.dat", buf, sizeof(buf)), 0u);
    EXPECT_EQ(DuetSteamSanitizeCloudPath("../escape.dat", buf, sizeof(buf)), 0u);
    EXPECT_EQ(DuetSteamSanitizeCloudPath("saves/../escape.dat", buf, sizeof(buf)), 0u);
    EXPECT_EQ(DuetSteamSanitizeCloudPath("C:save.dat", buf, sizeof(buf)), 0u);
    EXPECT_EQ(DuetSteamSanitizeCloudPath("bad*name.dat", buf, sizeof(buf)), 0u);
    EXPECT_EQ(DuetSteamSanitizeCloudPath("bad?name.dat", buf, sizeof(buf)), 0u);
    EXPECT_EQ(DuetSteamSanitizeCloudPath("bad<name>.dat", buf, sizeof(buf)), 0u);
    EXPECT_EQ(DuetSteamSanitizeCloudPath("bad|name.dat", buf, sizeof(buf)), 0u);
    EXPECT_EQ(DuetSteamSanitizeCloudPath("bad\x01name.dat", buf, sizeof(buf)), 0u);
    EXPECT_EQ(DuetSteamSanitizeCloudPath("bad\x7Fname.dat", buf, sizeof(buf)), 0u);
    EXPECT_EQ(DuetSteamSanitizeCloudPath("___", buf, sizeof(buf)), 0u);
    EXPECT_EQ(DuetSteamSanitizeCloudPath(".", buf, sizeof(buf)), 0u);
    EXPECT_EQ(DuetSteamSanitizeCloudPath("save.dat", buf, 20u), 0u);
    EXPECT_EQ(DuetSteamSanitizeCloudPath("save.dat", buf, 28u), 0u); // exact len=28 needs 29 bytes with NUL
    EXPECT_EQ(DuetSteamSanitizeCloudPath("save.dat", buf, 29u), 28u);
}

void TestConcurrentSanitizerSweep()
{
    std::atomic<bool> failed{false};
    constexpr int kThreads = 4;
    constexpr int kIters = 500;

    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t)
    {
        workers.emplace_back(
            [t, &failed]()
            {
                char mui_out[DUET32_MUI_MAX_CANDIDATES][DUET32_MUI_PATH_CAP]{};
                char cloud_out[128]{};
                for (int i = 0; i < kIters; ++i)
                {
                    const duetos::u64 frame = static_cast<duetos::u64>((t * 1024 + i + 1) << 12);
                    const duetos::u64 rx =
                        duetos::mm::UserPteFlagsForJitFlip(frame | kRwNxFlags | duetos::mm::kPageUserJit, true);
                    const duetos::u64 rw = duetos::mm::UserPteFlagsForJitFlip(rx, false);
                    const duetos::u64 forked = duetos::mm::UserPteFlagsForFork(rx);
                    if ((rx & duetos::mm::kPageWritable) != 0 || (rx & duetos::mm::kPageNoExecute) != 0 ||
                        (rw & duetos::mm::kPageWritable) == 0 || (rw & duetos::mm::kPageNoExecute) == 0 ||
                        (forked & duetos::mm::kPageUserJit) != 0 || (forked & duetos::mm::kPageNoExecute) == 0)
                    {
                        failed.store(true, std::memory_order_relaxed);
                        return;
                    }

                    if (!duetos::core::IsSteamShimDllName((i & 1) == 0 ? "steam_api64.dll" : "steam_api.dll") ||
                        !duetos::core::ShouldPreloadCuratedEntryBeforeSxs("steam_api64.dll", false, true, true,
                                                                          false) ||
                        duetos::core::ShouldPreloadCuratedEntryBeforeSxs("steam_api64.dll", false, false, false, true))
                    {
                        failed.store(true, std::memory_order_relaxed);
                        return;
                    }

                    const unsigned mui_n = Duet32BuildMuiCandidatePaths("/disk/0/sub/winver.exe", 0, mui_out);
                    const unsigned int appid = DuetSteamParseAppIdText("311800\n", 7u);
                    const unsigned int clen = DuetSteamSanitizeCloudPath("slot/save.bin", cloud_out, sizeof(cloud_out));
                    if (mui_n != 6u || appid != 311800u || clen == 0u)
                    {
                        failed.store(true, std::memory_order_relaxed);
                        return;
                    }
                }
            });
    }
    for (auto& w : workers)
        w.join();
    EXPECT_FALSE(failed.load(std::memory_order_relaxed));
}

} // namespace

int main()
{
    TestTemporalWxJitInvariants();
    TestJitCapabilityAndBootWiringContract();
    TestSteamShimLoadPolicy();
    TestPe32MuiCandidatePaths();
    TestSteamAppIdParserAndCloudSanitizer();
    TestConcurrentSanitizerSweep();
    return ::duetos_host_test::finish_main("jit_wx_steam_mui");
}
