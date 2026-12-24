#pragma once

#include "util/types.h"

// Forward-declares to keep this header lightweight; the
// implementation pulls the heavy mm / loader / ramfs headers.
namespace duetos::fs
{
struct RamfsNode;
}
namespace duetos::mm
{
struct AddressSpace;
}
namespace duetos::core
{
struct CapSet;
struct ElfLoadResult;
struct Process;
} // namespace duetos::core

/*
 * DuetOS — canonical ring-3 process spawn API.
 *
 * WHAT
 *   The three `Spawn*File` entry points and the `Ring3UserEntry`
 *   trampoline form the kernel's loader-bridging API: turn an
 *   in-RAM ELF or PE/COFF blob into a running ring-3 process.
 *   This is the only surface (besides shell `exec` and the
 *   ring-3 probe suite) that constructs a user task from
 *   arbitrary code bytes.
 *
 *   - `SpawnElfFile`  — native-ABI ELF64. Goes through the
 *                       v0 ELF loader, picks a fresh AS, wraps
 *                       in a Process, queues a ring-3 task.
 *   - `SpawnElfLinux` — same plumbing, but flips
 *                       `Process::abi_flavor = kAbiLinux` so the
 *                       task's ring-3 `syscall` instructions land
 *                       on the Linux dispatcher (MSR_LSTAR)
 *                       rather than the native int-0x80 table.
 *                       Auto-selected by `SpawnElfFile` when the
 *                       image's EI_OSABI byte is ELFOSABI_LINUX.
 *   - `SpawnPeFile`   — PE/COFF twin. Pre-loads the standard
 *                       Win32 DLL set (kernel32, ntdll, user32,
 *                       gdi32, …) so import resolution can walk
 *                       their EATs before the task enters ring 3.
 *   - `Ring3UserEntry` — the kernel-side trampoline that every
 *                       spawned task starts at. Reads
 *                       `user_code_va` / `user_stack_va` from
 *                       `CurrentProcess()`, publishes the kernel
 *                       stack top to the TSS, and iretqs into
 *                       ring 3.
 *
 * WHY ITS OWN TU
 *   These functions used to share a TU with the adversarial
 *   ring-3 probe suite (`proc/ring3_smoke.{h,cpp}`). They are
 *   conceptually unrelated: spawn.* is the canonical API every
 *   non-probe caller (shell `exec`, SYS_SPAWN, the desktop's
 *   /APPS launcher, init's user-shell launch, live-update's
 *   reload) goes through. Bundling them with the probe suite
 *   meant every consumer pulled the probe suite's 200+
 *   `generated_*_pe.h` test-PE headers transitively. Splitting
 *   along the actual responsibility line cuts the spawn TU
 *   down to the ~60 DLL preload headers it actually needs and
 *   lets the probe suite TU grow without dragging spawn-time
 *   compile cost along with it.
 *
 * CONTRACT
 *   - Caller owns the byte buffer for the duration of the call.
 *     `Spawn*File` copies what it needs into the new AS.
 *   - Returns the new pid on success, 0 on any failure (invalid
 *     image, OOM, ProcessCreate failure, etc.). On failure any
 *     partial state is cleaned up.
 *   - `caps` is the cap-set the spawned task starts with — the
 *     kernel does not elevate it later. `root` is the ramfs
 *     namespace root the task sees through SYS_FILE_*.
 *   - `frame_budget` / `tick_budget` cap the AS's frame
 *     allocation and the task's runtime tick budget. See
 *     `mm/address_space.h` and `proc/process.h` for the
 *     well-known trusted / sandbox values.
 */

namespace duetos::core
{

/// Synchronous child-initialization hook invoked after the image and Process
/// are fully constructed but before SchedCreateUser publishes a runnable
/// Task. The child is exclusively owned by the spawn path. Returning false
/// aborts publication and runs normal Process teardown, including any state
/// the callback already installed.
using SpawnPrepareCallback = bool (*)(Process* child, void* context);

/// Which end of a kernel IPC pipe (`duetos::ipc::PipeAlloc`) to attach to a
/// child process's standard I/O stream before scheduler publication.
enum class StdioPipeEnd : u8
{
    None = 0,
    Read = 1,
    Write = 2,
};

/// One stream entry in `SpawnStdioPipeConfig` (0 = stdin, 1 = stdout,
/// 2 = stderr). Unused streams stay `StdioPipeEnd::None` so the child keeps
/// its default console/TTY binding.
struct SpawnStdioPipeSlot
{
    StdioPipeEnd end = StdioPipeEnd::None;
    u32 pipe_idx = 0;
};

/// Optional per-stream kernel pipe overrides installed by
/// `SpawnAttachPipeStdio` inside a `SpawnPrepareCallback`.
struct SpawnStdioPipeConfig
{
    SpawnStdioPipeSlot streams[3]{};
};

/// Install kernel IPC pipe ends onto a Private `Process` before scheduler
/// publication, dispatching solely on `child->abi_flavor`:
///   - `kAbiLinux`: binds a `KFile`-backed pipe fd onto `linux_fds[0..2]`
///   - `kAbiNative` / Win32 PE: publishes a `FsBackingKind::Pipe` handle in
///     `win32_handles[]` and records it in `std_handles[0..2]`
///
/// Ownership contract: this helper retains its own pipe-pool reference
/// (`PipeRetainRead` / `PipeRetainWrite`) for every stream it installs, so
/// the caller always drops its own initial `PipeAlloc` references
/// symmetrically after `Spawn*` returns. On any failure, all partial bindings
/// are rolled back cleanly before returning false.
bool SpawnAttachPipeStdio(Process* child, const SpawnStdioPipeConfig& config);

/// A single entry in the kernel's embedded DLL preload table.
/// The launch of a PE with imports maps the essential rows and every
/// row that something it maps needs, before PeLoad runs, so
/// ResolveImports can walk their EATs. SYS_DLL_LOAD_FROM_PATH maps
/// the other rows on request, straight from this table
/// (`FindBuiltinDll`).
struct PreloadEntry
{
    const char* name; // DLL filename (e.g. "kernel32.dll")
    const u8* data;   // kernel direct-map pointer to the blob
    u64 size;         // blob size in bytes
    bool essential;   // false = map at launch only when something the
                      //         launch maps needs it; LoadLibrary takes it
                      //         from this table (dll_preload_policy.h)
};

/// PE64 preload table -- the authoritative list of DLLs the
/// kernel embeds for 64-bit Win32 PEs. Also iterated by ramfs
/// to populate `/lib/` at boot, for programs that read the files;
/// LoadLibrary does not look there.
extern const PreloadEntry kPreloadTable[];
extern const u64 kPreloadTableCount;

/// PE32 preload table -- 32-bit companion DLLs for i386 PEs.
extern const PreloadEntry kPreloadTablePe32[];
extern const u64 kPreloadTablePe32Count;

/// Set the boot-time `steam_shim=1` preference. Defaults to `false` (SxS
/// search order unchanged; built-in `steam_api64.dll` / `steam_api.dll` acts
/// only as a fallback when absent from SxS). When `true`, SpawnPeFile eagerly
/// preloads DuetOS's built-in Steamworks shim before SxS so it overrides any
/// on-disk proprietary Valve IPC DLL.
void SetSteamShimPreferred(bool enabled);
bool SteamShimPreferred();

namespace detail
{

inline constexpr char AsciiLower(char c)
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

inline constexpr u64 DllStemLen(const char* s)
{
    u64 n = 0;
    while (s[n] != '\0')
        ++n;
    if (n > 4 && s[n - 4] == '.' && AsciiLower(s[n - 3]) == 'd' && AsciiLower(s[n - 2]) == 'l' &&
        AsciiLower(s[n - 1]) == 'l')
    {
        return n - 4;
    }
    return n;
}

inline constexpr bool DllNameStemEqCi(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return false;
    const u64 la = DllStemLen(a);
    const u64 lb = DllStemLen(b);
    if (la != lb)
        return false;
    for (u64 i = 0; i < la; ++i)
    {
        if (AsciiLower(a[i]) != AsciiLower(b[i]))
            return false;
    }
    return true;
}

} // namespace detail

/// Return true iff `name` identifies either built-in Steamworks shim
/// (`steam_api64.dll` or `steam_api.dll`), case-insensitive and
/// `.dll`-suffix-tolerant.
inline constexpr bool IsSteamShimDllName(const char* name)
{
    return detail::DllNameStemEqCi(name, "steam_api64") || detail::DllNameStemEqCi(name, "steam_api");
}

/// Decide whether a curated built-in preload entry should be loaded BEFORE
/// side-by-side (`SxsLoadDirectory` / `SxsResolveImports`) scanning.
///
/// For `steam_api64.dll` / `steam_api.dll`:
///   - `steam_shim_preferred == true` (`steam_shim=1`): ALWAYS preload before
///     SxS so DuetOS's clean-room shim wins over any on-disk proprietary Valve
///     IPC DLL for both static imports and runtime `LoadLibrary` calls.
///   - `steam_shim_preferred == false` (default): NEVER preload before SxS so
///     the default SxS search order is unchanged (on-disk DLL loads first,
///     built-in is fallback only).
inline constexpr bool ShouldPreloadCuratedEntryBeforeSxs(const char* entry_name, bool essential, bool trim,
                                                         bool steam_shim_preferred, bool directly_imported_by_exe)
{
    if (entry_name == nullptr)
        return false;
    if (IsSteamShimDllName(entry_name))
        return steam_shim_preferred;
    if (!trim || essential)
        return true;
    return directly_imported_by_exe;
}

/// Decide whether a curated built-in preload entry that was skipped pre-SxS
/// should be demand-loaded AFTER side-by-side scanning completes.
///
/// For `steam_api64.dll` / `steam_api.dll` when `steam_shim_preferred == false`
/// (default): if SxS did not already load an on-disk copy and either the main
/// EXE or any SxS DLL imports it, demand-load DuetOS's built-in shim as a
/// fallback.
///
/// `imported_by_sxs` is true when any image the launch has mapped so far
/// imports the entry, not only a side-by-side one.
inline constexpr bool ShouldDemandLoadCuratedEntryPostSxs(const char* entry_name, bool essential, bool trim,
                                                          bool steam_shim_preferred, bool already_loaded,
                                                          bool imported_by_exe, bool imported_by_sxs)
{
    if (entry_name == nullptr || already_loaded)
        return false;
    if (IsSteamShimDllName(entry_name))
    {
        if (steam_shim_preferred)
            return false;
        return imported_by_exe || imported_by_sxs;
    }
    if (!trim || essential)
        return false;
    return imported_by_sxs;
}

/// Read the launch boot options once, before the first spawn:
///   launch-trace=1       print a line per DLL and import (on in smoke profiles)
///   dll-preload=full     map every built-in DLL into every imported PE
///   launch-slots=1|2     print a digest of every bound import slot (2: each slot)
///   launch-delay=<phase> lab builds: waste 1 ms in that phase of each launch
void ConfigureLaunchFromCmdline(const char* cmdline);

/// Kernel-side entry trampoline for every ring-3 task created
/// via `sched::SchedCreateUser`. Runs in ring 0 on a fresh
/// kernel stack with the task's own AS already loaded in CR3.
/// Reads `user_code_va` / `user_stack_va` from
/// `CurrentProcess()`, publishes the kernel stack top to the
/// TSS, and iretqs into ring 3. Never returns.
[[noreturn]] void Ring3UserEntry(void* arg);

/// Load an ELF64 image into a fresh AddressSpace, wrap it in a
/// Process with the given caps + namespace root + budgets, and
/// queue a ring-3 task for it via SchedCreateUser. Returns the
/// new pid on success, or 0 on any failure (invalid ELF, OOM,
/// ProcessCreate failure). On failure, any partial state is
/// cleaned up through AddressSpaceRelease.
///
/// Auto-detects Linux-ABI ELFs by their EI_OSABI byte: if the
/// caller passes ELFOSABI_LINUX (3) the load is delegated to
/// `SpawnElfLinux` so the task's syscall dispatch lands on the
/// Linux dispatcher.
u64 SpawnElfFile(const char* name, const u8* elf_bytes, u64 elf_len, CapSet caps, const fs::RamfsNode* root,
                 u64 frame_budget, u64 tick_budget);
u64 SpawnElfFile(const char* name, const u8* elf_bytes, u64 elf_len, CapSet caps, const fs::RamfsNode* root,
                 u64 frame_budget, u64 tick_budget, CapSet cap_ceiling, SpawnPrepareCallback prepare = nullptr,
                 void* prepare_context = nullptr);
u64 SpawnElfFile(const char* name, const u8* elf_bytes, u64 elf_len, CapSet caps, const fs::RamfsNode* root,
                 u64 frame_budget, u64 tick_budget, CapSet cap_ceiling, const char* exec_path, const char* const* argv,
                 u64 argc, const char* const* envp, u64 envc, SpawnPrepareCallback prepare = nullptr,
                 void* prepare_context = nullptr);

/// Linux-ABI twin of `SpawnElfFile`. Same parse + AS + Process
/// pipeline, but flips `Process::abi_flavor = kAbiLinux` after
/// ProcessCreate so the task's ring-3 `syscall` instructions land
/// on the Linux dispatcher (MSR_LSTAR) rather than the native
/// int-0x80 path. Also seeds `linux_brk_{base,current}` and
/// `linux_mmap_cursor` so brk/mmap have sensible starting anchors.
///
/// The underlying ELF loader does NOT inspect EI_OSABI — caller
/// decides the flavor. A future auto-detector could sniff the
/// ELF's `.note` sections or PT_INTERP contents to pick between
/// this and SpawnElfFile; for now, it's explicit.
u64 SpawnElfLinux(const char* name, const u8* elf_bytes, u64 elf_len, CapSet caps, const fs::RamfsNode* root,
                  u64 frame_budget, u64 tick_budget);
u64 SpawnElfLinux(const char* name, const u8* elf_bytes, u64 elf_len, CapSet caps, const fs::RamfsNode* root,
                  u64 frame_budget, u64 tick_budget, CapSet cap_ceiling, SpawnPrepareCallback prepare = nullptr,
                  void* prepare_context = nullptr);
u64 SpawnElfLinux(const char* name, const u8* elf_bytes, u64 elf_len, CapSet caps, const fs::RamfsNode* root,
                  u64 frame_budget, u64 tick_budget, CapSet cap_ceiling, const char* exec_path, const char* const* argv,
                  u64 argc, const char* const* envp, u64 envc, SpawnPrepareCallback prepare = nullptr,
                  void* prepare_context = nullptr);

/// Canonical VA for the embedded 1-page Linux vDSO trampoline.
inline constexpr u64 kLinuxVdsoBaseVa = 0x0000'0000'5000'0000ULL;

/// Map the embedded Linux vDSO page into `as` at `base_va` and record the
/// entry VAs onto `proc`. Shared by SpawnElfLinux and Linux DoExecve.
bool MapLinuxVdso(mm::AddressSpace* as, Process* proc, u64 base_va = kLinuxVdsoBaseVa);

/// Read a Linux executable/interpreter file visible from `root` (supporting
/// ramfs, RamVol /tmp & /run, FAT32 /disk/<idx> and /fat, FAT32 vol 0 Linux
/// root fallback when /disk/0 is visible, and ext4) into a KMalloc buffer.
/// Caller owns `*out_buf` and frees it via mm::KFree.
bool ReadLinuxElfFile(const fs::RamfsNode* root, const char* path, u8** out_buf, u64* out_len, u64 max_bytes);

/// Load a PT_INTERP dynamic linker (e.g. /lib64/ld-linux-x86-64.so.2) with
/// standard multiarch fallback search paths (/lib/x86_64-linux-gnu/..., etc.).
/// Caller owns `*out_buf` and frees it via mm::KFree.
bool LoadLinuxInterpElf(const fs::RamfsNode* root, const char* interp_path, u8** out_buf, u64* out_len);

/// Pick native ELF user stack depth in 4 KiB pages for a given frame budget
/// (16 KiB for normal apps so argv/envp + shell/duet-pkg frames have headroom;
/// 4 KiB for tight sandbox budgets).
u64 ComputeNativeStackPagesForBudget(u64 frame_budget);

/// Populate the SysV AMD64 native ELF initial stack (`argc/argv/envp`) into
/// `as` and write the 16-byte-aligned initial RSP to `*out_rsp_init`. Shared
/// by `SpawnElfFile` and native `SYS_EXECVE`.
bool PopulateNativeInitialStack(mm::AddressSpace* as, const ElfLoadResult& r, const char* const* argv, u64 argc,
                                const char* const* envp, u64 envc, u64* out_rsp_init);

/// Pick Linux user stack depth in 4 KiB pages for a given frame budget
/// (512 KiB for real apps; scaled down for tight-budget boot smokes).
u64 ComputeLinuxStackPagesForBudget(u64 frame_budget);

/// Compute initial `linux_brk_base` above the loaded ELF's highest PT_LOAD.
u64 ComputeLinuxBrkBase(const ElfLoadResult& r);

/// Populate the SysV AMD64 Linux initial stack (argc/argv/envp/auxv/AT_RANDOM/
/// AT_EXECFN) into `as` and write the 16-byte-aligned initial RSP to
/// `*out_rsp_init`. Shared by SpawnElfLinux and Linux DoExecve.
bool PopulateLinuxInitialStack(mm::AddressSpace* as, const ElfLoadResult& r, const char* exec_path,
                               const char* const* argv, u64 argc, const char* const* envp, u64 envc, u64* out_rsp_init);

/// PE/COFF twin of `SpawnElfFile`. Loads via the v0 PE loader
/// (freestanding, no imports, no relocations) and queues a
/// ring-3 task at the image's entry point. Pre-loads the
/// standard Win32 DLL set into the new AS before PeLoad runs so
/// ResolveImports can consult their EATs. Same return-code and
/// cleanup contract as `SpawnElfFile`.
u64 SpawnPeFile(const char* name, const u8* pe_bytes, u64 pe_len, CapSet caps, const fs::RamfsNode* root,
                u64 frame_budget, u64 tick_budget);
u64 SpawnPeFile(const char* name, const u8* pe_bytes, u64 pe_len, CapSet caps, const fs::RamfsNode* root,
                u64 frame_budget, u64 tick_budget, CapSet cap_ceiling);

/// As above, plus the image's ON-DISK ORIGIN so DLLs shipped beside
/// the .exe can be found.
///
/// `origin_path` is the FAT32 path the bytes were read from — either
/// a bare basename ("FOO.EXE", meaning the volume root) or a full
/// path ("/GAMES/FOO.EXE") — on volume `origin_volume`, mounted as
/// `origin_incarnation` (`fat32::Volume::mount_incarnation`; with 0 no
/// side-by-side DLL is found). Callers that
/// spawn from an embedded blob or from ramfs pass `nullptr` and get
/// the pre-existing behaviour: no side-by-side search happens.
///
/// The derived directory is recorded on the Process, so the runtime
/// `LoadLibraryW` path resolves against the same directory the import
/// binder did. See `loader/sxs_dll.h`.
u64 SpawnPeFile(const char* name, const u8* pe_bytes, u64 pe_len, CapSet caps, const fs::RamfsNode* root,
                u64 frame_budget, u64 tick_budget, CapSet cap_ceiling, u32 origin_volume, const char* origin_path,
                u64 origin_incarnation, SpawnPrepareCallback prepare = nullptr, void* prepare_context = nullptr,
                const char* cmdline = nullptr, u64* out_primary_tid = nullptr);

/// Upper bound on FAT32 PE file size supported by `SpawnPeFromFat32` (512 MiB).
/// Covers self-contained game engine binaries (e.g. 150 MiB Godot executables)
/// while still rejecting corrupt/hostile directory sizes.
inline constexpr u64 kSpawnPeMaxFileBytes = 512ULL * 1024 * 1024;

/// Threshold above which `SpawnPeFromFat32` streams directly from FAT32 into
/// user frames (<320 KiB peak kheap) rather than allocating a full-file
/// `KMalloc` buffer. Files `<= 16 MiB` try in-RAM read first (preserving
/// `PeReport` and `RT_MANIFEST` parsing) and transparently fall back to
/// streaming on `KMalloc` OOM.
inline constexpr u64 kSpawnPeStreamThresholdBytes = 16ULL * 1024 * 1024;

/// Pure policy predicate: true iff a FAT32 PE of `file_bytes` should take the
/// streaming loader path directly instead of full-file `KMalloc`.
inline constexpr bool ShouldStreamPeFromFat32(u64 file_bytes)
{
    return file_bytes > kSpawnPeStreamThresholdBytes && file_bytes <= kSpawnPeMaxFileBytes;
}

/// Spawn a PE/COFF image directly from a FAT32 volume without requiring a
/// full-file `KMalloc` buffer. Files `<= kSpawnPeStreamThresholdBytes` read
/// into kheap (falling back to streaming on OOM); larger files up to
/// `kSpawnPeMaxFileBytes` stream cluster-by-cluster directly into mapped user
/// frames (`PeLoadStream`, <320 KiB peak kheap).
///
/// Records `(origin_volume, origin_path)` onto the child Process for SxS DLL
/// resolution and `LoadLibraryW`, and enforces the caller's `caps`, `root`,
/// `frame_budget`, `tick_budget`, and `cap_ceiling` verbatim. A non-zero
/// `origin_incarnation` refuses a volume that took the slot since the caller
/// resolved the path: pass `DirEntry::mount_incarnation` of the entry that was
/// listed or checked, 0 only when there is none.
u64 SpawnPeFromFat32(const char* name, u32 origin_volume, const char* origin_path, u64 origin_incarnation, CapSet caps,
                     const fs::RamfsNode* root, u64 frame_budget, u64 tick_budget, CapSet cap_ceiling,
                     SpawnPrepareCallback prepare = nullptr, void* prepare_context = nullptr,
                     const char* cmdline = nullptr, u64* out_primary_tid = nullptr);

} // namespace duetos::core
