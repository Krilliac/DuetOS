#pragma once

#include "loader/dll_loader.h"
#include "mm/reclaim.h"
#include "util/types.h"

namespace duetos::mm
{
struct AddressSpace;
}

namespace duetos::fs::fat32
{
struct Volume;
}

namespace duetos::loader
{

/*
 * Side-by-side DLL loading — "the app ships its own DLLs".
 *
 * Everything the kernel could bind before this file existed came
 * from inside the kernel image: the ~44-entry preload table in
 * `proc/spawn.cpp`, the ramfs `/lib` tree, or a fixed `/LIB`
 * directory on FAT32 volume 0. A PE whose import names a DLL
 * sitting NEXT TO IT on the volume had no path at all — which is
 * how essentially all real software is shipped.
 *
 * This module supplies that path, and owns the three things the
 * fixed-directory loader in spawn.cpp never had to think about:
 *
 *   1. WHERE the image came from (`SxsSource`), so "beside it" is
 *      a real question with a real answer.
 *   2. Recursion. A side-by-side DLL has its own imports, which
 *      may pull further side-by-side DLLs. Bounded by
 *      `kSxsMaxDepth` + `kSxsMaxLoads`; cycles terminate because a
 *      DLL already present in the set is never loaded twice.
 *   3. The security gate. Bytes read off a FAT32 volume are
 *      guest-writable and end up executing inside the process's
 *      address space with the process's authority. Every disk-
 *      sourced DLL therefore passes `security::Gate` with
 *      `ImageKind::WindowsPE`, exactly like a disk-sourced .exe
 *      does inside `PeLoad`. Blobs compiled into the kernel image
 *      and files under the trusted ramfs root are part of the TCB
 *      and are deliberately NOT re-gated here.
 *
 * Every field read out of the volume is bounds-checked before use:
 * a malformed PE header, an absurd file size, or a directory entry
 * pointing past the end of the volume fails the load rather than
 * the boot.
 *
 * Context: kernel task. Reads block on the storage stack, so this
 * is task-context only — never call from IRQ / softirq.
 */

/// The on-disk origin of a PE image, i.e. the directory its
/// side-by-side DLLs would live in.
struct SxsSource
{
    /// FAT32 volume index (as accepted by `fs::fat32::Fat32Volume`).
    u32 volume;
    /// The mount in that slot (`fat32::Volume::mount_incarnation`). Only that
    /// mount is searched; 0 finds nothing.
    u64 mount_incarnation;
    /// True when `volume` + `dir` describe a real on-disk origin.
    /// A PE spawned from an embedded blob or from ramfs has none.
    bool valid;
    /// Directory prefix including the trailing '/'. The volume root
    /// is "/". Sized for a FAT32 8.3 path a few levels deep; a path
    /// longer than this makes the source invalid rather than
    /// silently searching the wrong directory.
    char dir[40];
    /// Exploit Guard identity of the process a runtime LoadLibrary is
    /// loading into: `Process::exploit_guard_host` (borrowed), recorded at
    /// spawn from the same host name PeLoad checked, never `Process::name`
    /// (the display label). When set, every DLL this source maps is also
    /// checked against that host's Exploit Guard rule (A-S13); an empty
    /// identity fails closed while any rule is installed. Spawn-time loads
    /// leave it null: PeLoad checks the whole pre-mapped DLL set against
    /// the host rule instead.
    const char* host_image = nullptr;
    /// A-S13: SHA-256 of the host process's main image file
    /// (`Process::exploit_guard_host_sha256`, borrowed), or nullptr when the
    /// spawner did not record one. Read only when `host_image` is set; a digest
    /// rule outranks the name rule, and while any digest rule is installed a
    /// null digest fails closed.
    const u8* host_sha256 = nullptr;
};

/// Why a DLL that was found and read could not be loaded.
enum class SxsLoadFailure : u8
{
    None,      // nothing of the kind: a miss or a refusal reads as this too
    NoBase,    // no free range could hold the image
    MapFailed, // a page could not be reserved or mapped
    BadImage,  // not a DLL this process can load
};

/// The Win32 last error for a LoadLibrary that has no DLL to return.
constexpr u32 SxsLoadError(SxsLoadFailure failure)
{
    constexpr u32 kErrorNotEnoughMemory = 8;
    constexpr u32 kErrorModNotFound = 126;
    constexpr u32 kErrorBadExeFormat = 193;
    switch (failure)
    {
    case SxsLoadFailure::NoBase:
    case SxsLoadFailure::MapFailed:
        return kErrorNotEnoughMemory;
    case SxsLoadFailure::BadImage:
        return kErrorBadExeFormat;
    case SxsLoadFailure::None:
        break;
    }
    return kErrorModNotFound;
}

/// The mutable DLL-resolution set `SpawnPeFile` builds before
/// `PeLoad` and hands to the import binder. `count` is a pointer
/// because this module appends to the caller's stack-local array.
struct DllSet
{
    core::DllImage* images;
    u64* count;
    u64 cap;
    DllBaseRange exe{};                // the EXE image, which no DLL may overlap; empty if unknown
    SxsLoadFailure* failure = nullptr; // written when a DLL was read but not loaded; valid after a 0 return
    /// True for a DLL the caller maps itself after the folder was searched: a
    /// built-in one. An import of such a name is never read from the folder,
    /// and `/LIB` cannot replace it. Null when no name is taken.
    bool (*built_in)(const char* dll_name, const void* ctx) = nullptr;
    const void* built_in_ctx = nullptr;
};

/// How deep a side-by-side dependency chain may go: the .exe is
/// depth 0, a DLL it names directly is depth 1. Six levels covers
/// deep real-world engine dependency chains (Unreal/Unity/Steam)
/// while keeping the worst-case work a hostile import table can
/// request bounded.
inline constexpr u32 kSxsMaxDepth = 6;

/// Hard cap on side-by-side DLLs loaded for one spawn, independent
/// of depth. Stops a wide (rather than deep) hostile import table
/// from walking an entire volume into the address space.
inline constexpr u32 kSxsMaxLoads = 48;

/// Largest single DLL this module will read off a volume. Real
/// engine DLLs are big (UnityPlayer.dll is ~28 MiB, steamclient64
/// ~23 MiB), so the cap is generous — but it is a cap, and it is
/// checked against the directory entry's advertised size BEFORE
/// any allocation.
inline constexpr u64 kSxsMaxDllBytes = 64ull * 1024 * 1024;

/// Total bytes this module will hold in its refcounted LRU file cache.
/// When a new load would exceed the budget (or all cache slots are
/// full), unreferenced (`ref_count == 0`) entries are evicted in LRU
/// order before refusing the load. Five eighths of what the kernel heap may
/// reach (`mm::KernelHeapLimitBytes`): 80 MiB inside the 128 MiB of the
/// smallest machine, so boot state plus a concurrent ~24 MiB `peexec_buf` read
/// stay under the limit, up to 320 MiB from 2 GiB of memory on.
inline constexpr u64 kSxsCacheMinBudgetBytes = 80ull * 1024 * 1024;
inline constexpr u64 kSxsCacheMaxBudgetBytes = 320ull * 1024 * 1024;
constexpr u64 SxsCacheBudgetBytes(u64 heap_limit)
{
    const u64 budget = heap_limit / 8 * 5;
    if (budget < kSxsCacheMinBudgetBytes)
        return kSxsCacheMinBudgetBytes;
    return budget < kSxsCacheMaxBudgetBytes ? budget : kSxsCacheMaxBudgetBytes;
}

/// What one process may hold of that cache, in files and in bytes. A file in use
/// cannot be taken back, so a fifth of the bytes always stays for the others.
/// 64 MiB (the largest single DLL) on the smallest machine, 80 MiB from 640 MiB
/// of memory on, at most 256 MiB.
inline constexpr u32 kSxsProcessFiles = 48;
constexpr u64 SxsProcessBytes(u64 heap_limit)
{
    return SxsCacheBudgetBytes(heap_limit) / 5 * 4;
}

/// Derive the search directory from the path an image was read
/// from. `image_path` is a FAT32 path with either shape the
/// existing callers use: "FOO.EXE" (volume root) or
/// "/GAMES/FOO.EXE". Returns false — and leaves `out->valid` false
/// — when the path is absent, too long, or has no basename. The caller sets
/// `out->mount_incarnation`.
bool SxsSourceFromPath(u32 volume, const char* image_path, SxsSource* out);

/// Load ONE named DLL from the source directory into `as` and
/// append it to `set`. Returns the DLL's base VA, or 0 on any miss
/// or refusal (not found, too large, guard denied, malformed,
/// set full). Idempotent: a DLL already present in `set` under
/// that name returns its existing base without re-reading it. A DLL
/// that is being unloaded does not count as present.
u64 SxsLoadNamed(const SxsSource& src, const char* dll_name, duetos::mm::AddressSpace* as, const DllSet& set);

/// Satisfy `image`'s imports from the source directory, recursively.
/// For each imported DLL name neither in `set` nor built in, tries
/// `SxsLoadNamed`; on success, recurses into the newly loaded DLL's
/// own imports. Returns the number of DLLs loaded.
///
/// `depth` is the caller's depth (0 for the main .exe). Recursion
/// stops at `kSxsMaxDepth`.
u32 SxsResolveImports(const SxsSource& src, const u8* image, u64 image_len, duetos::mm::AddressSpace* as,
                      const DllSet& set, u32 depth);

/// Load every `*.dll` in `dir_path` on `volume` into `as`.
/// This is the fixed-directory `/LIB` convenience path — a user can
/// drop a vendored DLL there and have it bound without rebuilding
/// the kernel. Unlike `SxsResolveImports` it is speculative (it does
/// not consult any import table), so it is only appropriate for a
/// directory the operator curates. Returns the number loaded.
u32 SxsLoadDirectory(u32 volume, const char* dir_path, duetos::mm::AddressSpace* as, const DllSet& set);

/// Bytes currently held by the module's file cache. Exposed so the
/// budget is observable from a self-test / shell status line rather
/// than being an invisible internal number.
u64 SxsCacheBytes();

/// Active entries currently held by the SxS file cache.
u32 SxsCacheEntryCount();

/// Decrement the refcount for a previously cached SxS DLL buffer. Images a
/// load handed out are released by core::DllUnload / ProcessReleaseDllImages.
/// Safe to call with pointers not owned by the SxS cache (no-op).
/// Entries whose refcount reaches zero become eligible for LRU eviction.
void SxsCacheRelease(const u8* bytes);

/// Shrinker for mm/reclaim: bytes held by entries no process has mapped, and
/// the call that frees them, least recently used first, until `request.bytes`
/// are free. Returns the bytes freed. Entries in use are never touched.
u64 SxsCacheUnusedBytes();
u64 SxsCacheEvictUnused(const mm::ReclaimRequest& request);

/// Derive the plain DOS 8.3 short name for `name` (e.g. "UnityPlayer.dll"
/// -> "UNITYPLA.DLL").
void SxsShortName83(const char* name, char* out, u64 cap);

/// Derive the VFAT `~N` tilde-disambiguated 8.3 short name for `name`
/// with 1-based collision index `numeric_tail` (e.g. "UnityPlayer.dll",
/// tail=1 -> "UNITYP~1.DLL", tail=10 -> "UNITY~10.DLL"). Returns false
/// on invalid arguments (`numeric_tail == 0` or `> 999999`, or `cap < 13`).
bool SxsShortName83Tilde(const char* name, u32 numeric_tail, char* out, u64 cap);

/// Boot-time self-test: exercises path derivation, the 8.3 and `~1`
/// tilde fallbacks, and cache budget/eviction arithmetic. Emits
/// `[sxs-selftest] PASS` on success and a `FAIL <step>` line otherwise.
void SxsSelfTest();

} // namespace duetos::loader
