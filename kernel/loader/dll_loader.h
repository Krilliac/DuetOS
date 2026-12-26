#pragma once

#include "loader/dll_base_picker.h"
#include "loader/pe_exports.h"
#include "util/types.h"

namespace duetos::mm
{
struct AddressSpace;
}

namespace duetos::core
{

/*
 * DuetOS DLL loader — stage 2 skeleton.
 *
 * Builds on the EAT parser (`pe_exports.h`) to turn a PE/COFF
 * DLL buffer into a mapped image + parsed export table. The
 * eventual stage-2 goal is:
 *
 *   - A real `LoadLibraryW` that maps ntdll / kernel32 / user32
 *     per-process from on-disk DLLs and lets the IAT resolver
 *     patch via the DLL's EAT, retiring the flat `kThunksTable`
 *     lookup currently done by `Win32ThunksLookup`.
 *
 * This header delivers only the first slice of that: **parse +
 * map + parse EAT**. Import resolution of the DLL itself (which
 * may require recursive DLL loads for forwarders) is intentionally
 * deferred to a later slice and will live in the same header.
 *
 * Scope of v0 DllLoad:
 *   - Reject non-DLL PEs (Characteristics bit
 *     IMAGE_FILE_DLL must be set).
 *   - Map every section into `as` at `ImageBase + VirtualAddress`
 *     with PE-derived flags (R/W/X).
 *   - Map the header page RO+NX at ImageBase so `__ImageBase`
 *     lookups work from ring 3.
 *   - Apply base relocations with the caller-supplied delta.
 *     DLLs almost always need this — the preferred base
 *     routinely collides across two DLLs and ASLR is required
 *     to avoid it.
 *   - Parse the Export Directory via `PeParseExports` and
 *     populate `DllImage.exports`.
 *
 * Runtime lifecycle (`SYS_DLL_LIFECYCLE`, `kernel32`):
 *   - Recursive DLL import resolution, `DLL_PROCESS_ATTACH` /
 *     `DLL_PROCESS_DETACH`, `DLL_THREAD_ATTACH` / `DLL_THREAD_DETACH`
 *     (respecting `DisableThreadLibraryCalls`), static TLS callbacks,
 *     refcounted unloading (`DllUnload`), and `SxsCacheRelease`.
 *
 * Context: kernel task. `DllLoad` may target either a private AS during
 * spawn or a published AS during LoadLibrary. It uses exact address-space
 * range reservations to exclude concurrent map/unmap/protect operations;
 * the caller must keep `as` alive for the complete call.
 */

enum class DllLoadStatus : u8
{
    Ok = 0,
    HeaderParseFailed,  // PE headers are malformed
    NotADll,            // IMAGE_FILE_DLL bit clear in FileHeader.Characteristics
    BadMachine,         // Machine != AMD64
    SectionAlignUnsup,  // SectionAlignment != 4096
    SectionOutOfBounds, // Section raw data past EOF
    MapFailed,          // AddressSpaceMapUserPage refused a page
    RelocFailed,        // Base reloc directory is malformed
    ExportParseFailed,  // EAT parse reported a Bad* status (we let
                        // NoExportDirectory through — a DLL with zero
                        // exports is legal, just not useful)
};

const char* DllLoadStatusName(DllLoadStatus s);

/// Multi-module static TLS capacity (x64 PE32+ IMAGE_DIRECTORY_ENTRY_TLS).
/// Shared between `PeLoadResult` (spawn handoff), `Process` (per-process
/// metadata for secondary threads + runtime LoadLibrary), and `pe_loader.cpp`.
inline constexpr u64 kTlsMaxModules = 16;
inline constexpr u64 kTlsMaxCallbacks = 16;

struct TlsModuleDesc
{
    u64 module_base;                 // mapped load base (HINSTANCE for TLS callbacks)
    u64 tmpl_src_va;                 // mapped (relocated) .tls template start VA
    u64 tmpl_raw;                    // bytes to copy from tmpl_src_va
    u64 tmpl_zerofill;               // zero tail bytes after raw template
    u64 index_va;                    // *_tls_index VA inside module (patched to slot index)
    u32 cb_count;                    // number of registered callbacks (<= kTlsMaxCallbacks)
    u8 active;                       // 1 when slot holds an active module, 0 when rolled back
    u8 _pad[3];                      // explicit padding for 8-byte alignment
    u64 callbacks[kTlsMaxCallbacks]; // absolute (relocated) callback VAs
};

/// Lifecycle phase of a `DllImage` registered inside a `Process`. Zero value
/// (`Attached`) keeps static/zero-initialized preloaded and selftest images valid.
enum class DllLifecycleState : u8
{
    Attached = 0,      // active module (preloaded, runtime-attached, or selftest)
    PendingAttach = 1, // mapped & bound, awaiting ring-3 TLS + DllMain completion
    Unloading = 2,     // refcount reached zero; ring-3 DETACH executing before unmap
};

/// A loaded DLL image. Held by the per-process DLL table. Borrows the input
/// file buffer, which must stay for the lifetime of the image. For a
/// side-by-side DLL the image also carries one reference on the copy in the
/// file cache (loader/sxs_dll.h). DllUnload or ProcessReleaseDllImages drops
/// it; other copies of the struct must not be used after that.
struct DllImage
{
    const u8* file; // borrowed source bytes
    u64 file_len;   // bytes
    u64 base_va;    // final base VA (preferred base + aslr_delta)
    u64 size;       // SizeOfImage after alignment
    u32 entry_rva;  // DllMain RVA (0 if no entry)

    PeExports exports; // parsed export table
    bool has_exports;

    // Runtime lifecycle metadata (zero-safe for preloaded/selftest fixtures;
    // ProcessRegisterDllImage normalizes preloaded images to ref_count = 1, pinned = true).
    u32 ref_count;             // user/dependency refcount while attached
    u32 module_id;             // unique non-zero per-Process ID for dependency tracking
    u64 load_batch_id;         // active load batch owning PendingAttach (0 once committed)
    u64 owner_tid;             // ring-3 TID owning PendingAttach or Unloading
    i16 tls_slot;              // Process::tls_modules index when has_static_tls, else -1
    DllLifecycleState state;   // Attached(0), PendingAttach(1), Unloading(2)
    bool runtime_loaded;       // true when loaded dynamically via SYS_DLL_LOAD_FROM_PATH
    bool pinned;               // immune to FreeLibrary (preloaded, PIN flag, or static TLS)
    bool disable_thread_calls; // DisableThreadLibraryCalls() succeeded
    bool attached_notified;    // ring-3 DLL_PROCESS_ATTACH returned TRUE
    bool has_static_tls;       // PeSetupRuntimeDllTls registered an active TLS slot
};

struct DllLoadResult
{
    DllLoadStatus status;
    DllImage image;
};

/// Load a DLL into `as`:
///   1. Parse + validate headers.
///   2. Confirm IMAGE_FILE_DLL bit is set.
///   3. Map headers + every section.
///   4. Apply base relocations using `aslr_delta` as the delta
///      from the preferred ImageBase.
///   5. Parse the Export Directory and populate exports.
///
/// Before the first map, the loader reserves every concrete header/section
/// page range. Any failure releases only pages tagged by those exact receipts,
/// leaving `as` with no partial DLL mappings and preserving unrelated pages.
/// Success commits all receipts after relocation and export parsing. The IAT
/// for the DLL's OWN imports is still unresolved; a later slice recursively
/// resolves it.
DllLoadResult DllLoad(const u8* file, u64 file_len, duetos::mm::AddressSpace* as, u64 aslr_delta);

struct DllPlacement
{
    DllLoadResult load; // MapFailed: no base exists; HeaderParseFailed: no readable extents
    u64 delta;          // applied relocation delta
    bool no_base;       // true: no vettable free range could hold the image, nothing was mapped
};

/// `DllLoad` at a base from `loader::PickDllBase`: clear of `images`, of the
/// EXE image `exe` (empty if unknown) and of everything already mapped in
/// `as`. The one entry point for every loader that maps into a process.
/// Both arrays are borrowed. The caller serialises loads into `as` (private AS
/// at spawn, `Process::dll_load_lock` at runtime). Task context only.
DllPlacement DllLoadAtFreeBase(const u8* file, u64 file_len, duetos::mm::AddressSpace* as, const DllImage* images,
                               u64 image_count, loader::DllBaseRange exe, loader::DllRollShape roll);

/// Unmap all header and section user pages belonging to a previously loaded
/// `DllImage` from `as` using `AddressSpaceUnmapUserPage`. Safe to call on
/// `DllMain(FALSE)` rollback or `FreeLibrary` completion once no active refs remain.
/// Ends the image, also when it returns false: its reference on a side-by-side
/// file copy is dropped, so `img.file` must not be read afterwards. Call once.
bool DllUnload(duetos::mm::AddressSpace* as, const DllImage& img);

/// Sub-operations multiplexed over `SYS_DLL_LIFECYCLE = 233`.
enum class DllLifecycleOp : u64
{
    BeginLoadBatch = 0,
    QueryPendingBatch = 1,
    QueryTlsCallbacks = 2,
    CommitBatch = 3,
    RollbackBatch = 4,
    AddRefOrPin = 5,
    DisableThreadLibraryCalls = 6,
    BeginUnload = 7,
    CompleteUnload = 8,
    QueryThreadNotifyList = 9,
};

inline constexpr u64 kDllLifecycleMaxBatchEntries = 64;
inline constexpr u32 kDllEntryFlagHasTlsCallbacks = 1u << 0;
inline constexpr u32 kDllEntryFlagAttachCalled = 1u << 1;
inline constexpr u32 kDllEntryFlagPinned = 1u << 2;
inline constexpr u32 kDllEntryFlagHasStaticTls = 1u << 3;
inline constexpr u32 kDllEntryFlagHasThreadCalls = 1u << 4;

/// Compact ABI record exchanged between kernel32.dll and the kernel over
/// `SYS_DLL_LIFECYCLE`. Must stay 32 bytes so a `[64]` stack array in `-nostdlib`
/// kernel32 stays well under the 4 KiB `__chkstk` probe threshold.
struct DllLifecycleEntry
{
    u64 base_va;      // module HMODULE base VA (0 -> no module)
    u64 entry_va;     // base_va + entry_rva (0 if entry_rva == 0)
    u64 batch_id;     // batch id on attach, or entry count on BeginUnload
    u32 flags;        // kDllEntryFlag* bits
    u32 tls_cb_count; // TLS callback count (>0 triggers QueryTlsCallbacks)
};
static_assert(sizeof(DllLifecycleEntry) == 32, "DllLifecycleEntry must remain 32 bytes");

/// Look up an export by name in a loaded DLL image and return
/// the absolute VA to jump to. Returns 0 on miss or on a
/// forwarder (the caller must chase forwarders through a DLL
/// cache it controls — not yet implemented).
u64 DllResolveExport(const DllImage& dll, const char* name);

/// As above, but by ordinal.
u64 DllResolveOrdinal(const DllImage& dll, u32 ordinal);

/// Boot-time smoke test for the EAT parser + DLL loader.
/// Exercises a purpose-built 2 KiB DLL embedded in the kernel
/// (`generated_customdll.h`): parses its EAT directly, loads it
/// into a scratch AddressSpace, and verifies name + ordinal
/// lookups all return VAs inside the mapped image range. Emits
/// `[dll-test] ...` lines to the serial log. Failure prints
/// `[dll-test] FAIL <step>` but does not panic — the boot log
/// is the diagnostic surface.
void DllLoaderSelfTest();

} // namespace duetos::core
