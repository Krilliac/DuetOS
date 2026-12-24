#pragma once

#include "loader/dll_loader.h"
#include "proc/launch_timing.h"
#include "mm/address_space.h"
#include "proc/user_stack.h"
#include "util/types.h"

namespace duetos::core
{
struct Process;
}

/*
 * DuetOS PE/COFF loader.
 *
 * Pillar #1 of the project is "run Windows PE executables
 * natively." This is the loader half of that: it turns an
 * untrusted PE image into a mapped, fixed-up, ring-3-ready
 * address space.
 *
 * Handled:
 *
 *   - DOS stub header ("MZ") recognition + e_lfanew redirect.
 *   - NT Headers: the four-byte "PE" + two NUL signature, and
 *     FileHeader.Machine. PE32+
 *     (AMD64) runs; PE32 (i386) parses and maps but its ring-3
 *     entry is gated (PeStatus::Pe32ExecutionNotReady).
 *   - Optional Header: ImageBase, AddressOfEntryPoint,
 *     SectionAlignment, FileAlignment, SizeOfImage, SizeOfHeaders,
 *     DllCharacteristics (per-image ASLR opt-in).
 *   - Section Table: SizeOfRawData bytes copied from
 *     file[PointerToRawData ..] to [load_base + VirtualAddress ..]
 *     with flags derived from IMAGE_SCN_MEM_{EXECUTE,READ,WRITE},
 *     W^X enforced.
 *   - Base Relocations (directory 5) — the image is relocatable, so
 *     spawn can apply an ASLR delta.
 *   - Imports (directory 1) — every IAT slot bound against the
 *     preloaded DLL export tables, the api-set contract table, and
 *     the kernel thunk page.
 *   - Delay-load imports (directory 13) — both modern RVA-form and
 *     legacy VC6 absolute-VA descriptors are bound EAGERLY through the
 *     same ladder (and `rvaHmod` is populated with the cached module
 *     handle), so the image's own __delayLoadHelper2 never needs to
 *     run. See wiki/reference/Design-Decisions.md.
 *   - TLS (directory 9) — .tls template copied per-thread,
 *     TEB.ThreadLocalStoragePointer + _tls_index wired, and the
 *     AddressOfCallBacks array invoked in ring 3 via a generated
 *     trampoline before the entry point.
 *   - Load Config (directory 10) — the /GS `__security_cookie` is
 *     seeded per-image from the kernel RNG.
 *
 * Not handled:
 *
 *   - Bound imports (directory 11) and the delay-load bound IAT:
 *     both are prebind caches, ignored in favour of a real bind.
 *   - COM descriptor (directory 14) — no managed images; a non-empty
 *     directory is rejected up front as PeStatus::ManagedClrImage.
 *
 * Stack handling honours the Optional Header: the image's
 * SizeOfStackReserve / SizeOfStackCommit (both clamped) lay out a
 * demand-grown reservation ending at core::kUserStackTopVa, of
 * which only the top is committed at load. The #PF handler grows
 * it a page at a time and a guard page below the reservation
 * keeps a runaway fatal — see kernel/proc/user_stack.h.
 *
 * Context: kernel task. Safe from any caller that can hold the
 * AS creation lock.
 */

namespace duetos::core
{

enum class PeStatus : u8
{
    Ok = 0,
    TooSmall = 1,               // Buffer can't hold a DOS stub.
    BadDosMagic = 2,            // First two bytes are not "MZ".
    BadLfanewBounds = 3,        // e_lfanew points past end-of-file.
    BadNtSignature = 4,         // Not "PE\0\0".
    BadMachine = 5,             // Not IMAGE_FILE_MACHINE_AMD64.
    NotPe32Plus = 6,            // OptionalHeader.Magic != 0x20B.
    SectionAlignUnsup = 7,      // SectionAlignment != 4096.
    FileAlignUnsup = 8,         // FileAlignment not a power-of-2 in [512, 4096].
    SectionCountZero = 9,       // No sections to load.
    OptHeaderOutOfBounds = 10,  // SizeOfOptionalHeader shorter than required.
    SectionOutOfBounds = 11,    // Section raw data extends past end-of-file.
    ImportsPresent = 12,        // Imports non-empty AND at least one unresolved stub.
    RelocsNonEmpty = 13,        // Base Reloc Directory is non-empty (v0 unsupported).
    TlsPresent = 14,            // TLS Directory is non-empty. Not a reject reason:
                                // PeLoad copies the .tls template, wires
                                // TEB.ThreadLocalStoragePointer, writes _tls_index,
                                // and runs AddressOfCallBacks through a generated
                                // ring-3 trampoline before the entry point.
    StubsPageAllocFail = 15,    // Could not allocate the Win32 stubs page during load.
    ImageBaseOutOfRange = 16,   // ImageBase or ImageBase+SizeOfImage lands outside the canonical
                                // user low half (>0x00007FFFFFFFFFFF). A malicious PE with a
                                // kernel-half ImageBase would otherwise drive AddressSpaceMapUserPage
                                // into PanicAs and DoS the kernel from any execve-style spawn path.
    Pe32ExecutionNotReady = 17, // OptionalHeader.Magic == 0x10B (PE32 / i386). The image parses
                                // and PeReport can walk it (diagnostic-load), but actual MapAndRun
                                // is gated until the 32-bit user-CS, syscall-ABI, and i386 DLL
                                // set land. Distinct from NotPe32Plus so callers can tell "rejected
                                // because of format" (NotPe32Plus, malformed magic) apart from
                                // "rejected because of policy" (this).
    ManagedClrImage = 18,       // Data directory 14 (COM descriptor / CLR header) is non-empty:
                                // a managed (.NET) image. No CLR is hosted, so it is refused by
                                // name rather than failing later on its mscoree import.
};

static_assert(static_cast<u8>(PeStatus::ImageBaseOutOfRange) == 16u);
static_assert(static_cast<u8>(PeStatus::Pe32ExecutionNotReady) == 17u);
static_assert(static_cast<u8>(PeStatus::ManagedClrImage) == 18u);

const char* PeStatusName(PeStatus s);

/// Validate enough of the PE to be confident v0 can load it.
/// Does not allocate. Returns PeStatus::Ok iff PeLoad will
/// succeed on the same buffer.
PeStatus PeValidate(const u8* file, u64 file_len);

/// True iff the PE's Optional Header DllCharacteristics field
/// has IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE (bit 0x0040)
/// set. Spawn paths gate per-image ASLR on this flag — Win32's
/// contract is that PEs without `/DYNAMICBASE` load at their
/// preferred base. Returns false on malformed input rather
/// than throwing.
bool PeIsDynamicBase(const u8* file, u64 file_len);

/// True iff the PE bytes parse as a PE32 (i386) image — OptHdrMagic
/// == 0x10B. False for PE32+ (AMD64, OptHdrMagic == 0x20B) and for
/// malformed inputs. Lets SpawnPeFile pick the bitness-correct
/// preload set BEFORE running the full PeLoad parser. Cheap: just
/// the DOS stub + COFF header walk that PeValidate's prefix path
/// already does.
bool PeIsPe32(const u8* file, u64 file_len);

/// Read the optional-header `ImageBase` (preferred base VA) +
/// `SizeOfImage` from `file`. Returns 0 on parse failure so the
/// caller can fall back to a default. Used by pre-load loops to
/// reserve non-overlapping regions BEFORE calling DllLoad — the
/// alternative is to map pages, detect a collision, and rewind,
/// which is far more expensive than parsing the header.
u64 PePreferredBaseOf(const u8* file, u64 file_len);
u64 PeImageSizeOf(const u8* file, u64 file_len);

/// Dump a human-readable diagnostic report of the PE image to
/// the serial console: DOS + NT header summary, section table,
/// import directory (every DLL + function name), base-reloc
/// summary, TLS summary. Intended for the "we can't load this
/// yet, but here's exactly what's missing" path — called before
/// PeValidate in the spawn path so the log shows the full gap
/// even when the load is rejected. Safe to call on any
/// well-enough-formed PE; bails out silently on malformed
/// bytes.
void PeReport(const u8* file, u64 file_len);

/// Materialise a short PE summary (header counts, image base,
/// entry RVA, image size, section count, parse status) into a
/// caller-supplied writer. Mirrors the first ~10 lines of
/// `PeReport` but emits via a callback instead of the serial
/// port — used by /sys/inspect/<basename> to populate a static
/// ramfs file at boot. The full disasm + import dump in
/// PeReport stays serial-only; the summary is what fits into
/// a few-KiB inspect buffer.
using PeReportFn = void (*)(const char* chunk);
void PeQuickSummaryTo(PeReportFn writer, const u8* file, u64 file_len);

/// Walk an already-mapped PE / DLL's import directory and
/// patch each IAT slot in place. Used by `DllLoad` consumers
/// to resolve a vendored DLL's own imports against the same
/// preloaded DLL set the main PE sees — without this call,
/// the DLL is loaded but its own IAT contains the on-disk
/// (zero / placeholder) values and any export that calls one
/// of its imports crashes on the first indirect call.
///
/// `loaded_base` is the image's actual mapped base. Callers must pass it
/// explicitly because the image may not be present in `preloaded_dlls` yet
/// (runtime LoadLibrary binds before publishing the image table row).
///
/// Returns true iff every import resolved. Returns false on a
/// header parse failure or an unresolvable import that had no
/// catch-all fallback. The pattern matches `PeLoad`'s
/// internal import-walk; this is the same code reused on a
/// loaded-DLL basis.
bool PeResolveImportsForLoadedImage(const u8* file, u64 file_len, duetos::mm::AddressSpace* as, u64 loaded_base,
                                    const DllImage* preloaded_dlls, u64 preloaded_dll_count);

/// True iff `dll_name` is a Windows API-set contract name —
/// "api-ms-win-..." or "ext-ms-win-..." (case-insensitive). These
/// are not real DLLs: they are name contracts whose implementation
/// lives in one of the base DLLs the loader already preloads
/// (kernel32 / kernelbase / ntdll / ...). mingw's import libs
/// (e.g. -lsynchronization) emit imports against these contract
/// names for modern APIs (WaitOnAddress, condition variables, ...),
/// and Chrome links the same way.
///
/// Exposed because every code path that might otherwise go looking
/// for a FILE by that name must not — no filesystem, here or on
/// Windows, has one.
bool IsApiSetContract(const char* dll_name);

/// Callback for `PeEnumImportDlls`. `dll_name` is a bounds-checked
/// pointer INTO the caller's file buffer (never null, always NUL
/// terminated inside the buffer) and is only valid for the duration
/// of the call. Return false to stop the walk early.
using PeImportDllFn = bool (*)(const char* dll_name, void* ctx);

/// Enumerate the DLL names in a PE's import directory without
/// touching an address space. Every RVA is validated against
/// `file_len` before it is dereferenced, so a hostile / truncated
/// image stops the walk instead of reading out of bounds.
///
/// Returns the number of descriptors visited. A PE with no import
/// directory returns 0 — that is not an error.
///
/// The side-by-side DLL resolver (`loader/sxs_dll.h`) uses this to
/// learn WHICH DLLs an image wants before deciding what to read off
/// the volume; the import binder itself still walks the directory
/// again inside `ResolveImports`.
u32 PeEnumImportDlls(const u8* file, u64 file_len, PeImportDllFn fn, void* ctx);

/// Return true if the PE statically (dir 1) or delay-load (dir 13) imports
/// `target_dll` (ASCII case-insensitive basename/name match). Bounded &
/// bounds-checked; safe on arbitrary buffers.
bool PeImportsDll(const u8* file, u64 file_len, const char* target_dll);

namespace detail
{

inline constexpr char PeAsciiLower(char c)
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

inline constexpr u64 PeDllStemLen(const char* s)
{
    u64 n = 0;
    while (s[n] != '\0')
        ++n;
    if (n > 4 && s[n - 4] == '.' && PeAsciiLower(s[n - 3]) == 'd' && PeAsciiLower(s[n - 2]) == 'l' &&
        PeAsciiLower(s[n - 1]) == 'l')
    {
        return n - 4;
    }
    return n;
}

inline constexpr bool PeDllStemEqCi(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return false;
    const u64 la = PeDllStemLen(a);
    const u64 lb = PeDllStemLen(b);
    if (la != lb)
        return false;
    for (u64 i = 0; i < la; ++i)
    {
        if (PeAsciiLower(a[i]) != PeAsciiLower(b[i]))
            return false;
    }
    return true;
}

} // namespace detail

/// Single-source canonical DLL alias map (case-insensitive, `.dll`-suffix-
/// tolerant). Maps MSVC debug-CRT, legacy Winsock/SSPI, and DirectX/XAudio2/
/// XInput/D3DCompiler runtime version names onto DuetOS's canonical built-in
/// host DLLs; returns `dll_name` unchanged when no alias applies. Shared
/// across pe_loader, spawn, process, and syscall paths.
inline constexpr const char* CanonicalizeDllAlias(const char* dll_name)
{
    if (dll_name == nullptr)
        return nullptr;
    if (detail::PeDllStemEqCi(dll_name, "msvcp140d"))
        return "msvcp140.dll";
    if (detail::PeDllStemEqCi(dll_name, "vcruntime140d"))
        return "vcruntime140.dll";
    if (detail::PeDllStemEqCi(dll_name, "vcruntime140_1d"))
        return "vcruntime140_1.dll";
    if (detail::PeDllStemEqCi(dll_name, "ucrtbased"))
        return "ucrtbase.dll";
    if (detail::PeDllStemEqCi(dll_name, "wsock32"))
        return "ws2_32.dll";
    if (detail::PeDllStemEqCi(dll_name, "sspicli"))
        return "secur32.dll";
    if (detail::PeDllStemEqCi(dll_name, "xaudio2_9") || detail::PeDllStemEqCi(dll_name, "xaudio2_9redist") ||
        detail::PeDllStemEqCi(dll_name, "xaudio2_7"))
        return "xaudio2_8.dll";
    if (detail::PeDllStemEqCi(dll_name, "xinput9_1_0"))
        return "xinput1_4.dll";
    if (detail::PeDllStemEqCi(dll_name, "d3dcompiler_43") || detail::PeDllStemEqCi(dll_name, "d3dcompiler_46"))
        return "d3dcompiler_47.dll";
    return dll_name;
}

/// Compute the in-memory virtual span of a PE section per the PE/COFF spec:
///   - When VirtualSize > 0, only VirtualSize bytes are mapped (even when
///     SizeOfRawData is much larger, e.g. Godot 4's embedded `pck` section
///     with VirtualSize=8 and SizeOfRawData=45.76 MiB).
///   - When VirtualSize == 0 (legacy section), map SizeOfRawData only if the
///     section begins strictly inside `image_size`; skip unmapped trailing
///     payload sections at or past `image_size`.
inline constexpr u64 PeSectionMappedBytes(u32 virt_size, u32 raw_size, u32 virt_addr, u64 image_size)
{
    if (virt_size != 0)
        return u64(virt_size);
    if (raw_size == 0 || u64(virt_addr) >= image_size)
        return 0;
    return u64(raw_size);
}

/// Compute how many raw file bytes to copy into a section's mapped virtual
/// span (`min(raw_size, mapped_bytes)`). Any tail `[copy_bytes..mapped_bytes)`
/// remains zero-filled (`.bss` / padding).
inline constexpr u64 PeSectionCopyBytes(u32 raw_size, u64 mapped_bytes)
{
    return u64(raw_size) < mapped_bytes ? u64(raw_size) : mapped_bytes;
}

/// Maximum PE header prefix read into kernel memory for streaming PE loads.
/// Covers DOS stub + NT headers + Optional Header + >1,500 section headers.
inline constexpr u64 kPeStreamHeaderMaxBytes = 64ULL * 1024;

/// Byte source for streaming large PE images (e.g. 150 MiB Godot
/// `material_maker.exe`) directly from FAT32 into user frames with <320 KiB
/// peak kheap instead of buffering the entire file in `KMalloc`.
///   - `read_at`: read exactly `len` bytes at `offset` into `dst` (for headers
///     and small directory slices).
///   - `stream_file`: optional single-pass sequential stream from offset 0 up
///     to `file_len` (stops early when `cb` returns false). Falls back to
///     chunked `read_at` if null.
///   - `timing`: optional launch clock; the mapper charges SHA-256 work to it.
struct PeByteSource
{
    u64 file_len = 0;
    bool (*read_at)(void* ctx, u64 offset, void* dst, u64 len) = nullptr;
    bool (*stream_file)(void* ctx, bool (*cb)(const u8* data, u64 len, void* cb_ctx), void* cb_ctx) = nullptr;
    void* ctx = nullptr;
    LaunchTiming* timing = nullptr;
};

struct PeLoadResult
{
    bool ok;
    bool imports_resolved; // true iff this PE had imports the resolver patched
                           // — SpawnPeFile uses this flag to decide whether to
                           // stand up the per-process Win32 heap. Freestanding
                           // PEs (hello.exe) get ok=true, imports_resolved=false
                           // and skip heap init to keep their frame footprint
                           // down.
    bool is_pe32;          // true for PE32 (i386), false for PE32+ (AMD64).
                           // Drives the ring-3 entry-mode pick downstream:
                           // PE32 enters via EnterUserMode32 (compat mode,
                           // CS=0x3B), PE32+ via EnterUserModeWithGs.
    u64 entry_va;          // ImageBase + AddressOfEntryPoint
    u64 stack_va;          // Lowest COMMITTED VA of the ring-3 stack.
    u64 stack_top;         // One-past-last byte of the reservation; rsp at
                           // ring-3 entry is derived from it by the spawn path.
    // Full reservation descriptor (top / reserve_lo / commit_lo /
    // guard_lo). SpawnPeFile transfers this and the capability below
    // to the private primary Task before scheduler publication; the #PF
    // handler accepts only that current Task's pair. See user_stack.h.
    UserStackRange stack;
    // Exact AS-scoped capability reserved before the first stack page was
    // committed. Spawn transfers it to the private primary Task; loader or
    // spawn failure destroys/releases it without ever publishing a raw VA
    // window as ownership.
    duetos::mm::AddressSpaceReservationToken stack_reservation;
    // A-S13: SHA-256 of the whole host image file, valid when PeLoad hashed it
    // (always for a streamed image; an in-memory one unless > 4 GiB). The spawner
    // copies it onto the Process for runtime LoadLibrary.
    u8 guard_host_sha256[32] = {};
    bool guard_host_sha256_valid = false;
    // L08 (owner decision 10): the host's bytes are kernel-embedded (a system image) and no
    // explicit Exploit Guard rule names it, so the system-image default (stack-pivot check) applies.
    bool eg_system_image = false;
    // L08: the host image's GuardCFFunctionTable RVAs (strictly ascending, KMalloc'd), set
    // only when the host's Exploit Guard rule enforces CFG and the image has one. The
    // spawner moves ownership onto the Process (eg_cfg_rvas); whoever drops the result
    // without doing so must KFree it.
    u32* cfg_rvas = nullptr;
    u32 cfg_count = 0;
    u64 image_base;
    u64 image_size;
    u64 teb_va; // VA of the per-task TEB page (0 if PE has no
                // imports — the freestanding hello.exe path).
                // Non-zero value is the GSBASE to load before
                // ring-3 entry.

    // Static-TLS template descriptor (T6-01 + multi-module DLL TLS).
    // Filled by SetupStaticTls when the EXE or any preloaded/SxS DLL has
    // a TLS directory; copied onto Process by the spawn path so
    // SYS_THREAD_CREATE can replicate per-thread TEB + TLS blocks +
    // DLL_THREAD_ATTACH across all modules. Slot 0 is mirrored into the
    // legacy `tls_present`/`tls_tmpl_*` fields for backward compatibility.
    bool tls_present;
    u64 tls_tmpl_src_va;   // mapped (relocated) template start (slot 0)
    u64 tls_tmpl_raw;      // bytes to copy (slot 0)
    u64 tls_tmpl_zerofill; // zero tail bytes (slot 0)
    u64 tls_index_va;      // *_tls_index VA (slot 0)
    u32 tls_cb_count;
    u64 tls_callbacks[16]; // absolute (relocated) callback VAs (slot 0)
    u32 tls_module_count;
    TlsModuleDesc tls_modules[kTlsMaxModules];
};

PeStatus PeStreamValidate(const u8* hdr, u64 hdr_len, u64 total_file_len);
bool PeStreamIsDynamicBase(const u8* hdr, u64 hdr_len, u64 total_file_len);
bool PeStreamIsPe32(const u8* hdr, u64 hdr_len, u64 total_file_len);
u64 PeStreamPreferredBaseOf(const u8* hdr, u64 hdr_len, u64 total_file_len);
u64 PeStreamImageSizeOf(const u8* hdr, u64 hdr_len, u64 total_file_len);
u32 PeStreamEnumImportDlls(const PeByteSource& src, const u8* hdr, u64 hdr_len, PeImportDllFn fn, void* ctx);
struct PeIatMissTable;
PeLoadResult PeLoadStream(const PeByteSource& src, const u8* hdr, u64 hdr_len, duetos::mm::AddressSpace* as,
                          const char* program_name, u64 aslr_delta, const DllImage* preloaded_dlls = nullptr,
                          u64 preloaded_dll_count = 0, const char* cmdline = nullptr,
                          const char* guard_host_name = nullptr, PeIatMissTable* iat_misses = nullptr,
                          LaunchTiming* timing = nullptr);

/// Load a validated PE into `as`. On failure, the AS may hold
/// partial mappings — caller must AddressSpaceRelease. Mirror
/// of ElfLoad in shape so SpawnPeFile can drop straight into
/// the existing ring3 spawn plumbing.
///
/// `program_name` is copied into the proc-env page as argv[0]
/// when the PE has imports (see `Win32ProcEnvPopulate`). Pass
/// the caller-facing name (`/bin/winkill.exe`, the
/// SpawnRing3Task name, …); PeLoad will truncate to
/// `kProcEnvStringBudget - 1` bytes. Null or empty falls back
/// to "a.exe" — the conventional Windows "no name recorded"
/// placeholder.
///
/// `aslr_delta` is added to the PE's preferred ImageBase before
/// any section is mapped. Must be 64 KiB aligned (Win32 convention
/// + our own page granularity). Passing 0 disables ASLR and loads
/// at the preferred base (the v0 behaviour). The caller is
/// responsible for not picking a delta that pushes the image into
/// reserved VA regions (stack at 0x7FFF0000, win32 heap at
/// 0x50000000, etc.).
///
/// `preloaded_dlls` / `preloaded_dll_count`:
/// optional array of DLL images the caller has ALREADY loaded
/// into `as` via `DllLoad`. ResolveImports consults this array
/// BEFORE the flat `Win32ThunksLookup` table: for every
/// {dll_name, fn_name} import, if a preloaded DLL matches the
/// import's dll_name (case-insensitive) and exports fn_name,
/// the IAT slot is patched with the DLL's export VA directly —
/// bypassing the trampoline page. Misses fall through to
/// Win32ThunksLookup so existing PEs are unaffected. Pass
/// nullptr / 0 to disable (the pre-DLL-loader behaviour).
///
/// `guard_host_name`: the spawn's Exploit Guard host name
/// (`security::ExploitGuardHostName(origin_path, label)`), the same string
/// whose identity the spawner records on the Process for runtime
/// LoadLibrary. The per-image rule (`guard-exploit=`) is keyed on its leaf
/// after the last '/', '\\' or ':'; nullptr or empty falls back to
/// `program_name`.
PeLoadResult PeLoad(const u8* file, u64 file_len, duetos::mm::AddressSpace* as, const char* program_name,
                    u64 aslr_delta, const DllImage* preloaded_dlls = nullptr, u64 preloaded_dll_count = 0,
                    const char* cmdline = nullptr, const char* guard_host_name = nullptr,
                    PeIatMissTable* iat_misses = nullptr, LaunchTiming* timing = nullptr);

/// IAT slots written since boot, and how many of those got a catch-all or
/// no-op thunk. Relaxed counters; the launch summary prints the difference.
struct PeBindTotals
{
    u64 slots;
    u64 misses;
};
PeBindTotals PeBindTotalsRead();

/// Digest of where every bound import slot of a mapped image points, as
/// {slot RVA, target DLL name, target RVA}: independent of ASLR, so two boots
/// of the same image set must print the same value. `file` is the whole image
/// in kernel memory, `base` its mapped base. With `print_slots` each slot is
/// also written to serial. Returns the number of slots visited.
u32 PeDigestImportSlots(const u8* file, u64 file_len, duetos::mm::AddressSpace* as, u64 base, const DllImage* dlls,
                        u64 dll_count, bool print_slots, u64* out_digest);

/// The unresolved function imports of ONE PeLoad: (IAT-slot-VA, name) pairs
/// for the runtime miss logger. The caller of PeLoad owns it (about 7 KiB, so
/// from the heap, not the stack), passes it as `iat_misses`, and hands it to
/// the new process with PeLoadDrainIatMisses. A load without a list keeps no
/// misses. Sizes mirror Process::kWin32IatMissCap / kWin32IatMissNameMax.
struct PeIatMissTable
{
    static constexpr u64 kCap = 128;
    static constexpr u64 kNameMax = 48;
    struct Entry
    {
        u64 slot_va;
        char name[kNameMax]; // owned, NUL-terminated copy
    };
    Entry entries[kCap];
    u64 count;
    u64 dropped; // imports past kCap
};

/// Move the pairs that the PeLoad given `table` recorded into
/// `proc->win32_iat_misses` and empty the table. Call once right after
/// ProcessCreate. A null `table` leaves the process with no entries.
void PeLoadDrainIatMisses(duetos::core::Process* proc, PeIatMissTable* table);

/// Inspect a freshly mapped & relocated PE32+ DLL (`img`) during runtime
/// `LoadLibrary` (`SYS_DLL_LOAD_FROM_PATH`) and, if it carries a non-empty
/// `IMAGE_DIRECTORY_ENTRY_TLS`, allocate the next static-TLS module slot,
/// patch its `_tls_index`, map and initialize its TLS data block, wire
/// `TEB->ThreadLocalStoragePointer[slot]` for the main thread, calling
/// thread, and any already-running secondary threads (mapping the TLS
/// pointer array page on demand if this is the process's first static-TLS
/// module), and publish the `TlsModuleDesc` onto `proc->tls_modules[]` for
/// future threads.
///
/// Caller must hold `ScopedProcessRuntimeAccess(proc)` and
/// `proc->dll_load_lock`. Returns `true` if the DLL has no TLS directory
/// or if TLS setup succeeded (updating `img.has_static_tls`, `img.pinned`,
/// and `img.tls_slot`); returns `false` on malformed TLS metadata,
/// slot exhaustion, or mapping OOM.
bool PeSetupRuntimeDllTls(Process* proc, DllImage& img);

/// Undo `PeSetupRuntimeDllTls` for a runtime DLL whose initial
/// `DllMain(DLL_PROCESS_ATTACH)` failed before commit. Releases the TLS slot
/// and unmaps the per-thread TLS data blocks before `DllUnload` unmaps `img`.
void PeRollbackRuntimeDllTls(Process* proc, DllImage& img);

/// Resolve `dll_name!fn_name` against an array of preloaded DLL
/// images. Walks each image's EAT and chases forwarder exports
/// recursively (both name-form "Dll.Func" and ordinal-form
/// "Dll.#N"), bounded against forwarder cycles. Returns true and
/// writes the absolute target VA on success; returns false if
/// the DLL isn't in the array, the function isn't exported, or
/// a forwarder chain leaves the array.
///
/// Used both by PeLoad's IAT resolver and by the per-process
/// GetProcAddress path so user-mode lookups see the same
/// forwarder behaviour as kernel-mode imports.
bool PeResolveViaDlls(const char* dll_name, const char* fn_name, const DllImage* dlls, u64 count, u64* out_va);

// IMAGE_SCN_* bits exposed for any caller that wants to decode
// section flags on its own (readelf-style tools later).
inline constexpr u32 kScnCntCode = 0x00000020;
inline constexpr u32 kScnMemExecute = 0x20000000;
inline constexpr u32 kScnMemRead = 0x40000000;
inline constexpr u32 kScnMemWrite = 0x80000000;

} // namespace duetos::core
