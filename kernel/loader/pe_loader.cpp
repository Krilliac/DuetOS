/*
 * DuetOS — PE/COFF loader: implementation.
 *
 * Companion to pe_loader.h — see there for the v0 scope statement
 * (which PE features are supported, which are intentionally cut)
 * and the caller-facing API (PeLoad, PeReport).
 *
 * WHAT
 *   Maps a PE32+ image into a fresh address space, applies base
 *   relocations, resolves IAT entries (chasing forwarders through
 *   the per-process DLL table; falling back to the Win32 thunks
 *   page for unresolved imports), and returns the entry point VA
 *   for the spawn path to start a Task on.
 *
 * HOW
 *   Top-down inside `PeLoad`. Numbered phases match the section
 *   banners (`// 1. Validate headers`, `// 2. Reserve image`,
 *   etc.). Each phase reads from the byte buffer via the
 *   `LeU16/32/64` helpers — never via casts to packed structs —
 *   so the loader survives unaligned headers without UB.
 *
 *   IAT resolution priority (onward):
 *     loaded DLL EATs (chase forwarders)
 *       -> Win32ThunksLookupKind          (in-kernel thunks page)
 *         -> IsLikelyDataImport ? data-miss landing pad
 *                               : miss-logger thunk
 *
 *   Companion files:
 *     pe_exports.cpp   — EAT parsing + name-table binary search
 *     dll_loader.cpp   — preload table for kernel32 / ntdll / etc.
 *     win32/thunks.cpp — kernel-resident IAT thunk page
 *     win32/proc_env.cpp — proc-env page (argv, cmdline, etc.)
 *
 * WHY THIS FILE IS LARGE
 *   PE has many directories (imports, exports, base relocs, TLS,
 *   resources, exception, debug). Each gets its own walker. A
 *   real-world MSVC PE exercises most of them; the v0 PE we ship
 *   only the bare minimum, but the diagnostic path (`PeReport`)
 *   walks every directory and emits a coverage table on boot —
 *   that diagnostic surface is what pushes line count up.
 */

#include "loader/pe_loader.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "crypto/sha256.h"
#include "debug/probes.h"
#include "exec_meta_rust.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "security/guard.h"
#include "security/guard_exploit_load.h"
#include "subsystems/win32/proc_env.h"
#include "subsystems/win32/thunk_retirement_policy.h"
#include "subsystems/win32/thunks.h"
#include "diag/cleanroom_trace.h"
#include "diag/fix_journal.h"
#include "diag/kdbg.h"
#include "diag/kpath.h"
#include "log/klog.h"
#include "loader/apiset_static.h"
#include "loader/builtin_image.h"
#include "loader/image_patch.h"
#include "loader/loader_trace.h"
#include "loader/pe_delay_import.h"
#include "loader/pe_exports.h"
#include "loader/pe_import_limits.h"
#include "loader/pe_reloc_block.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "util/random.h"

namespace duetos::core
{

namespace
{

// Little-endian readers — same contract as the ELF loader's:
// the buffer is byte-addressed and headers may sit at offsets
// with no natural alignment, so we never dereference through a
// (T*) cast.
inline u16 LeU16(const u8* p)
{
    return u16(p[0]) | (u16(p[1]) << 8);
}
inline u32 LeU32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}
inline u64 LeU64(const u8* p)
{
    return static_cast<u64>(LeU32(p)) | (static_cast<u64>(LeU32(p + 4)) << 32);
}

// ---- PE constants (the handful the v0 loader still uses) ----
// The PE-prefix + image-validation constants (DosMagic, PeSig,
// MachineAmd64, OptMagicPe32Plus, FileHeaderSize,
// OptHeaderAddressOfEntryPoint / ImageBase / SectionAlignment /
// FileAlignment / SizeOfImage) all moved to the Rust crate
// `duetos_exec_meta`. What stays here is the C++-side data-
// directory + section-mapping shape used by ParseHeaders'
// post-validation tail and by MapSection.
constexpr u32 kPageAlign = 4096;

// Offsets inside the IMAGE_OPTIONAL_HEADER + IMAGE_SECTION_HEADER
// that the C++ code still reaches into. Hand-coded so the kernel
// stays self-contained.
constexpr u64 kOptHeaderSizeOfHeaders = 60;
constexpr u64 kDataDirEntrySize = 8; // RVA + Size
constexpr u64 kSectionHeaderSize = 40;
constexpr u64 kSectionHeaderVirtualSize = 8;
constexpr u64 kSectionHeaderVirtualAddress = 12;
constexpr u64 kSectionHeaderSizeOfRawData = 16;
constexpr u64 kSectionHeaderPointerToRawData = 20;
constexpr u64 kSectionHeaderCharacteristics = 36;

// Data directory indices we specifically gate.
constexpr u64 kDirEntryImport = 1;
constexpr u64 kDirEntryBaseReloc = 5;
constexpr u64 kDirEntryTls = 9;
constexpr u64 kDirEntryLoadConfig = 10;
constexpr u64 kDirEntryDelayImport = 13;
constexpr u64 kDirEntryComDescriptor = 14; // IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR (CLR header)
constexpr u32 kImportDescriptorSize = 20;
constexpr u32 kMaxImportDescriptors = loader::kPeMaxImportDescriptors;

// IMAGE_LOAD_CONFIG_DIRECTORY64 field offsets used by the
// /GS cookie-randomisation slice. The LoadConfig struct grows
// over MSVC versions; we only touch fields whose offsets have
// been stable since the SecurityCookie field was added.
constexpr u64 kLoadConfigSizeOffset = 0;        // u32 — Size of struct
constexpr u64 kLoadConfigSecurityCookie = 0x58; // u64 — VA of __security_cookie

// Stack layout: the ring-3 main-thread stack is a demand-grown
// reservation owned by kernel/proc/user_stack.h. This loader
// reads the image's own SizeOfStackReserve / SizeOfStackCommit,
// hands them to core::UserStackPlan (which clamps both), commits
// only the top of the plan, and publishes the reservation onto
// the Process so the #PF handler can grow it a page at a time.
//
// The top sits at core::kUserStackTopVa (0x7FFE0000) — immediately
// below KUSER_SHARED_DATA — so the reservation can grow down
// through the empty span above the TLS trampoline page without
// meeting another fixed loader VA.
constexpr u64 kPageMask = kPageAlign - 1;

// Optional-header offsets for the stack sizes. Identical in PE32
// and PE32+ (both sit right after DllCharacteristics); the width
// differs — 4 bytes for PE32, 8 for PE32+.
constexpr u64 kOptHeaderSizeOfStackReserve = 72;
constexpr u64 kOptHeaderSizeOfStackCommitPe32Plus = 80;
constexpr u64 kOptHeaderSizeOfStackCommitPe32 = 76;

// Minimal TEB (Thread Environment Block) page for Win32 PEs.
// Placed between the Win32 stubs (0x60000000) and the user stack
// (0x7FFF0000) so it doesn't collide with anything the loader
// already maps. Populated with NT_TIB.Self at offset 0x30 so MSVC
// CRT startup code that reads gs:[0x30] (the classic x64 TEB
// self-pointer dereference) gets a valid VA back. All other TEB
// fields stay zero — good enough to progress past the CRT's
// earliest TEB reads; anything later (TLS slot lookup, PEB
// traversal) will fault visibly so we can fill it in incrementally.
constexpr u64 kV0TebVa = 0x70000000ULL;

// Static-TLS region (T6-01). A PE with an IMAGE_DIRECTORY_ENTRY_TLS
// gets:
//   - kV0TlsArrayVa : one page holding the ThreadLocalStoragePointer
//     array. TEB+0x58 points here; slot[_tls_index] -> the data
//     block. MSVC __declspec(thread) access is
//     `mov rax, gs:[0x58]; mov ecx,[_tls_index]; mov rax,[rax+rcx*8]`.
//   - kV0TlsBlockVa : the per-process main-thread TLS data block —
//     a copy of the .tls template (Start..End) plus SizeOfZeroFill
//     zero bytes. Sized up to kV0TlsBlockMaxPages.
//   - kV0TlsTrampVa : an R-X page holding a generated trampoline
//     that invokes each TLS callback (rcx=base, rdx=DLL_PROCESS_
//     ATTACH, r8=0) before jumping to the real entry point.
constexpr u64 kV0TlsArrayVa = 0x71000000ULL;
constexpr u64 kV0TlsBlockVa = 0x72000000ULL;
constexpr u64 kV0TlsTrampVa = 0x73000000ULL;
constexpr u64 kV0TlsBlockMaxPages = 64; // 256 KiB template+zerofill cap per module
constexpr u64 kV0TlsModuleStride = kV0TlsBlockMaxPages * duetos::mm::kPageSize; // 256 KiB per slot
static_assert(kV0TlsBlockVa + kTlsMaxModules * kV0TlsModuleStride <= kV0TlsTrampVa,
              "multi-module main-thread TLS blocks must stay clear of TLS trampoline VA");
constexpr u64 kTebOffTlsPointer = 0x58; // TEB.ThreadLocalStoragePointer (x64)
constexpr u32 kDllProcessAttach = 1;
constexpr u64 kTebOffSelf = 0x30;

struct PeHeaders
{
    u64 nt_base;      // file offset of "PE\0\0"
    u64 opt_base;     // file offset of Optional Header
    u64 section_base; // file offset of first section header
    u16 section_count;
    u16 opt_header_size;
    u64 image_base;
    u64 preferred_image_base;
    u64 image_size;
    u64 entry_rva;
    // Bitness picked up from the optional-header magic. PE32 (i386)
    // images parse cleanly but are rejected before MapAndRun until
    // the 32-bit user-CS + syscall-ABI layers land — see
    // PeStatus::NotPe32PlusYet emitted in PeLoad.
    bool is_pe32;
    u32 data_dir_offset;
    u32 number_of_rva_and_sizes;
    // Where the import binder records this load's unresolved function
    // imports; null when nobody keeps them (DLL binding, a load without a
    // list). Set by PeLoad, which is the one caller with a list to fill.
    PeIatMissTable* iat_misses;
};

// Allocation-ladder unwind for PeLoad. PE startup maps headers,
// every section, a stack, a TEB, a proc-env page, and the Win32
// stubs region — five+ allocation phases that each can fail
// independently. Without an unwind, a partial-failure leaks every
// frame mapped before the failing leg (~20+ frames + VA mappings).
//
// Contract: every ordinary AddressSpaceMapUserPage call inside PeLoad
// (and the helpers it delegates to) is followed by an
// AddressSpaceProbePteRaw check — MapUserPage returns false for
// three recoverable refusal paths (frame budget, region grow OOM,
// page-table walker OOM). If the probe shows the PTE absent, the
// caller FreeFrames the orphaned frame and fails the load. Only on
// a confirmed-present PTE does the caller Track(va). The destructor
// walks the tracked VAs in reverse order and calls
// AddressSpaceUnmapUserPage, which both clears the PTE and frees
// the underlying frame. The stack is the exception: its complete window is
// reserved before the first commit, each page is mapped with the exact
// AS-scoped token, and unwind releases the token as one ownership unit.
// PeLoad disarms the guard on success — the destructor then no-ops.
//
// The tracked-VA array is heap-backed and sized per-image by Init()
// from SizeOfImage, NOT a fixed inline array: a real app image is
// several MiB (a 2006-era game is ~9 MiB → ~2300 pages), and an inline
// `vas[2300]` (~18 KiB) on the 64 KiB kstack would risk a stack
// overflow. A hard ceiling (kMaxTrackedVas) bounds the allocation so a
// crafted SizeOfImage can't request an absurd array; a valid image's
// page count (headers + sections, all within SizeOfImage) plus the
// fixed stack/TEB/env/stubs slack always fits, so the KASSERT in Track
// is a never-fires invariant tripwire rather than the load-size limit
// it used to be (which panicked the kernel on any large valid PE).
struct LoaderUnwindGuard
{
    static constexpr u64 kMaxTrackedVas = 262144; // 1 GiB of 4 KiB pages — hard ceiling
    duetos::mm::AddressSpace* as = nullptr;
    u64* vas = nullptr;
    u64 cap = 0;
    u32 count = 0;
    bool armed = true;
    duetos::mm::AddressSpaceReservationToken stack_reservation{};
    u64 stack_reservation_lo = 0;
    u64 stack_reservation_hi = 0;

    // Allocate the tracking array for `capacity` page VAs. Returns
    // false on OOM or an over-ceiling request; the caller must fail the
    // load (the destructor then no-ops — vas stays null).
    bool Init(u64 capacity)
    {
        if (capacity == 0 || capacity > kMaxTrackedVas)
            return false;
        vas = static_cast<u64*>(duetos::mm::KMalloc(capacity * sizeof(u64)));
        if (vas == nullptr)
            return false;
        cap = capacity;
        return true;
    }

    [[nodiscard]] bool Track(u64 va)
    {
        // cap is sized from SizeOfImage + TLS + fixed extras slack. If a
        // structurally malformed image ever exceeds the budget, fail closed
        // WITHOUT panicking the kernel: immediately unmap this page and return
        // false so the caller unwinds everything tracked so far.
        if (count >= cap)
        {
            KLOG_WARN_AV(::duetos::core::LogArea::Loader, "pe-loader",
                         "LoaderUnwindGuard cap exceeded — failing closed", va);
            if (as != nullptr)
                duetos::mm::AddressSpaceUnmapUserPage(as, va);
            return false;
        }
        vas[count++] = va;
        return true;
    }

    void Disarm() { armed = false; }

    ~LoaderUnwindGuard()
    {
        if (armed && as != nullptr)
        {
            // The stack reservation owns its exact tagged pages and must be
            // retired as one capability before generic loader mappings are
            // unwound. No tracked-VA guesswork may unmap a foreign page.
            if (stack_reservation.IsValid())
            {
                KASSERT(duetos::mm::AddressSpaceReleaseUserReservation(as, stack_reservation, stack_reservation_lo,
                                                                       stack_reservation_hi),
                        "loader/pe", "failed to release primary stack reservation during unwind");
            }
            // Walk in reverse so paging table levels are torn down in
            // the same order they were built up.
            for (u32 i = count; i > 0; --i)
                duetos::mm::AddressSpaceUnmapUserPage(as, vas[i - 1]);
        }
        if (vas != nullptr)
            duetos::mm::KFree(vas);
    }
};

// Read a NUL-terminated ASCII string at `file[off..]` with
// bounds checks. Returns nullptr if we can't prove there's a
// NUL before the buffer ends — callers treat that as "skip,
// malformed". Cap at 256 chars so a hostile image can't dangle
// the serial log forever.
const char* BoundedCString(const u8* file, u64 file_len, u64 off)
{
    if (file == nullptr || off >= file_len)
        return nullptr;
    constexpr u64 kMaxLen = 256;
    const u64 cap = (file_len - off) < kMaxLen ? (file_len - off) : kMaxLen;
    for (u64 i = 0; i < cap; ++i)
    {
        if (file[off + i] == 0)
            return reinterpret_cast<const char*>(file + off);
    }
    return nullptr;
}

// RVA -> file offset using the section table. Returns u64(-1)
// if the RVA lies outside every section's virtual extent.
// PE directories (Import, BaseReloc, TLS) point to RVAs, and
// those RVAs must land inside one of the sections we've
// already bounds-checked.
u64 RvaToFile(const u8* file, u64 file_len, const PeHeaders& h, u32 rva)
{
    if (file == nullptr)
        return ~u64(0);
    for (u16 i = 0; i < h.section_count; ++i)
    {
        // h.section_count / h.section_base come from an
        // attacker-controlled header and RvaToFile runs on the
        // PeReport path for rejected/truncated PEs too, so bound
        // every 40-byte section header against the file buffer
        // before reading its VA/size words — the PE fuzzer hits
        // this as a heap-buffer-overflow otherwise. A header past
        // EOF means the rest of the (contiguous) table is too:
        // give up the translation rather than scan garbage.
        const u64 sec_off = u64(h.section_base) + u64(i) * kSectionHeaderSize;
        if (sec_off + kSectionHeaderSize > file_len)
            return ~u64(0);
        const u8* sec = file + sec_off;
        const u32 va = LeU32(sec + kSectionHeaderVirtualAddress);
        const u32 raw_size = LeU32(sec + kSectionHeaderSizeOfRawData);
        const u32 virt_size = LeU32(sec + kSectionHeaderVirtualSize);
        // PE/COFF spec: when VirtualSize is non-zero it defines the section's
        // virtual RVA span (even when SizeOfRawData is much larger, e.g. Godot
        // 4's embedded `pck` section with VirtualSize=8 and SizeOfRawData=45 MiB).
        const u32 extent = virt_size != 0 ? virt_size : raw_size;
        // Subtractive bound: a hostile section with va near UINT32_MAX
        // and a non-zero extent would otherwise wrap `va + extent` past
        // zero and bracket every RVA. Guard `extent > 0` because a
        // zero-length section legitimately covers no RVAs.
        if (rva >= va && extent > 0 && rva - va < extent)
        {
            const u32 raw_off = LeU32(sec + kSectionHeaderPointerToRawData);
            return u64(raw_off) + u64(rva - va);
        }
    }
    return ~u64(0);
}

// Read directory [rva, size] from the Optional Header's data
// directory table. Returns {rva=0, size=0} if the index is
// past NumberOfRvaAndSizes.
struct PeDataDir
{
    u32 rva;
    u32 size;
};
PeDataDir ReadDataDir(const u8* file, u64 file_len, const PeHeaders& h, u64 idx)
{
    if (file == nullptr)
        return {0, 0};
    // PE32 vs PE32+: the data-directory array sits at a different
    // offset in the two layouts (96 vs 112) because the four
    // stack/heap reserve/commit slots are u32 in PE32 and u64 in
    // PE32+. ParseHeaders precomputes the correct offset and count
    // via the Rust validator; use those instead of the hardcoded
    // PE32+ constants which only work for AMD64 images.
    if (idx >= h.number_of_rva_and_sizes)
        return {0, 0};
    // The declared NumberOfRvaAndSizes is attacker-controlled and
    // is NOT cross-checked against the actual file length by the
    // Rust prefix/image validator (it only bounds the array
    // against SizeOfOptionalHeader). A truncated PE whose header
    // claims a directory entry that lies past EOF would otherwise
    // drive LeU32 off the end of the buffer — caught by the PE
    // fuzzer as a heap-buffer-overflow in the PeReport walkers.
    // Bound the 8-byte entry against both the file buffer and the
    // optional-header extent before reading either word.
    const u64 entry_off = u64(h.opt_base) + u64(h.data_dir_offset) + idx * kDataDirEntrySize;
    if (entry_off + kDataDirEntrySize > file_len)
        return {0, 0};
    if (u64(h.data_dir_offset) + idx * kDataDirEntrySize + kDataDirEntrySize > h.opt_header_size)
        return {0, 0};
    const u8* e = file + entry_off;
    return {LeU32(e + 0), LeU32(e + 4)};
}

PeStatus ClassifyPeDataDirs(const u8* hdr, PeHeaders& out, bool reject_managed)
{
    const u8* opt = hdr + out.opt_base;
    const u32 num_dirs = out.number_of_rva_and_sizes;
    const u64 dd_off = out.data_dir_offset;
    const u64 dir_bytes = u64(num_dirs) * kDataDirEntrySize;
    if (dd_off + dir_bytes > out.opt_header_size)
        return PeStatus::OptHeaderOutOfBounds;
    auto dir_rva = [&](u64 idx) -> u32
    {
        if (idx >= num_dirs)
            return 0;
        return LeU32(opt + dd_off + idx * kDataDirEntrySize + 0);
    };
    auto dir_size = [&](u64 idx) -> u32
    {
        if (idx >= num_dirs)
            return 0;
        return LeU32(opt + dd_off + idx * kDataDirEntrySize + 4);
    };
    // A non-empty COM descriptor (directory 14) is the CLR header: a managed
    // (.NET) image whose entry stub hands control to mscoree. DuetOS hosts no
    // CLR (Roadmap: .NET / CLR hosting, deferred), so refuse it by name before
    // the import check, which would otherwise report only an ordinary import.
    // Only the executable-validation entry points (PeValidate / PeStreamValidate)
    // ask for this. Every other helper (import binding, TLS, import walks) keeps
    // the native classification, so a mixed-mode DLL that DllLoad maps keeps
    // native mapping/import-binding behavior (unresolved CLR imports hit generic
    // miss handling returning 0 or load/init failure; neither a dedicated CLR
    // diagnostic nor a fault is guaranteed) instead of being left unpatched.
    if (reject_managed && dir_rva(kDirEntryComDescriptor) != 0 && dir_size(kDirEntryComDescriptor) != 0)
        return PeStatus::ManagedClrImage;
    if (dir_rva(kDirEntryImport) != 0 || dir_size(kDirEntryImport) != 0 ||
        (dir_rva(kDirEntryDelayImport) != 0 && dir_size(kDirEntryDelayImport) != 0))
        return PeStatus::ImportsPresent;
    if (dir_rva(kDirEntryTls) != 0 || dir_size(kDirEntryTls) != 0)
        return PeStatus::TlsPresent;
    return PeStatus::Ok;
}

void CopyValidatedPeImage(const ::duetos::loader::exec_meta::DuetosPeImage& image, PeHeaders& out)
{
    out.nt_base = image.nt_base;
    out.section_count = image.section_count;
    out.opt_header_size = image.opt_header_size;
    out.opt_base = image.opt_base;
    out.image_size = image.image_size;
    out.entry_rva = image.entry_rva;
    out.image_base = image.image_base;
    out.preferred_image_base = image.image_base;
    out.section_base = image.section_base;
    out.is_pe32 = (image.is_pe32 != 0);
    out.data_dir_offset = image.data_dir_offset;
    out.number_of_rva_and_sizes = image.number_of_rva_and_sizes;
}

// Translate a Rust exec_meta_rust wire status (`DuetosPeImageStatus`) into the
// matching C++ PeStatus enumerator. Explicit switch prevents silent enum
// aliasing if discriminants ever drift; unknown wire values fail closed.
PeStatus PeStatusFromExecMeta(u32 status)
{
    switch (status)
    {
    case 0u:
        return PeStatus::Ok;
    case 1u:
        return PeStatus::TooSmall;
    case 2u:
        return PeStatus::BadDosMagic;
    case 3u:
        return PeStatus::BadLfanewBounds;
    case 4u:
        return PeStatus::BadNtSignature;
    case 5u:
        return PeStatus::BadMachine;
    case 6u:
        return PeStatus::NotPe32Plus;
    case 7u:
        return PeStatus::SectionAlignUnsup;
    case 8u:
        return PeStatus::FileAlignUnsup;
    case 9u:
        return PeStatus::SectionCountZero;
    case 10u:
        return PeStatus::OptHeaderOutOfBounds;
    case 11u:
        return PeStatus::SectionOutOfBounds;
    case 16u:
        return PeStatus::ImageBaseOutOfRange;
    default:
        return PeStatus::OptHeaderOutOfBounds;
    }
}

// Parse and validate from a full in-memory PE buffer.
PeStatus ParseHeaders(const u8* file, u64 file_len, PeHeaders& out, bool reject_managed = false)
{
    using ::duetos::loader::exec_meta::duetos_exec_meta_pe_validate_image;
    using ::duetos::loader::exec_meta::DuetosPeImage;
    DuetosPeImage image{};
    u32 status = 0;
    duetos_exec_meta_pe_validate_image(file, static_cast<usize>(file_len), &image, &status);
    CopyValidatedPeImage(image, out);
    const PeStatus mapped = PeStatusFromExecMeta(status);
    if (mapped != PeStatus::Ok)
        return mapped;
    return ClassifyPeDataDirs(file, out, reject_managed);
}

// Parse and validate from a bounded header prefix (`hdr[0..hdr_len)`) while
// validating section raw ranges against `total_file_len` (streaming PE loads).
PeStatus ParseHeadersWithLen(const u8* hdr, u64 hdr_len, u64 total_file_len, PeHeaders& out,
                             bool reject_managed = false)
{
    using ::duetos::loader::exec_meta::duetos_exec_meta_pe_validate_headers;
    using ::duetos::loader::exec_meta::DuetosPeImage;
    DuetosPeImage image{};
    u32 status = 0;
    duetos_exec_meta_pe_validate_headers(hdr, static_cast<usize>(hdr_len), total_file_len, &image, &status);
    CopyValidatedPeImage(image, out);
    const PeStatus mapped = PeStatusFromExecMeta(status);
    if (mapped != PeStatus::Ok)
        return mapped;
    return ClassifyPeDataDirs(hdr, out, reject_managed);
}

// Map one section. Mirror of the ELF LoadSegment, adapted for
// the PE contract:
//   - VirtualSize is the in-memory footprint (may exceed
//     SizeOfRawData; the tail is .bss-equivalent, zero-init).
//   - SizeOfRawData bytes are copied from
//     file[PointerToRawData..] into memory at
//     ImageBase + VirtualAddress.
//   - Characteristics bits pick the mapping flags.
bool MapSection(const u8* file, const u8* sec, u64 image_base, u64 image_size, duetos::mm::AddressSpace* as,
                LoaderUnwindGuard& guard)
{
    using namespace duetos::mm;
    const u32 virt_addr = LeU32(sec + kSectionHeaderVirtualAddress);
    const u32 virt_size = LeU32(sec + kSectionHeaderVirtualSize);
    const u32 raw_size = LeU32(sec + kSectionHeaderSizeOfRawData);
    const u32 raw_off = LeU32(sec + kSectionHeaderPointerToRawData);
    const u32 chars = LeU32(sec + kSectionHeaderCharacteristics);

    // PE/COFF spec: VirtualSize > 0 caps the mapped virtual span even when
    // SizeOfRawData is much larger (e.g. Godot 4's embedded `pck` section with
    // VirtualSize=8 and SizeOfRawData=45.76 MiB). When VirtualSize == 0,
    // unmapped payload sections at/past SizeOfImage are skipped cleanly.
    const u64 in_mem = PeSectionMappedBytes(virt_size, raw_size, virt_addr, image_size);
    if (in_mem == 0)
        return true; // empty or unmapped payload section — skip.
    const u64 copy_bytes = PeSectionCopyBytes(raw_size, in_mem);

    // Bound the section's virtual extent against the declared image
    // size. The pre-map validator checks each section's RAW extent vs
    // file_len but NOT its VirtualAddress vs image_size, so an attacker
    // can set VirtualAddress to e.g. 0xF0000000; seg_va would then run
    // past kUserMax and AddressSpaceMapUserPage's PanicAs("virt outside
    // canonical low half") would HALT the kernel. image_base+image_size
    // is already validated <= kPeUserMax, so an in-image section is in
    // the user half. Reject (fail the load) instead of mapping/halting.
    if (!loader::ImageRangeInBounds(virt_addr, in_mem, image_size))
        return false;

    constexpr u64 kPeUserTopExclusive = ::duetos::mm::kUserVaTopExclusive;
    if ((image_base & kPageMask) != 0 || image_base >= kPeUserTopExclusive ||
        u64(virt_addr) > kPeUserTopExclusive - image_base)
        return false;
    const u64 seg_va = image_base + virt_addr;
    if (in_mem > kPeUserTopExclusive - seg_va)
        return false;
    const u64 start = seg_va & ~kPageMask;
    const u64 seg_end = seg_va + in_mem;
    if (seg_end > (~u64(0)) - kPageMask)
        return false;
    const u64 end = (seg_end + kPageMask) & ~kPageMask;
    if (end <= start || end > kPeUserTopExclusive)
        return false;

    u64 flags = kPagePresent | kPageUser;
    if (chars & kScnMemWrite)
        flags |= kPageWritable;
    // W^X: a section must never be both writable and executable. A
    // hostile/packed PE with W+X characteristics would otherwise hand
    // W+X flags to AddressSpaceMapUserPage → PanicAs("W^X violation")
    // (kernel halt). Force NX on any writable section — the same
    // downgrade the shared-page reuse merge below applies — so a W+X
    // section loads as non-executable rather than crashing the box.
    if (!(chars & kScnMemExecute) || (flags & kPageWritable))
        flags |= kPageNoExecute;
    // Note: kScnMemRead is implied on x86_64 — every mapped
    // page is readable to ring 3 if the U bit is set. PE bit
    // is advisory here.

    for (u64 page_va = start; page_va < end; page_va += kPageSize)
    {
        // PE sections occasionally share a 4 KiB page with their neighbour
        // (small SectionAlignment, or one section's BSS tail spilling
        // into the next section's first page). Probe via O(1) page-table
        // walk and route overlapping-page writes through mutation-locked
        // `loader::ImageDirectWriteBytes`.
        const bool reusing = AddressSpaceProbePte(as, page_va) != kNullFrame;
        const u64 page_end = page_va + kPageSize;
        const u64 raw_mem_end = seg_va + copy_bytes;
        const u64 copy_lo = (seg_va > page_va) ? seg_va : page_va;
        const u64 copy_hi = (raw_mem_end < page_end) ? raw_mem_end : page_end;
        if (!reusing)
        {
            const PhysAddr frame = AllocateUserFrame().value_or(kNullFrame);
            if (frame == kNullFrame)
                return false;
            auto* frame_direct = static_cast<u8*>(PhysToVirt(frame));
            // AllocateFrame hands out zeroed frames; the bytes we don't
            // overwrite stay zero (PE BSS tail / raw < virt padding).
            // The frame is private and unpublished until MapUserPage.
            if (copy_hi > copy_lo)
            {
                const u64 page_off = copy_lo - page_va;
                const u64 file_off = raw_off + (copy_lo - seg_va);
                const u64 n = copy_hi - copy_lo;
                for (u64 i = 0; i < n; ++i)
                    frame_direct[page_off + i] = file[file_off + i];
            }
            (void)AddressSpaceMapUserPage(as, page_va, frame, flags);
            // Probe the leaf PTE as a defensive invariant check: absent
            // means the map was refused, so FreeFrame and fail the load.
            if ((AddressSpaceProbePteRaw(as, page_va) & kPagePresent) == 0)
            {
                FreeFrame(frame);
                KLOG_WARN_AV(::duetos::core::LogArea::Loader, "pe-loader",
                             "MapUserPage refused (frame budget / OOM) — section page", page_va);
                KBP_PROBE_V(::duetos::debug::ProbeId::kPeLoaderOom, page_va);
                return false;
            }
            if (!guard.Track(page_va))
                return false;
        }
        else
        {
            if (copy_hi > copy_lo)
            {
                const u64 file_off = raw_off + (copy_lo - seg_va);
                const u64 n = copy_hi - copy_lo;
                if (!loader::ImageDirectWriteBytes(as, copy_lo, file + file_off, n))
                    return false;
            }
            // GS-03 (loader-3, CWE-281): two PE sections sharing this
            // 4 KiB page would otherwise keep only the FIRST section's
            // protection — the later section's bytes could land in an
            // executable-or-read-only page (or a writable page get the
            // execute bit). Re-stamp the shared page with the restrictive
            // merge of both sections' protections: writable if EITHER is
            // writable, executable only if BOTH are executable, and force
            // NX on any writable page. We test the raw PTE bits directly
            // (kPageWritable / kPageNoExecute don't overlap the frame
            // address field), so no flag mask is needed. The W^X
            // invariant in AddressSpaceProtectUserPage rejects RWX.
            const u64 existing_flags = AddressSpaceProbePteRaw(as, page_va);
            u64 merged = kPagePresent | kPageUser;
            // Writable if either section wants write.
            if ((existing_flags & kPageWritable) || (flags & kPageWritable))
                merged |= kPageWritable;
            // Executable only if BOTH sections are executable, i.e. NX is
            // set on the merged page if EITHER section had NX set, and
            // any writable page is forced NX.
            if ((existing_flags & kPageNoExecute) || (flags & kPageNoExecute) || (merged & kPageWritable))
                merged |= kPageNoExecute;
            AddressSpaceProtectUserPage(as, page_va, merged);
        }
    }
    return true;
}

// Map the PE headers themselves as a read-only user page. The
// Windows loader conventionally makes the image's first
// SizeOfHeaders bytes visible to the process so code that asks
// `__ImageBase` can walk its own headers. Cheap to do, and
// keeps the image layout at runtime isomorphic to the on-disk
// layout — important for a future slice that runs a DLL
// resolver.
bool MapHeaders(const u8* file, u64 sizeof_headers, u64 image_base, duetos::mm::AddressSpace* as,
                LoaderUnwindGuard& guard)
{
    using namespace duetos::mm;
    constexpr u64 kPeUserTopExclusive = ::duetos::mm::kUserVaTopExclusive;
    if (sizeof_headers == 0)
        return true;
    if ((image_base & kPageMask) != 0 || image_base >= kPeUserTopExclusive ||
        sizeof_headers > kPeUserTopExclusive - image_base)
        return false;
    const u64 start = image_base & ~kPageMask;
    const u64 hdr_end = image_base + sizeof_headers;
    if (hdr_end > (~u64(0)) - kPageMask)
        return false;
    const u64 end = (hdr_end + kPageMask) & ~kPageMask;
    if (end <= start || end > kPeUserTopExclusive)
        return false;

    for (u64 page_va = start; page_va < end; page_va += kPageSize)
    {
        // Headers and the first section can share a page when the
        // optional header's SizeOfHeaders + sections fit in fewer
        // bytes than SectionAlignment. Probe via O(1) page-table walk
        // and write reused pages via mutation-locked ImageDirectWriteBytes.
        const bool reusing = AddressSpaceProbePte(as, page_va) != kNullFrame;
        const u64 file_off = page_va - image_base;
        const u64 remain = (file_off < sizeof_headers) ? (sizeof_headers - file_off) : 0;
        const u64 n = remain < kPageSize ? remain : kPageSize;
        if (!reusing)
        {
            const PhysAddr frame = AllocateUserFrame().value_or(kNullFrame);
            if (frame == kNullFrame)
                return false;
            auto* direct = static_cast<u8*>(PhysToVirt(frame));
            for (u64 i = 0; i < n; ++i)
                direct[i] = file[file_off + i];
            AddressSpaceMapUserPage(as, page_va, frame, kPagePresent | kPageUser | kPageNoExecute);
            if ((AddressSpaceProbePteRaw(as, page_va) & kPagePresent) == 0)
            {
                FreeFrame(frame);
                KLOG_WARN_AV(::duetos::core::LogArea::Loader, "pe-loader",
                             "MapUserPage refused (frame budget / OOM) — header page", page_va);
                KBP_PROBE_V(::duetos::debug::ProbeId::kPeLoaderOom, page_va);
                return false;
            }
            if (!guard.Track(page_va))
                return false;
        }
        else if (n > 0)
        {
            if (!loader::ImageDirectWriteBytes(as, page_va, file + file_off, n))
                return false;
        }
    }
    return true;
}

} // namespace

const char* PeStatusName(PeStatus s)
{
    switch (s)
    {
    case PeStatus::Ok:
        return "Ok";
    case PeStatus::TooSmall:
        return "TooSmall";
    case PeStatus::BadDosMagic:
        return "BadDosMagic";
    case PeStatus::BadLfanewBounds:
        return "BadLfanewBounds";
    case PeStatus::BadNtSignature:
        return "BadNtSignature";
    case PeStatus::BadMachine:
        return "BadMachine";
    case PeStatus::NotPe32Plus:
        return "NotPe32Plus";
    case PeStatus::SectionAlignUnsup:
        return "SectionAlignUnsup";
    case PeStatus::FileAlignUnsup:
        return "FileAlignUnsup";
    case PeStatus::SectionCountZero:
        return "SectionCountZero";
    case PeStatus::OptHeaderOutOfBounds:
        return "OptHeaderOutOfBounds";
    case PeStatus::SectionOutOfBounds:
        return "SectionOutOfBounds";
    case PeStatus::ImportsPresent:
        return "ImportsPresent";
    case PeStatus::RelocsNonEmpty:
        return "RelocsNonEmpty";
    case PeStatus::TlsPresent:
        return "TlsPresent";
    case PeStatus::StubsPageAllocFail:
        return "StubsPageAllocFail";
    case PeStatus::ImageBaseOutOfRange:
        return "ImageBaseOutOfRange";
    case PeStatus::Pe32ExecutionNotReady:
        return "Pe32ExecutionNotReady";
    case PeStatus::ManagedClrImage:
        return "ManagedClrImage";
    default:
        KLOG_ONCE_WARN("loader/pe", "PeStatusName: unrecognised PeStatus enumerator");
        return "?";
    }
}

PeStatus PeValidate(const u8* file, u64 file_len)
{
    PeHeaders h{};
    return ParseHeaders(file, file_len, h, /*reject_managed=*/true);
}

// IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE = 0x0040 (per the PE
// spec). DllCharacteristics is a u16 at offset 70 in the
// PE32+ Optional Header (right after Subsystem at 68).
bool PeIsDynamicBase(const u8* file, u64 file_len)
{
    PeHeaders h{};
    const PeStatus s = ParseHeaders(file, file_len, h);
    if (s != PeStatus::Ok && s != PeStatus::ImportsPresent && s != PeStatus::TlsPresent)
        return false;
    constexpr u64 kOptHeaderDllCharacteristics = 70;
    if (file_len < h.opt_base + kOptHeaderDllCharacteristics + 2)
        return false;
    const u16 chars = LeU16(file + h.opt_base + kOptHeaderDllCharacteristics);
    constexpr u16 kDynamicBase = 0x0040;
    return (chars & kDynamicBase) != 0;
}

bool PeIsPe32(const u8* file, u64 file_len)
{
    PeHeaders h{};
    const PeStatus s = ParseHeaders(file, file_len, h);
    // PE32 images come back with status Ok / ImportsPresent / TlsPresent
    // and h.is_pe32 set; everything else (malformed magic, out-of-bounds
    // section table, etc.) is "no".
    if (s != PeStatus::Ok && s != PeStatus::ImportsPresent && s != PeStatus::TlsPresent)
        return false;
    return h.is_pe32;
}

u64 PePreferredBaseOf(const u8* file, u64 file_len)
{
    PeHeaders h{};
    const PeStatus s = ParseHeaders(file, file_len, h);
    if (s != PeStatus::Ok && s != PeStatus::ImportsPresent && s != PeStatus::TlsPresent)
        return 0;
    return h.image_base;
}

u64 PeImageSizeOf(const u8* file, u64 file_len)
{
    PeHeaders h{};
    const PeStatus s = ParseHeaders(file, file_len, h);
    if (s != PeStatus::Ok && s != PeStatus::ImportsPresent && s != PeStatus::TlsPresent)
        return 0;
    return h.image_size;
}

// Resolve every entry in the import table by patching the IAT
// in place. For each import descriptor:
//   1. Read the DLL name from its Name RVA.
//   2. Resolve named or ordinal imports from the preloaded DLL EAT.
//      Named misses may use API-set routing and the legacy thunk
//      table; unresolved PE32+ kernel-provider ordinals fail closed.
//   3. Write the resolved VA to the corresponding IAT slot by
//      finding the user page's physical frame and poking
//      through the kernel's direct map (the user-level
//      mapping is read-only; the kernel's mapping isn't).
//
// Returns true only if EVERY import resolves. The caller must
// treat `false` as a fatal load failure — a half-resolved IAT
// leaves null slots that would #PF on the first call.
//
// Separate namespace{} block from the parsing/reporting
// helpers above: that earlier block is closed before PeLoad,
// so a fresh anon namespace is the cheapest place to put this
// helper without forcing a forward-declare.
namespace
{

// Win32 catch-all misses are recorded while PeLoad walks the imports, when
// the Process does not exist yet: the binder queues them in the load's own
// PeIatMissTable (pe_loader.h) and SpawnPeFile hands them to the process with
// PeLoadDrainIatMisses. The list belongs to ONE load. It used to be a global,
// and two CPUs spawning at once mixed their entries and could write one entry
// past it.
static_assert(PeIatMissTable::kCap == Process::kWin32IatMissCap);
static_assert(PeIatMissTable::kNameMax == Process::kWin32IatMissNameMax);

// Build a fix-journal source-pin into pin_out. Format: "<dll>!<fn>\0".
// Total pin buffer is 40 bytes (one record-field width). Drops the
// redundant trailing ".dll" suffix so longer DLL names like
// "api-ms-win-crt-runtime-l1-1-0.dll" fit; prefers preserving the
// function name (the more diagnostic half) when truncation is forced.
void BuildFixJournalPin(const char* dll_name, const char* fn_name, char (&pin_out)[40])
{
    constexpr u64 kPinCap = 40;
    constexpr u64 kPinContent = kPinCap - 1; // leave room for '\0'

    auto str_len = [](const char* s) -> u64
    {
        if (s == nullptr)
            return 0;
        u64 n = 0;
        while (s[n] != '\0')
            ++n;
        return n;
    };

    u64 dll_len = str_len(dll_name);
    if (dll_len >= 4)
    {
        const char* tail = dll_name + (dll_len - 4);
        const bool ends_dll = (tail[0] == '.') && ((tail[1] == 'd') || (tail[1] == 'D')) &&
                              ((tail[2] == 'l') || (tail[2] == 'L')) && ((tail[3] == 'l') || (tail[3] == 'L'));
        if (ends_dll)
            dll_len -= 4;
    }
    const u64 fn_len = str_len(fn_name);

    // 1 char for '!' separator. Cap the function half first
    // (it's the more diagnostic part), then give the rest to dll.
    const u64 fn_avail = (kPinContent >= 1) ? (kPinContent - 1) : 0;
    const u64 fn_take = fn_len < fn_avail ? fn_len : fn_avail;
    const u64 dll_avail = fn_avail - fn_take;
    const u64 dll_take = dll_len < dll_avail ? dll_len : dll_avail;

    u64 p = 0;
    for (u64 i = 0; i < dll_take; ++i)
        pin_out[p++] = dll_name[i];
    if (p < kPinContent)
        pin_out[p++] = '!';
    for (u64 i = 0; i < fn_take; ++i)
        pin_out[p++] = fn_name[i];
    pin_out[p] = '\0';
}

void StagedMissAppend(PeIatMissTable* table, u64 slot_va, const char* name)
{
    if (table == nullptr)
        return;
    if (table->count >= PeIatMissTable::kCap)
    {
        // Counted, and reported as one WARN by PeLoadDrainIatMisses, so an
        // operator sees that the image had more misses than the list holds.
        ++table->dropped;
        return;
    }
    PeIatMissTable::Entry& entry = table->entries[table->count];
    entry.slot_va = slot_va;
    // COPY the name now: `name` may point at the caller's stack (the
    // synthesised "#<ordinal>" buffer), which is invalid by the time
    // PeLoadDrainIatMisses publishes these into the Process.
    u64 i = 0;
    if (name != nullptr)
    {
        for (; i + 1 < PeIatMissTable::kNameMax && name[i] != '\0'; ++i)
            entry.name[i] = name[i];
    }
    entry.name[i] = '\0';
    ++table->count;
}

// Page-chunked user-memory read/write using AddressSpace mutation-locked
// primitives so both spawn-time and published-AS runtime LoadLibrary TLS
// setup avoid raw frame snapshots.
bool ReadUserSpan(duetos::mm::AddressSpace* as, u64 va, void* dst, u64 len)
{
    constexpr u64 kUserTop = ::duetos::mm::kUserVaTopExclusive;
    if (len == 0)
        return true;
    if (as == nullptr || dst == nullptr || va >= kUserTop || len > kUserTop - va)
        return false;
    auto* out = static_cast<u8*>(dst);
    while (len != 0)
    {
        u64 chunk = duetos::mm::kPageSize - (va & (duetos::mm::kPageSize - 1));
        if (chunk > len)
            chunk = len;
        if (!duetos::mm::AddressSpaceReadUserMemory(as, va, out, chunk))
            return false;
        va += chunk;
        out += chunk;
        len -= chunk;
    }
    return true;
}

bool WriteUserSpan(duetos::mm::AddressSpace* as, u64 va, const void* src, u64 len)
{
    constexpr u64 kUserTop = ::duetos::mm::kUserVaTopExclusive;
    if (len == 0)
        return true;
    if (as == nullptr || src == nullptr || va >= kUserTop || len > kUserTop - va)
        return false;
    const auto* in = static_cast<const u8*>(src);
    while (len != 0)
    {
        u64 chunk = duetos::mm::kPageSize - (va & (duetos::mm::kPageSize - 1));
        if (chunk > len)
            chunk = len;
        if (!duetos::mm::AddressSpaceWriteUserMemory(as, va, in, chunk))
            return false;
        va += chunk;
        in += chunk;
        len -= chunk;
    }
    return true;
}

// Parse one mapped + relocated PE32+ image's IMAGE_DIRECTORY_ENTRY_TLS into
// `out_desc`. Reading from `as` (not the raw file) yields post-ASLR VAs for
// StartAddressOfRawData, EndAddressOfRawData, AddressOfIndex, and
// AddressOfCallBacks. Sets `*out_present = false` and returns true when the
// module has no TLS directory.
bool ParseMappedTlsDirectory(const u8* file, u64 file_len, const PeHeaders& h, u64 mod_base, u64 mod_size,
                             duetos::mm::AddressSpace* as, bool* out_present, TlsModuleDesc* out_desc)
{
    const u64 kUserTop = h.is_pe32 ? 0x100000000ULL : ::duetos::mm::kUserVaTopExclusive;
    *out_present = false;
    *out_desc = TlsModuleDesc{};

    const PeDataDir tls_dir = ReadDataDir(file, file_len, h, kDirEntryTls);
    if (tls_dir.rva == 0 || tls_dir.size == 0)
        return true;
    *out_present = true;

    const u64 dir_bytes = h.is_pe32 ? 24ULL : 40ULL;
    if (!loader::ImageRangeInBounds(tls_dir.rva, dir_bytes, mod_size))
    {
        arch::SerialWrite("[pe-tls] FAIL TLS directory outside image rva=");
        arch::SerialWriteHex(tls_dir.rva);
        arch::SerialWrite("\n");
        return false;
    }
    const u64 dir_va = mod_base + tls_dir.rva;
    u8 dir[40] = {};
    if (!ReadUserSpan(as, dir_va, dir, dir_bytes))
    {
        arch::SerialWrite("[pe-tls] FAIL TLS directory unmapped va=");
        arch::SerialWriteHex(dir_va);
        arch::SerialWrite("\n");
        return false;
    }
    const u64 start_va = h.is_pe32 ? u64(LeU32(dir + 0x00)) : LeU64(dir + 0x00);
    const u64 end_va = h.is_pe32 ? u64(LeU32(dir + 0x04)) : LeU64(dir + 0x08);
    const u64 idx_va = h.is_pe32 ? u64(LeU32(dir + 0x08)) : LeU64(dir + 0x10);
    const u64 cb_arr_va = h.is_pe32 ? u64(LeU32(dir + 0x0C)) : LeU64(dir + 0x18);
    const u32 zerofill = h.is_pe32 ? LeU32(dir + 0x10) : LeU32(dir + 0x20);
    if (end_va < start_va)
    {
        arch::SerialWrite("[pe-tls] FAIL End<Start\n");
        return false;
    }
    const u64 raw = end_va - start_va;
    constexpr u64 kMaxTlsBytes = kV0TlsBlockMaxPages * duetos::mm::kPageSize;
    if (raw > kMaxTlsBytes || u64(zerofill) > kMaxTlsBytes - raw)
    {
        arch::SerialWrite("[pe-tls] FAIL TLS block too large raw=");
        arch::SerialWriteHex(raw);
        arch::SerialWrite(" zerofill=");
        arch::SerialWriteHex(zerofill);
        arch::SerialWrite("\n");
        return false;
    }
    if (raw != 0 && (start_va >= kUserTop || raw > kUserTop - start_va))
    {
        arch::SerialWrite("[pe-tls] FAIL TLS template range invalid\n");
        return false;
    }

    u32 ncb = 0;
    if (cb_arr_va != 0)
    {
        const u64 ptr_sz = h.is_pe32 ? 4ULL : 8ULL;
        for (u32 i = 0; i < kTlsMaxCallbacks; ++i)
        {
            u64 ent = 0;
            if (h.is_pe32)
            {
                u32 ent32 = 0;
                if (!ReadUserSpan(as, cb_arr_va + u64(i) * ptr_sz, &ent32, sizeof(ent32)) || ent32 == 0)
                    break;
                ent = ent32;
            }
            else
            {
                if (!ReadUserSpan(as, cb_arr_va + u64(i) * ptr_sz, &ent, sizeof(ent)) || ent == 0)
                    break;
            }
            if (ent >= kUserTop)
            {
                arch::SerialWrite("[pe-tls] FAIL TLS callback outside user range\n");
                return false;
            }
            out_desc->callbacks[ncb++] = ent;
        }
    }

    out_desc->module_base = mod_base;
    out_desc->tmpl_src_va = start_va;
    out_desc->tmpl_raw = raw;
    out_desc->tmpl_zerofill = zerofill;
    out_desc->index_va = idx_va;
    out_desc->cb_count = ncb;
    out_desc->active = 1;
    return true;
}

// Write `slot_idx` into the module's `_tls_index` variable (AddressOfIndex),
// gated strictly to within the module's mapped image extent.
void PatchModuleTlsIndex(duetos::mm::AddressSpace* as, u64 mod_base, u64 mod_size, u64 idx_va, u32 slot_idx)
{
    if (idx_va == 0)
        return;
    const bool in_image = idx_va >= mod_base && loader::ImageRangeInBounds(idx_va - mod_base, 4, mod_size);
    if (!in_image)
    {
        arch::SerialWrite("[pe-tls] WARN _tls_index VA outside image — skipped\n");
        return;
    }
    if (!loader::ImageDirectWriteLe(as, idx_va, 4, static_cast<u64>(slot_idx)))
    {
        arch::SerialWrite("[pe-tls] WARN _tls_index VA unmapped — skipped\n");
    }
}

// Reserve and populate one TLS block in a published AddressSpace without
// committing the reservation yet, so the caller can roll back cleanly if a
// subsequent array/TEB update fails.
bool ReserveAndPopulateTlsBlock(duetos::mm::AddressSpace* as, u64 block_va, const TlsModuleDesc& desc,
                                duetos::mm::AddressSpaceReservationToken* out_token, u64* out_end)
{
    using namespace duetos::mm;
    const u64 total = desc.tmpl_raw + desc.tmpl_zerofill;
    const u64 npages = total == 0 ? 1 : ((total + kPageSize - 1) / kPageSize);
    const u64 block_end = block_va + npages * kPageSize;
    if (block_end <= block_va)
        return false;

    AddressSpaceReservationToken token{};
    if (!AddressSpaceReserveUserRange(as, block_va, block_end, &token))
        return false;

    constexpr u64 rw = kPagePresent | kPageUser | kPageWritable | kPageNoExecute;
    for (u64 p = 0; p < npages; ++p)
    {
        const PhysAddr frame = AllocateUserFrame().value_or(kNullFrame);
        if (frame == kNullFrame)
        {
            (void)AddressSpaceReleaseUserReservation(as, token, block_va, block_end);
            return false;
        }
        auto* dst = static_cast<u8*>(PhysToVirt(frame));
        for (u64 i = 0; i < kPageSize; ++i)
            dst[i] = 0;
        const u64 page_off = p * kPageSize;
        if (page_off < desc.tmpl_raw)
        {
            u64 raw_on_page = desc.tmpl_raw - page_off;
            if (raw_on_page > kPageSize)
                raw_on_page = kPageSize;
            if (!ReadUserSpan(as, desc.tmpl_src_va + page_off, dst, raw_on_page))
            {
                FreeFrame(frame);
                (void)AddressSpaceReleaseUserReservation(as, token, block_va, block_end);
                return false;
            }
        }
        if (!AddressSpaceMapReservedUserPage(as, token, block_va + page_off, frame, rw))
        {
            FreeFrame(frame);
            (void)AddressSpaceReleaseUserReservation(as, token, block_va, block_end);
            return false;
        }
    }

    *out_token = token;
    *out_end = block_end;
    return true;
}

// Ensure `teb_va + 0x58` points to a mapped TLS pointer array page (creating
// `default_arr_va` on demand if `TEB+0x58 == 0`) and set `arr[slot_idx] = block_va`.
bool EnsureTlsArraySlotMapped(duetos::mm::AddressSpace* as, u64 teb_va, u64 default_arr_va, u32 slot_idx, u64 block_va)
{
    using namespace duetos::mm;
    if (as == nullptr || teb_va == 0 || default_arr_va == 0 || slot_idx >= kTlsMaxModules)
        return false;
    u64 arr_va = 0;
    if (!ReadUserSpan(as, teb_va + kTebOffTlsPointer, &arr_va, sizeof(arr_va)))
        return false;
    if (arr_va == 0)
    {
        arr_va = default_arr_va;
        if ((AddressSpaceProbePteRaw(as, arr_va) & kPagePresent) == 0)
        {
            AddressSpaceReservationToken token{};
            if (!AddressSpaceReserveUserRange(as, arr_va, arr_va + kPageSize, &token))
                return false;
            const PhysAddr frame = AllocateUserFrame().value_or(kNullFrame);
            if (frame == kNullFrame)
            {
                (void)AddressSpaceReleaseUserReservation(as, token, arr_va, arr_va + kPageSize);
                return false;
            }
            auto* dst = static_cast<u8*>(PhysToVirt(frame));
            for (u64 i = 0; i < kPageSize; ++i)
                dst[i] = 0;
            for (u64 b = 0; b < 8; ++b)
                dst[u64(slot_idx) * 8 + b] = static_cast<u8>((block_va >> (b * 8)) & 0xFF);
            constexpr u64 rw = kPagePresent | kPageUser | kPageWritable | kPageNoExecute;
            if (!AddressSpaceMapReservedUserPage(as, token, arr_va, frame, rw))
            {
                FreeFrame(frame);
                (void)AddressSpaceReleaseUserReservation(as, token, arr_va, arr_va + kPageSize);
                return false;
            }
            if (!AddressSpaceCommitUserReservation(as, token, arr_va, arr_va + kPageSize))
            {
                (void)AddressSpaceReleaseUserReservation(as, token, arr_va, arr_va + kPageSize);
                return false;
            }
            return WriteUserSpan(as, teb_va + kTebOffTlsPointer, &arr_va, sizeof(arr_va));
        }
        if (!WriteUserSpan(as, arr_va + u64(slot_idx) * 8, &block_va, sizeof(block_va)))
            return false;
        return WriteUserSpan(as, teb_va + kTebOffTlsPointer, &arr_va, sizeof(arr_va));
    }
    return WriteUserSpan(as, arr_va + u64(slot_idx) * 8, &block_va, sizeof(block_va));
}

struct TlsSetupResult
{
    bool ok = false;           // false => hard failure, fail the load
    bool present = false;      // at least one module (EXE or DLL) had static TLS
    u64 entry_override_va = 0; // non-zero => jump here first (callback trampoline)
    // Slot-0 template descriptor mirror for backward compatibility.
    u64 tmpl_src_va = 0;
    u64 tmpl_raw = 0;
    u64 tmpl_zerofill = 0;
    u64 index_va = 0;
    u32 cb_count = 0;
    u64 callbacks[kTlsMaxCallbacks] = {};
    // Full multi-module table (EXE + spawn-time preloaded/SxS DLLs).
    u32 module_count = 0;
    TlsModuleDesc modules[kTlsMaxModules] = {};
};

// T6-01 + multi-module DLL static TLS + TLS-callback support.
//
// Collects static-TLS directories from the main EXE (slot 0 if present) AND
// every spawn-time preloaded/SxS PE32+ DLL (slots 0..N-1 when EXE has none,
// or 1..N-1 when EXE owns slot 0). For each TLS-bearing module `i`:
//   - maps a zeroed + template-copied main-thread block at
//     `kV0TlsBlockVa + i * kV0TlsModuleStride`
//   - writes `*(u32*)AddressOfIndex = i` (validated inside module image)
//   - records `slot[i] = block_va_i` in `kV0TlsArrayVa` (`TEB+0x58`)
// If any module registers TLS callbacks, generates an R-X trampoline at
// `kV0TlsTrampVa` invoking DLL callbacks then EXE callbacks with each
// module's own `(module_base, DLL_PROCESS_ATTACH, 0)` before jumping to
// the real entry point.
TlsSetupResult SetupStaticTls(const u8* file, u64 file_len, const PeHeaders& h, duetos::mm::AddressSpace* as,
                              u64 teb_va, const DllImage* preloaded_dlls, u64 preloaded_dll_count,
                              LoaderUnwindGuard& guard)
{
    TlsSetupResult res;
    u64 block_vas[kTlsMaxModules] = {};
    bool exe_has_tls = false;

    auto map_module_block = [&](u32 slot_idx, const TlsModuleDesc& desc, u64 mod_size, u64* out_block_va) -> bool
    {
        const u64 block_va = kV0TlsBlockVa + static_cast<u64>(slot_idx) * kV0TlsModuleStride;
        const u64 total = desc.tmpl_raw + desc.tmpl_zerofill;
        const u64 npages = total == 0 ? 1 : ((total + duetos::mm::kPageSize - 1) / duetos::mm::kPageSize);
        for (u64 p = 0; p < npages; ++p)
        {
            const mm::PhysAddr f = mm::AllocateUserFrame().value_or(mm::kNullFrame);
            if (f == mm::kNullFrame)
            {
                arch::SerialWrite("[pe-tls] FAIL block frame alloc\n");
                return false;
            }
            auto* d = static_cast<u8*>(duetos::mm::PhysToVirt(f));
            for (u64 i = 0; i < duetos::mm::kPageSize; ++i)
                d[i] = 0;
            const u64 page_off = p * duetos::mm::kPageSize;
            if (page_off < desc.tmpl_raw)
            {
                u64 raw_on_page = desc.tmpl_raw - page_off;
                if (raw_on_page > duetos::mm::kPageSize)
                    raw_on_page = duetos::mm::kPageSize;
                if (!ReadUserSpan(as, desc.tmpl_src_va + page_off, d, raw_on_page))
                {
                    mm::FreeFrame(f);
                    arch::SerialWrite("[pe-tls] FAIL template read (unmapped .tls)\n");
                    return false;
                }
            }
            const u64 va = block_va + page_off;
            duetos::mm::AddressSpaceMapUserPage(
                as, va, f, mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute);
            if ((duetos::mm::AddressSpaceProbePteRaw(as, va) & mm::kPagePresent) == 0)
            {
                mm::FreeFrame(f);
                KLOG_WARN_AV(::duetos::core::LogArea::Loader, "pe-loader",
                             "MapUserPage refused (frame budget / OOM) — TLS block page", va);
                KBP_PROBE_V(::duetos::debug::ProbeId::kPeLoaderOom, va);
                return false;
            }
            if (!guard.Track(va))
                return false;
        }
        PatchModuleTlsIndex(as, desc.module_base, mod_size, desc.index_va, slot_idx);
        *out_block_va = block_va;
        return true;
    };

    // 1. Main EXE static TLS (slot 0 if present).
    {
        bool exe_present = false;
        TlsModuleDesc exe_desc{};
        if (!ParseMappedTlsDirectory(file, file_len, h, h.image_base, h.image_size, as, &exe_present, &exe_desc))
            return res;
        if (exe_present)
        {
            if (!map_module_block(0, exe_desc, h.image_size, &block_vas[0]))
                return res;
            res.modules[0] = exe_desc;
            res.module_count = 1;
            exe_has_tls = true;
            arch::SerialWrite("[pe-tls] static TLS ready slot=0 raw=");
            arch::SerialWriteHex(exe_desc.tmpl_raw);
            arch::SerialWrite(" zerofill=");
            arch::SerialWriteHex(exe_desc.tmpl_zerofill);
            arch::SerialWrite(" idx_va=");
            arch::SerialWriteHex(exe_desc.index_va);
            arch::SerialWrite("\n");
        }
    }

    // 2. Spawn-time preloaded / SxS PE32+ DLLs: set up static TLS slots and
    //    collect every DLL with a non-zero AddressOfEntryPoint (DllMain).
    //    Built-in kernel stub DLLs link with /noentry (entry_rva == 0), so
    //    only real external / SxS DLLs enter the DllMain init list.
    constexpr u32 kMaxDllMainInits = 64;
    u64 cand_dll_idx[kMaxDllMainInits] = {};
    i32 cand_tls_slot[kMaxDllMainInits] = {};
    u32 cand_count = 0;

    if (preloaded_dlls != nullptr)
    {
        for (u64 i = 0; i < preloaded_dll_count; ++i)
        {
            const DllImage& dll = preloaded_dlls[i];
            if (dll.file == nullptr || dll.file_len == 0 || dll.base_va == 0 || dll.size == 0)
                continue;
            PeHeaders dh{};
            const PeStatus ds = ParseHeaders(dll.file, dll.file_len, dh);
            if (dh.is_pe32 != h.is_pe32 ||
                (ds != PeStatus::Ok && ds != PeStatus::ImportsPresent && ds != PeStatus::TlsPresent))
                continue;

            i32 dll_tls_slot = -1;
            const PeDataDir dtd = ReadDataDir(dll.file, dll.file_len, dh, kDirEntryTls);
            if (dtd.rva != 0 && dtd.size != 0)
            {
                if (res.module_count >= kTlsMaxModules)
                {
                    arch::SerialWrite("[pe-tls] FAIL static-TLS module cap exceeded\n");
                    return res;
                }
                bool dll_present = false;
                TlsModuleDesc dll_desc{};
                if (!ParseMappedTlsDirectory(dll.file, dll.file_len, dh, dll.base_va, dll.size, as, &dll_present,
                                             &dll_desc))
                    return res;
                if (dll_present)
                {
                    const u32 slot_idx = res.module_count;
                    if (!map_module_block(slot_idx, dll_desc, dll.size, &block_vas[slot_idx]))
                        return res;
                    res.modules[slot_idx] = dll_desc;
                    ++res.module_count;
                    dll_tls_slot = static_cast<i32>(slot_idx);
                    arch::SerialWrite("[pe-tls] dll static TLS ready slot=");
                    arch::SerialWriteHex(slot_idx);
                    arch::SerialWrite(" base=");
                    arch::SerialWriteHex(dll.base_va);
                    arch::SerialWrite(" raw=");
                    arch::SerialWriteHex(dll_desc.tmpl_raw);
                    arch::SerialWrite(" zerofill=");
                    arch::SerialWriteHex(dll_desc.tmpl_zerofill);
                    arch::SerialWrite(" cbs=");
                    arch::SerialWriteHex(dll_desc.cb_count);
                    arch::SerialWrite("\n");
                }
            }

            if (dll.entry_rva != 0 && static_cast<u64>(dll.entry_rva) < dll.size)
            {
                if (cand_count < kMaxDllMainInits)
                {
                    cand_dll_idx[cand_count] = i;
                    cand_tls_slot[cand_count] = dll_tls_slot;
                    ++cand_count;
                }
                else
                {
                    arch::SerialWrite("[pe-tls] WARN DllMain init cap exceeded — skipping extra DLL\n");
                }
            }
        }
    }

    if (res.module_count == 0 && cand_count == 0)
    {
        res.ok = true;
        return res;
    }

    // 3 & 4. Map kV0TlsArrayVa and wire TEB+0x58 iff any module has static TLS.
    if (res.module_count != 0)
    {
        const mm::PhysAddr f = mm::AllocateUserFrame().value_or(mm::kNullFrame);
        if (f == mm::kNullFrame)
        {
            arch::SerialWrite("[pe-tls] FAIL array frame alloc\n");
            return res;
        }
        auto* d = static_cast<u8*>(duetos::mm::PhysToVirt(f));
        for (u64 i = 0; i < duetos::mm::kPageSize; ++i)
            d[i] = 0;
        for (u32 m = 0; m < res.module_count; ++m)
        {
            if (h.is_pe32)
            {
                const u32 va32 = static_cast<u32>(block_vas[m]);
                for (u64 b = 0; b < 4; ++b)
                    d[u64(m) * 4 + b] = static_cast<u8>((va32 >> (b * 8)) & 0xFF);
            }
            else
            {
                for (u64 b = 0; b < 8; ++b)
                    d[u64(m) * 8 + b] = static_cast<u8>((block_vas[m] >> (b * 8)) & 0xFF);
            }
        }
        duetos::mm::AddressSpaceMapUserPage(as, kV0TlsArrayVa, f,
                                            mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute);
        if ((duetos::mm::AddressSpaceProbePteRaw(as, kV0TlsArrayVa) & mm::kPagePresent) == 0)
        {
            mm::FreeFrame(f);
            KLOG_WARN_AV(::duetos::core::LogArea::Loader, "pe-loader",
                         "MapUserPage refused (frame budget / OOM) — TLS array page", kV0TlsArrayVa);
            KBP_PROBE_V(::duetos::debug::ProbeId::kPeLoaderOom, kV0TlsArrayVa);
            return res;
        }
        if (!guard.Track(kV0TlsArrayVa))
            return res;

        if (h.is_pe32)
        {
            constexpr u64 kTeb32OffTlsPointer = 0x2C;
            const u32 ptr32 = static_cast<u32>(kV0TlsArrayVa);
            if (!WriteUserSpan(as, teb_va + kTeb32OffTlsPointer, &ptr32, sizeof(ptr32)))
            {
                arch::SerialWrite("[pe-tls] FAIL TEB32+0x2C write\n");
                return res;
            }
        }
        else
        {
            const u64 ptr = kV0TlsArrayVa;
            if (!WriteUserSpan(as, teb_va + kTebOffTlsPointer, &ptr, sizeof(ptr)))
            {
                arch::SerialWrite("[pe-tls] FAIL TEB+0x58 write\n");
                return res;
            }
        }
    }

    // 4b. Topologically order DllMain candidates by their import graph
    //     (dependencies initialized before dependents, cycle-safe iterative DFS).
    u32 init_order[kMaxDllMainInits] = {};
    u32 init_count = 0;
    if (cand_count != 0)
    {
        auto dll_stem_ci_eq = [](const char* a, const char* b) -> bool
        {
            if (a == nullptr || b == nullptr)
                return false;
            auto lo = [](char c) -> char { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c; };
            auto stem_len = [&](const char* s) -> u64
            {
                u64 len = 0;
                while (s[len] != '\0')
                    ++len;
                if (len >= 4 && s[len - 4] == '.' && lo(s[len - 3]) == 'd' && lo(s[len - 2]) == 'l' &&
                    lo(s[len - 1]) == 'l')
                {
                    len -= 4;
                }
                return len;
            };
            const u64 na = stem_len(a);
            const u64 nb = stem_len(b);
            if (na != nb)
                return false;
            for (u64 k = 0; k < na; ++k)
            {
                if (lo(a[k]) != lo(b[k]))
                    return false;
            }
            return true;
        };

        u64 dep_mask[kMaxDllMainInits] = {};
        struct DepEdgeCtx
        {
            const DllImage* dlls;
            const u64* cand_idx;
            u32 cand_n;
            u32 self_u;
            u64* out_mask;
            bool (*eq)(const char*, const char*);
        };
        for (u32 u = 0; u < cand_count; ++u)
        {
            const DllImage& dll_u = preloaded_dlls[cand_dll_idx[u]];
            DepEdgeCtx edge_ctx{preloaded_dlls, cand_dll_idx, cand_count, u, &dep_mask[u], dll_stem_ci_eq};
            (void)PeEnumImportDlls(
                dll_u.file, dll_u.file_len,
                [](const char* dep_name, void* raw_ctx) -> bool
                {
                    auto* c = static_cast<DepEdgeCtx*>(raw_ctx);
                    for (u32 v = 0; v < c->cand_n; ++v)
                    {
                        if (v == c->self_u)
                            continue;
                        const DllImage& dll_v = c->dlls[c->cand_idx[v]];
                        if (!dll_v.has_exports)
                            continue;
                        const char* v_name = PeExportsDllName(dll_v.exports);
                        if (v_name != nullptr && c->eq(dep_name, v_name))
                        {
                            *c->out_mask |= (1ULL << v);
                        }
                    }
                    return true;
                },
                &edge_ctx);
        }

        u8 visit_state[kMaxDllMainInits] = {}; // 0=unvisited, 1=visiting, 2=done
        u32 stack_node[kMaxDllMainInits] = {};
        u32 stack_next[kMaxDllMainInits] = {};
        for (u32 start = 0; start < cand_count; ++start)
        {
            if (visit_state[start] != 0)
                continue;
            u32 sp = 0;
            visit_state[start] = 1;
            stack_node[sp] = start;
            stack_next[sp] = 0;
            ++sp;
            while (sp != 0)
            {
                const u32 u = stack_node[sp - 1];
                u32& next_v = stack_next[sp - 1];
                bool pushed = false;
                while (next_v < cand_count)
                {
                    const u32 v = next_v++;
                    if ((dep_mask[u] & (1ULL << v)) != 0 && visit_state[v] == 0)
                    {
                        visit_state[v] = 1;
                        stack_node[sp] = v;
                        stack_next[sp] = 0;
                        ++sp;
                        pushed = true;
                        break;
                    }
                }
                if (!pushed)
                {
                    visit_state[u] = 2;
                    init_order[init_count++] = u;
                    --sp;
                }
            }
        }
    }

    // 5. Startup trampoline at kV0TlsTrampVa (R-X): armed whenever ANY TLS
    //    callback OR ANY spawn-time SxS DLL DllMain needs DLL_PROCESS_ATTACH
    //    before entering the EXE. Walks DLLs in topological dependency order
    //    (each DLL's TLS callbacks then its DllMain), then any remaining
    //    no-entry TLS DLLs, then EXE TLS callbacks, then jumps to EXE entry.
    u32 total_cbs = 0;
    for (u32 m = 0; m < res.module_count; ++m)
        total_cbs += res.modules[m].cb_count;
    if (total_cbs != 0 || init_count != 0)
    {
        const mm::PhysAddr f = mm::AllocateUserFrame().value_or(mm::kNullFrame);
        if (f == mm::kNullFrame)
        {
            arch::SerialWrite("[pe-tls] FAIL trampoline frame alloc\n");
            return res;
        }
        auto* code = static_cast<u8*>(duetos::mm::PhysToVirt(f));
        for (u64 i = 0; i < duetos::mm::kPageSize; ++i)
            code[i] = 0;
        u64 n = 0;
        bool emit_ok = true;
        auto emit = [&](u8 b)
        {
            if (n >= duetos::mm::kPageSize)
            {
                emit_ok = false;
                return;
            }
            code[n++] = b;
        };
        auto emit_u32 = [&](u32 v)
        {
            for (int i = 0; i < 4; ++i)
                emit(static_cast<u8>((v >> (i * 8)) & 0xFF));
        };
        auto emit_u64 = [&](u64 v)
        {
            for (int i = 0; i < 8; ++i)
                emit(static_cast<u8>((v >> (i * 8)) & 0xFF));
        };
        auto emit_attach_call = [&](u64 hinst_base, u64 target_va)
        {
            if (h.is_pe32)
            {
                // i386 __stdcall(hinst_base, DLL_PROCESS_ATTACH=1, NULL=0)
                emit(0x6A); // push 0
                emit(0x00);
                emit(0x6A); // push 1
                emit(static_cast<u8>(kDllProcessAttach));
                emit(0x68); // push imm32 (hinst_base)
                emit_u32(static_cast<u32>(hinst_base));
                emit(0xB8); // mov eax, target_va
                emit_u32(static_cast<u32>(target_va));
                emit(0xFF); // call eax
                emit(0xD0);
                return;
            }
            emit(0x48); // mov rcx, hinst_base
            emit(0xB9);
            emit_u64(hinst_base);
            emit(0x31); // xor edx,edx
            emit(0xD2);
            emit(0xB2); // mov dl,1  (DLL_PROCESS_ATTACH)
            emit(static_cast<u8>(kDllProcessAttach));
            emit(0x45); // xor r8d,r8d
            emit(0x31);
            emit(0xC0);
            emit(0x48); // mov rax, target_va
            emit(0xB8);
            emit_u64(target_va);
            emit(0xFF); // call rax
            emit(0xD0);
        };
        auto emit_module_callbacks = [&](const TlsModuleDesc& mod)
        {
            for (u32 c = 0; c < mod.cb_count && c < kTlsMaxCallbacks; ++c)
                emit_attach_call(mod.module_base, mod.callbacks[c]);
        };
        if (!h.is_pe32)
        {
            // sub rsp,0x28  (32B shadow + 8 to keep 16-byte alignment
            // across the calls; entry rsp is 16n+8 per SpawnPeFile).
            emit(0x48);
            emit(0x81);
            emit(0xEC);
            emit(0x28);
            emit(0x00);
            emit(0x00);
            emit(0x00);
        }

        bool tls_cb_emitted[kTlsMaxModules] = {};
        for (u32 k = 0; k < init_count; ++k)
        {
            const u32 u = init_order[k];
            const DllImage& dll = preloaded_dlls[cand_dll_idx[u]];
            const i32 slot = cand_tls_slot[u];
            if (slot >= 0 && static_cast<u32>(slot) < res.module_count && !tls_cb_emitted[slot])
            {
                emit_module_callbacks(res.modules[slot]);
                tls_cb_emitted[slot] = true;
            }
            emit_attach_call(dll.base_va, dll.base_va + static_cast<u64>(dll.entry_rva));
        }
        const u32 dll_start = exe_has_tls ? 1u : 0u;
        for (u32 m = dll_start; m < res.module_count; ++m)
        {
            if (!tls_cb_emitted[m])
                emit_module_callbacks(res.modules[m]);
        }
        if (exe_has_tls)
            emit_module_callbacks(res.modules[0]);

        if (h.is_pe32)
        {
            emit(0xB8); // mov eax, real_entry
            emit_u32(static_cast<u32>(h.image_base + h.entry_rva));
            emit(0xFF); // jmp eax
            emit(0xE0);
        }
        else
        {
            emit(0x48); // add rsp,0x28
            emit(0x81);
            emit(0xC4);
            emit(0x28);
            emit(0x00);
            emit(0x00);
            emit(0x00);
            emit(0x48); // mov rax, real_entry
            emit(0xB8);
            emit_u64(h.image_base + h.entry_rva);
            emit(0xFF); // jmp rax
            emit(0xE0);
        }
        if (!emit_ok)
        {
            mm::FreeFrame(f);
            arch::SerialWrite("[pe-tls] FAIL trampoline overflow\n");
            return res;
        }
        // R-X (no writable, no NX) — W^X for generated code.
        duetos::mm::AddressSpaceMapUserPage(as, kV0TlsTrampVa, f, mm::kPagePresent | mm::kPageUser);
        if ((duetos::mm::AddressSpaceProbePteRaw(as, kV0TlsTrampVa) & mm::kPagePresent) == 0)
        {
            mm::FreeFrame(f);
            KLOG_WARN_AV(::duetos::core::LogArea::Loader, "pe-loader",
                         "MapUserPage refused (frame budget / OOM) — TLS trampoline", kV0TlsTrampVa);
            KBP_PROBE_V(::duetos::debug::ProbeId::kPeLoaderOom, kV0TlsTrampVa);
            return res;
        }
        if (!guard.Track(kV0TlsTrampVa))
            return res;
        res.entry_override_va = kV0TlsTrampVa;
        arch::SerialWrite("[pe-tls] callbacks=");
        arch::SerialWriteHex(total_cbs);
        arch::SerialWrite(" dllmain=");
        arch::SerialWriteHex(init_count);
        arch::SerialWrite(" modules=");
        arch::SerialWriteHex(res.module_count);
        arch::SerialWrite(" trampoline armed va=");
        arch::SerialWriteHex(kV0TlsTrampVa);
        arch::SerialWrite("\n");
    }

    // Mirror slot 0 into the legacy single-module fields for backward compatibility
    // when at least one module carries static TLS.
    if (res.module_count != 0)
    {
        res.present = true;
        res.tmpl_src_va = res.modules[0].tmpl_src_va;
        res.tmpl_raw = res.modules[0].tmpl_raw;
        res.tmpl_zerofill = res.modules[0].tmpl_zerofill;
        res.index_va = res.modules[0].index_va;
        res.cb_count = res.modules[0].cb_count;
        for (u32 i = 0; i < res.cb_count && i < kTlsMaxCallbacks; ++i)
            res.callbacks[i] = res.modules[0].callbacks[i];
    }
    res.ok = true;
    return res;
}

// Seed the per-image /GS stack cookie (T9-02 follow-on).
//
// MSVC `/GS`-protected functions emit a save/check pair around
// the stack frame that compares against `__security_cookie`,
// a per-image global. Without per-image randomisation, every
// process's cookie is the documented MSVC default value
// (vcruntime140 ships exactly that default), which makes the
// check trivial to bypass with a known overflow.
//
// MSVC's CRT publishes the address of `__security_cookie` via
// IMAGE_LOAD_CONFIG_DIRECTORY.SecurityCookie. We read that
// field, generate a fresh u64 from the kernel RNG, and write
// it directly into the loaded image's data section before
// ring-3 entry.
//
// On PEs without a load config (older / freestanding builds)
// or whose load config is too small to include SecurityCookie,
// we silently skip — the compiler-emitted check still works
// because it compares the cookie value to itself across one
// function call.
//
// On the v0 happy path the cookie variable lives in a single
// page, so a one-frame lookup + 8-byte write is enough. We
// still handle the page-straddle case using the same pattern
// as ApplyRelocations.
bool SeedSecurityCookie(const u8* file, u64 file_len, const PeHeaders& h, duetos::mm::AddressSpace* as, u64 aslr_delta)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    const PeDataDir lc = ReadDataDir(file, file_len, h, kDirEntryLoadConfig);
    if (lc.rva == 0 || lc.size == 0)
        return true; // No load config — nothing to seed.
    const u64 lc_off = RvaToFile(file, file_len, h, lc.rva);
    if (lc_off == ~u64(0) || lc_off + 4 > file_len)
        return true; // Malformed — silently skip.
    const u32 cfg_size = LeU32(file + lc_off + kLoadConfigSizeOffset);
    // Need at least Size + everything up through SecurityCookie.
    if (cfg_size < kLoadConfigSecurityCookie + 8)
        return true; // Pre-/GS load config layout — skip.
    if (lc_off + kLoadConfigSecurityCookie + 8 > file_len)
        return true; // Truncated — skip.
    const u64 link_cookie_va = LeU64(file + lc_off + kLoadConfigSecurityCookie);
    if (link_cookie_va == 0)
        return true; // /GS disabled at compile time.
    // The LoadConfig is read from the RAW FILE, so its SecurityCookie is an
    // absolute VA against the image's *preferred* base — relocations have not
    // been applied to it. `h.image_base` is the *actual* load base (the caller
    // already added the ASLR delta). Comparing the two directly made the bounds
    // check below fail for every image loaded at a non-zero delta, i.e. every
    // ASLR'd PE, so the cookie was silently never seeded. Rebase first.
    const u64 cookie_va = link_cookie_va + aslr_delta;
    // cookie_va is an absolute VA taken raw from the LoadConfig; gate it
    // to within the declared image (like the reloc/IAT/TLS-index writes)
    // so a hostile LoadConfig can't aim this 8-byte random write at the
    // image's own R-X .text or the TLS trampoline page.
    if (cookie_va < h.image_base || !loader::ImageRangeInBounds(cookie_va - h.image_base, 8, h.image_size))
    {
        SerialWrite("[pe-load] /GS cookie va outside image — skipping seed\n");
        return true; // best-effort; keep loading.
    }
    // Generate a random cookie. Avoid all-zero (the "uninitialised"
    // sentinel MSVC checks for) and the documented default.
    u64 cookie = duetos::core::RandomU64();
    constexpr u64 kMsvcDefault = 0x00002B992DDFA232ULL;
    if (cookie == 0 || cookie == kMsvcDefault)
        cookie ^= 0x0123456789ABCDEFULL;
    // Only the low 48 bits are kept on x64 (MSVC zeroes the high
    // 16 to keep the cookie usable as a SEH key) — match that.
    cookie &= 0x0000FFFFFFFFFFFFULL;
    // Write the 8-byte cookie through mutation-locked, page-straddle-safe
    // ImageDirectWriteLe (failure-atomic preflight, matching SeedSecurityCookieStream).
    if (!loader::ImageDirectWriteLe(as, cookie_va, 8, cookie))
    {
        SerialWrite("[pe-load] /GS cookie va unmapped — skipping seed\n");
        return true; // best-effort; keep loading.
    }
    if (g_loader_trace)
    {
        arch::SerialWrite("[pe-load] step3c /GS cookie seeded va=");
        arch::SerialWriteHex(cookie_va);
        arch::SerialWrite("\n");
    }
    return true;
}

// Walk the base-relocation directory and apply each entry to
// the in-memory image. `delta = actual_base - preferred_base`;
// in v0 we always load at the preferred base so delta == 0 and
// the inner patch is a no-op, but the walk still runs to catch
// a malformed .reloc section (bad block size, unsupported
// relocation type, out-of-bounds page RVA).
//
// Each block patches entries within one 4 KiB virtual page:
//   u32 PageRVA
//   u32 BlockSize  (includes the 8-byte header)
//   u16 entries[]  (top 4 bits = type, bottom 12 bits = page offset)
//
// v0 supports:
//   type 0  IMAGE_REL_BASED_ABSOLUTE  — padding, skip.
//   type 10 IMAGE_REL_BASED_DIR64     — add delta to the u64 at
//                                        ImageBase + PageRVA + offset.
// Any other type is rejected — PE32+ images produced by MSVC /
// lld-link use only these two.
//
// When delta != 0, a DIR64 patch whose 8 bytes straddle a page
// boundary needs two `AddressSpaceLookupUserFrame` lookups. The
// apply path handles that correctly; the zero-delta pass never
// touches memory so the split case is invisible there.
bool ApplyRelocations(const u8* file, u64 file_len, const PeHeaders& h, duetos::mm::AddressSpace* as, u64 delta)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    KDBG_2V(PeReloc, "pe-reloc", "ApplyRelocations enter", "delta", delta, "file_len", file_len);
    const PeDataDir br = ReadDataDir(file, file_len, h, kDirEntryBaseReloc);
    if (br.rva == 0 || br.size == 0)
    {
        KDBG(PeReloc, "pe-reloc", "no reloc table — nothing to do");
        return true;
    }

    const u64 tbl_off = RvaToFile(file, file_len, h, br.rva);
    if (tbl_off == ~u64(0) || tbl_off + br.size > file_len)
    {
        // Either the data dir's reloc-table RVA didn't resolve to a
        // file offset (truncated section table) or the claimed
        // size walks past the end of the on-disk image. Could be a
        // malformed PE or a deliberate fuzz attempt; route through
        // klog so the panic-time replay shows the offending values.
        KLOG_ERROR_2V("loader/pe-reloc", "reloc table rva out of bounds", "tbl_off", tbl_off, "size", br.size);
        return false;
    }
    KDBG_2V(PeReloc, "pe-reloc", "reloc table mapped", "tbl_off", tbl_off, "size", br.size);

    u32 entries_applied = 0;
    // One block walker (loader/pe_reloc_block.h): the all-zero terminator
    // is tested before the size checks, so a DataDirectory[5].Size that
    // covers trailing zero padding ends the walk instead of failing it.
    const PeRelocWalkResult walk =
        PeWalkRelocBlocks(file + tbl_off, br.size,
                          [&](u32 page_rva, u16 entry) -> bool
                          {
                              const u16 type = entry >> 12;
                              const u16 offset = entry & 0x0FFF;

                              if (type == 0) // IMAGE_REL_BASED_ABSOLUTE — pad entry.
                                  return true;
                              // Two real types we apply:
                              //   3  IMAGE_REL_BASED_HIGHLOW — PE32 (i386), patches 4 bytes
                              //   10 IMAGE_REL_BASED_DIR64   — PE32+ (AMD64), patches 8 bytes
                              // PE32 images use HIGHLOW exclusively; PE32+ images use DIR64
                              // exclusively. Mixing within one image is malformed.
                              const bool is_highlow = (type == 3);
                              const bool is_dir64 = (type == 10);
                              if (!is_highlow && !is_dir64)
                              {
                                  // Surface the IMAGE_REL_BASED_* name so a reader doesn't
                                  // have to look up `type=3` against the PE spec table.
                                  const char* name = "unknown";
                                  switch (type)
                                  {
                                  case 0:
                                      name = "ABSOLUTE";
                                      break;
                                  case 1:
                                      name = "HIGH";
                                      break;
                                  case 2:
                                      name = "LOW";
                                      break;
                                  case 3:
                                      name = "HIGHLOW";
                                      break;
                                  case 4:
                                      name = "HIGHADJ";
                                      break;
                                  case 5:
                                      name = "MIPS_JMPADDR/ARM_MOV32";
                                      break;
                                  case 7:
                                      name = "ARM_MOV32T";
                                      break;
                                  case 9:
                                      name = "MIPS_JMPADDR16";
                                      break;
                                  case 10:
                                      name = "DIR64";
                                      break;
                                  default:
                                      name = "unknown";
                                      break;
                                  }
                                  SerialWrite("[pe-reloc] unsupported reloc type=");
                                  SerialWriteHex(type);
                                  SerialWrite(" (IMAGE_REL_BASED_");
                                  SerialWrite(name);
                                  SerialWrite(")\n");
                                  return false;
                              }

                              if (delta == 0)
                                  return true; // no-op apply — still validated the entry shape.

                              const u64 patch_va = h.image_base + u64(page_rva) + u64(offset);
                              // HIGHLOW = 4 bytes, DIR64 = 8 bytes. Read, add delta, write
                              // back (page-straddle handled by the helpers).
                              const u64 patch_bytes = is_highlow ? 4 : 8;
                              // page_rva/offset come straight from the untrusted .reloc
                              // blocks; bound the patch to the image's own mapped extent
                              // (the helpers' frame check alone can't stop a direct-map
                              // write — see loader/image_patch.h for the full rationale
                              // and the single source of truth for this invariant).
                              if (!loader::ImageRangeInBounds(u64(page_rva) + u64(offset), patch_bytes, h.image_size))
                              {
                                  SerialWrite("[pe-reloc] patch target outside image rva=");
                                  SerialWriteHex(page_rva);
                                  SerialWrite(" off=");
                                  SerialWriteHex(offset);
                                  SerialWrite("\n");
                                  return false;
                              }
                              u64 orig = 0;
                              if (!loader::ImageDirectReadLe(as, patch_va, patch_bytes, orig))
                              {
                                  SerialWrite("[pe-reloc] patch va unmapped rva=");
                                  SerialWriteHex(page_rva);
                                  SerialWrite(" off=");
                                  SerialWriteHex(offset);
                                  SerialWrite("\n");
                                  return false;
                              }
                              // HIGHLOW only patches the low 32 bits; the delta itself for
                              // a 32-bit image lives in the low 32 bits too (ImageBase is
                              // u32). Truncating after the add matches what a 32-bit
                              // Windows loader does.
                              const u64 fixed = orig + delta;
                              if (!loader::ImageDirectWriteLe(as, patch_va, patch_bytes, fixed))
                              {
                                  return false; // can't happen — just read these frames.
                              }
                              ++entries_applied;
                              return true;
                          });
    if (walk.status == PeRelocWalkStatus::MalformedBlock)
    {
        // Block header smaller than the fixed 8-byte preamble, odd, or
        // its claimed size walks past the table end. Pin both the
        // page_rva (locates the block in the image) and block_sz so a
        // post-mortem can correlate against the offending reloc table.
        KLOG_ERROR_2V("loader/pe-reloc", "malformed reloc block size", "page_rva", walk.bad_page_rva, "block_sz",
                      walk.bad_block_sz);
        return false;
    }
    if (walk.status != PeRelocWalkStatus::Ok)
        return false; // entry rejected; the lambda logged why
    const u32 blocks_seen = walk.blocks;

    if (g_loader_trace)
    {
        arch::SerialWrite("[pe-reloc] blocks=");
        arch::SerialWriteHex(blocks_seen);
        arch::SerialWrite(" applied=");
        arch::SerialWriteHex(entries_applied);
        arch::SerialWrite(" delta=");
        arch::SerialWriteHex(delta);
        arch::SerialWrite("\n");
    }
    return true;
}

// ASCII to-lower. Duplicated locally from process.cpp to keep
// pe_loader.cpp standalone — no cross-translation-unit coupling
// for a 5-line helper.
inline char AsciiToLower(char c)
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

// Strip one trailing ".dll" (case-insensitive) when computing effective
// comparison length, leaving bare ".dll" intact so it never matches "".
inline u64 DllNameBaseLen(const char* s)
{
    u64 n = 0;
    while (s[n] != '\0')
        ++n;
    if (n > 4 && s[n - 4] == '.' && AsciiToLower(s[n - 3]) == 'd' && AsciiToLower(s[n - 2]) == 'l' &&
        AsciiToLower(s[n - 1]) == 'l')
    {
        return n - 4;
    }
    return n;
}

// Case-insensitive, `.dll`-suffix-tolerant strcmp for DLL names (Win32
// convention — lld-link / delay-import tables / third-party toolchains
// capitalise inconsistently and occasionally omit the ".dll" extension,
// matching ProcessFindDllBaseByName and sxs_dll FindInSet).
bool DllNameEqCI(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return a == b;
    const u64 la = DllNameBaseLen(a);
    const u64 lb = DllNameBaseLen(b);
    if (la != lb)
        return false;
    for (u64 i = 0; i < la; ++i)
    {
        if (AsciiToLower(a[i]) != AsciiToLower(b[i]))
            return false;
    }
    return true;
}

// Parse a PE-style forwarder string ("DllBase.TargetFunc" or
// "DllBase.#Ordinal") into its components.
//
// On success, writes the pre-'.' substring into `out_dll`
// (appending ".dll" if not already present — PE forwarders
// conventionally omit the extension) and fills `out`:
//   - is_ordinal=false + func points just past '.' for name form
//   - is_ordinal=true  + ordinal holds the parsed decimal ordinal
//                        for "#N" form
// `out_dll` must have room for at least kMaxForwarderDllLen
// bytes. Returns false on malformed strings (no '.', empty
// target, missing/overflowed ordinal digits).
constexpr u64 kMaxForwarderDllLen = 64;

struct ParsedForwarder
{
    bool is_ordinal;
    u32 ordinal;      // valid when is_ordinal
    const char* func; // valid when !is_ordinal (borrowed into fwd)
};

bool ParseForwarder(const char* fwd, char* out_dll, ParsedForwarder& out)
{
    if (fwd == nullptr || out_dll == nullptr)
        return false;
    out = {};
    // Locate the '.' separator — first occurrence is the split.
    const char* dot = nullptr;
    for (const char* p = fwd; *p; ++p)
    {
        if (*p == '.')
        {
            dot = p;
            break;
        }
    }
    if (dot == nullptr || dot == fwd)
        return false;
    if (*(dot + 1) == '\0')
        return false; // empty target after '.'

    // Copy the DLL name segment, append ".dll" if caller didn't.
    const u64 dll_chars = static_cast<u64>(dot - fwd);
    // Leave room for ".dll\0" (5 bytes) on top of the segment.
    if (dll_chars + 5 > kMaxForwarderDllLen)
        return false;
    for (u64 i = 0; i < dll_chars; ++i)
        out_dll[i] = fwd[i];
    out_dll[dll_chars] = '\0';

    // Detect a pre-existing ".dll" / ".DLL" suffix.
    bool has_dll_suffix = false;
    if (dll_chars >= 4)
    {
        const char* tail = out_dll + (dll_chars - 4);
        if (AsciiToLower(tail[0]) == '.' && AsciiToLower(tail[1]) == 'd' && AsciiToLower(tail[2]) == 'l' &&
            AsciiToLower(tail[3]) == 'l')
            has_dll_suffix = true;
    }
    if (!has_dll_suffix)
    {
        out_dll[dll_chars + 0] = '.';
        out_dll[dll_chars + 1] = 'd';
        out_dll[dll_chars + 2] = 'l';
        out_dll[dll_chars + 3] = 'l';
        out_dll[dll_chars + 4] = '\0';
    }

    // Ordinal form: "Dll.#N" — N is decimal, fits in u32. Reject
    // empty digit run (just '#'), non-digit chars, and any value
    // that overflows u32.
    if (*(dot + 1) == '#')
    {
        const char* digits = dot + 2;
        if (*digits < '0' || *digits > '9')
            return false;
        u64 acc = 0;
        for (const char* p = digits; *p; ++p)
        {
            if (*p < '0' || *p > '9')
                return false;
            acc = acc * 10 + u64(*p - '0');
            if (acc > 0xFFFFFFFFULL)
                return false;
        }
        out.is_ordinal = true;
        out.ordinal = static_cast<u32>(acc);
        out.func = nullptr;
        return true;
    }

    out.is_ordinal = false;
    out.ordinal = 0;
    out.func = dot + 1;
    return true;
}

// Try the caller's preloaded DLL array (with forwarder chase) before
// falling through to the flat stubs table. Returns true and
// writes *out_va on hit; returns false on miss so ResolveImports
// falls through to Win32ThunksLookupKind unchanged.
//
// Forwarder exports (where the EAT RVA points inside the export
// directory to a "Dll.Target" string rather than to a real code
// RVA) are chased recursively: we parse the forwarder, look up
// the target in the same preloaded-DLL array. `depth` bounds the
// recursion against pathological forwarder cycles (depth ~4 is
// enough for real-world multi-hop redirects like
// kernel32→kernelbase→ntdll). Both name-form ("Dll.Func") and
// ordinal-form ("Dll.#N") forwarders are handled.
constexpr u32 kMaxForwarderDepth = 4;

// The depth limit bounds how long a chain is, not how many chains are tried:
// several loaded images may carry one module name (the name is in the file,
// not taken from the file name), and a forwarder that fails moves on to the
// next of them at every level. One top-level lookup therefore also has a
// budget of export-table lookups, linear in the number of images (and one
// lookup looks at some 80 names at most, see PeExportLookupName). An honest
// search needs at most two per image (the `_o_` retry) plus a few per hop.
struct ForwarderBudget
{
    u64 left;
    bool spent; // a lookup was refused: the search was cut off
};

constexpr u64 ForwarderLookupBudget(u64 image_count)
{
    return image_count * 4 + 64;
}

bool ForwarderBudgetTake(ForwarderBudget& budget)
{
    if (budget.left == 0)
    {
        budget.spent = true;
        return false;
    }
    --budget.left;
    return true;
}

// One warning per boot: a program can cause any number of these, from
// GetProcAddress with its image table locked. The names are at debug level.
void WarnForwarderSearchCutOff(const char* what)
{
    KLOG_ONCE_WARN("pe-resolve", "export search cut off: too many loaded images share a module name");
    KLOG_DEBUG_AS(::duetos::core::LogArea::Loader, "pe-resolve", "export search cut off", "import",
                  what != nullptr ? what : "<ordinal>");
}

bool TryResolveViaPreloadedDllsByOrdinalImpl(const char* dll_name, u32 ordinal, const DllImage* dlls, u64 count,
                                             u32 depth, ForwarderBudget& budget, u64* out_va);

bool TryResolveViaPreloadedDllsImpl(const char* dll_name, const char* fn_name, const DllImage* dlls, u64 count,
                                    u32 depth, ForwarderBudget& budget, u64* out_va)
{
    if (depth > kMaxForwarderDepth)
        return false;
    if (dll_name == nullptr || fn_name == nullptr || dlls == nullptr || count == 0 || out_va == nullptr)
        return false;
    auto try_target = [&](const char* target_dll) -> bool
    {
        const u32 target_hash = PeDllNameHash(target_dll);
        for (u64 i = 0; i < count; ++i)
        {
            const DllImage& img = dlls[i];
            if (!img.has_exports || img.state == DllLifecycleState::Unloading)
                continue;
            if (img.exports.name_hash != target_hash || !DllNameEqCI(PeExportsDllName(img.exports), target_dll))
                continue;
            PeExport e{};
            if (!ForwarderBudgetTake(budget))
                return false;
            if (!PeExportLookupName(img.exports, fn_name, e))
            {
                // `_o_`-prefix downlevel-forwarder alias. Modern
                // statically-linked UCRT exes import the CRT family
                // as `_o_<name>` (the "old" / downlevel-forwarder
                // alias ucrtbase publishes for back-compat — e.g.
                // ucrtbase's `_o_calloc` literally tail-calls
                // `calloc`). Our freestanding ucrtbase.dll exports the
                // BASE names only, so an `_o_`-prefixed import misses
                // the exact lookup. Strip the `_o_` and retry the same
                // DLL's export table; on hit the IAT slot binds to the
                // base implementation, which is exactly what the
                // forwarder alias would have reached anyway.
                const bool has_o_prefix =
                    fn_name[0] == '_' && fn_name[1] == 'o' && fn_name[2] == '_' && fn_name[3] != '\0';
                if (!has_o_prefix)
                    continue;
                if (!ForwarderBudgetTake(budget))
                    return false;
                if (!PeExportLookupName(img.exports, fn_name + 3, e))
                    continue;
            }
            if (e.is_forwarder)
            {
                char fwd_dll[kMaxForwarderDllLen];
                ParsedForwarder parsed{};
                if (!ParseForwarder(e.forwarder, fwd_dll, parsed))
                {
                    arch::SerialWrite("[pe-resolve] forwarder unparseable: \"");
                    arch::SerialWrite(e.forwarder ? e.forwarder : "<null>");
                    arch::SerialWrite("\"\n");
                    continue; // fall through to next DLL match / flat stubs
                }
                u64 target_va = 0;
                const bool ok = parsed.is_ordinal
                                    ? TryResolveViaPreloadedDllsByOrdinalImpl(fwd_dll, parsed.ordinal, dlls, count,
                                                                              depth + 1, budget, &target_va)
                                    : TryResolveViaPreloadedDllsImpl(fwd_dll, parsed.func, dlls, count, depth + 1,
                                                                     budget, &target_va);
                if (!ok)
                    continue; // target unknown; fall through
                if (g_loader_trace)
                {
                    arch::SerialWrite("[pe-resolve] via-dll-fwd ");
                    arch::SerialWrite(dll_name);
                    arch::SerialWrite("!");
                    arch::SerialWrite(fn_name);
                    arch::SerialWrite(" -> ");
                    arch::SerialWrite(e.forwarder);
                    arch::SerialWrite(" -> ");
                    arch::SerialWriteHex(target_va);
                    arch::SerialWrite("\n");
                }
                *out_va = target_va;
                return true;
            }
            if (e.rva == 0 || static_cast<u64>(e.rva) >= img.size)
                continue;
            *out_va = img.base_va + static_cast<u64>(e.rva);
            return true;
        }
        return false;
    };
    // Exact literal match first so an app-supplied side-by-side DLL (e.g.
    // xaudio2_9redist.dll or d3dcompiler_43.dll) wins over the built-in alias.
    if (try_target(dll_name))
        return true;
    const char* canon = CanonicalizeDllAlias(dll_name);
    if (canon != nullptr && canon != dll_name)
        return try_target(canon);
    return false;
}

// Ordinal-keyed twin of the recursive resolver above. Used when a
// forwarder string is "Dll.#N" — the chained target is identified
// by its absolute ordinal, not by name. Forwarder exports reached
// via ordinal are themselves chased through the same recursion
// (with depth incremented), so a "kernel32.#100 -> ntdll.RtlFoo"
// chain resolves cleanly.
bool TryResolveViaPreloadedDllsByOrdinalImpl(const char* dll_name, u32 ordinal, const DllImage* dlls, u64 count,
                                             u32 depth, ForwarderBudget& budget, u64* out_va)
{
    if (depth > kMaxForwarderDepth)
        return false;
    if (dll_name == nullptr || dlls == nullptr || count == 0 || out_va == nullptr)
        return false;
    auto try_target = [&](const char* target_dll) -> bool
    {
        const u32 target_hash = PeDllNameHash(target_dll);
        for (u64 i = 0; i < count; ++i)
        {
            const DllImage& img = dlls[i];
            if (!img.has_exports || img.state == DllLifecycleState::Unloading)
                continue;
            if (img.exports.name_hash != target_hash || !DllNameEqCI(PeExportsDllName(img.exports), target_dll))
                continue;
            PeExport e{};
            if (!ForwarderBudgetTake(budget))
                return false;
            if (!PeExportLookupOrdinal(img.exports, ordinal, e))
                continue;
            if (e.is_forwarder)
            {
                char fwd_dll[kMaxForwarderDllLen];
                ParsedForwarder parsed{};
                if (!ParseForwarder(e.forwarder, fwd_dll, parsed))
                {
                    arch::SerialWrite("[pe-resolve] forwarder unparseable: \"");
                    arch::SerialWrite(e.forwarder ? e.forwarder : "<null>");
                    arch::SerialWrite("\"\n");
                    continue;
                }
                u64 target_va = 0;
                const bool ok = parsed.is_ordinal
                                    ? TryResolveViaPreloadedDllsByOrdinalImpl(fwd_dll, parsed.ordinal, dlls, count,
                                                                              depth + 1, budget, &target_va)
                                    : TryResolveViaPreloadedDllsImpl(fwd_dll, parsed.func, dlls, count, depth + 1,
                                                                     budget, &target_va);
                if (!ok)
                    continue;
                if (g_loader_trace)
                {
                    arch::SerialWrite("[pe-resolve] via-dll-fwd ");
                    arch::SerialWrite(dll_name);
                    arch::SerialWrite("!#");
                    arch::SerialWriteHex(ordinal);
                    arch::SerialWrite(" -> ");
                    arch::SerialWrite(e.forwarder);
                    arch::SerialWrite(" -> ");
                    arch::SerialWriteHex(target_va);
                    arch::SerialWrite("\n");
                }
                *out_va = target_va;
                return true;
            }
            if (e.rva == 0 || static_cast<u64>(e.rva) >= img.size)
                continue;
            *out_va = img.base_va + static_cast<u64>(e.rva);
            return true;
        }
        return false;
    };
    if (try_target(dll_name))
        return true;
    const char* canon = CanonicalizeDllAlias(dll_name);
    if (canon != nullptr && canon != dll_name)
        return try_target(canon);
    return false;
}

bool TryResolveViaPreloadedDlls(const char* dll_name, const char* fn_name, const DllImage* dlls, u64 count, u64* out_va)
{
    ForwarderBudget budget{ForwarderLookupBudget(count), false};
    const bool found = TryResolveViaPreloadedDllsImpl(dll_name, fn_name, dlls, count, /*depth=*/0, budget, out_va);
    if (budget.spent)
        WarnForwarderSearchCutOff(fn_name);
    return found;
}

bool TryResolveViaPreloadedDllsByOrdinal(const char* dll_name, u32 ordinal, const DllImage* dlls, u64 count,
                                         u64* out_va)
{
    ForwarderBudget budget{ForwarderLookupBudget(count), false};
    const bool found =
        TryResolveViaPreloadedDllsByOrdinalImpl(dll_name, ordinal, dlls, count, /*depth=*/0, budget, out_va);
    if (budget.spent)
        WarnForwarderSearchCutOff(dll_name);
    return found;
}

// Resolve `fn_name` by NAME across every preloaded DLL, ignoring
// the (contract) DLL name. This is the api-set host-resolution
// FALLBACK: `ResolveImports` consults `ApiSetResolveStatic`
// (kernel/loader/apiset_static.cpp) first, which holds a curated
// contract→host table covering the surface DuetOS PEs touch
// today. This function only runs when the static table missed,
// so the boot log emits `via-apiset-heuristic` (vs the
// deterministic `via-apiset-table`) to make new contracts
// grep-able and promote-able into the table.
//
// First match wins. Collision risk in this fallback is bounded
// because the static table absorbs the common surface; any
// contract reaching here is by definition not yet curated, and
// the heuristic is a safe stopgap until a real PE pushes a
// contract into the boot log that we then promote.
bool TryResolveViaPreloadedDllsAnyName(const char* fn_name, const DllImage* dlls, u64 count, u64* out_va)
{
    if (fn_name == nullptr || dlls == nullptr || count == 0 || out_va == nullptr)
        return false;
    // One budget for the whole walk, and each module name is asked once: the
    // pass for the first image of a name already asked every image of it.
    ForwarderBudget budget{ForwarderLookupBudget(count), false};
    bool found = false;
    for (u64 i = 0; i < count && !found && !budget.spent; ++i)
    {
        const DllImage& img = dlls[i];
        if (!img.has_exports)
            continue;
        const char* host = PeExportsDllName(img.exports);
        if (host == nullptr)
            continue;
        bool asked = false;
        for (u64 j = 0; j < i && !asked; ++j)
            asked = dlls[j].has_exports && DllNameEqCI(PeExportsDllName(dlls[j].exports), host);
        if (asked)
            continue;
        found = TryResolveViaPreloadedDllsImpl(host, fn_name, dlls, count, /*depth=*/0, budget, out_va);
    }
    if (budget.spent)
        WarnForwarderSearchCutOff(fn_name);
    return found;
}

// Resolve ONE import symbol to the VA its IAT slot should hold.
//
// This is the whole resolution ladder — preloaded-DLL EAT (by name
// or ordinal), the api-set contract table and its any-name
// fallback, the retired-kernel32 fail-closed gates, the UCRT `_o_`
// alias retry, and finally the kernel thunk page with its data /
// function catch-alls. It also does the bookkeeping that goes with
// a miss: the fix-journal record, the `[win32-miss]` slot-name
// staging, and the cleanroom trace.
//
// Factored out of ResolveImports so the DELAY-load binder
// (ResolveDelayImports) resolves symbols through the exact same
// ladder. Two copies would be the "parallel subsystems doing the
// same thing" drift hazard in its most dangerous form: what would
// drift are the fail-closed retirement gates, and a binder that
// silently missed one would let a delay import bind a name a
// static import is refused.
//
// `iat_slot_va` is the (not yet bounds-checked) VA of the slot this
// symbol will land in; it is used only to name the slot in the
// miss-logger table. `diag_table_rva` / `diag_slot_index` identify
// the symbol in cleanroom trace records.
//
// Returns false when a fail-closed gate REFUSES the symbol. The
// static-import caller must treat that as a fatal load failure (a
// half-resolved IAT leaves slots that #PF on first call); the
// delay-load caller leaves the slot alone instead, which returns
// the image to exactly the state its linker built.
struct ImportBinding
{
    u64 stub_va = 0;
    bool is_noop_stub = false;
};

// Decode one IMAGE_THUNK_DATA name-table entry into (ordinal,
// name). `ent` is the already-read entry: 8 bytes for PE32+, 4 for
// PE32, with the ordinal flag at bit 63 / bit 31 respectively and
// the IBN RVA in the low 31 bits either way.
//
// By-ordinal entries have no name in the file, so a printable "#N"
// is synthesised into the caller-owned `ordinal_buf` — the caller
// must keep that buffer alive for as long as it uses `out_name`
// (StagedMissAppend takes its own copy for exactly this reason).
//
// Returns false when the IBN RVA does not translate or its name is
// unterminated; the caller decides whether that is fatal. The
// static-import and delay-import name tables have identical shape,
// which is why this is shared rather than copied.
bool DecodeThunkSymbol(const u8* file, u64 file_len, const PeHeaders& h, u64 ent, char (&ordinal_buf)[32],
                       u32& out_ordinal, const char*& out_name)
{
    const u64 ordinal_flag = h.is_pe32 ? (u64(1) << 31) : (u64(1) << 63);
    if ((ent & ordinal_flag) != 0)
    {
        out_ordinal = static_cast<u32>(ent & 0xFFFF);
        ordinal_buf[0] = '#';
        u32 v = out_ordinal;
        u32 digits = 0;
        char tmp[10];
        if (v == 0)
        {
            tmp[digits++] = '0';
        }
        while (v > 0 && digits < sizeof(tmp))
        {
            tmp[digits++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
        u32 out_idx = 1;
        for (u32 i = digits; i > 0 && out_idx + 1 < sizeof(ordinal_buf); --i)
            ordinal_buf[out_idx++] = tmp[i - 1];
        ordinal_buf[out_idx] = '\0';
        out_name = ordinal_buf;
        return true;
    }

    out_ordinal = 0;
    const u32 ibn_rva = static_cast<u32>(ent & 0x7FFFFFFF);
    const u64 ibn_off = RvaToFile(file, file_len, h, ibn_rva);
    if (ibn_off == ~u64(0) || ibn_off + 2 >= file_len)
        return false;
    out_name = BoundedCString(file, file_len, ibn_off + 2);
    return out_name != nullptr;
}

constinit u64 g_bind_slots = 0;
constinit u64 g_bind_misses = 0;

bool BindImportSymbol(const PeHeaders& h, const char* dll_name, const char* fn_name, bool is_ordinal_import,
                      u32 import_ordinal, const DllImage* preloaded_dlls, u64 preloaded_dll_count, u64 iat_slot_va,
                      u32 diag_table_rva, u32 diag_slot_index, ImportBinding& out)
{
    using arch::SerialLineGuard;
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    u64 stub_va = 0;
    bool is_noop_stub = false;
    // Consult the caller's preloaded DLL table first.
    // On hit, the IAT slot is patched with
    // the DLL's export VA directly — no trampoline page,
    // no syscall round-trip — the PE's indirect call
    // lands straight in the DLL's code. Misses fall
    // through to Win32ThunksLookupKind, preserving all
    // existing stub-table behaviour.
    //
    // For ordinal imports we ask the EAT directly; the
    // flat stub table is name-keyed and won't match.
    bool resolved_via_dll =
        is_ordinal_import
            ? TryResolveViaPreloadedDllsByOrdinal(dll_name, import_ordinal, preloaded_dlls, preloaded_dll_count,
                                                  &stub_va)
            : TryResolveViaPreloadedDlls(dll_name, fn_name, preloaded_dlls, preloaded_dll_count, &stub_va);
    // API-set fallback: an "api-ms-win-*" / "ext-ms-win-*"
    // import names a contract, not a real DLL, so the exact
    // (dll,fn) match above misses. Two-tier resolution:
    //
    //   1. Static contract→host table (`apiset_static.cpp`).
    //      The deterministic path — for every contract the
    //      table knows, route directly to the named host
    //      and let the normal (dll, fn) resolution chase
    //      forwarders. Boot log says `via-apiset-table`.
    //
    //   2. "First preloaded export by name" heuristic
    //      (`TryResolveViaPreloadedDllsAnyName`). Fallback
    //      for contracts the table doesn't yet cover. Boot
    //      log says `via-apiset-heuristic` so a new
    //      contract is grep-able and can be added to the
    //      table in a follow-on slice.
    const bool is_api_set_contract = IsApiSetContract(dll_name);
    const char* api_set_host = nullptr;
    if (is_api_set_contract)
        (void)::duetos::loader::ApiSetResolveStatic(dll_name, &api_set_host);

    const bool is_retired_kernel32_name =
        !h.is_pe32 && !is_ordinal_import && win32::IsRetiredKernel32ImportName(fn_name);
    const bool is_recognized_retired_api_set_alias = is_retired_kernel32_name && is_api_set_contract &&
                                                     api_set_host != nullptr &&
                                                     win32::IsKernel32ProviderDll(api_set_host);
    const bool retired_import_requires_real_dll =
        is_retired_kernel32_name && (win32::IsKernel32ProviderDll(dll_name) || is_recognized_retired_api_set_alias);

    // API-set prefixes alone are not authority to borrow a kernel32
    // export. A retired name may use a contract only when the static
    // schema recognizes it and names kernel32/kernelbase as its host.
    // This prevents fabricated or wrong-host contracts from turning
    // a fail-closed retirement entry into an any-name lookup.
    if (is_retired_kernel32_name && is_api_set_contract && !is_recognized_retired_api_set_alias)
    {
        core::CleanroomTraceRecord("pe-loader", "retired-import-invalid-api-set", h.image_base, diag_table_rva,
                                   diag_slot_index);
        core::LogWithString(core::LogLevel::Error, "pe-resolve", "RETIRED import uses unrecognized API-set provider",
                            "fn", fn_name);
        core::LogWithString(core::LogLevel::Error, "pe-resolve", "  from", "dll", dll_name);
        return false;
    }

    // All retired aliases converge on the one linked artifact the
    // build verifies. This also handles direct kernelbase imports
    // and API-set contracts whose nominal host is kernelbase.
    if (!resolved_via_dll && retired_import_requires_real_dll &&
        TryResolveViaPreloadedDlls("kernel32.dll", fn_name, preloaded_dlls, preloaded_dll_count, &stub_va))
    {
        resolved_via_dll = true;
        if (g_loader_trace)
        {
            SerialLineGuard guard;
            arch::SerialWrite("[pe-resolve] via-retired-provider ");
            arch::SerialWrite(dll_name);
            arch::SerialWrite("!");
            arch::SerialWrite(fn_name);
            arch::SerialWrite(" -> kernel32.dll\n");
        }
    }

    if (!resolved_via_dll && !is_ordinal_import && is_api_set_contract && !retired_import_requires_real_dll)
    {
        if (api_set_host != nullptr)
        {
            if (TryResolveViaPreloadedDlls(api_set_host, fn_name, preloaded_dlls, preloaded_dll_count, &stub_va))
            {
                resolved_via_dll = true;
                if (g_loader_trace)
                {
                    SerialLineGuard guard;
                    arch::SerialWrite("[pe-resolve] via-apiset-table ");
                    arch::SerialWrite(dll_name);
                    arch::SerialWrite("!");
                    arch::SerialWrite(fn_name);
                    arch::SerialWrite(" -> ");
                    arch::SerialWrite(api_set_host);
                    arch::SerialWrite("\n");
                }
            }
        }
        // A retired kernel32 contract must never bind a coincidental
        // same-name export from some other preloaded DLL.
        if (!resolved_via_dll &&
            TryResolveViaPreloadedDllsAnyName(fn_name, preloaded_dlls, preloaded_dll_count, &stub_va))
        {
            resolved_via_dll = true;
            SerialLineGuard guard;
            SerialWrite("[pe-resolve] via-apiset-heuristic ");
            SerialWrite(dll_name);
            SerialWrite("!");
            SerialWrite(fn_name);
            SerialWrite("\n");
        }
    }
    // UCRT `_o_` alias set. `api-ms-win-crt-private-l1-1-0.dll`
    // re-exports the CRT entry points a second time under an `_o_`
    // prefix — `_o__initialize_onexit_table` IS
    // `_initialize_onexit_table`, `_o_exit` IS `exit`. The prefix is
    // an internal UCRT convention for the ordinal-stable private
    // contract, not a distinct function, so nothing implements the
    // prefixed spelling anywhere and the exact-name lookups above
    // always miss.
    //
    // This is high-volume, not exotic: a survey of every 64-bit .exe
    // in System32 counted ~241 binaries importing each of ~15 `_o_`
    // names. Every base name they want is already provided by
    // ucrtbase and by the thunk table; only the spelling stood in
    // the way.
    //
    // `_o_` is a reserved UCRT-internal prefix — no shipping Win32
    // DLL exports an unrelated symbol starting with it — so the
    // retry cannot shadow a legitimate export. It is gated behind
    // every earlier attempt having failed, and behind the retired-
    // name rules, so it can only ever turn a miss into a hit.
    if (!resolved_via_dll && !is_ordinal_import && !retired_import_requires_real_dll && fn_name[0] == '_' &&
        fn_name[1] == 'o' && fn_name[2] == '_' && fn_name[3] != '\0')
    {
        const char* alias_base = fn_name + 3;
        if (TryResolveViaPreloadedDllsAnyName(alias_base, preloaded_dlls, preloaded_dll_count, &stub_va))
        {
            resolved_via_dll = true;
            if (g_loader_trace)
            {
                SerialLineGuard guard;
                arch::SerialWrite("[pe-resolve] via-ucrt-o-alias ");
                arch::SerialWrite(dll_name);
                arch::SerialWrite("!");
                arch::SerialWrite(fn_name);
                arch::SerialWrite(" -> ");
                arch::SerialWrite(alias_base);
                arch::SerialWrite("\n");
            }
        }
    }

    // A retired PE32+ named import may use an exact DLL EAT hit or
    // one of the canonical aliases above. If neither resolves, fail
    // the load before the legacy table or generic miss logger,
    // regardless of which DLL name supplied the malformed import.
    // A successful same-name export from another real DLL remains
    // valid because PE export names are scoped to their DLL.
    if (win32::RetiredNamedImportWouldFallBack(h.is_pe32, is_ordinal_import, resolved_via_dll, fn_name))
    {
        core::CleanroomTraceRecord("pe-loader", "retired-import-unresolved", h.image_base, diag_table_rva,
                                   diag_slot_index);
        core::LogWithString(core::LogLevel::Error, "pe-resolve", "RETIRED import requires exact real DLL export", "fn",
                            fn_name);
        core::LogWithString(core::LogLevel::Error, "pe-resolve", "  from", "dll", dll_name);
        return false;
    }
    // A missing PE32+ ordinal from a kernel provider has no
    // trustworthy name to match against the retirement manifest
    // or legacy table. Reject it instead of turning "#<ordinal>"
    // into a generic success-returning miss thunk. Valid ordinals
    // have already resolved through the preloaded DLL EAT above.
    if (!resolved_via_dll && !h.is_pe32 && is_ordinal_import &&
        (win32::IsKernel32ProviderDll(dll_name) || is_api_set_contract))
    {
        core::CleanroomTraceRecord("pe-loader", "kernel-provider-ordinal-unresolved", h.image_base, diag_table_rva,
                                   diag_slot_index);
        core::LogWithString(core::LogLevel::Error, "pe-resolve", "UNRESOLVED kernel-provider ordinal import", "fn",
                            fn_name);
        core::LogWithString(core::LogLevel::Error, "pe-resolve", "  from", "dll", dll_name);
        return false;
    }
    if (resolved_via_dll)
    {
        if (g_loader_trace)
        {
            SerialLineGuard guard;
            arch::SerialWrite("[pe-resolve] via-dll ");
            arch::SerialWrite(dll_name);
            arch::SerialWrite("!");
            arch::SerialWrite(fn_name);
            arch::SerialWrite(" -> ");
            arch::SerialWriteHex(stub_va);
            arch::SerialWrite("\n");
        }
    }
    else if (h.is_pe32)
    {
        // PE32: via-DLL miss → 32-bit unresolved-import
        // stub. The Win32ThunksLookupKind path is skipped
        // because the bytes in the PE32+ thunks page are
        // 64-bit instructions; decoding them in compat
        // mode would trap immediately. The 32-bit stub
        // ends the process with 0xDEAD0042, so any call to an
        // unresolved import cleanly terminates the
        // process with a readable signature.
        stub_va = win32::kWin32Thunks32UnresolvedVa;
        is_noop_stub = true;
    }
    else if (!win32::Win32ThunksLookupKind(dll_name, fn_name, &stub_va, &is_noop_stub) &&
             (api_set_host == nullptr || !win32::Win32ThunksLookupKind(api_set_host, fn_name, &stub_va, &is_noop_stub)))
    {
        // Unresolved import. Two flavours land here:
        //   - Functions -> miss-logger thunk (R-X). Called,
        //     logs a `[win32-miss]` line + returns 0, or a
        //     failure status where 0 would mean success
        //     (Win32ThunksLookupMiss).
        //   - Data (e.g. `?cout@std@@3V...`) -> data-miss
        //     landing pad in the proc-env page (RW, zeros).
        //     Dereferenced as a pointer, reads 0 cleanly.
        // Picking the right bucket is a name-mangling
        // heuristic (`?...@@3...` == MSVC global data).
        const bool is_data = win32::IsLikelyDataImport(fn_name);
        // Per-name override for the well-known CRT data
        // globals (`__argv`, `__argc`, `_acmdln`, `_wcmdln`)
        // takes precedence over the all-zeros catch-all.
        // The IAT then holds the proc-env slot VA holding
        // the populated value, so the CRT's argv-walk
        // pattern reads a real argv pointer instead of zero.
        const bool data_named = is_data && win32::Win32ThunksLookupDataNamed(fn_name, &stub_va);
        const bool ok = data_named ? true
                        : is_data  ? win32::Win32ThunksLookupDataCatchAll(&stub_va)
                                   : win32::Win32ThunksLookupMiss(dll_name, fn_name, &stub_va);
        if (!ok)
        {
            core::CleanroomTraceRecord("pe-loader", "import-unresolved-fatal", h.image_base, diag_table_rva,
                                       diag_slot_index);
            core::LogWithString(core::LogLevel::Error, "pe-resolve", "UNRESOLVED import (no catch-all)", "fn", fn_name);
            core::LogWithString(core::LogLevel::Error, "pe-resolve", "  from", "dll", dll_name);
            return false;
        }
        // Only the catch-all branches resolved to a generic
        // noop. data_named pointed the IAT slot at a real
        // proc-env-backed location; treating it as a noop
        // would re-journal it on every boot via the
        // noop-stub path below, defeating the dedup the
        // data-named lookup provides.
        is_noop_stub = !data_named;
        const char* msg = data_named ? "data import -> proc-env named slot"
                          : is_data  ? "unknown import -> data-miss zero pad"
                                     : "unknown import -> catch-all NO-OP";
        core::LogWithString(core::LogLevel::Warn, "pe-resolve", msg, "fn", fn_name);
        core::LogWithString(core::LogLevel::Warn, "pe-resolve", "  from", "dll", dll_name);
        // Record the gap. Build "<dll>!<fn>" into a 40-byte
        // source_pin so the reviewer can grep the journal
        // for "ntdll!Nt..." or "kernel32!Csr...". `data_named`
        // is excluded — those resolved to a real proc-env slot
        // and aren't a gap. Skipped when the journal isn't
        // initialised (very early boot, before kernel_main
        // has called FixJournalInit; static allocator
        // ordering should make that unreachable in practice).
        if (!data_named)
        {
            char pin[40];
            BuildFixJournalPin(dll_name, fn_name, pin);
            (void)::duetos::diag::FixJournalRecord(::duetos::diag::FixDetector::UnmappedThunk, pin,
                                                   is_data ? "implement data import" : "implement Win32 thunk",
                                                   h.image_base, 0);
        }
        // Only FUNCTION catch-alls need an IAT-slot-name
        // mapping in the miss-logger table — data imports
        // aren't called, just dereferenced, and will never
        // hit SYS_WIN32_MISS_LOG.
        if (!is_data)
        {
            StagedMissAppend(h.iat_misses, iat_slot_va, fn_name);
        }
        core::CleanroomTraceRecord("pe-loader", is_data ? "import-data-catchall" : "import-fn-catchall", h.image_base,
                                   diag_table_rva, diag_slot_index);
    }

    out.stub_va = stub_va;
    out.is_noop_stub = is_noop_stub;
    (void)__atomic_fetch_add(&g_bind_slots, 1, __ATOMIC_RELAXED);
    if (is_noop_stub)
        (void)__atomic_fetch_add(&g_bind_misses, 1, __ATOMIC_RELAXED);
    return true;
}

bool ResolveImports(const u8* file, u64 file_len, const PeHeaders& h, duetos::mm::AddressSpace* as,
                    const DllImage* preloaded_dlls, u64 preloaded_dll_count)
{
    KPATH(Manual, "loader.pe.resolve_imports");
    KLOG_TRACE_SCOPE("pe-resolve", "ResolveImports");
    using arch::SerialLineGuard;
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    KDBG_V(PeImport, "pe-resolve", "ResolveImports enter; preloaded_dll_count", preloaded_dll_count);
    const PeDataDir imp = ReadDataDir(file, file_len, h, kDirEntryImport);
    if (imp.rva == 0 || imp.size == 0)
    {
        KPATH(Branch, "loader.pe.resolve_imports.no_import_dir");
        KDBG(PeImport, "pe-resolve", "no import directory — skipping");
        return true; // no imports, nothing to do
    }

    const u64 tbl_off = RvaToFile(file, file_len, h, imp.rva);
    // Subtractive bound: `tbl_off + imp.size > file_len` wraps on
    // hostile inputs where tbl_off is near UINT64_MAX. Compare via
    // subtraction so wraparound can't bracket the buffer end.
    if (tbl_off == ~u64(0) || tbl_off > file_len || imp.size > file_len - tbl_off)
    {
        SerialWrite("[pe-resolve] import table rva out of bounds\n");
        return false;
    }
    KDBG_2V(PeImport, "pe-resolve", "import table mapped", "tbl_off", tbl_off, "size", imp.size);

    u32 walked = 0; // functions, over all descriptors
    u32 resolved = 0;

    for (u32 d = 0; d < kMaxImportDescriptors && d < imp.size / kImportDescriptorSize; ++d)
    {
        const u64 desc_off = tbl_off + static_cast<u64>(d) * kImportDescriptorSize;
        const u8* desc = file + desc_off;
        const u32 orig_thunk = LeU32(desc + 0);
        const u32 name_rva = LeU32(desc + 12);
        const u32 first_thunk = LeU32(desc + 16);
        if (orig_thunk == 0 && name_rva == 0 && first_thunk == 0)
            break; // terminator

        const u64 name_off = RvaToFile(file, file_len, h, name_rva);
        const char* dll_name = (name_off == ~u64(0)) ? nullptr : BoundedCString(file, file_len, name_off);
        if (dll_name == nullptr)
        {
            {
                SerialLineGuard guard;
                SerialWrite("[pe-resolve] descriptor ");
                SerialWriteHex(d);
                SerialWrite(": bad dll name rva\n");
            }
            return false;
        }

        // Walk the INT (which sits in .rdata and is stable
        // across load) to get function names. The IAT might
        // already have been patched by the OS in a real
        // Windows load, but on disk INT == IAT until the
        // loader runs, so OriginalFirstThunk and FirstThunk
        // are interchangeable as the name table source. We
        // prefer OriginalFirstThunk (present on every
        // non-bound import) and fall back to FirstThunk.
        const u32 int_rva = orig_thunk ? orig_thunk : first_thunk;
        if (int_rva == 0 || first_thunk == 0)
        {
            {
                SerialLineGuard guard;
                SerialWrite("[pe-resolve] ");
                SerialWrite(dll_name);
                SerialWrite(": descriptor missing IAT or INT\n");
            }
            return false;
        }
        const u64 int_off = RvaToFile(file, file_len, h, int_rva);
        if (int_off == ~u64(0))
        {
            {
                SerialLineGuard guard;
                SerialWrite("[pe-resolve] ");
                SerialWrite(dll_name);
                SerialWrite(": INT rva out of bounds\n");
            }
            return false;
        }

        // IAT entry size depends on PE32+ (8 bytes) vs PE32 (4 bytes).
        // Ordinal flag is bit 63 in PE32+, bit 31 in PE32. The low 31
        // bits carry the IBN RVA in both formats; the low 16 bits
        // carry the ordinal value when the flag is set.
        const u64 ent_bytes = h.is_pe32 ? u64(4) : u64(8);
        const u64 ordinal_flag = h.is_pe32 ? (u64(1) << 31) : (u64(1) << 63);
        for (u32 fn_idx = 0; fn_idx < loader::kPeMaxImportsPerDll; ++fn_idx)
        {
            const u64 int_ent_off = int_off + u64(fn_idx) * ent_bytes;
            if (int_ent_off + ent_bytes > file_len)
                break;
            const u64 ent = h.is_pe32 ? u64(LeU32(file + int_ent_off)) : LeU64(file + int_ent_off);
            if (ent == 0)
                break;
            if (++walked > loader::kPeMaxImportsTotal)
            {
                SerialWrite("[pe-resolve] too many imported functions\n");
                return false;
            }

            // Ordinal vs by-name: the ordinal flag bit gates which
            // shape the low bits carry.
            const bool is_ordinal_import = (ent & ordinal_flag) != 0;
            u32 import_ordinal = 0;
            const char* fn_name = nullptr;
            char ordinal_name_buf[32];
            if (!DecodeThunkSymbol(file, file_len, h, ent, ordinal_name_buf, import_ordinal, fn_name))
            {
                {
                    SerialLineGuard guard;
                    SerialWrite("[pe-resolve] ");
                    SerialWrite(dll_name);
                    SerialWrite(": INT entry name out of bounds\n");
                }
                return false;
            }

            ImportBinding binding;
            const u64 iat_slot_off = u64(first_thunk) + u64(fn_idx) * ent_bytes;
            if (!BindImportSymbol(h, dll_name, fn_name, is_ordinal_import, import_ordinal, preloaded_dlls,
                                  preloaded_dll_count, h.image_base + iat_slot_off, first_thunk, fn_idx, binding))
            {
                return false;
            }
            const u64 stub_va = binding.stub_va;
            const bool is_noop_stub = binding.is_noop_stub;

            // Patch the IAT slot. Slot size is bitness-dependent
            // (8 bytes for PE32+, 4 for PE32) — the same as the INT
            // entry size we just read. For PE32 the resolved VA
            // must fit in 32 bits; we asserted this implicitly by
            // mapping the 32-bit DLL set into the low 4 GiB.
            // first_thunk is the import descriptor's FirstThunk RVA —
            // attacker-controlled and, like the .reloc case above,
            // bounded to the image extent (the helper's frame check
            // alone does not stop a direct-map write; see
            // loader/image_patch.h — single source of truth).
            if (!loader::ImageRangeInBounds(iat_slot_off, ent_bytes, h.image_size))
            {
                {
                    SerialLineGuard guard;
                    SerialWrite("[pe-resolve] ");
                    SerialWrite(dll_name);
                    SerialWrite("!");
                    SerialWrite(fn_name);
                    SerialWrite(": IAT slot outside image\n");
                }
                return false;
            }
            const u64 iat_slot_va = h.image_base + iat_slot_off;
            // Store little-endian; ImageDirectWriteLe resolves each
            // byte's frame independently, so a slot that straddles a
            // page boundary is handled correctly (the old single
            // frame-lookup write here did not).
            if (!loader::ImageDirectWriteLe(as, iat_slot_va, ent_bytes, stub_va))
            {
                {
                    SerialLineGuard guard;
                    SerialWrite("[pe-resolve] ");
                    SerialWrite(dll_name);
                    SerialWrite("!");
                    SerialWrite(fn_name);
                    SerialWrite(": IAT slot VA not mapped\n");
                }
                return false;
            }
            ++resolved;

            // Structured klog: Info for real stubs, Warn for no-op
            // "safe-ignore" shims. The Warn colour (yellow) makes it
            // obvious at boot-log skim which imports will silently
            // misbehave if the PE actually relies on them.
            const core::LogLevel lvl = is_noop_stub ? core::LogLevel::Warn : core::LogLevel::Info;
            const char* msg = is_noop_stub ? "import resolved to NO-OP stub" : "import resolved";
            if (is_noop_stub || g_loader_trace)
                core::LogWithString(lvl, "pe-resolve", msg, "fn", fn_name);

            // Journal the resolved-to-NO-OP path too: the catch-all
            // earlier in this function only caught imports with no
            // table entry at all. A function that DOES have a thunk
            // entry but resolves to `kOffReturnZero` / `kOffReturnOne`
            // / `kOffMissLogger` / `kOffCritSecNop` is still a gap —
            // the call returns a constant rather than doing the real
            // work. Dedup by (UnmappedThunk, "<dll>!<fn>") collapses
            // repeats, so a PE that calls the same noop 1000 times
            // shows up once with repeat_count=1000.
            if (is_noop_stub)
            {
                char pin[40];
                BuildFixJournalPin(dll_name, fn_name, pin);
                (void)::duetos::diag::FixJournalRecord(::duetos::diag::FixDetector::UnmappedThunk, pin,
                                                       "implement Win32 thunk (currently noop-stub)", h.image_base, 1);
            }
        }
    }

    if (g_loader_trace)
        core::LogWithValue(core::LogLevel::Info, "pe-resolve", "total imports resolved", resolved);
    core::CleanroomTraceRecord("pe-loader", "imports-resolved", h.image_base, resolved, 0);
    return true;
}

// Bind IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT (index 13) eagerly.
//
// A delay-load call site is `call [__imp_Foo]` through a slot in
// the image's delay IAT — structurally identical to a static
// import. What differs is who fills the slot: the linker seeds it
// with the address of a `__tailMerge` stub it emitted into the
// image, and that stub calls the image's own `__delayLoadHelper2`
// (linked in from delayimp.lib), which does LoadLibrary +
// GetProcAddress and overwrites the slot on first call.
//
// We fill the slot at load time instead, through the SAME ladder a
// static import uses, so the helper never runs. See
// wiki/reference/Design-Decisions.md for why (short version: our
// GetProcAddress deliberately reports a miss for no-op thunks so
// that feature probes keep their meaning, which makes the helper
// path strictly weaker than the binder, and eager binding routes
// delay-load misses into the same `[win32-miss]` / fix-journal
// diagnostics static imports already get).
//
// Failure policy differs from ResolveImports on purpose:
//
//   - A MALFORMED directory (table out of bounds, descriptor
//     truncated, DLL name unterminated, IAT slot outside the
//     image) fails the load. Those are hostile-image signals and
//     get the same treatment the static path gives them.
//   - An UNRESOLVABLE symbol does NOT fail the load. The slot is
//     left holding the linker's own thunk, which is exactly the
//     state the image shipped in — Windows likewise loads such an
//     image fine and only fails at the first call. Failing here
//     would reject binaries that delay-load a DLL they never
//     touch, which is the whole point of delay-loading.
//
// Returns false only for the malformed cases above.
// Resolve a DLL name (or its static API-set host) to the mapped base VA of a
// preloaded/SxS DLL so delay-load `rvaHmod` slots cache the real HMODULE.
u64 FindPreloadedDllBaseForDelayHmod(const char* dll_name, const DllImage* preloaded_dlls, u64 preloaded_dll_count)
{
    if (dll_name == nullptr || preloaded_dlls == nullptr || preloaded_dll_count == 0)
        return 0;
    auto find_exact = [&](const char* target) -> u64
    {
        for (u64 i = 0; i < preloaded_dll_count; ++i)
        {
            const DllImage& img = preloaded_dlls[i];
            if (!img.has_exports || img.base_va == 0 || img.state == DllLifecycleState::Unloading)
                continue;
            const char* have = PeExportsDllName(img.exports);
            if (have != nullptr && DllNameEqCI(have, target))
                return img.base_va;
        }
        return 0;
    };
    if (const u64 direct = find_exact(dll_name); direct != 0)
        return direct;
    if (IsApiSetContract(dll_name))
    {
        const char* host = nullptr;
        if (::duetos::loader::ApiSetResolveStatic(dll_name, &host) && host != nullptr)
        {
            if (const u64 via_host = find_exact(host); via_host != 0)
                return via_host;
        }
    }
    return 0;
}

bool ResolveDelayImports(const u8* file, u64 file_len, const PeHeaders& h, duetos::mm::AddressSpace* as,
                         const DllImage* preloaded_dlls, u64 preloaded_dll_count)
{
    using namespace ::duetos::loader::delayimp;
    using arch::SerialLineGuard;
    using arch::SerialWrite;
    using arch::SerialWriteHex;

    const PeDataDir dir = ReadDataDir(file, file_len, h, kDirEntryDelayImport);
    if (dir.rva == 0 || dir.size == 0)
        return true; // no delay imports

    const u64 tbl_off = RvaToFile(file, file_len, h, dir.rva);
    if (!DelayTableInBounds(tbl_off, dir.size, file_len))
    {
        SerialWrite("[pe-delay] delay-import table rva out of bounds\n");
        return false;
    }

    u32 walked = 0; // functions, over all descriptors
    const u64 ent_bytes = h.is_pe32 ? u64(4) : u64(8);
    const u64 ordinal_flag = h.is_pe32 ? (u64(1) << 31) : (u64(1) << 63);
    u32 bound = 0;
    u32 skipped = 0;

    for (u32 d = 0; d < kMaxDelayDescriptors && d < dir.size / kDelayDescriptorSize; ++d)
    {
        DelayDescriptor desc{};
        DelayDescStatus ds = ReadDelayDescriptor(file, file_len, tbl_off, d, desc);
        if (ds == DelayDescStatus::Terminator || ds == DelayDescStatus::IndexOverflow)
            break;
        if (ds == DelayDescStatus::Incomplete)
        {
            SerialWrite("[pe-delay] descriptor truncated by end-of-file\n");
            return false;
        }
        bool is_vc6_abs = false;
        if (ds == DelayDescStatus::NotRvaForm)
        {
            DelayDescriptor normalized{};
            const DelayDescStatus ns =
                NormalizeVc6DelayDescriptor(desc, h.preferred_image_base, h.image_size, normalized);
            if (ns == DelayDescStatus::Ok)
            {
                desc = normalized;
                ds = DelayDescStatus::Ok;
                is_vc6_abs = true;
            }
            else
            {
                ds = ns;
            }
        }
        if (ds != DelayDescStatus::Ok)
        {
            SerialLineGuard guard;
            SerialWrite("[pe-delay] descriptor skipped status=");
            SerialWrite(DelayDescStatusName(ds));
            SerialWrite("\n");
            ++skipped;
            continue;
        }

        const u64 name_off = RvaToFile(file, file_len, h, desc.name_rva);
        const char* dll_name = (name_off == ~u64(0)) ? nullptr : BoundedCString(file, file_len, name_off);
        if (dll_name == nullptr || dll_name[0] == '\0')
        {
            SerialWrite("[pe-delay] descriptor has bad DLL name rva\n");
            return false;
        }

        const u64 int_off = RvaToFile(file, file_len, h, desc.int_rva);
        if (int_off == ~u64(0))
        {
            SerialLineGuard guard;
            SerialWrite("[pe-delay] ");
            SerialWrite(dll_name);
            SerialWrite(": INT rva out of bounds\n");
            return false;
        }

        u32 dll_bound = 0;
        for (u32 fn_idx = 0; fn_idx < loader::kPeMaxImportsPerDll; ++fn_idx)
        {
            const u64 int_ent_off = int_off + u64(fn_idx) * ent_bytes;
            if (int_ent_off + ent_bytes > file_len)
                break;
            u64 ent = h.is_pe32 ? u64(LeU32(file + int_ent_off)) : LeU64(file + int_ent_off);
            if (ent == 0)
                break;
            if (++walked > loader::kPeMaxImportsTotal)
            {
                SerialWrite("[pe-delay] too many imported functions\n");
                return false;
            }
            if (is_vc6_abs)
            {
                u64 norm_ent = 0;
                if (!NormalizeVc6DelayThunkEntry(ent, h.is_pe32, h.preferred_image_base, h.image_size, norm_ent))
                {
                    SerialLineGuard guard;
                    SerialWrite("[pe-delay] ");
                    SerialWrite(dll_name);
                    SerialWrite(": VC6 INT entry VA out of bounds\n");
                    return false;
                }
                ent = norm_ent;
            }

            u32 import_ordinal = 0;
            const char* fn_name = nullptr;
            char ordinal_name_buf[32];
            if (!DecodeThunkSymbol(file, file_len, h, ent, ordinal_name_buf, import_ordinal, fn_name))
            {
                SerialLineGuard guard;
                SerialWrite("[pe-delay] ");
                SerialWrite(dll_name);
                SerialWrite(": INT entry name out of bounds\n");
                return false;
            }
            const bool is_ordinal_import = (ent & ordinal_flag) != 0;

            // The delay IAT slot. Bounds-checked BEFORE resolving so
            // a crafted rvaIAT can never reach the direct-map write
            // (loader/image_patch.h is the single source of truth for
            // this invariant — the frame lookup alone does not stop a
            // write aimed at the image's own R-X .text, the TEB, or
            // the proc-env page).
            const u64 slot_off = u64(desc.iat_rva) + u64(fn_idx) * ent_bytes;
            if (!loader::ImageRangeInBounds(slot_off, ent_bytes, h.image_size))
            {
                SerialLineGuard guard;
                SerialWrite("[pe-delay] ");
                SerialWrite(dll_name);
                SerialWrite("!");
                SerialWrite(fn_name);
                SerialWrite(": delay IAT slot outside image\n");
                return false;
            }
            const u64 slot_va = h.image_base + slot_off;

            ImportBinding binding;
            if (!BindImportSymbol(h, dll_name, fn_name, is_ordinal_import, import_ordinal, preloaded_dlls,
                                  preloaded_dll_count, slot_va, desc.iat_rva, fn_idx, binding))
            {
                // Refused by a fail-closed gate. Leave the linker's
                // thunk in place rather than binding something the
                // static path would have rejected.
                SerialLineGuard guard;
                SerialWrite("[pe-delay] refused ");
                SerialWrite(dll_name);
                SerialWrite("!");
                SerialWrite(fn_name);
                SerialWrite(" — slot left on the image's own helper\n");
                ++skipped;
                continue;
            }

            if (!loader::ImageDirectWriteLe(as, slot_va, ent_bytes, binding.stub_va))
            {
                SerialLineGuard guard;
                SerialWrite("[pe-delay] ");
                SerialWrite(dll_name);
                SerialWrite("!");
                SerialWrite(fn_name);
                SerialWrite(": delay IAT slot VA not mapped\n");
                return false;
            }
            ++dll_bound;
            ++bound;

            const core::LogLevel lvl = binding.is_noop_stub ? core::LogLevel::Warn : core::LogLevel::Info;
            if (binding.is_noop_stub || g_loader_trace)
                core::LogWithString(lvl, "pe-delay",
                                    binding.is_noop_stub ? "delay import bound to NO-OP stub" : "delay import bound",
                                    "fn", fn_name);
        }

        // Populate the descriptor's `rvaHmod` cache slot with the loaded
        // module's base VA so delay-load helpers / unload queries observe the
        // bound HMODULE instead of NULL.
        if (desc.hmod_rva != 0 && dll_bound > 0)
        {
            if (!loader::ImageRangeInBounds(desc.hmod_rva, ent_bytes, h.image_size))
            {
                SerialLineGuard guard;
                SerialWrite("[pe-delay] ");
                SerialWrite(dll_name);
                SerialWrite(": rvaHmod outside image\n");
                return false;
            }
            u64 hmod = FindPreloadedDllBaseForDelayHmod(dll_name, preloaded_dlls, preloaded_dll_count);
            if (hmod == 0 && !h.is_pe32)
                hmod = win32::kWin32ThunksVa;
            if (hmod != 0 && !loader::ImageDirectWriteLe(as, h.image_base + u64(desc.hmod_rva), ent_bytes, hmod))
            {
                SerialLineGuard guard;
                SerialWrite("[pe-delay] ");
                SerialWrite(dll_name);
                SerialWrite(": rvaHmod VA not mapped\n");
                return false;
            }
        }

        if (g_loader_trace)
        {
            SerialLineGuard guard;
            arch::SerialWrite("[pe-delay] ");
            arch::SerialWrite(dll_name);
            arch::SerialWrite(" bound=");
            arch::SerialWriteHex(dll_bound);
            arch::SerialWrite("\n");
        }
    }

    if (g_loader_trace)
        core::LogWithValue(core::LogLevel::Info, "pe-delay", "delay imports bound", bound);
    core::CleanroomTraceRecord("pe-loader", "delay-imports-resolved", h.image_base, bound, skipped);
    if (g_loader_trace)
    {
        arch::SerialWrite("[pe-delay] total bound=");
        arch::SerialWriteHex(bound);
        arch::SerialWrite(" skipped=");
        arch::SerialWriteHex(skipped);
        arch::SerialWrite("\n");
    }
    return true;
}

// Read a NUL-terminated ASCII string from an already-mapped PE image inside `as`
// bounded by both `image_size` and `cap`. Returns true iff a NUL terminator was
// observed within `cap` bytes.
bool ReadMappedCString(duetos::mm::AddressSpace* as, u64 base_va, u64 image_size, u32 rva, char* out, u64 cap)
{
    if (as == nullptr || out == nullptr || cap < 2 || u64(rva) >= image_size)
        return false;
    u64 max_read = image_size - u64(rva);
    if (max_read > cap)
        max_read = cap;
    u64 copied = 0;
    while (copied < max_read)
    {
        u64 chunk = 64;
        if (chunk > max_read - copied)
            chunk = max_read - copied;
        if (!ReadUserSpan(as, base_va + u64(rva) + copied, out + copied, chunk))
            return false;
        for (u64 i = 0; i < chunk; ++i)
        {
            if (out[copied + i] == '\0')
                return true;
        }
        copied += chunk;
    }
    return false;
}

bool DecodeThunkSymbolFromMappedAs(duetos::mm::AddressSpace* as, const PeHeaders& h, u64 ent, char (&name_buf)[256],
                                   u32& out_ordinal, const char*& out_name)
{
    const u64 ordinal_flag = h.is_pe32 ? (u64(1) << 31) : (u64(1) << 63);
    if ((ent & ordinal_flag) != 0)
    {
        out_ordinal = static_cast<u32>(ent & 0xFFFF);
        name_buf[0] = '#';
        u32 v = out_ordinal;
        u32 digits = 0;
        char tmp[10];
        if (v == 0)
            tmp[digits++] = '0';
        while (v > 0 && digits < sizeof(tmp))
        {
            tmp[digits++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
        u32 p = 1;
        while (digits > 0 && p + 1 < sizeof(name_buf))
            name_buf[p++] = tmp[--digits];
        name_buf[p] = '\0';
        out_name = name_buf;
        return true;
    }
    const u64 ibn_rva64 = ent & 0x7FFFFFFFULL;
    if (!loader::ImageRangeInBounds(ibn_rva64, 3, h.image_size))
        return false;
    if (!ReadMappedCString(as, h.image_base, h.image_size, static_cast<u32>(ibn_rva64 + 2), name_buf, sizeof(name_buf)))
        return false;
    out_ordinal = 0;
    out_name = name_buf;
    return true;
}

// Single-pass streaming section mapper for large PEs (>16 MiB, e.g. 150 MiB
// Godot `material_maker.exe`). Pre-maps all zero-filled user pages for every
// section with exact W^X and GS-03 shared-page protection merge, then streams
// the entire file `[0, src.file_len)` linearly in one pass, verifying the
// `[0, hdr_len)` header prefix byte-for-byte against `hdr`, hashing every
// streamed byte with SHA-256 (into `out_stream_sha256` if non-null), and
// copying section ranges directly into the mapped user frames with zero
// full-file kheap buffer (gm:s26:01).
bool MapSectionsStream(const PeByteSource& src, const u8* hdr, u64 hdr_len, const PeHeaders& h,
                       duetos::mm::AddressSpace* as, LoaderUnwindGuard& guard, u8* out_stream_sha256 = nullptr)
{
    using namespace duetos::mm;
    if (hdr == nullptr || hdr_len > src.file_len)
        return false;

    struct StreamSectionDesc
    {
        u64 seg_va;
        u64 raw_off;
        u64 copy_bytes;
    };
    struct ScopedSections
    {
        StreamSectionDesc* ptr;
        ~ScopedSections()
        {
            if (ptr != nullptr)
                duetos::mm::KFree(ptr);
        }
    };
    ScopedSections secs_guard{(h.section_count > 0) ? static_cast<StreamSectionDesc*>(duetos::mm::KMalloc(
                                                          sizeof(StreamSectionDesc) * u64(h.section_count)))
                                                    : nullptr};
    if (h.section_count > 0 && secs_guard.ptr == nullptr)
        return false;
    StreamSectionDesc* secs = secs_guard.ptr;
    u32 active_secs = 0;

    constexpr u64 kPeUserTopExclusive = ::duetos::mm::kUserVaTopExclusive;
    for (u16 idx = 0; idx < h.section_count; ++idx)
    {
        const u64 sec_off = u64(h.section_base) + u64(idx) * kSectionHeaderSize;
        if (sec_off + kSectionHeaderSize > hdr_len)
            return false;
        const u8* sec = hdr + sec_off;
        const u32 virt_addr = LeU32(sec + kSectionHeaderVirtualAddress);
        const u32 virt_size = LeU32(sec + kSectionHeaderVirtualSize);
        const u32 raw_size = LeU32(sec + kSectionHeaderSizeOfRawData);
        const u32 raw_off = LeU32(sec + kSectionHeaderPointerToRawData);
        const u32 chars = LeU32(sec + kSectionHeaderCharacteristics);

        const u64 in_mem = PeSectionMappedBytes(virt_size, raw_size, virt_addr, h.image_size);
        if (in_mem == 0)
            continue;
        const u64 copy_bytes = PeSectionCopyBytes(raw_size, in_mem);
        if (!loader::ImageRangeInBounds(virt_addr, in_mem, h.image_size))
            return false;
        if ((h.image_base & kPageMask) != 0 || h.image_base >= kPeUserTopExclusive ||
            u64(virt_addr) > kPeUserTopExclusive - h.image_base)
            return false;
        const u64 seg_va = h.image_base + virt_addr;
        if (in_mem > kPeUserTopExclusive - seg_va)
            return false;
        const u64 start = seg_va & ~kPageMask;
        const u64 seg_end = seg_va + in_mem;
        if (seg_end > (~u64(0)) - kPageMask)
            return false;
        const u64 end = (seg_end + kPageMask) & ~kPageMask;
        if (end <= start || end > kPeUserTopExclusive)
            return false;
        if (copy_bytes > 0 && (u64(raw_off) > src.file_len || copy_bytes > src.file_len - u64(raw_off)))
            return false;

        u64 flags = kPagePresent | kPageUser;
        if (chars & kScnMemWrite)
            flags |= kPageWritable;
        if (!(chars & kScnMemExecute) || (flags & kPageWritable))
            flags |= kPageNoExecute;

        for (u64 page_va = start; page_va < end; page_va += kPageSize)
        {
            const PhysAddr existing = AddressSpaceProbePte(as, page_va);
            if (existing == kNullFrame)
            {
                const PhysAddr frame = AllocateUserFrame().value_or(kNullFrame);
                if (frame == kNullFrame)
                    return false;
                (void)AddressSpaceMapUserPage(as, page_va, frame, flags);
                if ((AddressSpaceProbePteRaw(as, page_va) & kPagePresent) == 0)
                {
                    FreeFrame(frame);
                    KLOG_WARN_AV(::duetos::core::LogArea::Loader, "pe-loader",
                                 "MapUserPage refused (frame budget / OOM) -- stream section page", page_va);
                    KBP_PROBE_V(::duetos::debug::ProbeId::kPeLoaderOom, page_va);
                    return false;
                }
                if (!guard.Track(page_va))
                    return false;
            }
            else
            {
                const u64 existing_flags = AddressSpaceProbePteRaw(as, page_va);
                u64 merged = kPagePresent | kPageUser;
                if ((existing_flags & kPageWritable) || (flags & kPageWritable))
                    merged |= kPageWritable;
                if ((existing_flags & kPageNoExecute) || (flags & kPageNoExecute) || (merged & kPageWritable))
                    merged |= kPageNoExecute;
                AddressSpaceProtectUserPage(as, page_va, merged);
            }
        }

        if (copy_bytes > 0)
        {
            secs[active_secs++] = StreamSectionDesc{seg_va, u64(raw_off), copy_bytes};
        }
    }

    struct StreamCopyCtx
    {
        duetos::mm::AddressSpace* as;
        const u8* hdr;
        u64 hdr_len;
        const StreamSectionDesc* secs;
        u32 sec_count;
        u64 total_file_len;
        u64 file_cursor;
        LaunchTiming* timing;
        ::duetos::crypto::Sha256Ctx sha_ctx;
        bool error;
    } copy_ctx{as, hdr, hdr_len, secs, active_secs, src.file_len, 0, src.timing, {}, false};
    ::duetos::crypto::Sha256Init(copy_ctx.sha_ctx);

    auto deliver_chunk = [](const u8* data, u64 len, void* raw_ctx) -> bool
    {
        auto* c = static_cast<StreamCopyCtx*>(raw_ctx);
        if (len == 0)
            return c->file_cursor < c->total_file_len;
        if (data == nullptr || len > c->total_file_len - c->file_cursor)
        {
            c->error = true;
            return false;
        }
        const u64 chunk_lo = c->file_cursor;
        const u64 chunk_hi = chunk_lo + len;
        c->file_cursor = chunk_hi;

        // Verify the streamed header prefix still matches the `hdr` snapshot
        // parsed by ParseHeadersWithLen and mapped by MapHeaders (gm:s26:01).
        if (chunk_lo < c->hdr_len)
        {
            const u64 hdr_hi = (chunk_hi < c->hdr_len) ? chunk_hi : c->hdr_len;
            for (u64 off = chunk_lo; off < hdr_hi; ++off)
            {
                if (data[off - chunk_lo] != c->hdr[off])
                {
                    c->error = true;
                    return false;
                }
            }
        }

        // Fold every streamed byte into the single-pass SHA-256 digest so the
        // caller can verify the exact mapped file matches the admitted digest.
        {
            u64 hashed = 0;
            LaunchPhaseScope hash_phase(c->timing, LaunchPhase::Hash);
            while (hashed < len)
            {
                const u64 rem = len - hashed;
                const u32 step = (rem > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<u32>(rem);
                ::duetos::crypto::Sha256Update(c->sha_ctx, data + hashed, step);
                hashed += step;
            }
        }
        if (c->timing != nullptr)
            c->timing->counters.bytes_hashed += len;

        for (u32 s = 0; s < c->sec_count; ++s)
        {
            const u64 sec_lo = c->secs[s].raw_off;
            const u64 sec_hi = sec_lo + c->secs[s].copy_bytes;
            const u64 lo = (chunk_lo > sec_lo) ? chunk_lo : sec_lo;
            const u64 hi = (chunk_hi < sec_hi) ? chunk_hi : sec_hi;
            if (hi <= lo)
                continue;
            u64 off = lo;
            while (off < hi)
            {
                const u64 dst_va = c->secs[s].seg_va + (off - sec_lo);
                const u64 page_va = dst_va & ~kPageMask;
                const u64 page_off = dst_va & kPageMask;
                u64 take = kPageSize - page_off;
                if (take > hi - off)
                    take = hi - off;
                // Category A (Pre-Publication Exclusive): PeLoadInternal
                // already asserted AddressSpaceIsExclusivePrePublication(as)
                // (`refcount == 1 && active_cpu_mask == 0`), so no concurrent
                // task can unmap or observe this AS and O(1) PTE walk avoids
                // an O(N^2) linear scan across large streamed images.
                const PhysAddr frame = AddressSpaceProbePte(c->as, page_va);
                if (frame == kNullFrame)
                {
                    c->error = true;
                    return false;
                }
                auto* dst = static_cast<u8*>(PhysToVirt(frame)) + page_off;
                const u8* src_ptr = data + (off - chunk_lo);
                for (u64 b = 0; b < take; ++b)
                    dst[b] = src_ptr[b];
                off += take;
            }
        }
        return c->file_cursor < c->total_file_len;
    };

    if (src.file_len > 0)
    {
        if (src.stream_file != nullptr)
        {
            if (!src.stream_file(src.ctx, deliver_chunk, &copy_ctx))
                return false;
        }
        else
        {
            if (src.read_at == nullptr)
                return false;
            constexpr u64 kChunkBytes = 64ULL * 1024;
            struct ScopedBounce
            {
                u8* ptr;
                ~ScopedBounce()
                {
                    if (ptr != nullptr)
                        duetos::mm::KFree(ptr);
                }
            };
            ScopedBounce bounce{static_cast<u8*>(duetos::mm::KMalloc(kChunkBytes))};
            if (bounce.ptr == nullptr)
                return false;
            while (copy_ctx.file_cursor < src.file_len)
            {
                u64 want = src.file_len - copy_ctx.file_cursor;
                if (want > kChunkBytes)
                    want = kChunkBytes;
                if (!src.read_at(src.ctx, copy_ctx.file_cursor, bounce.ptr, want))
                    return false;
                if (!deliver_chunk(bounce.ptr, want, &copy_ctx))
                    break;
            }
        }
    }

    if (copy_ctx.error || copy_ctx.file_cursor != src.file_len)
        return false;
    u8 digest[32] = {};
    ::duetos::crypto::Sha256Final(copy_ctx.sha_ctx, digest);
    if (out_stream_sha256 != nullptr)
    {
        for (u32 i = 0; i < 32; ++i)
            out_stream_sha256[i] = digest[i];
    }
    return true;
}

bool ApplyRelocationsFromMappedAs(const u8* hdr, u64 hdr_len, const PeHeaders& h, duetos::mm::AddressSpace* as,
                                  u64 delta)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;

    const PeDataDir br = ReadDataDir(hdr, hdr_len, h, kDirEntryBaseReloc);
    if (br.rva == 0 || br.size == 0)
        return true;
    if (!loader::ImageRangeInBounds(br.rva, br.size, h.image_size))
    {
        SerialWrite("[pe-reloc] reloc directory outside image\n");
        return false;
    }

    u64 cursor = 0;
    u32 blocks_seen = 0;
    u32 entries_applied = 0;
    while (cursor + 8 <= br.size)
    {
        u8 blk_hdr[8] = {};
        if (!ReadUserSpan(as, h.image_base + u64(br.rva) + cursor, blk_hdr, sizeof(blk_hdr)))
            return false;
        const u32 page_rva = LeU32(blk_hdr + 0);
        const u32 block_sz = LeU32(blk_hdr + 4);
        const PeRelocBlockKind block_kind = ClassifyPeRelocBlock(page_rva, block_sz, cursor, br.size);
        if (block_kind == PeRelocBlockKind::Terminator)
            break;
        if (block_kind == PeRelocBlockKind::Malformed)
        {
            KLOG_ERROR_2V("loader/pe-reloc", "malformed reloc block size", "page_rva", page_rva, "block_sz", block_sz);
            return false;
        }
        const u32 entry_count = (block_sz - 8) / 2;
        u32 idx = 0;
        while (idx < entry_count)
        {
            u16 batch[64];
            u32 take = entry_count - idx;
            if (take > 64)
                take = 64;
            if (!ReadUserSpan(as, h.image_base + u64(br.rva) + cursor + 8 + u64(idx) * 2, batch, u64(take) * 2))
                return false;
            for (u32 i = 0; i < take; ++i)
            {
                const u16 entry = batch[i];
                const u16 type = entry >> 12;
                const u16 offset = entry & 0x0FFF;
                if (type == 0)
                    continue;
                const bool is_highlow = (type == 3);
                const bool is_dir64 = (type == 10);
                if (!is_highlow && !is_dir64)
                {
                    SerialWrite("[pe-reloc] unsupported reloc type=");
                    SerialWriteHex(type);
                    SerialWrite("\n");
                    return false;
                }
                if (delta == 0)
                    continue;
                const u64 patch_bytes = is_highlow ? 4 : 8;
                if (!loader::ImageRangeInBounds(u64(page_rva) + u64(offset), patch_bytes, h.image_size))
                    return false;
                const u64 patch_va = h.image_base + u64(page_rva) + u64(offset);
                u64 orig = 0;
                if (!loader::ImageDirectReadLe(as, patch_va, patch_bytes, orig))
                    return false;
                if (!loader::ImageDirectWriteLe(as, patch_va, patch_bytes, orig + delta))
                    return false;
                ++entries_applied;
            }
            idx += take;
        }
        ++blocks_seen;
        cursor += block_sz;
    }

    if (g_loader_trace)
    {
        arch::SerialWrite("[pe-reloc] blocks=");
        arch::SerialWriteHex(blocks_seen);
        arch::SerialWrite(" applied=");
        arch::SerialWriteHex(entries_applied);
        arch::SerialWrite(" delta=");
        arch::SerialWriteHex(delta);
        arch::SerialWrite("\n");
    }
    return true;
}

bool SeedSecurityCookieFromMappedAs(const u8* hdr, u64 hdr_len, const PeHeaders& h, duetos::mm::AddressSpace* as)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;

    if (h.is_pe32)
        return true;
    const PeDataDir lc = ReadDataDir(hdr, hdr_len, h, kDirEntryLoadConfig);
    if (lc.rva == 0 || lc.size == 0)
        return true;
    if (!loader::ImageRangeInBounds(lc.rva, kLoadConfigSecurityCookie + 8, h.image_size))
        return true;
    u8 cfg_buf[kLoadConfigSecurityCookie + 8] = {};
    if (!ReadUserSpan(as, h.image_base + u64(lc.rva), cfg_buf, sizeof(cfg_buf)))
        return true;
    const u32 cfg_size = LeU32(cfg_buf + kLoadConfigSizeOffset);
    if (cfg_size < kLoadConfigSecurityCookie + 8)
        return true;
    // Read from the ALREADY-RELOCATED mapped image -> post-ASLR VA directly.
    const u64 cookie_va = LeU64(cfg_buf + kLoadConfigSecurityCookie);
    if (cookie_va == 0)
        return true;
    if (cookie_va < h.image_base || !loader::ImageRangeInBounds(cookie_va - h.image_base, 8, h.image_size))
        return true;
    u64 cookie = duetos::core::RandomU64();
    constexpr u64 kMsvcDefault = 0x00002B992DDFA232ULL;
    if (cookie == 0 || cookie == kMsvcDefault)
        cookie ^= 0x0123456789ABCDEFULL;
    cookie &= 0x0000FFFFFFFFFFFFULL;
    if (!loader::ImageDirectWriteLe(as, cookie_va, 8, cookie))
        return true;
    if (g_loader_trace)
    {
        arch::SerialWrite("[pe-load] step3c /GS cookie seeded va=");
        arch::SerialWriteHex(cookie_va);
        arch::SerialWrite("\n");
    }
    return true;
}

// Both mapped-image resolvers add the injection-family names they come across
// to `bound_apis` (security::GuardInjectionApis), see security::GateBoundPeImports.
bool ResolveImportsFromMappedAs(const u8* hdr, u64 hdr_len, const PeHeaders& h, duetos::mm::AddressSpace* as,
                                const DllImage* preloaded_dlls, u64 preloaded_dll_count, u32& bound_apis)
{
    using arch::SerialLineGuard;
    using arch::SerialWrite;
    using arch::SerialWriteHex;

    const PeDataDir imp = ReadDataDir(hdr, hdr_len, h, kDirEntryImport);
    if (imp.rva == 0 || imp.size == 0)
        return true;
    if (!loader::ImageRangeInBounds(imp.rva, imp.size, h.image_size))
    {
        SerialWrite("[pe-resolve] import table rva out of bounds\n");
        return false;
    }

    u32 walked = 0; // functions, over all descriptors
    const u64 ent_bytes = h.is_pe32 ? u64(4) : u64(8);
    const u64 ordinal_flag = h.is_pe32 ? (u64(1) << 31) : (u64(1) << 63);
    u32 resolved = 0;

    for (u32 d = 0; d < kMaxImportDescriptors && d < imp.size / kImportDescriptorSize; ++d)
    {
        u8 desc[kImportDescriptorSize] = {};
        if (!ReadUserSpan(as, h.image_base + u64(imp.rva) + u64(d) * kImportDescriptorSize, desc, sizeof(desc)))
            return false;
        const u32 orig_thunk = LeU32(desc + 0);
        const u32 name_rva = LeU32(desc + 12);
        const u32 first_thunk = LeU32(desc + 16);
        if (orig_thunk == 0 && name_rva == 0 && first_thunk == 0)
            break;

        char dll_name[128] = {};
        if (!ReadMappedCString(as, h.image_base, h.image_size, name_rva, dll_name, sizeof(dll_name)))
        {
            SerialLineGuard guard;
            SerialWrite("[pe-resolve] descriptor ");
            SerialWriteHex(d);
            SerialWrite(": bad dll name rva\n");
            return false;
        }
        const u32 int_rva = orig_thunk ? orig_thunk : first_thunk;
        if (int_rva == 0 || first_thunk == 0)
            return false;

        for (u32 fn_idx = 0; fn_idx < loader::kPeMaxImportsPerDll; ++fn_idx)
        {
            const u64 int_slot_rva = u64(int_rva) + u64(fn_idx) * ent_bytes;
            if (!loader::ImageRangeInBounds(int_slot_rva, ent_bytes, h.image_size))
                break;
            u8 ent_raw[8] = {};
            if (!ReadUserSpan(as, h.image_base + int_slot_rva, ent_raw, ent_bytes))
                return false;
            const u64 ent = h.is_pe32 ? u64(LeU32(ent_raw)) : LeU64(ent_raw);
            if (ent == 0)
                break;
            if (++walked > loader::kPeMaxImportsTotal)
            {
                SerialWrite("[pe-resolve] too many imported functions\n");
                return false;
            }

            const bool is_ordinal_import = (ent & ordinal_flag) != 0;
            u32 import_ordinal = 0;
            const char* fn_name = nullptr;
            char name_buf[256] = {};
            if (!DecodeThunkSymbolFromMappedAs(as, h, ent, name_buf, import_ordinal, fn_name))
                return false;
            bound_apis |= ::duetos::security::GuardInjectionApis(fn_name);

            const u64 iat_slot_off = u64(first_thunk) + u64(fn_idx) * ent_bytes;
            if (!loader::ImageRangeInBounds(iat_slot_off, ent_bytes, h.image_size))
                return false;
            const u64 iat_slot_va = h.image_base + iat_slot_off;

            ImportBinding binding;
            if (!BindImportSymbol(h, dll_name, fn_name, is_ordinal_import, import_ordinal, preloaded_dlls,
                                  preloaded_dll_count, iat_slot_va, first_thunk, fn_idx, binding))
                return false;

            if (!loader::ImageDirectWriteLe(as, iat_slot_va, ent_bytes, binding.stub_va))
                return false;
            ++resolved;
            if (binding.is_noop_stub)
            {
                char pin[40];
                BuildFixJournalPin(dll_name, fn_name, pin);
                (void)::duetos::diag::FixJournalRecord(::duetos::diag::FixDetector::UnmappedThunk, pin,
                                                       "implement Win32 thunk (currently noop-stub)", h.image_base, 1);
            }
        }
    }

    if (g_loader_trace)
        core::LogWithValue(core::LogLevel::Info, "pe-resolve", "total imports resolved", resolved);
    core::CleanroomTraceRecord("pe-loader", "imports-resolved", h.image_base, resolved, 0);
    return true;
}

bool ResolveDelayImportsFromMappedAs(const u8* hdr, u64 hdr_len, const PeHeaders& h, duetos::mm::AddressSpace* as,
                                     const DllImage* preloaded_dlls, u64 preloaded_dll_count, u32& bound_apis)
{
    using namespace ::duetos::loader::delayimp;
    using arch::SerialLineGuard;
    using arch::SerialWrite;
    using arch::SerialWriteHex;

    const PeDataDir dir = ReadDataDir(hdr, hdr_len, h, kDirEntryDelayImport);
    if (dir.rva == 0 || dir.size == 0)
        return true;
    if (!loader::ImageRangeInBounds(dir.rva, dir.size, h.image_size))
    {
        SerialWrite("[pe-delay] delay-import table rva out of bounds\n");
        return false;
    }

    u32 walked = 0; // functions, over all descriptors
    const u64 ent_bytes = h.is_pe32 ? u64(4) : u64(8);
    const u64 ordinal_flag = h.is_pe32 ? (u64(1) << 31) : (u64(1) << 63);
    u32 bound = 0;
    u32 skipped = 0;

    for (u32 d = 0; d < kMaxDelayDescriptors && d < dir.size / kDelayDescriptorSize; ++d)
    {
        u8 raw_desc[kDelayDescriptorSize] = {};
        if (!ReadUserSpan(as, h.image_base + u64(dir.rva) + u64(d) * kDelayDescriptorSize, raw_desc, sizeof(raw_desc)))
            return false;
        DelayDescriptor desc{};
        DelayDescStatus ds = ReadDelayDescriptor(raw_desc, sizeof(raw_desc), 0, 0, desc);
        if (ds == DelayDescStatus::Terminator || ds == DelayDescStatus::IndexOverflow)
            break;
        if (ds == DelayDescStatus::Incomplete)
            return false;
        bool is_vc6_abs = false;
        u64 vc6_base = h.image_base;
        if (ds == DelayDescStatus::NotRvaForm)
        {
            // ApplyRelocationsFromMappedAs has already patched absolute VAs in
            // the mapped image to `h.image_base`; normalize against `h.image_base`
            // first and fall back to `h.preferred_image_base` only if the
            // descriptor was not relocated.
            DelayDescriptor normalized{};
            DelayDescStatus ns = NormalizeVc6DelayDescriptor(desc, h.image_base, h.image_size, normalized);
            if (ns == DelayDescStatus::Ok)
            {
                vc6_base = h.image_base;
            }
            else if (h.image_base != h.preferred_image_base)
            {
                ns = NormalizeVc6DelayDescriptor(desc, h.preferred_image_base, h.image_size, normalized);
                if (ns == DelayDescStatus::Ok)
                    vc6_base = h.preferred_image_base;
            }
            if (ns == DelayDescStatus::Ok)
            {
                desc = normalized;
                ds = DelayDescStatus::Ok;
                is_vc6_abs = true;
            }
            else
            {
                ds = ns;
            }
        }
        if (ds != DelayDescStatus::Ok)
        {
            ++skipped;
            continue;
        }

        char dll_name[128] = {};
        if (!ReadMappedCString(as, h.image_base, h.image_size, desc.name_rva, dll_name, sizeof(dll_name)) ||
            dll_name[0] == '\0')
            return false;

        u32 dll_bound = 0;
        for (u32 fn_idx = 0; fn_idx < loader::kPeMaxImportsPerDll; ++fn_idx)
        {
            const u64 int_slot_rva = u64(desc.int_rva) + u64(fn_idx) * ent_bytes;
            if (!loader::ImageRangeInBounds(int_slot_rva, ent_bytes, h.image_size))
                break;
            u8 ent_raw[8] = {};
            if (!ReadUserSpan(as, h.image_base + int_slot_rva, ent_raw, ent_bytes))
                return false;
            u64 ent = h.is_pe32 ? u64(LeU32(ent_raw)) : LeU64(ent_raw);
            if (ent == 0)
                break;
            if (++walked > loader::kPeMaxImportsTotal)
            {
                SerialWrite("[pe-delay] too many imported functions\n");
                return false;
            }
            if (is_vc6_abs)
            {
                u64 norm_ent = 0;
                if (!NormalizeVc6DelayThunkEntry(ent, h.is_pe32, vc6_base, h.image_size, norm_ent))
                    return false;
                ent = norm_ent;
            }

            u32 import_ordinal = 0;
            const char* fn_name = nullptr;
            char name_buf[256] = {};
            if (!DecodeThunkSymbolFromMappedAs(as, h, ent, name_buf, import_ordinal, fn_name))
                return false;
            bound_apis |= ::duetos::security::GuardInjectionApis(fn_name);
            const bool is_ordinal_import = (ent & ordinal_flag) != 0;

            const u64 slot_off = u64(desc.iat_rva) + u64(fn_idx) * ent_bytes;
            if (!loader::ImageRangeInBounds(slot_off, ent_bytes, h.image_size))
                return false;
            const u64 slot_va = h.image_base + slot_off;

            ImportBinding binding;
            if (!BindImportSymbol(h, dll_name, fn_name, is_ordinal_import, import_ordinal, preloaded_dlls,
                                  preloaded_dll_count, slot_va, desc.iat_rva, fn_idx, binding))
            {
                ++skipped;
                continue;
            }
            if (!loader::ImageDirectWriteLe(as, slot_va, ent_bytes, binding.stub_va))
                return false;
            ++dll_bound;
            ++bound;
        }
        if (desc.hmod_rva != 0 && dll_bound > 0)
        {
            if (!loader::ImageRangeInBounds(desc.hmod_rva, ent_bytes, h.image_size))
                return false;
            u64 hmod = FindPreloadedDllBaseForDelayHmod(dll_name, preloaded_dlls, preloaded_dll_count);
            if (hmod == 0 && !h.is_pe32)
                hmod = win32::kWin32ThunksVa;
            if (hmod != 0 && !loader::ImageDirectWriteLe(as, h.image_base + u64(desc.hmod_rva), ent_bytes, hmod))
                return false;
        }
        if (g_loader_trace)
        {
            SerialLineGuard guard;
            arch::SerialWrite("[pe-delay] ");
            arch::SerialWrite(dll_name);
            arch::SerialWrite(" bound=");
            arch::SerialWriteHex(dll_bound);
            arch::SerialWrite("\n");
        }
    }

    if (g_loader_trace)
        core::LogWithValue(core::LogLevel::Info, "pe-delay", "delay imports bound", bound);
    core::CleanroomTraceRecord("pe-loader", "delay-imports-resolved", h.image_base, bound, skipped);
    if (g_loader_trace)
    {
        arch::SerialWrite("[pe-delay] total bound=");
        arch::SerialWriteHex(bound);
        arch::SerialWrite(" skipped=");
        arch::SerialWriteHex(skipped);
        arch::SerialWrite("\n");
    }
    return true;
}

} // namespace

bool IsApiSetContract(const char* dll_name)
{
    if (dll_name == nullptr)
        return false;
    auto lc = [](char c) -> char { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c; };
    const char* a = "api-ms-win-";
    const char* e = "ext-ms-win-";
    bool ma = true, me = true;
    for (u64 i = 0; a[i] != '\0'; ++i)
    {
        if (lc(dll_name[i]) != a[i])
        {
            ma = false;
            break;
        }
    }
    if (ma)
        return true;
    for (u64 i = 0; e[i] != '\0'; ++i)
    {
        if (lc(dll_name[i]) != e[i])
        {
            me = false;
            break;
        }
    }
    return me;
}

u32 PeEnumImportDlls(const u8* file, u64 file_len, PeImportDllFn fn, void* ctx)
{
    using namespace ::duetos::loader::delayimp;
    if (file == nullptr || file_len == 0 || fn == nullptr)
        return 0;
    PeHeaders h{};
    const PeStatus s = ParseHeaders(file, file_len, h);
    if (s != PeStatus::Ok && s != PeStatus::ImportsPresent && s != PeStatus::TlsPresent)
        return 0;
    u32 visited = 0;
    constexpr u64 directories[] = {kDirEntryImport, kDirEntryDelayImport};
    for (u64 index : directories)
    {
        const PeDataDir dir = ReadDataDir(file, file_len, h, index);
        if (dir.rva == 0 || dir.size == 0)
            continue;
        const u64 tbl_off = RvaToFile(file, file_len, h, dir.rva);
        if (tbl_off == ~u64{0} || tbl_off > file_len || dir.size > file_len - tbl_off)
            continue;
        const bool delay = index == kDirEntryDelayImport;
        const u32 limit = delay ? kMaxDelayDescriptors : kMaxImportDescriptors;
        const u64 stride = delay ? kDelayDescriptorSize : kImportDescriptorSize;
        for (u32 d = 0; d < limit && d < dir.size / stride; ++d)
        {
            u32 name_rva;
            if (delay)
            {
                DelayDescriptor desc{};
                const auto status = ReadDelayDescriptor(file, file_len, tbl_off, d, desc);
                if (status == DelayDescStatus::Terminator)
                    break;
                if (status != DelayDescStatus::Ok)
                    continue;
                name_rva = desc.name_rva;
            }
            else
            {
                const u8* desc = file + tbl_off + d * stride;
                name_rva = LeU32(desc + 12);
                if (LeU32(desc) == 0 && name_rva == 0 && LeU32(desc + 16) == 0)
                    break;
            }
            const u64 name_off = RvaToFile(file, file_len, h, name_rva);
            const char* dll_name = name_off == ~u64{0} ? nullptr : BoundedCString(file, file_len, name_off);
            if (dll_name == nullptr || dll_name[0] == '\0')
                continue;
            ++visited;
            if (!fn(dll_name, ctx))
                return visited;
        }
    }
    return visited;
}

bool PeImportsDll(const u8* file, u64 file_len, const char* target_dll)
{
    if (file == nullptr || file_len == 0 || target_dll == nullptr || target_dll[0] == '\0')
        return false;

    // Self-contained exact case-insensitive matcher (extracted verbatim by
    // tests/host/test_pe_delay_import.cpp, which pins exact filename matching).
    auto ci_eq = [](const char* a, const char* b) -> bool
    {
        auto lower = [](char c) -> char { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; };
        while (*a != '\0' && *b != '\0')
        {
            if (lower(*a++) != lower(*b++))
                return false;
        }
        return *a == '\0' && *b == '\0';
    };

    struct Ctx
    {
        const char* target;
        bool (*eq)(const char*, const char*);
        bool found;
    } ctx{target_dll, ci_eq, false};

    (void)PeEnumImportDlls(
        file, file_len,
        [](const char* dll_name, void* raw_ctx) -> bool
        {
            auto* c = static_cast<Ctx*>(raw_ctx);
            if (c->eq(dll_name, c->target))
            {
                c->found = true;
                return false;
            }
            return true;
        },
        &ctx);
    return ctx.found;
}

PeStatus PeStreamValidate(const u8* hdr, u64 hdr_len, u64 total_file_len)
{
    if (hdr == nullptr || hdr_len == 0 || total_file_len < hdr_len)
        return PeStatus::TooSmall;
    PeHeaders h{};
    return ParseHeadersWithLen(hdr, hdr_len, total_file_len, h, /*reject_managed=*/true);
}

bool PeStreamIsDynamicBase(const u8* hdr, u64 hdr_len, u64 total_file_len)
{
    PeHeaders h{};
    const PeStatus s = ParseHeadersWithLen(hdr, hdr_len, total_file_len, h);
    if (s != PeStatus::Ok && s != PeStatus::ImportsPresent && s != PeStatus::TlsPresent)
        return false;
    constexpr u64 kOptHeaderDllCharacteristics = 70;
    if (hdr_len < h.opt_base + kOptHeaderDllCharacteristics + 2)
        return false;
    const u16 chars = LeU16(hdr + h.opt_base + kOptHeaderDllCharacteristics);
    constexpr u16 kDynamicBase = 0x0040;
    return (chars & kDynamicBase) != 0;
}

bool PeStreamIsPe32(const u8* hdr, u64 hdr_len, u64 total_file_len)
{
    PeHeaders h{};
    const PeStatus s = ParseHeadersWithLen(hdr, hdr_len, total_file_len, h);
    if (s != PeStatus::Ok && s != PeStatus::ImportsPresent && s != PeStatus::TlsPresent)
        return false;
    return h.is_pe32;
}

u64 PeStreamPreferredBaseOf(const u8* hdr, u64 hdr_len, u64 total_file_len)
{
    PeHeaders h{};
    const PeStatus s = ParseHeadersWithLen(hdr, hdr_len, total_file_len, h);
    if (s != PeStatus::Ok && s != PeStatus::ImportsPresent && s != PeStatus::TlsPresent)
        return 0;
    return h.image_base;
}

u64 PeStreamImageSizeOf(const u8* hdr, u64 hdr_len, u64 total_file_len)
{
    PeHeaders h{};
    const PeStatus s = ParseHeadersWithLen(hdr, hdr_len, total_file_len, h);
    if (s != PeStatus::Ok && s != PeStatus::ImportsPresent && s != PeStatus::TlsPresent)
        return 0;
    return h.image_size;
}

u32 PeStreamEnumImportDlls(const PeByteSource& src, const u8* hdr, u64 hdr_len, PeImportDllFn fn, void* ctx)
{
    using namespace ::duetos::loader::delayimp;
    if (hdr == nullptr || hdr_len == 0 || fn == nullptr || src.read_at == nullptr || src.file_len < hdr_len)
        return 0;
    PeHeaders h{};
    const PeStatus s = ParseHeadersWithLen(hdr, hdr_len, src.file_len, h);
    if (s != PeStatus::Ok && s != PeStatus::ImportsPresent && s != PeStatus::TlsPresent)
        return 0;

    // Tiny 64 KiB read-ahead cache so walking all import descriptors + DLL name
    // strings in `.idata` / `.rdata` typically needs only 1 FAT32 ReadAt call.
    constexpr u64 kWinBytes = 64ULL * 1024;
    struct ScopedWindow
    {
        u8* ptr;
        ~ScopedWindow()
        {
            if (ptr != nullptr)
                duetos::mm::KFree(ptr);
        }
    };
    ScopedWindow win_guard{static_cast<u8*>(duetos::mm::KMalloc(kWinBytes))};
    if (win_guard.ptr == nullptr)
        return 0;
    u64 win_off = 0;
    u64 win_len = 0;
    auto read_cached = [&](u64 file_off, void* dst, u64 want) -> bool
    {
        if (file_off > src.file_len || want > src.file_len - file_off)
            return false;
        if (want == 0)
            return true;
        if (file_off < win_off || file_off + want > win_off + win_len)
        {
            u64 fetch = src.file_len - file_off;
            if (fetch > kWinBytes)
                fetch = kWinBytes;
            if (fetch < want)
                return false;
            if (!src.read_at(src.ctx, file_off, win_guard.ptr, fetch))
                return false;
            win_off = file_off;
            win_len = fetch;
        }
        const u8* src_bytes = win_guard.ptr + (file_off - win_off);
        auto* out_bytes = static_cast<u8*>(dst);
        for (u64 i = 0; i < want; ++i)
            out_bytes[i] = src_bytes[i];
        return true;
    };

    u32 visited = 0;
    constexpr u64 directories[] = {kDirEntryImport, kDirEntryDelayImport};
    for (u64 index : directories)
    {
        const PeDataDir dir = ReadDataDir(hdr, hdr_len, h, index);
        if (dir.rva == 0 || dir.size == 0)
            continue;
        const u64 tbl_off = RvaToFile(hdr, hdr_len, h, dir.rva);
        if (tbl_off == ~u64{0} || tbl_off > src.file_len || dir.size > src.file_len - tbl_off)
            continue;
        const bool delay = index == kDirEntryDelayImport;
        const u32 limit = delay ? kMaxDelayDescriptors : kMaxImportDescriptors;
        const u64 stride = delay ? kDelayDescriptorSize : kImportDescriptorSize;
        for (u32 d = 0; d < limit && d < dir.size / stride; ++d)
        {
            u8 raw_desc[32] = {};
            if (!read_cached(tbl_off + u64(d) * stride, raw_desc, stride))
                break;
            u32 name_rva = 0;
            if (delay)
            {
                DelayDescriptor desc{};
                const auto status = ReadDelayDescriptor(raw_desc, stride, 0, 0, desc);
                if (status == DelayDescStatus::Terminator)
                    break;
                if (status != DelayDescStatus::Ok)
                    continue;
                name_rva = desc.name_rva;
            }
            else
            {
                name_rva = LeU32(raw_desc + 12);
                if (LeU32(raw_desc) == 0 && name_rva == 0 && LeU32(raw_desc + 16) == 0)
                    break;
            }
            const u64 name_off = RvaToFile(hdr, hdr_len, h, name_rva);
            if (name_off == ~u64{0} || name_off >= src.file_len)
                continue;
            char name_buf[128] = {};
            u64 take = src.file_len - name_off;
            if (take > sizeof(name_buf))
                take = sizeof(name_buf);
            if (!read_cached(name_off, name_buf, take))
                continue;
            bool has_nul = false;
            for (u64 i = 0; i < take; ++i)
            {
                if (name_buf[i] == '\0')
                {
                    has_nul = true;
                    break;
                }
            }
            if (!has_nul || name_buf[0] == '\0')
                continue;
            ++visited;
            if (!fn(name_buf, ctx))
                return visited;
        }
    }
    return visited;
}

bool PeResolveImportsForLoadedImage(const u8* file, u64 file_len, duetos::mm::AddressSpace* as, u64 loaded_base,
                                    const DllImage* preloaded_dlls, u64 preloaded_dll_count)
{
    if (file == nullptr || as == nullptr || file_len == 0 || loaded_base == 0)
        return false;
    PeHeaders h{};
    const PeStatus s = ParseHeaders(file, file_len, h);
    // Ok means there are no directories to resolve for this image.
    if (s != PeStatus::Ok && s != PeStatus::ImportsPresent && s != PeStatus::TlsPresent)
        return false;
    if (s == PeStatus::Ok)
        return true; // no imports to resolve
    // CRITICAL: `h.image_base` from ParseHeaders is the file's preferred base.
    // ResolveImports computes each IAT-slot VA from this field, so use the
    // caller's actual mapped base even when the image is not published in
    // `preloaded_dlls[]` yet. Runtime LoadLibrary deliberately binds before
    // publishing; searching that table for the current image therefore cannot
    // be the source of truth.
    //
    // Without this rebase, cross-preload reconcile (spawn.cpp's
    // post-preload re-resolve pass that closes T6-05 fault #1)
    // silently no-ops on every preloaded DLL — vcruntime140's
    // ntdll imports (NtRaiseException, RtlLookupFunctionEntry,
    // RtlUnwindEx, RtlCaptureContext) end up still bound to the
    // file's RVA-as-VA stub, and the first C++ throw faults at a
    // bare RVA (the documented T6-05 fault #2 shape — the
    // `[cxxeh-dbg]` diagnostic in vcruntime140 never fires
    // because the fault precedes `__CxxFrameHandler3`).
    h.image_base = loaded_base;
    if (!ResolveImports(file, file_len, h, as, preloaded_dlls, preloaded_dll_count))
        return false;
    return ResolveDelayImports(file, file_len, h, as, preloaded_dlls, preloaded_dll_count);
}

namespace
{

// A-S13: SHA-256 of a whole in-memory image, for digest-keyed Exploit Guard
// rules and for the Gate allowlist. False (digest unknown) for a >4 GiB image. A
// streamed image is never hashed here: MapStreamThenAdmit takes its digest while
// mapping it.
bool HashWholeImage(const u8* file, u64 file_len, LaunchTiming* timing, u8 out[32])
{
    LaunchPhaseScope hash_phase(timing, LaunchPhase::Hash);
    if (file == nullptr || file_len > 0xFFFFFFFFull)
        return false;
    const u64 hashed = ImageSha256(file, static_cast<u32>(file_len), out);
    if (timing != nullptr)
        timing->counters.bytes_hashed += hashed;
    return true;
}

// Decides on the SHA-256 of the exact bytes that were just mapped.
using StreamAdmitFn = bool (*)(const u8 (&sha256)[32], void* ctx);

// Map a streamed image into the private address space and then run the admission
// policy on the digest of precisely the mapped bytes. The file is read once, so
// there is no window in which it can differ from what was judged: a change
// during the read is in the digest, and a changed header prefix, short read or
// failed map refuses the load before `admit` runs. The caller must not relocate,
// bind or publish anything when this returns false; `guard` unmaps the image.
bool MapStreamThenAdmit(const PeByteSource& src, const u8* hdr, u64 hdr_len, const PeHeaders& h,
                        duetos::mm::AddressSpace* as, LoaderUnwindGuard& guard, StreamAdmitFn admit, void* ctx)
{
    u8 mapped_sha[32] = {};
    if (!MapSectionsStream(src, hdr, hdr_len, h, as, guard, mapped_sha))
    {
        arch::SerialWrite("[pe-load] FAIL MapSectionsStream\n");
        KBP_PROBE(::duetos::debug::ProbeId::kPeLoaderOom);
        return false;
    }
    return admit(mapped_sha, ctx);
}

// Read raw pre-relocation file bytes from the already-verified header buffer
// and mapped user pages of `as`, so streamed CFG metadata extraction never
// re-reads the backing file after digest verification (gm:s26:01).
bool ReadMappedFileBytes(const u8* hdr, u64 hdr_len, const PeHeaders& h, duetos::mm::AddressSpace* as,
                         u64 total_file_len, u64 file_off, void* dst, u64 len)
{
    if (len == 0)
        return true;
    if (hdr == nullptr || as == nullptr || dst == nullptr || file_off > total_file_len ||
        len > total_file_len - file_off)
        return false;
    auto* out = static_cast<u8*>(dst);
    u64 done = 0;
    while (done < len)
    {
        const u64 cur_off = file_off + done;
        const u64 rem = len - done;
        if (cur_off < hdr_len)
        {
            const u64 avail = hdr_len - cur_off;
            const u64 take = (rem < avail) ? rem : avail;
            for (u64 i = 0; i < take; ++i)
                out[done + i] = hdr[cur_off + i];
            done += take;
            continue;
        }
        bool found = false;
        for (u16 idx = 0; idx < h.section_count; ++idx)
        {
            const u64 sec_off = u64(h.section_base) + u64(idx) * kSectionHeaderSize;
            if (sec_off + kSectionHeaderSize > hdr_len)
                return false;
            const u8* sec = hdr + sec_off;
            const u32 virt_addr = LeU32(sec + kSectionHeaderVirtualAddress);
            const u32 virt_size = LeU32(sec + kSectionHeaderVirtualSize);
            const u32 raw_size = LeU32(sec + kSectionHeaderSizeOfRawData);
            const u32 raw_off = LeU32(sec + kSectionHeaderPointerToRawData);
            const u64 in_mem = PeSectionMappedBytes(virt_size, raw_size, virt_addr, h.image_size);
            const u64 copy_bytes = PeSectionCopyBytes(raw_size, in_mem);
            if (copy_bytes == 0 || cur_off < u64(raw_off) || cur_off - u64(raw_off) >= copy_bytes)
                continue;
            const u64 sec_delta = cur_off - u64(raw_off);
            const u64 avail = copy_bytes - sec_delta;
            const u64 take = (rem < avail) ? rem : avail;
            if (!ReadUserSpan(as, h.image_base + u64(virt_addr) + sec_delta, out + done, take))
                return false;
            done += take;
            found = true;
            break;
        }
        if (!found)
            return false;
    }
    return true;
}

::duetos::security::PeCfgTableInfo LocateCfgTableFromMappedAs(const u8* hdr, u64 hdr_len, const PeHeaders& h,
                                                              duetos::mm::AddressSpace* as, u64 total_file_len)
{
    return ::duetos::security::ExtractPeCfgTableInfoWith(
        [hdr, hdr_len, &h, as, total_file_len](u64 off, void* dst, u64 len)
        { return ReadMappedFileBytes(hdr, hdr_len, h, as, total_file_len, off, dst, len); }, total_file_len);
}

u32* ReadCfgRvasFromMappedAs(const u8* hdr, u64 hdr_len, const PeHeaders& h, duetos::mm::AddressSpace* as,
                             u64 total_file_len, const ::duetos::security::PeCfgTableInfo& info, u64 image_size)
{
    if (!info.present || info.count == 0 || info.count > ::duetos::security::kExploitGuardMaxCfgTargets ||
        info.stride < 4 || image_size == 0 || image_size > 0xFFFFFFFFull)
        return nullptr;
    auto* rvas = static_cast<u32*>(duetos::mm::KMalloc(static_cast<u64>(info.count) * sizeof(u32)));
    if (rvas == nullptr)
        return nullptr;
    constexpr u64 kChunk = 64ULL * 1024;
    auto* chunk = static_cast<u8*>(duetos::mm::KMalloc(kChunk));
    if (chunk == nullptr)
    {
        duetos::mm::KFree(rvas);
        return nullptr;
    }
    const u64 per_chunk = kChunk / info.stride;
    bool ok = true;
    u32 prev = 0;
    for (u64 done = 0; ok && done < info.count;)
    {
        const u64 n = (info.count - done) < per_chunk ? (info.count - done) : per_chunk;
        const u64 off = info.table_file_off + done * info.stride;
        if (!ReadMappedFileBytes(hdr, hdr_len, h, as, total_file_len, off, chunk, n * info.stride))
        {
            ok = false;
            break;
        }
        for (u64 i = 0; i < n; ++i)
        {
            const u8* e = chunk + i * info.stride;
            const u32 rva = static_cast<u32>(e[0]) | (static_cast<u32>(e[1]) << 8) | (static_cast<u32>(e[2]) << 16) |
                            (static_cast<u32>(e[3]) << 24);
            if (rva >= image_size || (done + i != 0 && rva <= prev))
            {
                ok = false;
                break;
            }
            rvas[done + i] = rva;
            prev = rva;
        }
        done += n;
    }
    duetos::mm::KFree(chunk);
    if (!ok)
    {
        duetos::mm::KFree(rvas);
        return nullptr;
    }
    return rvas;
}

// L08: copy the GuardCF table's RVAs (one per `stride` bytes) into a fresh
// kernel array and check they are strictly ascending and inside the image. The
// caller owns (KFree) the array on success. nullptr when the table cannot be
// read, is malformed or allocation fails.
u32* ReadCfgRvas(const u8* file, u64 file_len, const ::duetos::security::PeCfgTableInfo& info, u64 image_size)
{
    if (!info.present || info.count == 0 || info.count > ::duetos::security::kExploitGuardMaxCfgTargets ||
        info.stride < 4 || image_size == 0 || image_size > 0xFFFFFFFFull)
        return nullptr;
    const u64 table_bytes = static_cast<u64>(info.count) * info.stride;
    if (file == nullptr || info.table_file_off > file_len || table_bytes > file_len - info.table_file_off)
        return nullptr;
    auto* rvas = static_cast<u32*>(duetos::mm::KMalloc(static_cast<u64>(info.count) * sizeof(u32)));
    if (rvas == nullptr)
        return nullptr;
    u32 prev = 0;
    for (u64 i = 0; i < info.count; ++i)
    {
        const u32 rva = LeU32(file + info.table_file_off + i * info.stride);
        if (rva >= image_size || (i != 0 && rva <= prev))
        {
            duetos::mm::KFree(rvas);
            return nullptr;
        }
        rvas[i] = rva;
        prev = rva;
    }
    return rvas;
}

// A-S13: per-image Exploit Guard rules (`guard-exploit=`) for the process
// being built. `host_name` is the spawn's Exploit Guard host name
// (`ExploitGuardHostName`: the image's origin path when the spawner had one,
// else its label); the guard keys the rule on the leaf after the last '/',
// '\\' or ':'. The main image is checked against its own rule (strict
// W^X, static mitigations); every DLL the spawner already mapped for it (the
// kernel-embedded set, /LIB and side-by-side imports) is checked against the
// same host rule, which adds the unsigned-DLL block. A refusal fails the
// whole load; the spawner tears the address space down.
bool ExploitGuardAdmitsLoadSet(const duetos::security::ExploitGuardHostId& host, const u8* file, u64 file_len,
                               const DllImage* dlls, u64 dll_count)
{
    if (!duetos::security::GuardAdmitHostImage(host, file, file_len))
    {
        arch::SerialWrite("[pe-loader] exploit guard refused image\n");
        return false;
    }
    for (u64 i = 0; i < dll_count; ++i)
    {
        const DllImage& dll = dlls[i];
        if (dll.file == nullptr || dll.file_len == 0)
            continue;
        // Label the DLL by its export-directory name when that string is
        // NUL-terminated inside the file; otherwise the log names the host.
        const char* label = nullptr;
        const u64 name_off = dll.exports.name_file_off;
        if (dll.has_exports && name_off != 0 && name_off < dll.file_len)
        {
            const u64 max_scan = (dll.file_len - name_off) < 256 ? (dll.file_len - name_off) : 256;
            for (u64 k = 0; k < max_scan; ++k)
            {
                if (dll.file[name_off + k] == 0)
                {
                    label = reinterpret_cast<const char*>(dll.file + name_off);
                    break;
                }
            }
        }
        if (!duetos::security::GuardAdmitDllImage(host, label, dll.file, dll.file_len))
        {
            arch::SerialWrite("[pe-loader] exploit guard refused DLL\n");
            return false;
        }
    }
    return true;
}

PeLoadResult PeLoadInternal(const u8* file, u64 file_len, const PeByteSource* stream_src, duetos::mm::AddressSpace* as,
                            const char* program_name, u64 aslr_delta, const DllImage* preloaded_dlls,
                            u64 preloaded_dll_count, const char* cmdline, const char* guard_host_name,
                            PeIatMissTable* iat_misses, LaunchTiming* timing)
{
    KLOG_TRACE_SCOPE("pe-loader", "PeLoad");
    LaunchPhaseScope map_phase(timing, LaunchPhase::Map);
    const bool streaming = (stream_src != nullptr);
    const u64 total_file_len = streaming ? stream_src->file_len : file_len;
    KDBG_S(PeLoad, "pe-loader", "PeLoad enter", "name", program_name != nullptr ? program_name : "(anon)");
    KDBG_3V(PeLoad, "pe-loader", "PeLoad sizes", "file_len", total_file_len, "aslr_delta", aslr_delta, "preloaded_dlls",
            preloaded_dll_count);
    PeLoadResult r{};
    r.ok = false;
    if (as == nullptr || file == nullptr || file_len == 0 || total_file_len < file_len)
        return r;
    // Category A (Pre-Publication Exclusive): PeLoad / PeLoadStream populate
    // a newly created AddressSpace before ProcessCreate publishes it. Assert
    // exclusive ownership (`refcount == 1 && active_cpu_mask == 0`) up front
    // so streaming direct-map copies cannot race any concurrent task.
    KASSERT(duetos::mm::AddressSpaceIsExclusivePrePublication(as), "loader/pe",
            "PeLoad requires an exclusive pre-publication AddressSpace");
    // Reject preloaded_dlls inconsistencies: a non-zero count with a
    // null table would deref garbage when the import resolver
    // chases forwarders. Either both populated or both empty.
    if (preloaded_dll_count != 0 && preloaded_dlls == nullptr)
        return r;

    // Security guard. Catches the classic process-injection combo
    // (CreateRemoteThread + WriteProcessMemory), the suspicious-API
    // multi-match, and packed/no-import PEs. Enforce (the boot default)
    // prompts an admin on Warn/Deny and default-denies otherwise; the
    // operator-only guard=advisory boot logs and allows.
    //
    // Gate keys its allowlist, hash deny list and "always" exceptions on the
    // digest of the WHOLE image, and so do the Exploit Guard digest rules. An
    // in-memory image is hashed and judged here, before anything is parsed or
    // mapped. A streamed image has only a header prefix in memory, so it is
    // judged at step 2 by the digest of the bytes just mapped into this private
    // address space, before relocation, binding or publication; without a
    // digest it never gets that far.
    PeHeaders h{};
    const char* eg_host = ::duetos::security::ExploitGuardHostName(guard_host_name, program_name);
    ::duetos::security::PeCfgTableInfo cfg_info{};
    bool cfg_enforce = false;
    // The guard's descriptor and its notes on a streamed image outlive
    // admit_image: GateBoundPeImports reads both once the imports are bound.
    duetos::security::ImageDescriptor gd{duetos::security::ImageKind::WindowsPE,
                                         program_name != nullptr ? program_name : "(pe)", file, file_len, nullptr};
    duetos::security::StreamedPeJudgement streamed_judgement{};
    // `host_sha` is null when the digest is unknown (in-memory images only).
    auto admit_image = [&](const u8* host_sha) -> bool
    {
        if (host_sha != nullptr)
        {
            for (u32 i = 0; i < ::duetos::security::kExploitGuardSha256Bytes; ++i)
                r.guard_host_sha256[i] = host_sha[i];
            r.guard_host_sha256_valid = true;
            // The copy in `r`, not the caller's buffer: `gd` is read again later.
            gd.full_sha256 = r.guard_host_sha256;
        }
        // The import data of a streamed image lies outside the prefix in memory:
        // the guard reads it from the file. That read comes after the mapping,
        // so the file may differ from the bytes that were hashed and mapped;
        // the names that are really bound are judged by GateBoundPeImports below.
        const bool admitted = streaming ? duetos::security::GateStreamedPe(gd, total_file_len, stream_src->read_at,
                                                                           stream_src->ctx, streamed_judgement)
                                        : duetos::security::Gate(gd);
        if (!admitted)
        {
            arch::SerialWrite("[pe-loader] security guard blocked PE load\n");
            return false;
        }
        // The Exploit Guard rule is keyed on the image itself: the spawn's host
        // name (its origin path when the spawner read it from disk), else the
        // spawner's label, and by the SHA-256 of the whole file (outranks a name,
        // survives rename or copy). SpawnPeCommon records both on the Process for
        // runtime LoadLibrary. A null name fails closed while any rule is installed,
        // and so does a missing digest while any digest rule is.
        r.eg_system_image = ::duetos::security::GuardIsSystemHostImage(
            file, file_len, ::duetos::security::ExploitGuardHostIdentity(eg_host), host_sha);
        // CFG: when this host's rule enforces it, find the image's GuardCFFunctionTable now. An image
        // with none is MissingMetadata (fail closed, via the admit check); one with a table
        // publishes it to the Process after the load succeeds (thread-start validation).
        ::duetos::security::CfgMetadata cfg_state = ::duetos::security::CfgMetadata::Unknown;
        cfg_enforce =
            ::duetos::security::GuardGetExploitPolicy(::duetos::security::ExploitGuardHostIdentity(eg_host), host_sha)
                .cfg_bitmap_enforce;
        if (cfg_enforce)
        {
            cfg_info = streaming ? LocateCfgTableFromMappedAs(file, file_len, h, as, total_file_len)
                                 : ::duetos::security::ExtractPeCfgTableInfo(file, file_len);
            cfg_state =
                cfg_info.present ? ::duetos::security::CfgMetadata::Present : ::duetos::security::CfgMetadata::Absent;
        }
        return ExploitGuardAdmitsLoadSet({eg_host, host_sha, cfg_state}, file, file_len, preloaded_dlls,
                                         preloaded_dll_count);
    };
    if (!streaming)
    {
        u8 host_sha[::duetos::security::kExploitGuardSha256Bytes] = {};
        const bool have_hash = HashWholeImage(file, file_len, timing, host_sha);
        if (!have_hash)
        {
            KLOG_WARN_S("pe-loader", "host image digest unavailable (exploit guard fails closed on digest rules)",
                        "name", program_name != nullptr ? program_name : "(anon)");
        }
        if (!admit_image(have_hash ? host_sha : nullptr))
            return r;
    }

    // The caller's list starts empty: it describes this load and no other.
    if (iat_misses != nullptr)
    {
        iat_misses->count = 0;
        iat_misses->dropped = 0;
    }

    const PeStatus ps =
        streaming ? ParseHeadersWithLen(file, file_len, total_file_len, h) : ParseHeaders(file, file_len, h);
    h.iat_misses = iat_misses;
    // Two parse outcomes are tractable for v0:
    //   Ok             — freestanding PE, no imports, load
    //                    directly (hello_pe path).
    //   ImportsPresent — imports exist; resolve them through
    //                    the Win32 stubs table below. Returned
    //                    by ParseHeaders before it checks
    //                    Relocs/TLS, so we know the reject
    //                    reason IS imports (not something we
    //                    don't handle at all yet).
    // Everything else is still a hard reject for v0.
    // Accept TlsPresent alongside Ok + ImportsPresent. TLS is
    // fully handled below (SetupStaticTls copies the .tls
    // template, wires TEB.ThreadLocalStoragePointer, writes
    // _tls_index, and runs the callback array through a
    // generated trampoline before the entry point) — this status
    // is just how ParseHeaders reports "directory 9 is non-empty"
    // and must not be treated as a reject reason.
    // PE32 (i386) is now executable end-to-end for self-contained
    // images whose import surface is never actually called — the
    // pe32_smoke fixture exits via int 0x80 directly. PE32 images
    // that DO call their imports will faceplant at the first call
    // until the i386 DLL set lands (Layer 4 follow-up); the
    // Pe32ExecutionNotReady status is retained so a future
    // policy gate can flip it back on if we want to reject such
    // PEs preemptively.
    //
    // ParseHeaders reports either ordinary or delay imports as ImportsPresent.
    const bool has_imports = ps == PeStatus::ImportsPresent;

    PeStatus effective_ps = ps;
    if (effective_ps != PeStatus::Ok && effective_ps != PeStatus::ImportsPresent &&
        effective_ps != PeStatus::TlsPresent)
    {
        // Journal the rejection so the reviewer sees which PE
        // characteristics our v0 loader can't handle yet, even
        // when the rejection is silent on the boot log. Pin
        // format `loader/pe:<status>` groups by reject reason.
        char pin[40];
        constexpr char tag[] = "loader/pe:";
        u64 p = 0;
        while (p < sizeof(tag) - 1 && tag[p] != '\0')
        {
            pin[p] = tag[p];
            ++p;
        }
        const char* sn = PeStatusName(effective_ps);
        u64 i = 0;
        while (p < 39 && sn[i] != '\0')
        {
            pin[p++] = sn[i++];
        }
        pin[p] = '\0';
        (void)::duetos::diag::FixJournalRecord(::duetos::diag::FixDetector::LoaderReject, pin,
                                               "implement PE feature or improve loader policy",
                                               static_cast<u64>(effective_ps), file_len);
        // Surface the reject reason on serial so the boot transcript
        // carries the specific status name (e.g. Pe32ExecutionNotReady)
        // rather than the generic "PeLoad failed" line emitted by the
        // caller. WARN level so it shows under any sensible loglevel.
        KLOG_WARN_S("loader/pe", "PE rejected", "status", PeStatusName(effective_ps));
        return r;
    }

    using namespace duetos::mm;
    using arch::SerialWrite;
    using arch::SerialWriteHex;

    // Step-trace breadcrumbs. PeLoad has several paths that can
    // silently return false (frame-alloc OOMs, bad section RVA,
    // ResolveImports internals). Logging each gate gives us a
    // "last breadcrumb wins" view of where a real-world PE like
    // windows-kill.exe drops out, without having to instrument
    // every helper.
    // ASLR: shift the preferred ImageBase by the caller-supplied
    // delta. All subsequent section mapping + relocation pointer
    // fixups happen at the shifted VA. Must be 64 KiB aligned.
    // Zero delta is the v0 path (no ASLR).
    const u64 preferred_base = h.image_base;
    // ParseHeaders validated preferred_base + image_size against the user
    // canonical low half, but the ASLR shift here can push or wrap the final
    // base across the boundary if the caller passes a wide/unaligned delta.
    // Re-validate page alignment, overflow, and page-rounded upper bound so
    // we never reach AddressSpaceMapUserPage with a kernel-half VA.
    {
        constexpr u64 kPeUserTopExclusive = ::duetos::mm::kUserVaTopExclusive;
        if ((preferred_base & kPageMask) != 0 || (aslr_delta & kPageMask) != 0 ||
            preferred_base >= kPeUserTopExclusive || aslr_delta >= kPeUserTopExclusive - preferred_base)
        {
            SerialWrite("[pe-load] FAIL ImageBase out of user range after ASLR\n");
            return r;
        }
        h.image_base = preferred_base + aslr_delta;
        if (h.image_size > 0)
        {
            if (u64(h.image_size) > kPeUserTopExclusive - h.image_base)
            {
                SerialWrite("[pe-load] FAIL ImageBase+SizeOfImage out of user range after ASLR\n");
                return r;
            }
            const u64 img_end = h.image_base + u64(h.image_size);
            if (img_end > (~u64(0)) - kPageMask || ((img_end + kPageMask) & ~kPageMask) > kPeUserTopExclusive)
            {
                SerialWrite("[pe-load] FAIL page-rounded image end out of user range after ASLR\n");
                return r;
            }
        }
    }

    // Reject an image that would land on the loader's reserved fixed VAs.
    //
    // MapHeaders/MapSection tolerate an already-mapped VA (they reuse the
    // frame), but the subsystem regions mapped afterwards do not: the stack,
    // TEB, TLS array/block/trampoline, proc-env, KUSER_SHARED_DATA and both
    // thunk pages all call AddressSpaceMapUserPage unconditionally. If the
    // image already covers one of those VAs, that call hits the "virt already
    // mapped" PanicAs — a kernel panic from a crafted PE, reachable by
    // anything that can exec one. duetos_exec_meta_pe_validate_image does not
    // catch it because such a base is perfectly well-formed.
    //
    // Every one of those fixed VAs lives in a single contiguous band that
    // ends at 0x80000000:
    //   kWin32ThunksVa      0x60000000   kWin32Thunks32Va  0x60100000
    //   kProcEnvVa          0x65000000   kV0TebVa          0x70000000
    //   kV0TlsArrayVa       0x71000000   kV0TlsBlockVa     0x72000000
    //   kV0TlsTrampVa       0x73000000
    //   ring-3 stack reservation .. core::kUserStackTopVa 0x7FFE0000
    //   kKuserSharedDataVa  0x7FFE0000
    // so rejecting an overlap with the whole band is both simpler and safer
    // than enumerating each span — notably kV0TlsBlockVa's length is derived
    // from the image's own TLS directory and the stack reservation's from the
    // image's own SizeOfStackReserve, so neither has a fixed extent to list.
    // Any fixed VA added inside the band in future is covered automatically.
    {
        constexpr u64 kLoaderReservedLo = win32::kWin32ThunksVa; // 0x60000000
        constexpr u64 kLoaderReservedHi = 0x80000000ULL;
        static_assert(::duetos::core::kUserStackTopVa - ::duetos::core::kUserStackReserveMax >
                          kV0TlsTrampVa + duetos::mm::kPageSize,
                      "stack reservation at max reserve would collide with the TLS trampoline page");
        static_assert(kLoaderReservedLo < kLoaderReservedHi, "reserved band inverted");
        const u64 img_lo = h.image_base;
        // image_size is validated non-overflowing against kPeUserMax above.
        const u64 img_hi = h.image_base + (h.image_size > 0 ? u64(h.image_size) : 1u);
        if (img_lo < kLoaderReservedHi && img_hi > kLoaderReservedLo)
        {
            SerialWrite("[pe-load] FAIL ImageBase overlaps loader-reserved VA band base=");
            SerialWriteHex(img_lo);
            SerialWrite(" size=");
            SerialWriteHex(u64(h.image_size));
            SerialWrite("\n");
            return r;
        }
    }

    if (g_loader_trace)
    {
        arch::SerialWrite("[pe-load] begin status=");
        arch::SerialWrite(PeStatusName(ps));
        arch::SerialWrite(" preferred_base=");
        arch::SerialWriteHex(preferred_base);
        arch::SerialWrite(" aslr_delta=");
        arch::SerialWriteHex(aslr_delta);
        arch::SerialWrite(" image_base=");
        arch::SerialWriteHex(h.image_base);
        arch::SerialWrite(" sections=");
        arch::SerialWriteHex(h.section_count);
        arch::SerialWrite("\n");
    }

    // Allocation-ladder unwind. Every successful frame map is
    // tracked in `guard`; if PeLoad early-returns from any of the
    // failure legs below, the destructor walks the tracked VAs and
    // unmaps + frees each one. Disarmed at the bottom on success.
    LoaderUnwindGuard guard;
    guard.as = as;
    // Size the unwind tracker to this image: headers + every section
    // live within SizeOfImage, plus the fixed extras PeLoad maps later
    // (TEB, proc-env, KUSD, 2 thunks pages, up to kTlsMaxModules *
    // kV0TlsBlockMaxPages TLS block pages, TLS array, TLS trampoline).
    {
        const u64 image_pages = (u64(h.image_size) + duetos::mm::kPageSize - 1) / duetos::mm::kPageSize;
        if (!guard.Init(image_pages + kTlsMaxModules * kV0TlsBlockMaxPages + 64))
        {
            SerialWrite("[pe-load] FAIL unwind-guard alloc (image too large or OOM)\n");
            return r;
        }
    }

    // 1. Map PE headers (RO, NX) at ImageBase. Loader
    //    convention — makes __ImageBase usable from ring 3.
    const u64 sizeof_headers = LeU32(file + h.opt_base + kOptHeaderSizeOfHeaders);
    // Bound SizeOfHeaders against BOTH file_len (prevent kernel OOB read)
    // and h.image_size (prevent mapping headers past SizeOfImage into the
    // loader-reserved VA band, canonical ceiling, or past the unwind tracker
    // budget — mirrors dll_loader.cpp:642).
    if (sizeof_headers > file_len || !loader::ImageRangeInBounds(0, sizeof_headers, h.image_size))
    {
        SerialWrite("[pe-load] FAIL SizeOfHeaders exceeds file length or SizeOfImage\n");
        return r;
    }
    if (!MapHeaders(file, sizeof_headers, h.image_base, as, guard))
    {
        SerialWrite("[pe-load] FAIL MapHeaders\n");
        KBP_PROBE(::duetos::debug::ProbeId::kPeLoaderOom);
        return r;
    }
    if (g_loader_trace)
        arch::SerialWrite("[pe-load] step1 headers mapped\n");

    // 2. Map every section (single-pass verified stream for streaming loads;
    //    direct slice copy for full in-memory buffers). For streaming loads,
    //    capture the GuardCF target table from the verified pre-relocation
    //    mapped pages before ApplyRelocations mutates VA fields (gm:s26:01).
    struct ScopedCfgRvas
    {
        u32* ptr = nullptr;
        ~ScopedCfgRvas()
        {
            if (ptr != nullptr)
                duetos::mm::KFree(ptr);
        }
        u32* Release()
        {
            u32* out = ptr;
            ptr = nullptr;
            return out;
        }
    };
    ScopedCfgRvas streamed_cfg_rvas{};
    if (streaming)
    {
        const auto admit_mapped = [](const u8(&sha256)[32], void* ctx) -> bool
        { return (*static_cast<decltype(&admit_image)>(ctx))(sha256); };
        if (!MapStreamThenAdmit(*stream_src, file, file_len, h, as, guard, admit_mapped, &admit_image))
        {
            SerialWrite("[pe-load] streamed image refused\n");
            return r;
        }
        if (cfg_enforce && cfg_info.present)
        {
            streamed_cfg_rvas.ptr =
                ReadCfgRvasFromMappedAs(file, file_len, h, as, total_file_len, cfg_info, h.image_size);
            if (streamed_cfg_rvas.ptr == nullptr)
            {
                SerialWrite("[pe-loader] GuardCF function table unreadable or malformed: refusing load\n");
                return r;
            }
        }
    }
    else
    {
        for (u16 i = 0; i < h.section_count; ++i)
        {
            const u8* sec = file + h.section_base + u64(i) * kSectionHeaderSize;
            if (!MapSection(file, sec, h.image_base, h.image_size, as, guard))
            {
                SerialWrite("[pe-load] FAIL MapSection idx=");
                SerialWriteHex(i);
                SerialWrite("\n");
                KBP_PROBE(::duetos::debug::ProbeId::kPeLoaderOom);
                return r;
            }
        }
    }
    if (g_loader_trace)
        arch::SerialWrite("[pe-load] step2 sections mapped\n");

    // 3. Apply base relocations. The delta is the ASLR shift
    //    from the preferred base. When delta == 0 the walk still
    //    runs (to reject a malformed .reloc section before ring-3
    //    entry) but the patch body is a no-op.
    const u64 reloc_delta = aslr_delta;
    bool relocs_ok = false;
    {
        LaunchPhaseScope reloc_phase(timing, LaunchPhase::Reloc);
        relocs_ok = streaming ? ApplyRelocationsFromMappedAs(file, file_len, h, as, reloc_delta)
                              : ApplyRelocations(file, file_len, h, as, reloc_delta);
    }
    if (!relocs_ok)
    {
        SerialWrite("[pe-load] FAIL ApplyRelocations\n");
        return r;
    }
    if (g_loader_trace)
        arch::SerialWrite("[pe-load] step3 relocs applied\n");

    // 3a. /GS cookie randomisation (T9-02 follow-on). Best-effort:
    //     SeedSecurityCookie always returns true (silently skips on
    //     no-load-config / pre-/GS layout / unmapped cookie VA).
    if (streaming)
        (void)SeedSecurityCookieFromMappedAs(file, file_len, h, as);
    else
        (void)SeedSecurityCookie(file, file_len, h, as, aslr_delta);

    // 3b. TLS (T6-01) is now fully supported: static-TLS template
    //     copy, TEB.ThreadLocalStoragePointer wiring, and a
    //     generated R-X trampoline that invokes any registered TLS
    //     callbacks before entry. The actual setup runs at step
    //     4b' (after the TEB page exists and imports are resolved,
    //     since a callback may call into an imported DLL). No
    //     pre-gate / reject here any more.

    // 4. Stack. The image's Optional Header says how much stack it
    //    wants; core::UserStackPlan clamps both numbers and lays
    //    out the reservation. We commit ONLY the top of it here —
    //    the rest is address space the #PF handler commits a page
    //    at a time as the thread's stack pointer walks down (see
    //    kernel/proc/user_stack.h). The guard region is committed only
    //    by the one-shot overflow service path so SEH has emergency space;
    //    it never becomes normal growth territory, and a runaway still
    //    terminates loudly.
    u64 want_reserve = 0;
    u64 want_commit = 0;
    {
        const u64 commit_off = h.is_pe32 ? kOptHeaderSizeOfStackCommitPe32 : kOptHeaderSizeOfStackCommitPe32Plus;
        const u64 field_width = h.is_pe32 ? 4u : 8u;
        if (file_len >= h.opt_base + kOptHeaderSizeOfStackReserve + field_width)
        {
            want_reserve = h.is_pe32 ? u64(LeU32(file + h.opt_base + kOptHeaderSizeOfStackReserve))
                                     : LeU64(file + h.opt_base + kOptHeaderSizeOfStackReserve);
        }
        if (file_len >= h.opt_base + commit_off + field_width)
        {
            want_commit =
                h.is_pe32 ? u64(LeU32(file + h.opt_base + commit_off)) : LeU64(file + h.opt_base + commit_off);
        }
    }

    bool stack_clamped = false;
    const ::duetos::core::UserStackRange plan =
        ::duetos::core::UserStackPlan(want_reserve, want_commit, &stack_clamped);
    if (stack_clamped)
    {
        KLOG_WARN_V("pe-load", "SizeOfStackReserve clamped — image asked for", want_reserve);
        KLOG_WARN_V("pe-load", "  reservation granted (bytes)", plan.top - plan.reserve_lo);
    }

    duetos::mm::AddressSpaceReservationToken stack_reservation{};
    if (!AddressSpaceReserveUserRange(as, plan.guard_lo, plan.top, &stack_reservation))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Loader, "pe-loader", "failed to reserve primary stack ownership window",
                     plan.guard_lo);
        return r;
    }
    guard.stack_reservation = stack_reservation;
    guard.stack_reservation_lo = plan.guard_lo;
    guard.stack_reservation_hi = plan.top;

    for (u64 page_va = plan.commit_lo; page_va < plan.top; page_va += kPageSize)
    {
        auto stack_frame_r = AllocateUserFrame();
        if (!stack_frame_r)
        {
            SerialWrite("[pe-load] FAIL stack frame alloc va=");
            SerialWriteHex(page_va);
            SerialWrite("\n");
            KBP_PROBE_V(::duetos::debug::ProbeId::kPeLoaderOom, page_va);
            return r;
        }
        const PhysAddr stack_frame = stack_frame_r.value();
        // AllocateFrame currently zeroes on every slow/pool path. Repeat the
        // confidentiality boundary here so a future allocator policy change
        // cannot publish recycled kernel contents through a ring-3 stack PTE.
        auto* stack_bytes = static_cast<u8*>(PhysToVirt(stack_frame));
        for (u64 i = 0; i < kPageSize; ++i)
        {
            stack_bytes[i] = 0;
        }
        if (!AddressSpaceMapReservedUserPage(as, stack_reservation, page_va, stack_frame,
                                             kPagePresent | kPageUser | kPageWritable | kPageNoExecute))
        {
            FreeFrame(stack_frame);
            KLOG_WARN_AV(::duetos::core::LogArea::Loader, "pe-loader",
                         "reserved stack map refused (token/conflict/budget)", page_va);
            KBP_PROBE_V(::duetos::debug::ProbeId::kPeLoaderOom, page_va);
            return r;
        }
    }
    if (g_loader_trace)
    {
        arch::SerialWrite("[pe-load] step4 stack reserve=");
        arch::SerialWriteHex(plan.top - plan.reserve_lo);
        arch::SerialWrite(" commit=");
        arch::SerialWriteHex(plan.top - plan.commit_lo);
        arch::SerialWrite(" lo=");
        arch::SerialWriteHex(plan.reserve_lo);
        arch::SerialWrite(" guard=");
        arch::SerialWriteHex(plan.guard_lo);
        arch::SerialWrite("\n");
    }

    // 4b. TEB page. PE32+ (64-bit) reads via gs:[0x30] (self),
    //     PE32 (32-bit) via fs:[0x18] (self) and fs:[0x30] (PEB).
    //     Both variants land in the same allocated frame at
    //     kV0TebVa with the appropriate offsets populated. The
    //     32-bit task's FSBASE gets pointed at this VA by
    //     EnterUserMode32 (via wrmsr) so the fs-relative reads
    //     land here rather than at linear 0x18 / 0x30.
    u64 teb_va = 0;
    if (has_imports)
    {
        auto teb_frame_r = AllocateUserFrame();
        if (!teb_frame_r)
        {
            SerialWrite("[pe-load] FAIL teb frame alloc\n");
            KBP_PROBE(::duetos::debug::ProbeId::kPeLoaderOom);
            return r;
        }
        const PhysAddr teb_frame = teb_frame_r.value();
        auto* teb_direct = static_cast<u8*>(PhysToVirt(teb_frame));
        for (u64 i = 0; i < kPageSize; ++i)
            teb_direct[i] = 0;
        if (!h.is_pe32)
        {
            // 64-bit TEB: NT_TIB.Self at offset 0x30 (u64). MSVC
            // x64 CRT reads gs:[0x30] for the self-pointer.
            for (u64 b = 0; b < 8; ++b)
                teb_direct[kTebOffSelf + b] = static_cast<u8>((kV0TebVa >> (b * 8)) & 0xFF);

            // PEB / PEB_LDR_DATA minimal v0 scaffolding. The MSVC
            // x64 CRT bootstrap (and any of the Image / loader-walk
            // helpers stamped by the toolchain) reads:
            //   gs:[0x60]            -> PEB
            //   PEB[0x20]            -> PEB.Ldr
            //   PEB.Ldr[0x08]        -> SsHandle (compared, jl exit)
            //   PEB.Ldr[0x10..0x37]  -> three LIST_ENTRY heads
            // Without these pre-populated, the bootstrap reads NULL
            // and faults at cr2=0x20 (Unity launcher orig.) or 0x08
            // (post-PEB-set).
            //
            // Layout inside the 4 KiB TEB page so we don't burn a
            // second frame for v0:
            //   0x000..0x05F  NT_TIB + the few fields above
            //   0x060        PEB pointer  -> TEB+0x100
            //   0x100..0x17F PEB (128 B). Only Ldr (PEB+0x20) is set;
            //                ImageBaseAddress / ProcessParameters /
            //                etc. stay NULL until a future slice.
            //   0x200..0x257 PEB_LDR_DATA (0x58 bytes). Length +
            //                Initialized populated; all three module
            //                lists are circular-empty (Flink=Blink=
            //                &ListHead), the documented "loader has
            //                no modules" state. CRT walkers wrap
            //                straight back without dereferencing
            //                anything outside this struct.
            constexpr u64 kTeb64OffStackBase = 0x08;
            constexpr u64 kTeb64OffStackLimit = 0x10;
            constexpr u64 kTeb64OffPeb = 0x60;
            constexpr u64 kPebOffsetInTeb = 0x100;
            constexpr u64 kLdrOffsetInTeb = 0x200;
            constexpr u64 kPebVa = kV0TebVa + kPebOffsetInTeb;
            constexpr u64 kLdrVa = kV0TebVa + kLdrOffsetInTeb;

            auto write_u64 = [&](u64 page_off, u64 value)
            {
                for (u64 b = 0; b < 8; ++b)
                    teb_direct[page_off + b] = static_cast<u8>((value >> (b * 8)) & 0xFF);
            };
            auto write_u32 = [&](u64 page_off, u32 value)
            {
                for (u64 b = 0; b < 4; ++b)
                    teb_direct[page_off + b] = static_cast<u8>((value >> (b * 8)) & 0xFF);
            };

            // NT_TIB.StackBase / StackLimit — MSVC & MinGW __chkstk compare
            // probe target against gs:[0x10] and skip probing whenever RSP is
            // already >= StackLimit.
            write_u64(kTeb64OffStackBase, plan.top);
            write_u64(kTeb64OffStackLimit, plan.commit_lo);

            // TEB.ProcessEnvironmentBlock -> PEB
            write_u64(kTeb64OffPeb, kPebVa);

            // PEB.Ldr (offset 0x20 in PEB) -> PEB_LDR_DATA
            write_u64(kPebOffsetInTeb + 0x20, kLdrVa);

            // PEB_LDR_DATA.Length = 0x58, .Initialized = TRUE.
            // SsHandle (offset 0x08) stays 0 — the comparison
            // `cmp ebx, 0x8(rcx)` in the Unity launcher then sees
            // 0 vs 0 (equal) and falls through to the list-walk.
            write_u32(kLdrOffsetInTeb + 0x00, 0x58);
            write_u32(kLdrOffsetInTeb + 0x04, 1);

            // Three module lists, each circular-empty: Flink and
            // Blink point at the list head itself. CRT iteration
            // (`while (entry->Flink != head) entry = entry->Flink`)
            // wraps on the first read.
            constexpr u64 kLdrOffInLoad = 0x10;
            constexpr u64 kLdrOffInMem = 0x20;
            constexpr u64 kLdrOffInInit = 0x30;
            const u64 in_load_va = kLdrVa + kLdrOffInLoad;
            const u64 in_mem_va = kLdrVa + kLdrOffInMem;
            const u64 in_init_va = kLdrVa + kLdrOffInInit;
            write_u64(kLdrOffsetInTeb + kLdrOffInLoad + 0, in_load_va);
            write_u64(kLdrOffsetInTeb + kLdrOffInLoad + 8, in_load_va);
            write_u64(kLdrOffsetInTeb + kLdrOffInMem + 0, in_mem_va);
            write_u64(kLdrOffsetInTeb + kLdrOffInMem + 8, in_mem_va);
            write_u64(kLdrOffsetInTeb + kLdrOffInInit + 0, in_init_va);
            write_u64(kLdrOffsetInTeb + kLdrOffInInit + 8, in_init_va);
        }
        else
        {
            // 32-bit TEB layout differs from x64. Key fields the
            // MSVC i386 CRT touches:
            //   fs:[0x00]  ExceptionList (head of SEH chain). Set
            //              to 0xFFFFFFFF (no handler) per the v0
            //              "no SEH" stance.
            //   fs:[0x04]  StackBase (high address). Top of the
            //              user stack we just mapped.
            //   fs:[0x08]  StackLimit (low address). Bottom of the
            //              user stack.
            //   fs:[0x18]  Self (TEB self-pointer, u32).
            //   fs:[0x20]  ClientId.UniqueProcess (pid).
            //   fs:[0x24]  ClientId.UniqueThread (tid).
            //   fs:[0x30]  PEB pointer. v0 stores the TEB VA itself
            //              so dereferences read zero (process-wide
            //              PEB structure is a separate slice).
            constexpr u64 kTeb32OffSelf = 0x18;
            constexpr u64 kTeb32OffPeb = 0x30;
            constexpr u64 kTeb32OffStackBase = 0x04;
            constexpr u64 kTeb32OffStackLimit = 0x08;
            constexpr u64 kTeb32OffDeallocationStack = 0xE0C;
            constexpr u32 kSehSentinel = 0xFFFFFFFFu;
            // ExceptionList = 0xFFFFFFFF
            for (u64 b = 0; b < 4; ++b)
                teb_direct[0x00 + b] = static_cast<u8>((kSehSentinel >> (b * 8)) & 0xFF);
            // StackBase / StackLimit / DeallocationStack (low 32 bits of the
            // user VAs). StackLimit starts at the initial committed bottom
            // (`plan.commit_lo`) and is updated live by `UserStackServiceFault`
            // -> `SyncTebStackLimit` (`kernel/proc/user_stack.cpp`) on every
            // demand-growth page down to `plan.reserve_lo` (above the guard
            // pages `[plan.guard_lo, plan.reserve_lo)`).
            const u32 stack_top32 = static_cast<u32>(plan.top);
            const u32 stack_va32 = static_cast<u32>(plan.commit_lo);
            const u32 stack_reserve32 = static_cast<u32>(plan.reserve_lo);
            for (u64 b = 0; b < 4; ++b)
            {
                teb_direct[kTeb32OffStackBase + b] = static_cast<u8>((stack_top32 >> (b * 8)) & 0xFF);
                teb_direct[kTeb32OffStackLimit + b] = static_cast<u8>((stack_va32 >> (b * 8)) & 0xFF);
                teb_direct[kTeb32OffDeallocationStack + b] = static_cast<u8>((stack_reserve32 >> (b * 8)) & 0xFF);
            }
            auto write_u32 = [&](u64 off, u32 val)
            {
                for (u64 b = 0; b < 4; ++b)
                    teb_direct[off + b] = static_cast<u8>((val >> (b * 8)) & 0xFF);
            };
            // Self pointer (u32) — TEB VA, low 32 bits.
            const u32 teb_va32 = static_cast<u32>(kV0TebVa);
            write_u32(kTeb32OffSelf, teb_va32);
            // Minimal PE32 PEB + PEB_LDR_DATA inside the same TEB page so
            // 32-bit apps reading fs:[0x30] see ImageBaseAddress, ProcessHeap,
            // self-linked LDR lists, and Windows 10 version fields.
            constexpr u64 kPeb32OffInTeb = 0x800;
            constexpr u64 kLdr32OffInTeb = 0xA00;
            const u32 peb32_va = teb_va32 + static_cast<u32>(kPeb32OffInTeb);
            const u32 ldr32_va = teb_va32 + static_cast<u32>(kLdr32OffInTeb);
            write_u32(kTeb32OffPeb, peb32_va);
            write_u32(kPeb32OffInTeb + 0x08, static_cast<u32>(h.image_base)); // ImageBaseAddress
            write_u32(kPeb32OffInTeb + 0x0C, ldr32_va);                       // Ldr
            write_u32(kPeb32OffInTeb + 0x18, 0x50000000u);                    // ProcessHeap
            write_u32(kPeb32OffInTeb + 0xA4, 10u);                            // OSMajorVersion
            write_u32(kPeb32OffInTeb + 0xA8, 0u);                             // OSMinorVersion
            write_u32(kPeb32OffInTeb + 0xAC, 19045u);                         // OSBuildNumber
            write_u32(kPeb32OffInTeb + 0xB0, 2u);                             // OSPlatformId
            write_u32(kLdr32OffInTeb + 0x0C, ldr32_va + 0x0C);                // InLoadOrder.Flink
            write_u32(kLdr32OffInTeb + 0x10, ldr32_va + 0x0C);                // InLoadOrder.Blink
            write_u32(kLdr32OffInTeb + 0x14, ldr32_va + 0x14);                // InMemoryOrder.Flink
            write_u32(kLdr32OffInTeb + 0x18, ldr32_va + 0x14);                // InMemoryOrder.Blink
            write_u32(kLdr32OffInTeb + 0x1C, ldr32_va + 0x1C);                // InInitOrder.Flink
            write_u32(kLdr32OffInTeb + 0x20, ldr32_va + 0x1C);                // InInitOrder.Blink
        }
        AddressSpaceMapUserPage(as, kV0TebVa, teb_frame, kPagePresent | kPageUser | kPageWritable | kPageNoExecute);
        if ((AddressSpaceProbePteRaw(as, kV0TebVa) & kPagePresent) == 0)
        {
            FreeFrame(teb_frame);
            KLOG_WARN_AV(::duetos::core::LogArea::Loader, "pe-loader",
                         "MapUserPage refused (frame budget / OOM) — TEB page", kV0TebVa);
            KBP_PROBE_V(::duetos::debug::ProbeId::kPeLoaderOom, kV0TebVa);
            return r;
        }
        if (!guard.Track(kV0TebVa))
            return r;
        teb_va = kV0TebVa;
        if (g_loader_trace)
        {
            arch::SerialWrite("[pe-load] step4b teb mapped va=");
            arch::SerialWriteHex(teb_va);
            if (h.is_pe32)
                arch::SerialWrite(" (pe32 fs-base)");
            arch::SerialWrite("\n");
        }
    }

    // 4c. Proc-env page + KUSER_SHARED_DATA (both PE32+ and PE32).
    //     Both fixed VAs (0x65000000 and 0x7FFE0000) lie below 2 GiB so
    //     32-bit compat tasks read the same real cmdline / module name /
    //     cwd / KUSER_SHARED_DATA fields as 64-bit tasks.
    if (has_imports)
    {
        auto env_frame_r = AllocateUserFrame();
        if (!env_frame_r)
        {
            SerialWrite("[pe-load] FAIL proc-env frame alloc\n");
            KBP_PROBE(::duetos::debug::ProbeId::kPeLoaderOom);
            return r;
        }
        const PhysAddr env_frame = env_frame_r.value();
        auto* env_direct = static_cast<u8*>(PhysToVirt(env_frame));
        for (u64 i = 0; i < kPageSize; ++i)
            env_direct[i] = 0;
        win32::Win32ProcEnvPopulate(env_direct, program_name, h.image_base, cmdline);
        AddressSpaceMapUserPage(as, win32::kProcEnvVa, env_frame,
                                kPagePresent | kPageUser | kPageWritable | kPageNoExecute);
        if ((AddressSpaceProbePteRaw(as, win32::kProcEnvVa) & kPagePresent) == 0)
        {
            FreeFrame(env_frame);
            KLOG_WARN_AV(::duetos::core::LogArea::Loader, "pe-loader",
                         "MapUserPage refused (frame budget / OOM) — proc-env page", win32::kProcEnvVa);
            KBP_PROBE_V(::duetos::debug::ProbeId::kPeLoaderOom, win32::kProcEnvVa);
            return r;
        }
        if (!guard.Track(win32::kProcEnvVa))
            return r;
        if (g_loader_trace)
        {
            arch::SerialWrite("[pe-load] step4c proc-env mapped va=");
            arch::SerialWriteHex(win32::kProcEnvVa);
            arch::SerialWrite("\n");
        }

        // 4d. KUSER_SHARED_DATA. Windows maps a read-only system-data
        //     page at the fixed VA 0x7FFE0000 in every process. The
        //     MSVC CRT reads it inline (e.g. __security_init_cookie /
        //     the GetTickCount / time fast-path read TickCountQuad /
        //     SystemTime at fixed offsets) WITHOUT a syscall, so an
        //     unmapped 0x7FFE0000 #PFs deep in CRT init before main
        //     runs (observed as winver.exe's repeated cr2=0x7ffe02c8
        //     access-violation re-fault loop). Map a zero-filled R/O,
        //     NX page and seed the few fields a CRT timing fast-path
        //     reads so the values are sane rather than just non-faulting.
        auto kusd_frame_r = AllocateUserFrame();
        if (!kusd_frame_r)
        {
            SerialWrite("[pe-load] FAIL KUSER_SHARED_DATA frame alloc\n");
            KBP_PROBE(::duetos::debug::ProbeId::kPeLoaderOom);
            return r;
        }
        const PhysAddr kusd_frame = kusd_frame_r.value();
        auto* kusd_direct = static_cast<u8*>(PhysToVirt(kusd_frame));
        for (u64 i = 0; i < kPageSize; ++i)
            kusd_direct[i] = 0;
        win32::Win32KuserSharedDataPopulate(kusd_direct);
        AddressSpaceMapUserPage(as, win32::kKuserSharedDataVa, kusd_frame, kPagePresent | kPageUser | kPageNoExecute);
        if ((AddressSpaceProbePteRaw(as, win32::kKuserSharedDataVa) & kPagePresent) == 0)
        {
            FreeFrame(kusd_frame);
            KLOG_WARN_AV(::duetos::core::LogArea::Loader, "pe-loader",
                         "MapUserPage refused (frame budget / OOM) — KUSER_SHARED_DATA", win32::kKuserSharedDataVa);
            KBP_PROBE_V(::duetos::debug::ProbeId::kPeLoaderOom, win32::kKuserSharedDataVa);
            return r;
        }
        if (!guard.Track(win32::kKuserSharedDataVa))
            return r;
        if (g_loader_trace)
        {
            arch::SerialWrite("[pe-load] step4d KUSER_SHARED_DATA mapped va=");
            arch::SerialWriteHex(win32::kKuserSharedDataVa);
            arch::SerialWrite("\n");
        }
    }

    // 5. If imports are present, stand up the per-process
    //    Win32 stubs region (PE32+ only — the bytes are 64-bit) +
    //    resolve every IAT entry. PE32 (i386) images skip the
    //    thunks page (64-bit code) but DO run ResolveImports,
    //    which now branches its slot-size + ordinal-bit reads on
    //    h.is_pe32. Pe32 IAT entries that resolve cleanly point
    //    at the kernel32_32.dll preload set's exports.
    //
    // The stub byte table has outgrown a single 4 KiB page (render
    // work: filled Rectangle/Ellipse + UTF-16 paint + message loop
    // etc.), so we now allocate two contiguous frames and map both
    // R-X. `Win32ThunksPopulate` writes the full `sizeof(kThunksBytes)`
    // into the direct-map window; any trailing bytes in the second
    // page beyond the stub table stay zeroed from the pre-clear.
    u32 bound_apis = 0; // of a streamed image, for GateBoundPeImports
    if (!h.is_pe32 && has_imports)
    {
        auto stubs_frame_r = AllocateContiguousFrames(2);
        if (!stubs_frame_r)
        {
            SerialWrite("[pe-load] FAIL stubs frames alloc (need 2)\n");
            KBP_PROBE(::duetos::debug::ProbeId::kPeLoaderOom);
            return r;
        }
        const PhysAddr stubs_frame = stubs_frame_r.value();
        auto* stubs_direct = static_cast<u8*>(PhysToVirt(stubs_frame));
        for (u64 i = 0; i < 2 * kPageSize; ++i)
            stubs_direct[i] = 0;
        win32::Win32ThunksPopulate(stubs_direct);
        // R-X on both pages: no kPageWritable (W^X), no kPageNoExecute.
        // Tracked individually — AddressSpaceUnmapUserPage frees one
        // frame at a time, matching the bitmap-per-frame shape of the
        // contiguous run (see kernel/mm/dma.h:99).
        AddressSpaceMapUserPage(as, win32::kWin32ThunksVa, stubs_frame, kPagePresent | kPageUser);
        if ((AddressSpaceProbePteRaw(as, win32::kWin32ThunksVa) & kPagePresent) == 0)
        {
            FreeFrame(stubs_frame);
            FreeFrame(stubs_frame + kPageSize);
            KLOG_WARN_AV(::duetos::core::LogArea::Loader, "pe-loader",
                         "MapUserPage refused (frame budget / OOM) — thunks page 0", win32::kWin32ThunksVa);
            KBP_PROBE_V(::duetos::debug::ProbeId::kPeLoaderOom, win32::kWin32ThunksVa);
            return r;
        }
        if (!guard.Track(win32::kWin32ThunksVa))
        {
            FreeFrame(stubs_frame + kPageSize);
            return r;
        }
        AddressSpaceMapUserPage(as, win32::kWin32ThunksVa + kPageSize, stubs_frame + kPageSize,
                                kPagePresent | kPageUser);
        if ((AddressSpaceProbePteRaw(as, win32::kWin32ThunksVa + kPageSize) & kPagePresent) == 0)
        {
            FreeFrame(stubs_frame + kPageSize);
            KLOG_WARN_AV(::duetos::core::LogArea::Loader, "pe-loader",
                         "MapUserPage refused (frame budget / OOM) — thunks page 1", win32::kWin32ThunksVa + kPageSize);
            KBP_PROBE_V(::duetos::debug::ProbeId::kPeLoaderOom, win32::kWin32ThunksVa + kPageSize);
            return r;
        }
        if (!guard.Track(win32::kWin32ThunksVa + kPageSize))
            return r;

        LaunchPhaseScope bind_phase(timing, LaunchPhase::Bind);
        const bool imp_ok = streaming ? ResolveImportsFromMappedAs(file, file_len, h, as, preloaded_dlls,
                                                                   preloaded_dll_count, bound_apis)
                                      : ResolveImports(file, file_len, h, as, preloaded_dlls, preloaded_dll_count);
        if (!imp_ok)
        {
            SerialWrite("[pe-load] FAIL ResolveImports\n");
            return r;
        }
        if (g_loader_trace)
            arch::SerialWrite("[pe-load] step5 imports resolved\n");

        // Delay-load imports (directory 13) bind through the same
        // ladder, right after the static IAT so the thunks page and
        // proc-env landing pads the binder may point at already
        // exist.
        const bool delay_ok = streaming
                                  ? ResolveDelayImportsFromMappedAs(file, file_len, h, as, preloaded_dlls,
                                                                    preloaded_dll_count, bound_apis)
                                  : ResolveDelayImports(file, file_len, h, as, preloaded_dlls, preloaded_dll_count);
        if (!delay_ok)
        {
            SerialWrite("[pe-load] FAIL ResolveDelayImports\n");
            return r;
        }
    }
    else if (h.is_pe32 && has_imports)
    {
        // PE32 IAT walk + 32-bit Win32 thunks page. Unresolved
        // imports get pointed at the i386 "exit(0xDEAD0042)"
        // stub at kWin32Thunks32Va, so calling an unresolved
        // import cleanly terminates the process instead of #PFing
        // at the 64-bit catch-all VA (which isn't mapped for PE32).
        auto thunks32_frame_r = AllocateUserFrame();
        if (!thunks32_frame_r)
        {
            SerialWrite("[pe-load] FAIL pe32 thunks page alloc\n");
            KBP_PROBE(::duetos::debug::ProbeId::kPeLoaderOom);
            return r;
        }
        const PhysAddr thunks32_frame = thunks32_frame_r.value();
        auto* thunks32_direct = static_cast<u8*>(PhysToVirt(thunks32_frame));
        for (u64 i = 0; i < kPageSize; ++i)
            thunks32_direct[i] = 0;
        win32::Win32Thunks32Populate(thunks32_direct);
        // R-X — same W^X discipline as the 64-bit thunks page.
        AddressSpaceMapUserPage(as, win32::kWin32Thunks32Va, thunks32_frame, kPagePresent | kPageUser);
        if ((AddressSpaceProbePteRaw(as, win32::kWin32Thunks32Va) & kPagePresent) == 0)
        {
            FreeFrame(thunks32_frame);
            KLOG_WARN_AV(::duetos::core::LogArea::Loader, "pe-loader",
                         "MapUserPage refused (frame budget / OOM) — pe32 thunks page", win32::kWin32Thunks32Va);
            KBP_PROBE_V(::duetos::debug::ProbeId::kPeLoaderOom, win32::kWin32Thunks32Va);
            return r;
        }
        if (!guard.Track(win32::kWin32Thunks32Va))
            return r;

        LaunchPhaseScope bind_phase(timing, LaunchPhase::Bind);
        const bool imp_ok = streaming ? ResolveImportsFromMappedAs(file, file_len, h, as, preloaded_dlls,
                                                                   preloaded_dll_count, bound_apis)
                                      : ResolveImports(file, file_len, h, as, preloaded_dlls, preloaded_dll_count);
        if (!imp_ok)
        {
            SerialWrite("[pe-load] FAIL ResolveImports (pe32)\n");
            return r;
        }
        if (g_loader_trace)
            arch::SerialWrite("[pe-load] step5 pe32 imports resolved\n");

        const bool delay_ok = streaming
                                  ? ResolveDelayImportsFromMappedAs(file, file_len, h, as, preloaded_dlls,
                                                                    preloaded_dll_count, bound_apis)
                                  : ResolveDelayImports(file, file_len, h, as, preloaded_dlls, preloaded_dll_count);
        if (!delay_ok)
        {
            SerialWrite("[pe-load] FAIL ResolveDelayImports (pe32)\n");
            return r;
        }
    }

    if (streaming && !duetos::security::GateBoundPeImports(gd, bound_apis, streamed_judgement))
    {
        SerialWrite("[pe-loader] security guard blocked PE load (names bound)\n");
        return r;
    }

    // 4b'. Static TLS + TLS callbacks + SxS DllMain startup trampoline
    //      (both PE32+ and PE32). Runs after the TEB exists and imports
    //      are resolved so callbacks / DllMain may call imported DLLs.
    u64 tls_entry_override = 0;
    if (teb_va != 0)
    {
        const TlsSetupResult tls =
            SetupStaticTls(file, file_len, h, as, teb_va, preloaded_dlls, preloaded_dll_count, guard);
        if (!tls.ok)
        {
            // present-but-failed is a hard error: the PE would run
            // with uninitialised thread-locals. guard unwinds the
            // partial mappings.
            SerialWrite("[pe-load] FAIL static-TLS setup\n");
            return r;
        }
        tls_entry_override = tls.entry_override_va;
        if (tls.present && tls.ok)
        {
            r.tls_present = true;
            r.tls_tmpl_src_va = tls.tmpl_src_va;
            r.tls_tmpl_raw = tls.tmpl_raw;
            r.tls_tmpl_zerofill = tls.tmpl_zerofill;
            r.tls_index_va = tls.index_va;
            r.tls_cb_count = tls.cb_count;
            for (u32 i = 0; i < tls.cb_count && i < kTlsMaxCallbacks; ++i)
                r.tls_callbacks[i] = tls.callbacks[i];
            r.tls_module_count = tls.module_count;
            for (u32 m = 0; m < tls.module_count && m < kTlsMaxModules; ++m)
                r.tls_modules[m] = tls.modules[m];
        }
    }

    // CFG: carry the host image's GuardCF target table to the spawner (it moves ownership
    // onto the Process). A malformed or unreadable table under a CFG-enforcing rule fails
    // the load; the unwind guard rolls the mapping back.
    if (cfg_enforce && cfg_info.present)
    {
        u32* const cfg_rvas =
            streaming ? streamed_cfg_rvas.Release() : ReadCfgRvas(file, file_len, cfg_info, h.image_size);
        if (cfg_rvas == nullptr)
        {
            SerialWrite("[pe-loader] GuardCF function table unreadable or malformed: refusing load\n");
            return r;
        }
        r.cfg_rvas = cfg_rvas;
        r.cfg_count = cfg_info.count;
    }

    SerialWrite("[pe-load] OK\n");

    r.ok = true;
    // Delay imports count: an image whose ONLY imports are
    // delay-loaded still calls into kernel32 (HeapAlloc et al) once
    // the slots are bound, so it needs the per-process Win32 heap
    // just as much as a statically-importing one.
    r.imports_resolved = has_imports;
    r.is_pe32 = h.is_pe32;
    r.entry_va = tls_entry_override != 0 ? tls_entry_override : (h.image_base + h.entry_rva);
    r.stack_va = plan.commit_lo;
    r.stack_top = plan.top;
    r.stack = plan;
    r.stack_reservation = stack_reservation;
    r.image_base = h.image_base;
    r.image_size = h.image_size;
    r.teb_va = teb_va;
    // Image now owned by the AddressSpace; the unwind guard's
    // destructor must NOT roll back what's now legitimately mapped.
    guard.Disarm();
    KBP_PROBE_V(::duetos::debug::ProbeId::kPeLoadOk, h.image_base);
    return r;
}

} // namespace

PeLoadResult PeLoad(const u8* file, u64 file_len, duetos::mm::AddressSpace* as, const char* program_name,
                    u64 aslr_delta, const DllImage* preloaded_dlls, u64 preloaded_dll_count, const char* cmdline,
                    const char* guard_host_name, PeIatMissTable* iat_misses, LaunchTiming* timing)
{
    return PeLoadInternal(file, file_len, nullptr, as, program_name, aslr_delta, preloaded_dlls, preloaded_dll_count,
                          cmdline, guard_host_name, iat_misses, timing);
}

PeLoadResult PeLoadStream(const PeByteSource& src, const u8* hdr, u64 hdr_len, duetos::mm::AddressSpace* as,
                          const char* program_name, u64 aslr_delta, const DllImage* preloaded_dlls,
                          u64 preloaded_dll_count, const char* cmdline, const char* guard_host_name,
                          PeIatMissTable* iat_misses, LaunchTiming* timing)
{
    return PeLoadInternal(hdr, hdr_len, &src, as, program_name, aslr_delta, preloaded_dlls, preloaded_dll_count,
                          cmdline, guard_host_name, iat_misses, timing);
}

PeBindTotals PeBindTotalsRead()
{
    return {__atomic_load_n(&g_bind_slots, __ATOMIC_RELAXED), __atomic_load_n(&g_bind_misses, __ATOMIC_RELAXED)};
}

u32 PeDigestImportSlots(const u8* file, u64 file_len, duetos::mm::AddressSpace* as, u64 base, const DllImage* dlls,
                        u64 dll_count, bool print_slots, u64* out_digest)
{
    using namespace ::duetos::loader::delayimp;
    u64 digest = 0xCBF29CE484222325ULL; // FNV-1a
    const auto mix = [&digest](u64 value, u32 bytes)
    {
        for (u32 i = 0; i < bytes; ++i)
            digest = (digest ^ ((value >> (8 * i)) & 0xFF)) * 0x100000001B3ULL;
    };
    PeHeaders h{};
    const PeStatus status = file != nullptr && as != nullptr ? ParseHeaders(file, file_len, h) : PeStatus::TooSmall;
    u32 visited = 0;
    const u64 slot_bytes = h.is_pe32 ? 4 : 8;
    // Walks one name table; `iat_rva` is the parallel table of bound slots.
    const auto walk = [&](u32 names_rva, u32 iat_rva)
    {
        const u64 names_off = RvaToFile(file, file_len, h, names_rva);
        if (names_off == ~u64(0) || iat_rva == 0)
            return;
        for (u32 i = 0; i < 2048; ++i)
        {
            const u64 off = names_off + u64(i) * slot_bytes;
            if (off > file_len || slot_bytes > file_len - off)
                return;
            if ((h.is_pe32 ? u64(LeU32(file + off)) : LeU64(file + off)) == 0)
                return;
            const u64 slot_rva = u64(iat_rva) + u64(i) * slot_bytes;
            u64 target = 0;
            if (!loader::ImageRangeInBounds(slot_rva, slot_bytes, h.image_size) ||
                !loader::ImageDirectReadLe(as, base + slot_rva, slot_bytes, target))
                return;
            const char* owner = target - base < h.image_size ? "<self>" : "<fixed>";
            u64 target_rva = target - base < h.image_size ? target - base : target;
            for (u64 d = 0; d < dll_count; ++d)
            {
                if (target - dlls[d].base_va < dlls[d].size)
                {
                    const char* name = dlls[d].has_exports ? PeExportsDllName(dlls[d].exports) : nullptr;
                    owner = name != nullptr ? name : "<unnamed>";
                    target_rva = target - dlls[d].base_va;
                    break;
                }
            }
            mix(slot_rva, 8);
            for (const char* c = owner; *c != '\0'; ++c)
                mix(static_cast<u8>(*c), 1);
            mix(target_rva, 8);
            ++visited;
            if (print_slots)
            {
                arch::SerialLineGuard guard;
                arch::SerialWrite("[launch-slot] slot=");
                arch::SerialWriteHex(slot_rva);
                arch::SerialWrite(" -> ");
                arch::SerialWrite(owner);
                arch::SerialWrite("+");
                arch::SerialWriteHex(target_rva);
                arch::SerialWrite("\n");
            }
        }
    };
    if (status == PeStatus::Ok || status == PeStatus::ImportsPresent || status == PeStatus::TlsPresent)
    {
        const PeDataDir imports = ReadDataDir(file, file_len, h, kDirEntryImport);
        const u64 table = imports.rva != 0 ? RvaToFile(file, file_len, h, imports.rva) : ~u64(0);
        for (u64 d = 0; table != ~u64(0) && d < kMaxImportDescriptors && d < imports.size / kImportDescriptorSize; ++d)
        {
            const u64 off = table + d * kImportDescriptorSize;
            if (off > file_len || kImportDescriptorSize > file_len - off || LeU32(file + off + 12) == 0)
                break;
            const u32 original = LeU32(file + off);
            const u32 first = LeU32(file + off + 16);
            walk(original != 0 ? original : first, first);
        }
        const PeDataDir delay = ReadDataDir(file, file_len, h, kDirEntryDelayImport);
        const u64 delay_table = delay.rva != 0 ? RvaToFile(file, file_len, h, delay.rva) : ~u64(0);
        for (u32 d = 0; delay_table != ~u64(0) && d < kMaxDelayDescriptors; ++d)
        {
            DelayDescriptor desc{};
            if (ReadDelayDescriptor(file, file_len, delay_table, d, desc) != DelayDescStatus::Ok)
                break;
            walk(desc.int_rva, desc.iat_rva);
        }
    }
    if (out_digest != nullptr)
        *out_digest = digest;
    return visited;
}

void PeLoadDrainIatMisses(Process* proc, PeIatMissTable* table)
{
    if (proc == nullptr)
        return;
    if (table == nullptr)
    {
        proc->win32_iat_miss_count = 0;
        return;
    }
    const u64 n = table->count < Process::kWin32IatMissCap ? table->count : Process::kWin32IatMissCap;
    for (u64 i = 0; i < n; ++i)
    {
        proc->win32_iat_misses[i].slot_va = table->entries[i].slot_va;
        // Array-to-array copy; both sides own their storage.
        for (u64 c = 0; c < Process::kWin32IatMissNameMax; ++c)
            proc->win32_iat_misses[i].name[c] = table->entries[i].name[c];
    }
    proc->win32_iat_miss_count = n;
    if (table->dropped != 0)
        KLOG_WARN_V("loader/pe", "IAT miss list overflowed; entries dropped", static_cast<u64>(table->dropped));
    table->count = 0;
    table->dropped = 0;
}

namespace
{

// Brackets one runtime static-TLS layout change (install or rollback). While
// any scope is live no Win32 thread can commit a TLS build
// (thread_syscall.cpp SetupPerThreadTlsCommitted), so the set of committed
// threads the change must fix up is frozen; a thread still building TLS
// rebuilds after the last scope ends and sees the final layout. Takes
// static_tls_lock only briefly, never across mapping. Caller holds
// dll_load_lock.
class TlsLayoutChangeScope
{
  public:
    explicit TlsLayoutChangeScope(Process* proc) : m_proc(proc)
    {
        sync::SpinLockGuard guard(m_proc->static_tls_lock);
        TlsLayoutBegin(m_proc->tls_layout);
    }

    ~TlsLayoutChangeScope()
    {
        sync::SpinLockGuard guard(m_proc->static_tls_lock);
        TlsLayoutEnd(m_proc->tls_layout);
    }

    TlsLayoutChangeScope(const TlsLayoutChangeScope&) = delete;
    TlsLayoutChangeScope& operator=(const TlsLayoutChangeScope&) = delete;

  private:
    Process* m_proc;
};

// The secondary threads a layout change must fix up: live rows that either
// committed their TLS build through the gate (commit gen == row generation)
// or are no longer `creating` (published, or a create path that never needed
// the gate). A row still `creating` and uncommitted cannot commit while the
// caller's TlsLayoutChangeScope is live, so it rebuilds from the final
// layout. The two locks are taken one after the other, never nested.
void SnapshotTlsFixupThreads(Process* proc, bool (&live)[Process::kWin32ThreadCap])
{
    bool creating[Process::kWin32ThreadCap] = {};
    u64 generation[Process::kWin32ThreadCap] = {};
    {
        sync::SpinLockGuard thread_guard(proc->win32_thread_lock);
        for (u64 s = 0; s < Process::kWin32ThreadCap; ++s)
        {
            const auto& th = proc->win32_threads[s];
            live[s] = th.in_use && !th.exited;
            creating[s] = th.creating;
            generation[s] = th.generation;
        }
    }
    sync::SpinLockGuard tls_guard(proc->static_tls_lock);
    for (u64 s = 0; s < Process::kWin32ThreadCap; ++s)
        live[s] = live[s] && (!creating[s] || proc->win32_thread_tls_commit_gen[s] == generation[s]);
}

// Clear TLS slot `slot_idx`'s TEB-array pointer and unmap its data block
// for the main thread, the calling thread and every live secondary thread.
// `desc` sizes the block. Shared by PeRollbackRuntimeDllTls (slot already
// unpublished) and PeSetupRuntimeDllTls's failure legs (slot never
// published). Caller holds `proc->dll_load_lock` and a live
// TlsLayoutChangeScope; takes `proc->win32_thread_lock` and
// `proc->static_tls_lock` only to snapshot the fix-up set.
void UnwindRuntimeTlsSlotBlocks(Process* proc, u32 slot_idx, const TlsModuleDesc& desc)
{
    using namespace duetos::mm;
    if (proc == nullptr || proc->as == nullptr)
        return;
    const u64 total = desc.tmpl_raw + desc.tmpl_zerofill;
    const u64 npages = total == 0 ? 1 : ((total + kPageSize - 1) / kPageSize);
    const u64 zero_ptr = 0;
    auto clear_slot_ptr = [&](u64 teb_va, u64 default_arr_va)
    {
        u64 arr_va = 0;
        if (teb_va != 0 && ReadUserSpan(proc->as, teb_va + kTebOffTlsPointer, &arr_va, sizeof(arr_va)) && arr_va != 0)
        {
            (void)WriteUserSpan(proc->as, arr_va + static_cast<u64>(slot_idx) * 8, &zero_ptr, sizeof(zero_ptr));
        }
        else if (default_arr_va != 0 && (AddressSpaceProbePteRaw(proc->as, default_arr_va) & kPagePresent) != 0)
        {
            (void)WriteUserSpan(proc->as, default_arr_va + static_cast<u64>(slot_idx) * 8, &zero_ptr, sizeof(zero_ptr));
        }
    };
    auto unmap_block = [&](u64 blk_va)
    {
        for (u64 p = 0; p < npages; ++p)
            (void)AddressSpaceUnmapUserPage(proc->as, blk_va + p * kPageSize);
    };

    const u64 main_block_va = kV0TlsBlockVa + static_cast<u64>(slot_idx) * kV0TlsModuleStride;
    clear_slot_ptr(proc->user_gs_base, kV0TlsArrayVa);
    unmap_block(main_block_va);

    const u64 cur_teb_va = sched::SchedCurrentUserTebVa(nullptr);
    if (cur_teb_va != 0 && cur_teb_va != proc->user_gs_base)
    {
        const u64 arena_end = Process::kPerThreadTlsBase + Process::kWin32ThreadCap * Process::kPerThreadTlsStride;
        const bool in_thread_arena = cur_teb_va >= Process::kPerThreadTlsBase && cur_teb_va < arena_end &&
                                     ((cur_teb_va - Process::kPerThreadTlsBase) % Process::kPerThreadTlsStride) == 0;
        clear_slot_ptr(cur_teb_va, in_thread_arena ? (cur_teb_va + Process::kPerThreadArrOff) : 0);
        if (in_thread_arena)
        {
            const u64 cur_blk_va =
                cur_teb_va + Process::kPerThreadBlkOff + static_cast<u64>(slot_idx) * Process::kPerThreadModuleStride;
            unmap_block(cur_blk_va);
        }
    }

    bool live_slots[Process::kWin32ThreadCap] = {};
    SnapshotTlsFixupThreads(proc, live_slots);
    for (u64 s = 0; s < Process::kWin32ThreadCap; ++s)
    {
        if (!live_slots[s])
            continue;
        const u64 teb_s = Process::kPerThreadTlsBase + s * Process::kPerThreadTlsStride;
        if (teb_s == cur_teb_va || (AddressSpaceProbePteRaw(proc->as, teb_s) & kPagePresent) == 0)
            continue;
        clear_slot_ptr(teb_s, teb_s + Process::kPerThreadArrOff);
        const u64 blk_s =
            teb_s + Process::kPerThreadBlkOff + static_cast<u64>(slot_idx) * Process::kPerThreadModuleStride;
        unmap_block(blk_s);
    }
}

} // namespace

bool PeSetupRuntimeDllTls(Process* proc, DllImage& img)
{
    using namespace duetos::mm;
    if (proc == nullptr || proc->as == nullptr || proc->user_is_pe32)
        return true;
    if (img.file == nullptr || img.file_len == 0 || img.base_va == 0 || img.size == 0)
        return true;

    PeHeaders dh{};
    const PeStatus ps = ParseHeaders(img.file, img.file_len, dh);
    if (dh.is_pe32 || (ps != PeStatus::Ok && ps != PeStatus::ImportsPresent && ps != PeStatus::TlsPresent))
        return true;
    const PeDataDir dtd = ReadDataDir(img.file, img.file_len, dh, kDirEntryTls);
    if (dtd.rva == 0 || dtd.size == 0)
        return true;

    bool present = false;
    TlsModuleDesc desc{};
    if (!ParseMappedTlsDirectory(img.file, img.file_len, dh, img.base_va, img.size, proc->as, &present, &desc))
        return false;
    if (!present)
        return true;
    desc.active = 1;

    // Caller holds `proc->dll_load_lock`, serializing runtime TLS slot
    // allocation. Check idempotency and pick either an inactive hole or the
    // next slot under `static_tls_lock`.
    u32 slot_idx = 0;
    {
        sync::SpinLockGuard tls_guard(proc->static_tls_lock);
        const u32 existing = proc->tls_module_count < Process::kTlsMaxModules
                                 ? proc->tls_module_count
                                 : static_cast<u32>(Process::kTlsMaxModules);
        u32 free_slot = existing;
        for (u32 k = 0; k < existing; ++k)
        {
            if (proc->tls_modules[k].active == 0)
            {
                if (free_slot == existing)
                    free_slot = k;
                continue;
            }
            if (proc->tls_modules[k].module_base == img.base_va)
            {
                img.has_static_tls = true;
                img.pinned = true;
                img.tls_slot = static_cast<i16>(k);
                return true;
            }
        }
        slot_idx = free_slot;
    }
    if (slot_idx >= Process::kTlsMaxModules)
    {
        arch::SerialWrite("[pe-tls] runtime FAIL static-TLS module cap reached\n");
        return false;
    }

    // Freeze Win32 thread TLS commits for the whole install (see
    // TlsLayoutChangeScope); the scope closes on every return below.
    TlsLayoutChangeScope layout_scope(proc);

    // 1. Reserve & populate the main-thread TLS block for `slot_idx`, then
    //    ensure `kV0TlsArrayVa` (`proc->user_gs_base + 0x58`) points at it.
    const u64 main_block_va = kV0TlsBlockVa + static_cast<u64>(slot_idx) * kV0TlsModuleStride;
    AddressSpaceReservationToken main_token{};
    u64 main_block_end = 0;
    if (!ReserveAndPopulateTlsBlock(proc->as, main_block_va, desc, &main_token, &main_block_end))
    {
        arch::SerialWrite("[pe-tls] runtime FAIL main TLS block map\n");
        return false;
    }
    if (proc->user_gs_base != 0 &&
        !EnsureTlsArraySlotMapped(proc->as, proc->user_gs_base, kV0TlsArrayVa, slot_idx, main_block_va))
    {
        (void)AddressSpaceReleaseUserReservation(proc->as, main_token, main_block_va, main_block_end);
        arch::SerialWrite("[pe-tls] runtime FAIL main TEB TLS array wire\n");
        return false;
    }
    if (!AddressSpaceCommitUserReservation(proc->as, main_token, main_block_va, main_block_end))
    {
        (void)AddressSpaceReleaseUserReservation(proc->as, main_token, main_block_va, main_block_end);
        return false;
    }

    // 2. Patch the DLL's `_tls_index` variable to `slot_idx`.
    PatchModuleTlsIndex(proc->as, img.base_va, img.size, desc.index_va, slot_idx);

    // Steps 3 and 4 can fail, so they run BEFORE the descriptor is published
    // (step 5). DoThreadCreate snapshots `tls_modules` under static_tls_lock
    // without dll_load_lock; a slot published and then rolled back would leave
    // a thread created in that window with a descriptor for a module the
    // caller is about to DllUnload (its start trampoline would run TLS
    // callbacks inside the unmapped image) and a stale block a later module
    // reusing the slot would inherit. Every failure below therefore unwinds an
    // unpublished slot through UnwindRuntimeTlsSlotBlocks: no thread can have
    // observed it, and the slot stays free for a retry.

    // 3. If called from a secondary thread, give the calling thread its own
    //    private TLS block + array slot before returning to ring 3.
    const u64 cur_teb_va = sched::SchedCurrentUserTebVa(nullptr);
    if (cur_teb_va != 0 && cur_teb_va != proc->user_gs_base)
    {
        const u64 arena_end = Process::kPerThreadTlsBase + Process::kWin32ThreadCap * Process::kPerThreadTlsStride;
        const bool in_thread_arena = cur_teb_va >= Process::kPerThreadTlsBase && cur_teb_va < arena_end &&
                                     ((cur_teb_va - Process::kPerThreadTlsBase) % Process::kPerThreadTlsStride) == 0;
        if (in_thread_arena)
        {
            const u64 cur_blk_va =
                cur_teb_va + Process::kPerThreadBlkOff + static_cast<u64>(slot_idx) * Process::kPerThreadModuleStride;
            AddressSpaceReservationToken cur_token{};
            u64 cur_blk_end = 0;
            if (!ReserveAndPopulateTlsBlock(proc->as, cur_blk_va, desc, &cur_token, &cur_blk_end))
            {
                arch::SerialWrite("[pe-tls] runtime FAIL caller-thread TLS block map\n");
                UnwindRuntimeTlsSlotBlocks(proc, slot_idx, desc);
                return false;
            }
            if (!EnsureTlsArraySlotMapped(proc->as, cur_teb_va, cur_teb_va + Process::kPerThreadArrOff, slot_idx,
                                          cur_blk_va))
            {
                (void)AddressSpaceReleaseUserReservation(proc->as, cur_token, cur_blk_va, cur_blk_end);
                arch::SerialWrite("[pe-tls] runtime FAIL caller-thread TLS array wire\n");
                UnwindRuntimeTlsSlotBlocks(proc, slot_idx, desc);
                return false;
            }
            if (!AddressSpaceCommitUserReservation(proc->as, cur_token, cur_blk_va, cur_blk_end))
            {
                (void)AddressSpaceReleaseUserReservation(proc->as, cur_token, cur_blk_va, cur_blk_end);
                arch::SerialWrite("[pe-tls] runtime FAIL caller-thread TLS commit\n");
                UnwindRuntimeTlsSlotBlocks(proc, slot_idx, desc);
                return false;
            }
        }
        else
        {
            u64 cur_arr_va = 0;
            if (ReadUserSpan(proc->as, cur_teb_va + kTebOffTlsPointer, &cur_arr_va, sizeof(cur_arr_va)) &&
                cur_arr_va != 0)
            {
                (void)WriteUserSpan(proc->as, cur_arr_va + static_cast<u64>(slot_idx) * 8, &main_block_va,
                                    sizeof(main_block_va));
            }
        }
    }

    // 4. Backfill private TLS blocks for every secondary thread that
    //    committed its TLS build before `layout_scope` closed the gate (or is
    //    already published). A thread still building TLS cannot commit while
    //    the gate is busy: it rebuilds after the scope ends and picks up the
    //    published descriptor itself.
    // GAP: a caller's rollback that runs after this function returned (SxS
    // batch bind failure, image-table full, PendingAttach batch retire or a
    // DllMain FALSE in ring 3) can follow a thread that committed after the
    // publish below. PeRollbackRuntimeDllTls unwinds that thread's block, but
    // its start trampoline already carries this module's TLS callbacks;
    // revisit by holding a TlsLayoutChangeScope across the caller's batch or
    // gating DLL_THREAD_ATTACH on the user loader lock.
    bool live_slots[Process::kWin32ThreadCap] = {};
    SnapshotTlsFixupThreads(proc, live_slots);
    for (u64 s = 0; s < Process::kWin32ThreadCap; ++s)
    {
        if (!live_slots[s])
            continue;
        const u64 teb_s = Process::kPerThreadTlsBase + s * Process::kPerThreadTlsStride;
        if (teb_s == cur_teb_va || (AddressSpaceProbePteRaw(proc->as, teb_s) & kPagePresent) == 0)
            continue;
        const u64 blk_s =
            teb_s + Process::kPerThreadBlkOff + static_cast<u64>(slot_idx) * Process::kPerThreadModuleStride;
        if ((AddressSpaceProbePteRaw(proc->as, blk_s) & kPagePresent) != 0)
            continue;
        // A live thread without its block would fault on its first access
        // to the module's TLS, so a failed backfill fails the whole load.
        AddressSpaceReservationToken th_token{};
        u64 th_blk_end = 0;
        if (!ReserveAndPopulateTlsBlock(proc->as, blk_s, desc, &th_token, &th_blk_end))
        {
            arch::SerialWrite("[pe-tls] runtime FAIL live-thread TLS block map\n");
            UnwindRuntimeTlsSlotBlocks(proc, slot_idx, desc);
            return false;
        }
        if (!EnsureTlsArraySlotMapped(proc->as, teb_s, teb_s + Process::kPerThreadArrOff, slot_idx, blk_s) ||
            !AddressSpaceCommitUserReservation(proc->as, th_token, blk_s, th_blk_end))
        {
            (void)AddressSpaceReleaseUserReservation(proc->as, th_token, blk_s, th_blk_end);
            arch::SerialWrite("[pe-tls] runtime FAIL live-thread TLS array wire\n");
            UnwindRuntimeTlsSlotBlocks(proc, slot_idx, desc);
            return false;
        }
    }

    // 5. Publish the descriptor onto `proc` so future threads allocate it.
    //    Nothing after this point can fail.
    {
        sync::SpinLockGuard tls_guard(proc->static_tls_lock);
        proc->tls_modules[slot_idx] = desc;
        if (slot_idx == 0)
        {
            proc->tls_tmpl_src_va = desc.tmpl_src_va;
            proc->tls_tmpl_raw = desc.tmpl_raw;
            proc->tls_tmpl_zerofill = desc.tmpl_zerofill;
            proc->tls_index_va = desc.index_va;
            proc->tls_cb_count = desc.cb_count;
            for (u32 i = 0; i < desc.cb_count && i < Process::kTlsMaxCallbacks; ++i)
                proc->tls_callbacks[i] = desc.callbacks[i];
        }
        if (slot_idx >= proc->tls_module_count)
        {
#if defined(_MSC_VER) // same spelling as PeRollbackRuntimeDllTls; hosted tests build this on MSVC
            std::atomic_ref<u32>(proc->tls_module_count).store(slot_idx + 1u, std::memory_order_release);
#else
            __atomic_store_n(&proc->tls_module_count, slot_idx + 1u, __ATOMIC_RELEASE);
#endif
        }
#if defined(_MSC_VER)
        std::atomic_ref<bool>(proc->tls_present).store(true, std::memory_order_release);
#else
        __atomic_store_n(&proc->tls_present, true, __ATOMIC_RELEASE);
#endif
        img.has_static_tls = true;
        img.pinned = true;
        img.tls_slot = static_cast<i16>(slot_idx);
    }

    arch::SerialWrite("[pe-tls] runtime dll static TLS ready slot=");
    arch::SerialWriteHex(slot_idx);
    arch::SerialWrite(" base=");
    arch::SerialWriteHex(img.base_va);
    arch::SerialWrite(" raw=");
    arch::SerialWriteHex(desc.tmpl_raw);
    arch::SerialWrite(" zerofill=");
    arch::SerialWriteHex(desc.tmpl_zerofill);
    arch::SerialWrite(" cbs=");
    arch::SerialWriteHex(desc.cb_count);
    arch::SerialWrite("\n");
    return true;
}

void PeRollbackRuntimeDllTls(Process* proc, DllImage& img)
{
    if (proc == nullptr || !img.has_static_tls)
        return;

    // No Win32 thread may commit a TLS build while the slot is removed and
    // its per-thread blocks are unwound.
    TlsLayoutChangeScope layout_scope(proc);

    TlsModuleDesc removed{};
    u32 slot_idx = static_cast<u32>(Process::kTlsMaxModules);
    {
        sync::SpinLockGuard tls_guard(proc->static_tls_lock);
        const u32 existing = proc->tls_module_count < Process::kTlsMaxModules
                                 ? proc->tls_module_count
                                 : static_cast<u32>(Process::kTlsMaxModules);
        if (img.tls_slot >= 0 && static_cast<u32>(img.tls_slot) < existing &&
            proc->tls_modules[img.tls_slot].active != 0 && proc->tls_modules[img.tls_slot].module_base == img.base_va)
        {
            slot_idx = static_cast<u32>(img.tls_slot);
        }
        else
        {
            for (u32 k = 0; k < existing; ++k)
            {
                if (proc->tls_modules[k].active != 0 && proc->tls_modules[k].module_base == img.base_va)
                {
                    slot_idx = k;
                    break;
                }
            }
        }
        if (slot_idx >= existing)
        {
            img.has_static_tls = false;
            img.tls_slot = -1;
            img.pinned = !img.runtime_loaded;
            return;
        }
        removed = proc->tls_modules[slot_idx];
        proc->tls_modules[slot_idx] = TlsModuleDesc{};
        if (slot_idx == 0)
        {
            proc->tls_tmpl_src_va = 0;
            proc->tls_tmpl_raw = 0;
            proc->tls_tmpl_zerofill = 0;
            proc->tls_index_va = 0;
            proc->tls_cb_count = 0;
            for (u32 i = 0; i < Process::kTlsMaxCallbacks; ++i)
                proc->tls_callbacks[i] = 0;
        }
        u32 trimmed = existing;
        while (trimmed > 0 && proc->tls_modules[trimmed - 1].active == 0)
            --trimmed;
#if defined(_MSC_VER)
        std::atomic_ref<u32>(proc->tls_module_count).store(trimmed, std::memory_order_release);
        std::atomic_ref<bool>(proc->tls_present).store(trimmed != 0u, std::memory_order_release);
#else
        __atomic_store_n(&proc->tls_module_count, trimmed, __ATOMIC_RELEASE);
        __atomic_store_n(&proc->tls_present, trimmed != 0u, __ATOMIC_RELEASE);
#endif
    }

    UnwindRuntimeTlsSlotBlocks(proc, slot_idx, removed);

    img.has_static_tls = false;
    img.tls_slot = -1;
    img.pinned = !img.runtime_loaded;
}

// ---------------------------------------------------------------
// PeReport — diagnostic dump of DOS + NT + sections + imports +
// relocs + TLS.
//
// Called from SpawnPeFile BEFORE PeValidate so the serial log
// carries a full picture of any PE we touched, even if the
// loader then rejects it. When `hello.exe` (freestanding, no
// imports) goes through this, the import/reloc/TLS sections
// report "empty". When a real Windows PE like windows-kill.exe
// or a Chrome DLL goes through, the same function lists every
// imported DLL + function, base-reloc block count, and TLS
// callback count — giving a concrete measure of the Win32
// subsystem gap.
// ---------------------------------------------------------------

namespace
{

void ReportSections(const u8* file, u64 file_len, const PeHeaders& h)
{
    using arch::SerialWrite;
    using arch::SerialWriteByte;
    using arch::SerialWriteHex;
    SerialWrite("  sections (");
    SerialWriteHex(h.section_count);
    SerialWrite(")\n");
    for (u16 i = 0; i < h.section_count; ++i)
    {
        // PeReport is called on rejected/malformed PEs too (it
        // runs BEFORE PeValidate on the spawn path), so
        // h.section_count / h.section_base are attacker-controlled
        // and may describe a section table that runs past EOF on a
        // truncated image. Bound every 40-byte header against the
        // file buffer before touching it — caught by the PE fuzzer
        // as a heap-buffer-overflow here otherwise.
        const u64 sec_off = u64(h.section_base) + u64(i) * kSectionHeaderSize;
        if (sec_off + kSectionHeaderSize > file_len)
        {
            SerialWrite("    [section table truncated past EOF]\n");
            break;
        }
        const u8* sec = file + sec_off;
        SerialWrite("    [");
        // Section name is 8 bytes, NOT NUL-terminated when full.
        // Emit char-by-char until first zero byte.
        for (u64 j = 0; j < 8; ++j)
        {
            const u8 c = sec[j];
            if (c == 0)
                break;
            SerialWriteByte(c);
        }
        SerialWrite("] rva=");
        SerialWriteHex(LeU32(sec + kSectionHeaderVirtualAddress));
        SerialWrite(" vsz=");
        SerialWriteHex(LeU32(sec + kSectionHeaderVirtualSize));
        SerialWrite(" rsz=");
        SerialWriteHex(LeU32(sec + kSectionHeaderSizeOfRawData));
        SerialWrite(" flags=");
        SerialWriteHex(LeU32(sec + kSectionHeaderCharacteristics));
        SerialWrite("\n");
    }
}

void ReportImports(const u8* file, u64 file_len, const PeHeaders& h)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    const PeDataDir imp = ReadDataDir(file, file_len, h, kDirEntryImport);
    if (imp.rva == 0 || imp.size == 0)
    {
        SerialWrite("  imports: (empty)\n");
        return;
    }
    // Each IMAGE_IMPORT_DESCRIPTOR is 20 bytes:
    //   u32 OriginalFirstThunk  (RVA of INT, 0-terminated u64 array)
    //   u32 TimeDateStamp
    //   u32 ForwarderChain
    //   u32 Name                 (RVA of NUL-terminated DLL name)
    //   u32 FirstThunk           (RVA of IAT)
    // Terminated by an all-zero descriptor.
    const u64 tbl_off = RvaToFile(file, file_len, h, imp.rva);
    if (tbl_off == ~u64(0) || tbl_off > file_len || imp.size > file_len - tbl_off)
    {
        SerialWrite("  imports: <bad rva>\n");
        return;
    }
    SerialWrite("  imports: rva=");
    SerialWriteHex(imp.rva);
    SerialWrite(" size=");
    SerialWriteHex(imp.size);
    SerialWrite("\n");

    u32 dll_count = 0;
    u32 fn_count = 0;
    constexpr u32 kMaxFnPerDll = 64;

    for (u32 d = 0; d < kMaxImportDescriptors && d < imp.size / kImportDescriptorSize; ++d)
    {
        const u64 desc_off = tbl_off + static_cast<u64>(d) * kImportDescriptorSize;
        const u8* desc = file + desc_off;
        const u32 orig_thunk = LeU32(desc + 0);
        const u32 name_rva = LeU32(desc + 12);
        const u32 first_thunk = LeU32(desc + 16);
        if (orig_thunk == 0 && name_rva == 0 && first_thunk == 0)
            break; // terminator

        ++dll_count;
        SerialWrite("    needs ");
        const u64 name_off = RvaToFile(file, file_len, h, name_rva);
        const char* dll_name = (name_off == ~u64(0)) ? nullptr : BoundedCString(file, file_len, name_off);
        SerialWrite(dll_name ? dll_name : "<bad dll name>");
        SerialWrite(":\n");

        // Walk the INT (Import Name Table). Each entry is a
        // u64: MSB set -> import by ordinal (low 16 bits);
        // else entry is an RVA to an IMAGE_IMPORT_BY_NAME
        // (u16 hint + NUL-terminated name).
        const u32 int_rva = orig_thunk ? orig_thunk : first_thunk;
        if (int_rva == 0)
            continue;
        const u64 int_off = RvaToFile(file, file_len, h, int_rva);
        if (int_off == ~u64(0))
        {
            SerialWrite("      <bad INT rva>\n");
            continue;
        }
        for (u32 f = 0; f < kMaxFnPerDll; ++f)
        {
            const u64 ent_off = int_off + u64(f) * 8;
            if (ent_off + 8 > file_len)
                break;
            const u64 ent = LeU64(file + ent_off);
            if (ent == 0)
                break;
            ++fn_count;
            SerialWrite("      ");
            if (ent & (u64(1) << 63))
            {
                SerialWrite("<ord ");
                SerialWriteHex(ent & 0xFFFF);
                SerialWrite(">\n");
                continue;
            }
            const u32 ibn_rva = static_cast<u32>(ent & 0x7FFFFFFF);
            const u64 ibn_off = RvaToFile(file, file_len, h, ibn_rva);
            if (ibn_off == ~u64(0) || ibn_off + 2 >= file_len)
            {
                SerialWrite("<bad name rva>\n");
                continue;
            }
            const char* fn_name = BoundedCString(file, file_len, ibn_off + 2);
            SerialWrite(fn_name ? fn_name : "<bad fn name>");
            SerialWrite("\n");
        }
    }
    SerialWrite("  imports total: dlls=");
    SerialWriteHex(dll_count);
    SerialWrite(" functions=");
    SerialWriteHex(fn_count);
    SerialWrite("\n");
}

void ReportRelocs(const u8* file, u64 file_len, const PeHeaders& h)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    const PeDataDir br = ReadDataDir(file, file_len, h, kDirEntryBaseReloc);
    if (br.rva == 0 || br.size == 0)
    {
        SerialWrite("  relocs: (empty)\n");
        return;
    }
    const u64 tbl_off = RvaToFile(file, file_len, h, br.rva);
    if (tbl_off == ~u64(0) || tbl_off + br.size > file_len)
    {
        SerialWrite("  relocs: <bad rva>\n");
        return;
    }
    // Each block: u32 PageRVA, u32 BlockSize (includes the 8-byte
    // header), then (BlockSize-8)/2 u16 entries. Walk blocks
    // and accumulate totals.
    u32 blocks = 0;
    u32 entries = 0;
    u64 cursor = tbl_off;
    const u64 end = tbl_off + br.size;
    while (cursor + 8 <= end)
    {
        const u32 page_rva = LeU32(file + cursor + 0);
        const u32 block_sz = LeU32(file + cursor + 4);
        if (ClassifyPeRelocBlock(page_rva, block_sz, cursor, end) != PeRelocBlockKind::Block)
            break; // terminator (padding) or malformed: the report stops here
        ++blocks;
        entries += (block_sz - 8) / 2;
        cursor += block_sz;
    }
    SerialWrite("  relocs: blocks=");
    SerialWriteHex(blocks);
    SerialWrite(" entries=");
    SerialWriteHex(entries);
    SerialWrite(" dir_size=");
    SerialWriteHex(br.size);
    SerialWrite("\n");
}

void ReportTls(const u8* file, u64 file_len, const PeHeaders& h)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    const PeDataDir tls = ReadDataDir(file, file_len, h, kDirEntryTls);
    if (tls.rva == 0 || tls.size == 0)
    {
        SerialWrite("  tls: (empty)\n");
        return;
    }
    const u64 tls_off = RvaToFile(file, file_len, h, tls.rva);
    // PE32+ TLS directory layout:
    //   u64 StartAddressOfRawData
    //   u64 EndAddressOfRawData
    //   u64 AddressOfIndex
    //   u64 AddressOfCallBacks   (VA of 0-terminated array of callback VAs)
    //   u32 SizeOfZeroFill
    //   u32 Characteristics
    if (tls_off == ~u64(0) || tls_off + 40 > file_len)
    {
        SerialWrite("  tls: <bad rva>\n");
        return;
    }
    const u64 raw_start = LeU64(file + tls_off + 0);
    const u64 raw_end = LeU64(file + tls_off + 8);
    const u64 cb_va = LeU64(file + tls_off + 24);
    SerialWrite("  tls: raw=[");
    SerialWriteHex(raw_start);
    SerialWrite("..");
    SerialWriteHex(raw_end);
    SerialWrite("] callbacks_va=");
    SerialWriteHex(cb_va);

    // Count callbacks. AddressOfCallBacks is a VA pointing at a
    // 0-terminated array of VAs in the image's mapped address
    // space. On disk we convert (VA - ImageBase) -> RVA -> file
    // offset.
    u32 cb_count = 0;
    if (cb_va != 0 && cb_va >= h.image_base)
    {
        const u32 cb_rva = static_cast<u32>(cb_va - h.image_base);
        const u64 cb_off = RvaToFile(file, file_len, h, cb_rva);
        if (cb_off != ~u64(0))
        {
            constexpr u32 kMaxCb = 16;
            for (u32 i = 0; i < kMaxCb; ++i)
            {
                const u64 ent_off = cb_off + u64(i) * 8;
                if (ent_off + 8 > file_len)
                    break;
                const u64 ent = LeU64(file + ent_off);
                if (ent == 0)
                    break;
                ++cb_count;
            }
        }
    }
    SerialWrite(" callbacks=");
    SerialWriteHex(cb_count);
    SerialWrite("\n");
}

// Delay-load import directory (13). Same "walk it, name it, bail
// out quietly on malformed bytes" contract as the reporters above
// — and the reason this reporter exists at all is that PeReport is
// what the PE fuzzer drives (tests/fuzz/fuzz_pe.cpp), so putting
// the descriptor walk here gives ResolveDelayImports' parser real
// coverage against hostile inputs without needing an AddressSpace.
void ReportDelayImports(const u8* file, u64 file_len, const PeHeaders& h)
{
    using namespace ::duetos::loader::delayimp;
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    const PeDataDir dir = ReadDataDir(file, file_len, h, kDirEntryDelayImport);
    if (dir.rva == 0 || dir.size == 0)
    {
        SerialWrite("  delay-imports: (empty)\n");
        return;
    }
    const u64 tbl_off = RvaToFile(file, file_len, h, dir.rva);
    if (!DelayTableInBounds(tbl_off, dir.size, file_len))
    {
        SerialWrite("  delay-imports: <bad rva>\n");
        return;
    }
    for (u32 d = 0; d < kMaxDelayDescriptors && d < dir.size / kDelayDescriptorSize; ++d)
    {
        DelayDescriptor desc{};
        const DelayDescStatus ds = ReadDelayDescriptor(file, file_len, tbl_off, d, desc);
        if (ds == DelayDescStatus::Terminator || ds == DelayDescStatus::Incomplete ||
            ds == DelayDescStatus::IndexOverflow)
        {
            break;
        }
        const u64 name_off = RvaToFile(file, file_len, h, desc.name_rva);
        const char* dll_name = (name_off == ~u64(0)) ? nullptr : BoundedCString(file, file_len, name_off);
        SerialWrite("  delay-import: ");
        SerialWrite(dll_name != nullptr ? dll_name : "<bad name>");
        SerialWrite(" status=");
        SerialWrite(DelayDescStatusName(ds));
        SerialWrite(" iat_rva=");
        SerialWriteHex(desc.iat_rva);
        SerialWrite("\n");
    }
}

} // namespace

void PeReport(const u8* file, u64 file_len)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    if (file == nullptr || file_len == 0)
        return;
    PeHeaders h{};
    const PeStatus s = ParseHeaders(file, file_len, h);
    // ParseHeaders populates h through BadDosMagic; if we get
    // past the signature+machine checks we can report. If it
    // fails earlier we still want to say so briefly.
    SerialWrite("[pe-report] bytes=");
    SerialWriteHex(file_len);
    SerialWrite(" parse_status=");
    SerialWrite(PeStatusName(s));
    SerialWrite("\n");
    if (s == PeStatus::TooSmall || s == PeStatus::BadDosMagic || s == PeStatus::BadLfanewBounds ||
        s == PeStatus::BadNtSignature || s == PeStatus::BadMachine || s == PeStatus::NotPe32Plus)
    {
        return;
    }
    SerialWrite("  image_base=");
    SerialWriteHex(h.image_base);
    SerialWrite(" entry_rva=");
    SerialWriteHex(h.entry_rva);
    SerialWrite(" image_size=");
    SerialWriteHex(h.image_size);
    SerialWrite("\n");
    ReportSections(file, file_len, h);
    ReportImports(file, file_len, h);
    ReportRelocs(file, file_len, h);
    ReportTls(file, file_len, h);
    ReportDelayImports(file, file_len, h);

    // Stage 2: also dump the Export Address Table if present.
    // Executables routinely ship with no exports, in which case
    // PeParseExports returns NoExportDirectory and we stay
    // silent. DLLs (and some oddball EXEs that re-export) get
    // the full dump.
    PeExports exp{};
    const PeExportStatus pes = PeParseExports(file, file_len, exp);
    if (pes == PeExportStatus::Ok)
    {
        PeExportsReport(exp);
    }
    else if (pes != PeExportStatus::NoExportDirectory)
    {
        SerialWrite("  exports: <bad> status=");
        SerialWrite(PeExportStatusName(pes));
        SerialWrite("\n");
    }
}

bool PeResolveViaDlls(const char* dll_name, const char* fn_name, const DllImage* dlls, u64 count, u64* out_va)
{
    return TryResolveViaPreloadedDlls(dll_name, fn_name, dlls, count, out_va);
}

namespace
{
// Hex emit (no "0x" prefix, lowercase, no leading zeros except
// for v == 0). Local to PeQuickSummaryTo so it doesn't affect
// the broader serial path.
void EmitHexTo(PeReportFn writer, u64 v)
{
    if (v == 0)
    {
        writer("0");
        return;
    }
    char buf[17] = {};
    int i = 0;
    while (v != 0)
    {
        const u8 nyb = static_cast<u8>(v & 0xF);
        buf[i++] = static_cast<char>(nyb < 10 ? '0' + nyb : 'a' + (nyb - 10));
        v >>= 4;
    }
    char out[18] = {};
    int o = 0;
    while (i > 0)
        out[o++] = buf[--i];
    writer(out);
}

void EmitDecTo(PeReportFn writer, u64 v)
{
    if (v == 0)
    {
        writer("0");
        return;
    }
    char buf[24] = {};
    int i = 0;
    while (v != 0)
    {
        buf[i++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    }
    char out[25] = {};
    int o = 0;
    while (i > 0)
        out[o++] = buf[--i];
    writer(out);
}
} // namespace

void PeQuickSummaryTo(PeReportFn writer, const u8* file, u64 file_len)
{
    if (writer == nullptr)
        return;
    if (file == nullptr || file_len == 0)
    {
        writer("# PE inspect: empty / nullptr file\n");
        return;
    }
    PeHeaders h{};
    const PeStatus s = ParseHeaders(file, file_len, h);
    writer("# PE inspect summary\n");
    writer("file_bytes 0x");
    EmitHexTo(writer, file_len);
    writer("\n");
    writer("parse_status ");
    writer(PeStatusName(s));
    writer("\n");
    if (s == PeStatus::TooSmall || s == PeStatus::BadDosMagic || s == PeStatus::BadLfanewBounds ||
        s == PeStatus::BadNtSignature || s == PeStatus::BadMachine || s == PeStatus::NotPe32Plus)
    {
        // Headers couldn't be trusted past the magic — bail
        // before reading h.
        return;
    }
    writer("image_base 0x");
    EmitHexTo(writer, h.image_base);
    writer("\n");
    writer("entry_rva 0x");
    EmitHexTo(writer, h.entry_rva);
    writer("\n");
    writer("image_size 0x");
    EmitHexTo(writer, h.image_size);
    writer("\n");
    writer("section_count ");
    EmitDecTo(writer, h.section_count);
    writer("\n");
    // Export directory: present iff the PE acts as a DLL or
    // re-exporting EXE. PeParseExports is cheap on absent
    // exports (returns NoExportDirectory immediately).
    PeExports exp{};
    const PeExportStatus pes = PeParseExports(file, file_len, exp);
    if (pes == PeExportStatus::Ok)
    {
        writer("exports_status ok\n");
        writer("exports_named ");
        EmitDecTo(writer, exp.num_names);
        writer("\n");
        writer("exports_funcs ");
        EmitDecTo(writer, exp.num_funcs);
        writer("\n");
    }
    else if (pes == PeExportStatus::NoExportDirectory)
    {
        writer("exports_status none\n");
    }
    else
    {
        writer("exports_status ");
        writer(PeExportStatusName(pes));
        writer("\n");
    }
}

} // namespace duetos::core
