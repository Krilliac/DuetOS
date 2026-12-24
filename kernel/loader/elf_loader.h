#pragma once

#include "util/types.h"
#include "mm/uaccess_bounds.h"

// Forward-declare mm::AddressSpace — ElfLoad takes one without
// pulling address_space.h into every consumer of this header.
namespace duetos::mm
{
struct AddressSpace;
}

/*
 * DuetOS ELF64 loader — v0.
 *
 * Parses and (eventually) loads x86_64 little-endian ELF64
 * files. v0 scope is "validate + enumerate PT_LOAD segments";
 * actual ring-3 spawn via ElfLoad is the next slice when the
 * user toolchain lands.
 *
 * Every function is purely a byte-buffer walker — no memory
 * allocation, no MMU calls. The buffer must outlive the
 * callback invocations. Shell commands (`readelf`, `exec`)
 * are the current consumers.
 *
 * Context: kernel. Safe from any task-level caller.
 */

namespace duetos::core
{

enum class ElfStatus : u8
{
    Ok = 0,
    TooSmall,           // Buffer smaller than the 64-byte header.
    BadMagic,           // Not "\x7FELF".
    NotElf64,           // ei_class != ELFCLASS64.
    NotLittleEndian,    // ei_data != ELFDATA2LSB.
    BadVersion,         // ei_version != EV_CURRENT.
    BadMachine,         // e_machine != EM_X86_64.
    NoProgramHeaders,   // e_phoff==0 or e_phnum==0.
    HeaderOutOfBounds,  // Program header table past end-of-file.
    SegmentOutOfBounds, // PT_LOAD p_offset + p_filesz past end-of-file.
    UnalignedSegment,   // p_offset % p_align != p_vaddr % p_align.
};

const char* ElfStatusName(ElfStatus s);

/// Validate an ELF file's header + program-header table. Does
/// NOT touch segment contents. Returns ElfStatus::Ok if the
/// file is well-formed enough to iterate segments.
ElfStatus ElfValidate(const u8* file, u64 file_len);

/// Read `e_entry` from a validated ELF. Undefined behaviour if
/// the buffer isn't valid per ElfValidate.
u64 ElfEntry(const u8* file);

/// Read `e_phnum` / `e_phentsize` / `e_phoff` into out-params.
void ElfProgramHeaderInfo(const u8* file, u64* phoff_out, u16* phnum_out, u16* phentsize_out);

/// One PT_LOAD segment as the caller needs to process it.
struct ElfSegment
{
    u64 file_offset; // byte offset of segment data inside `file`
    u64 vaddr;       // virtual address the segment wants to land at
    u64 filesz;      // bytes to copy from `file[file_offset]`
    u64 memsz;       // total bytes in memory (zero-fill memsz - filesz)
    u64 align;       // p_align
    u8 flags;        // PF_R (4) | PF_W (2) | PF_X (1), bitwise OR
    u8 _pad[7];
};

/// Walk the PT_LOAD program headers. `cb` is invoked once per
/// segment. Non-PT_LOAD entries (NOTE, GNU_STACK, etc.) are
/// skipped. Returns the number of PT_LOAD segments visited.
using ElfSegmentCb = void (*)(const ElfSegment& seg, void* cookie);
u32 ElfForEachPtLoad(const u8* file, u64 file_len, ElfSegmentCb cb, void* cookie);

// PF_* flag bits exposed so callers can decode ElfSegment::flags
// without rolling their own masks.
inline constexpr u8 kElfPfX = 0x1;
inline constexpr u8 kElfPfW = 0x2;
inline constexpr u8 kElfPfR = 0x4;

// ELF64 e_type / p_type constants and canonical Linux x86_64 load bases.
inline constexpr u16 kElfTypeExec = 2;
inline constexpr u16 kElfTypeDyn = 3;
inline constexpr u32 kElfPtLoad = 1;
inline constexpr u32 kElfPtInterp = 3;
inline constexpr u32 kElfPtPhdr = 6;
inline constexpr u64 kElfPieDefaultBase = 0x0000'5555'5555'4000ULL;
inline constexpr u64 kElfInterpDefaultBase = 0x0000'7F00'0000'0000ULL;
inline constexpr u64 kElfStackTopVa = 0x0000'0000'7FFF'F000ULL;
inline constexpr u64 kElfLinuxStackPages = 128; // 512 KiB (+ unmapped guard page below)
inline constexpr u64 kElfInterpPathMax = 256;

// Linux x86_64 auxiliary vector (auxv) type IDs.
inline constexpr u64 kAtNull = 0;
inline constexpr u64 kAtPhdr = 3;
inline constexpr u64 kAtPhent = 4;
inline constexpr u64 kAtPhnum = 5;
inline constexpr u64 kAtPagesz = 6;
inline constexpr u64 kAtBase = 7;
inline constexpr u64 kAtFlags = 8;
inline constexpr u64 kAtEntry = 9;
inline constexpr u64 kAtUid = 11;
inline constexpr u64 kAtEuid = 12;
inline constexpr u64 kAtGid = 13;
inline constexpr u64 kAtEgid = 14;
inline constexpr u64 kAtClktck = 17;
inline constexpr u64 kAtSecure = 23;
inline constexpr u64 kAtRandom = 25;
inline constexpr u64 kAtExecfn = 31;
inline constexpr u64 kAtSysinfoEhdr = 33;

namespace detail
{

inline u16 ElfHeaderLeU16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8));
}

inline u32 ElfHeaderLeU32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

inline u64 ElfHeaderLeU64(const u8* p)
{
    return static_cast<u64>(ElfHeaderLeU32(p)) | (static_cast<u64>(ElfHeaderLeU32(p + 4)) << 32);
}

inline void ElfWriteLeU64(u8* p, u64 v)
{
    for (u64 i = 0; i < 8; ++i)
        p[i] = static_cast<u8>((v >> (i * 8)) & 0xFFU);
}

} // namespace detail

/// Read `e_type` from an ELF64 buffer (`kElfTypeExec`, `kElfTypeDyn`, ...).
/// Returns 0 if the buffer is null or shorter than the 64-byte ELF64 header.
inline u16 ElfType(const u8* file, u64 file_len)
{
    if (file == nullptr || file_len < 64)
        return 0;
    return detail::ElfHeaderLeU16(file + 16);
}

/// True iff the ELF64 header declares `ET_DYN` (PIE executable or shared object).
inline bool ElfIsPie(const u8* file, u64 file_len)
{
    return ElfType(file, file_len) == kElfTypeDyn;
}

/// Extract the `PT_INTERP` path (e.g. "/lib64/ld-linux-x86-64.so.2") from an
/// ELF64 buffer into `out_path[0..out_cap)`. Returns true iff a well-formed,
/// non-empty PT_INTERP string was found and fit within `out_cap` (including NUL).
inline bool ElfReadInterp(const u8* file, u64 file_len, char* out_path, u64 out_cap)
{
    if (file == nullptr || file_len < 64 || out_path == nullptr || out_cap < 2)
        return false;
    const u64 e_phoff = detail::ElfHeaderLeU64(file + 32);
    const u16 e_phentsize = detail::ElfHeaderLeU16(file + 54);
    const u16 e_phnum = detail::ElfHeaderLeU16(file + 56);
    if (e_phoff > file_len || e_phentsize < 56 || e_phnum == 0)
        return false;
    for (u16 i = 0; i < e_phnum; ++i)
    {
        const u64 off = e_phoff + static_cast<u64>(i) * static_cast<u64>(e_phentsize);
        if (off > file_len - 56)
            break;
        const u8* p = file + off;
        if (detail::ElfHeaderLeU32(p) != kElfPtInterp)
            continue;
        const u64 p_offset = detail::ElfHeaderLeU64(p + 8);
        const u64 p_filesz = detail::ElfHeaderLeU64(p + 32);
        if (p_filesz == 0 || p_offset > file_len || p_filesz > file_len - p_offset)
            return false;
        u64 len = 0;
        while (len < p_filesz && file[p_offset + len] != 0)
            ++len;
        if (len == 0 || len >= out_cap)
            return false;
        for (u64 k = 0; k < len; ++k)
            out_path[k] = static_cast<char>(file[p_offset + k]);
        out_path[len] = '\0';
        return true;
    }
    return false;
}

/// Compute the runtime virtual address of the ELF program header table
/// (`AT_PHDR`) after sliding by `load_bias`. Checks `PT_PHDR` first, then
/// falls back to locating the `PT_LOAD` segment covering `e_phoff`.
/// Returns 0 if the program headers are not mapped into memory.
inline u64 ElfComputePhdrVa(const u8* file, u64 file_len, u64 load_bias)
{
    constexpr u64 kUserTopExclusive = ::duetos::mm::kUserVaTopExclusive;
    if (file == nullptr || file_len < 64)
        return 0;
    const u64 e_phoff = detail::ElfHeaderLeU64(file + 32);
    const u16 e_phentsize = detail::ElfHeaderLeU16(file + 54);
    const u16 e_phnum = detail::ElfHeaderLeU16(file + 56);
    if (e_phoff > file_len || e_phentsize < 56 || e_phnum == 0)
        return 0;
    const u64 phdr_bytes = static_cast<u64>(e_phnum) * static_cast<u64>(e_phentsize);
    if (e_phoff > file_len - phdr_bytes)
        return 0;

    // Pass 1: explicit PT_PHDR.
    for (u16 i = 0; i < e_phnum; ++i)
    {
        const u64 off = e_phoff + static_cast<u64>(i) * static_cast<u64>(e_phentsize);
        const u8* p = file + off;
        if (detail::ElfHeaderLeU32(p) == kElfPtPhdr)
        {
            const u64 vaddr = detail::ElfHeaderLeU64(p + 16);
            if (load_bias < kUserTopExclusive && vaddr < kUserTopExclusive - load_bias)
                return vaddr + load_bias;
            return 0;
        }
    }

    // Pass 2: PT_LOAD containing the program header table.
    for (u16 i = 0; i < e_phnum; ++i)
    {
        const u64 off = e_phoff + static_cast<u64>(i) * static_cast<u64>(e_phentsize);
        const u8* p = file + off;
        if (detail::ElfHeaderLeU32(p) != kElfPtLoad)
            continue;
        const u64 p_offset = detail::ElfHeaderLeU64(p + 8);
        const u64 p_vaddr = detail::ElfHeaderLeU64(p + 16);
        const u64 p_filesz = detail::ElfHeaderLeU64(p + 32);
        if (e_phoff >= p_offset && p_filesz >= (e_phoff - p_offset) && phdr_bytes <= p_filesz - (e_phoff - p_offset))
        {
            const u64 rel = e_phoff - p_offset;
            if (load_bias < kUserTopExclusive && p_vaddr < kUserTopExclusive - load_bias &&
                rel < kUserTopExclusive - (p_vaddr + load_bias))
            {
                return load_bias + p_vaddr + rel;
            }
            return 0;
        }
    }
    return 0;
}

/// Pure specification for building a SysV AMD64 Linux initial process stack
/// (argc, argv[], NULL, envp[], NULL, auxv[], AT_NULL, AT_RANDOM, strings).
struct ElfLinuxStackSpec
{
    u64 stack_va = 0;
    u64 stack_top = 0;
    u64 phdr_va = 0;
    u64 phentsize = 0;
    u64 phnum = 0;
    u64 interp_base = 0;
    u64 main_entry_va = 0;
    u64 uid = 0;
    u64 euid = 0;
    u64 gid = 0;
    u64 egid = 0;
    u64 clktck = 100;
    u64 secure = 0;
    u64 sysinfo_ehdr = 0; // vDSO ELF base (AT_SYSINFO_EHDR); 0 = no vDSO mapped
    const char* execfn = nullptr;
    const char* const* argv = nullptr;
    u64 argc = 0;
    const char* const* envp = nullptr;
    u64 envc = 0;
    u8 random_bytes[16]{};
};

/// Build a SysV AMD64 Linux initial stack image right-aligned at the end of
/// `out_buf[0..out_cap)`. On success, `*out_rsp_init` is 16-byte aligned and
/// the caller writes `out_buf + (out_cap - *out_bytes_used)` of length
/// `*out_bytes_used` to user VA `*out_rsp_init`.
inline bool ElfBuildLinuxInitialStack(const ElfLinuxStackSpec& spec, u8* out_buf, u64 out_cap, u64* out_rsp_init,
                                      u64* out_bytes_used)
{
    constexpr u64 kMaxVecEntries = 128;
    if (out_buf == nullptr || out_cap < 128 || out_rsp_init == nullptr || out_bytes_used == nullptr)
        return false;
    if (spec.stack_top <= spec.stack_va || (spec.stack_top & 0xFULL) != 0)
        return false;
    if (spec.argc > kMaxVecEntries || spec.envc > kMaxVecEntries)
        return false;
    if ((spec.argc > 0 && spec.argv == nullptr) || (spec.envc > 0 && spec.envp == nullptr))
        return false;

    const u64 stack_span = spec.stack_top - spec.stack_va;
    const u64 usable_cap = (out_cap < stack_span) ? out_cap : stack_span;
    u64 cursor = spec.stack_top;

    auto push_bytes = [&](const void* src, u64 n, u64* va_out) -> bool
    {
        if (n > cursor - (spec.stack_top - usable_cap))
            return false;
        cursor -= n;
        const u64 buf_off = out_cap - (spec.stack_top - cursor);
        const auto* s = static_cast<const u8*>(src);
        for (u64 i = 0; i < n; ++i)
            out_buf[buf_off + i] = s[i];
        *va_out = cursor;
        return true;
    };

    auto push_cstr = [&](const char* str, u64* va_out) -> bool
    {
        if (str == nullptr)
            return false;
        u64 len = 0;
        while (len < usable_cap && str[len] != '\0')
            ++len;
        if (len >= usable_cap)
            return false;
        return push_bytes(str, len + 1, va_out);
    };

    u64 execfn_va = 0;
    if (spec.execfn != nullptr && spec.execfn[0] != '\0')
    {
        if (!push_cstr(spec.execfn, &execfn_va))
            return false;
    }

    u64 envp_vas[kMaxVecEntries]{};
    for (u64 i = spec.envc; i > 0; --i)
    {
        if (!push_cstr(spec.envp[i - 1], &envp_vas[i - 1]))
            return false;
    }

    u64 argv_vas[kMaxVecEntries]{};
    for (u64 i = spec.argc; i > 0; --i)
    {
        if (!push_cstr(spec.argv[i - 1], &argv_vas[i - 1]))
            return false;
    }

    // Align down to 16 bytes for the 16-byte AT_RANDOM payload.
    const u64 min_va = spec.stack_top - usable_cap;
    const u64 aligned_cursor = cursor & ~0xFULL;
    if (aligned_cursor < min_va || aligned_cursor - min_va < 16)
        return false;
    // Zero any alignment gap between aligned_cursor and old cursor.
    for (u64 va = aligned_cursor; va < cursor; ++va)
        out_buf[out_cap - (spec.stack_top - va)] = 0;
    cursor = aligned_cursor;

    u64 random_va = 0;
    if (!push_bytes(spec.random_bytes, 16, &random_va))
        return false;

    // Assemble auxv pairs. AT_SYSINFO_EHDR is emitted only when the caller
    // mapped the vDSO (a real ELF shared object, see linux/vdso/vdso.S).
    struct AuxPair
    {
        u64 key;
        u64 val;
    };
    AuxPair auxv[20]{};
    u64 auxc = 0;
    auto push_aux = [&](u64 key, u64 val)
    {
        auxv[auxc].key = key;
        auxv[auxc].val = val;
        ++auxc;
    };
    if (spec.phdr_va != 0 && spec.phentsize != 0 && spec.phnum != 0)
    {
        push_aux(kAtPhdr, spec.phdr_va);
        push_aux(kAtPhent, spec.phentsize);
        push_aux(kAtPhnum, spec.phnum);
    }
    push_aux(kAtPagesz, 4096);
    push_aux(kAtBase, spec.interp_base);
    push_aux(kAtFlags, 0);
    push_aux(kAtEntry, spec.main_entry_va);
    push_aux(kAtUid, spec.uid);
    push_aux(kAtEuid, spec.euid);
    push_aux(kAtGid, spec.gid);
    push_aux(kAtEgid, spec.egid);
    push_aux(kAtClktck, spec.clktck);
    push_aux(kAtRandom, random_va);
    push_aux(kAtSecure, spec.secure);
    if (spec.sysinfo_ehdr != 0)
        push_aux(kAtSysinfoEhdr, spec.sysinfo_ehdr);
    if (execfn_va != 0)
        push_aux(kAtExecfn, execfn_va);
    push_aux(kAtNull, 0);

    const u64 word_count = 1 + spec.argc + 1 + spec.envc + 1 + auxc * 2;
    const u64 info_bytes = word_count * 8;
    if (info_bytes > cursor - min_va)
        return false;
    const u64 rsp_init = (cursor - info_bytes) & ~0xFULL;
    if (rsp_init < min_va)
        return false;

    const u64 start_off = out_cap - (spec.stack_top - rsp_init);
    const u64 end_off = out_cap - (spec.stack_top - cursor);
    for (u64 i = start_off; i < end_off; ++i)
        out_buf[i] = 0;

    u64 woff = start_off;
    auto emit_u64 = [&](u64 v)
    {
        detail::ElfWriteLeU64(out_buf + woff, v);
        woff += 8;
    };
    emit_u64(spec.argc);
    for (u64 i = 0; i < spec.argc; ++i)
        emit_u64(argv_vas[i]);
    emit_u64(0);
    for (u64 i = 0; i < spec.envc; ++i)
        emit_u64(envp_vas[i]);
    emit_u64(0);
    for (u64 i = 0; i < auxc; ++i)
    {
        emit_u64(auxv[i].key);
        emit_u64(auxv[i].val);
    }

    *out_rsp_init = rsp_init;
    *out_bytes_used = spec.stack_top - rsp_init;
    return true;
}

/// Pure specification for building a SysV AMD64 native DuetOS ELF initial
/// process stack (`[argc, argv[0..argc-1], NULL, envp[0..envc-1], NULL, strings]`).
struct ElfNativeStackSpec
{
    u64 stack_va = 0;
    u64 stack_top = 0;
    const char* const* argv = nullptr;
    u64 argc = 0;
    const char* const* envp = nullptr;
    u64 envc = 0;
};

/// Build a SysV AMD64 native ELF initial stack image right-aligned at the end of
/// `out_buf[0..out_cap)`. On success, `*out_rsp_init` is 16-byte aligned and
/// points to `argc`, followed by `argv[0..argc-1]`, `NULL`, `envp[0..envc-1]`,
/// `NULL`, and the caller writes `out_buf + (out_cap - *out_bytes_used)` of
/// length `*out_bytes_used` to user VA `*out_rsp_init`.
inline bool ElfBuildNativeInitialStack(const ElfNativeStackSpec& spec, u8* out_buf, u64 out_cap, u64* out_rsp_init,
                                       u64* out_bytes_used)
{
    constexpr u64 kMaxVecEntries = 128;
    if (out_buf == nullptr || out_cap < 32 || out_rsp_init == nullptr || out_bytes_used == nullptr)
        return false;
    if (spec.stack_top <= spec.stack_va || (spec.stack_top & 0xFULL) != 0)
        return false;
    if (spec.argc > kMaxVecEntries || spec.envc > kMaxVecEntries)
        return false;
    if ((spec.argc > 0 && spec.argv == nullptr) || (spec.envc > 0 && spec.envp == nullptr))
        return false;

    const u64 stack_span = spec.stack_top - spec.stack_va;
    const u64 usable_cap = (out_cap < stack_span) ? out_cap : stack_span;
    const u64 min_va = spec.stack_top - usable_cap;
    u64 cursor = spec.stack_top;

    auto push_bytes = [&](const void* src, u64 n, u64* va_out) -> bool
    {
        if (n > cursor - min_va)
            return false;
        cursor -= n;
        const u64 buf_off = out_cap - (spec.stack_top - cursor);
        const auto* s = static_cast<const u8*>(src);
        for (u64 i = 0; i < n; ++i)
            out_buf[buf_off + i] = s[i];
        *va_out = cursor;
        return true;
    };

    auto push_cstr = [&](const char* str, u64* va_out) -> bool
    {
        if (str == nullptr)
            return false;
        u64 len = 0;
        while (len < usable_cap && str[len] != '\0')
            ++len;
        if (len >= usable_cap)
            return false;
        return push_bytes(str, len + 1, va_out);
    };

    u64 envp_vas[kMaxVecEntries]{};
    for (u64 i = spec.envc; i > 0; --i)
    {
        if (!push_cstr(spec.envp[i - 1], &envp_vas[i - 1]))
            return false;
    }

    u64 argv_vas[kMaxVecEntries]{};
    for (u64 i = spec.argc; i > 0; --i)
    {
        if (!push_cstr(spec.argv[i - 1], &argv_vas[i - 1]))
            return false;
    }

    const u64 word_count = 1 + spec.argc + 1 + spec.envc + 1;
    const u64 info_bytes = word_count * 8;
    if (info_bytes > cursor - min_va)
        return false;
    const u64 rsp_init = (cursor - info_bytes) & ~0xFULL;
    if (rsp_init < min_va)
        return false;

    const u64 start_off = out_cap - (spec.stack_top - rsp_init);
    const u64 end_off = out_cap - (spec.stack_top - cursor);
    for (u64 i = start_off; i < end_off; ++i)
        out_buf[i] = 0;

    u64 woff = start_off;
    auto emit_u64 = [&](u64 v)
    {
        detail::ElfWriteLeU64(out_buf + woff, v);
        woff += 8;
    };
    emit_u64(spec.argc);
    for (u64 i = 0; i < spec.argc; ++i)
        emit_u64(argv_vas[i]);
    emit_u64(0);
    for (u64 i = 0; i < spec.envc; ++i)
        emit_u64(envp_vas[i]);
    emit_u64(0);

    *out_rsp_init = rsp_init;
    *out_bytes_used = spec.stack_top - rsp_init;
    return true;
}

// ---------------------------------------------------------------
// ElfLoad / ElfLoadEx — populate an AddressSpace from a validated ELF.
//
// For each PT_LOAD segment, allocates one frame per 4 KiB page in
// [vaddr + load_bias, ...), copies the relevant slice of
// file[p_offset..p_offset+p_filesz) into it (zero-padding bytes in
// the memsz-but-not-filesz tail), and installs the mapping into `as`
// with flags derived from p_flags (R/W/X → kPageWritable /
// !kPageNoExecute; the U bit is forced on by AddressSpaceMapUserPage).
//
// Supports both static ET_EXEC and relocatable ET_DYN (PIE) binaries,
// optional PT_INTERP dynamic linker mapping, and configurable user
// stack depth below kElfStackTopVa (with an unmapped guard page below
// stack_va).
//
// On any failure (invalid ELF, AllocateFrame OOM, a refused
// AddressSpaceMapUserPage) returns {ok=false}; an internal
// `LoaderUnwindGuard` walks every page successfully mapped by this
// call and rolls back via AddressSpaceUnmapUserPage so the address
// space is left in the same shape it had at entry.
// ---------------------------------------------------------------

struct ElfLoadOptions
{
    u64 stack_pages = 1; // 1 = 4 KiB legacy default; kElfLinuxStackPages (128) = 512 KiB
    u64 pie_base = kElfPieDefaultBase;
    const u8* interp_bytes = nullptr;
    u64 interp_len = 0;
    u64 interp_base = kElfInterpDefaultBase;
    // What the security guard calls the image in its prompt, its log line,
    // its event and its name deny list. nullptr: "(elf)" / "(elf-interp)".
    const char* image_name = nullptr;
    const char* interp_name = nullptr;
    // Pages the address space can own once the image goes in, for ElfAdmit.
    // Not set: the most that any address space can own.
    u64 frame_budget = ~u64{0};
    // The caller ran ElfAdmit on these very bytes and got Ok (execve does,
    // while it still has its old image): ElfLoadEx does not ask again.
    bool admitted = false;
};

/// Why ElfAdmit refused an image.
enum class ElfAdmitStatus : u8
{
    Ok = 0,
    InvalidImage,       // ElfValidate refused the file or its PT_INTERP image
    WritableExecutable, // a PT_LOAD segment asks for W+X: never mapped (W^X)
    LayoutRefused,      // a segment, the entry point or the stack has no place in the address space
    TooLarge,           // more pages, stack included, than the address space may own
    GuardRefused,       // the security guard said no (policy, prompt answer, timeout)
};

/// Everything that can refuse `file` (and `opts.interp_bytes`) for reasons of
/// its own content, without an address space: format, W^X, the layout (segment
/// spans, stack, entry points, dynamic linker over the program), the size
/// against `opts.frame_budget`, then the security guard, which may prompt.
/// Both images pass all the rest before the guard is asked about either. The
/// layout depends on `opts.stack_pages`, `pie_base` and `interp_base`, so they
/// must be the ones ElfLoadEx will get. A caller that cannot undo its
/// preparations (execve) calls this first, with the budget its address space
/// will have, and sets `opts.admitted`. What ElfLoadEx can still fail for
/// afterwards is running out of memory: frames or the kernel heap.
ElfAdmitStatus ElfAdmit(const u8* file, u64 file_len, const ElfLoadOptions& opts);

struct ElfLoadResult
{
    bool ok = false;
    u64 entry_va = 0;      // initial ring-3 RIP (interp entry if PT_INTERP loaded, else main_entry_va)
    u64 stack_va = 0;      // lowest mapped VA of the user stack (guard page unmapped below this)
    u64 stack_top = 0;     // exclusive top of the user stack (= kElfStackTopVa)
    u64 load_bias = 0;     // slide applied to main ELF PT_LOAD segments (0 for ET_EXEC)
    u64 phdr_va = 0;       // in-memory VA of main ELF program headers (for AT_PHDR)
    u16 phentsize = 0;     // main ELF e_phentsize (for AT_PHENT)
    u16 phnum = 0;         // main ELF e_phnum (for AT_PHNUM)
    u64 max_vaddr_end = 0; // page-aligned end of highest mapped main ELF PT_LOAD (for brk)
    u64 interp_base = 0;   // load bias of PT_INTERP image (0 if none)
    u64 main_entry_va = 0; // main ELF e_entry + load_bias (for AT_ENTRY)
};

/// Load a validated ELF image into `as` with explicit stack / PIE / PT_INTERP
/// options. On failure, the loader unwinds every page it mapped via the
/// internal `LoaderUnwindGuard` — no leaked frames.
ElfLoadResult ElfLoadEx(const u8* file, u64 file_len, duetos::mm::AddressSpace* as, const ElfLoadOptions& opts);

/// Legacy 3-arg wrapper calling ElfLoadEx with default options (1 stack page,
/// no PT_INTERP). Preserves exact behavior for native ELFs and unwind tests.
ElfLoadResult ElfLoad(const u8* file, u64 file_len, duetos::mm::AddressSpace* as);

/// Boot-time self-test for the ElfLoad allocation-ladder unwind
/// guard. Two synthetic loads against fresh AddressSpaces:
///   1. OOM mid-segment via the test-only injection
///      (FrameAllocatorSetFailAfter) — asserts FreeFramesCount
///      returns to its pre-test value, i.e. the guard freed every
///      frame it mapped before the OOM.
///   2. A 5 MiB p_memsz image (1280 pages, past the old fixed
///      1024-entry tracker) against a 64-frame budget — asserts the
///      load fails cleanly without panicking and the frame count
///      still balances, i.e. a refused MapUserPage frees its frame
///      instead of leaking it.
/// Panics on regression.
void ElfLoaderUnwindSelfTest();

} // namespace duetos::core
