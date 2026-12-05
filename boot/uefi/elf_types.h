#pragma once

/*
 * DuetOS — minimal ELF64 types for the UEFI loader, Phase B.
 *
 * The kernel has its own ELF parser in `kernel/loader/`, but we
 * deliberately don't include from there: the UEFI loader compiles
 * with `--target=x86_64-unknown-windows` (PE/COFF, MS x64 ABI)
 * while the kernel compiles ELF/SysV. Sharing headers across the
 * boundary is asking for ABI confusion the moment one side adds a
 * `[[gnu::sysv_abi]]`-style attribute. The loader-side type is
 * 100 lines and exists only to validate + walk the kernel image
 * the firmware just gave us.
 *
 * Reference: System V ABI, x86_64 supplement (1.0), §4.
 *            "ELF-64 Object File Format" (Levine, 2.1).
 *
 * Phase B.1 scope:
 *   - Elf64_Ehdr (file header) — validation only.
 *   - Constants for e_ident / e_class / e_data / e_machine /
 *     e_type so the loader can reject non-x86_64 binaries early.
 *
 * Phase B.2 will add:
 *   - Elf64_Phdr (program headers) — segment iteration + load.
 *   - PT_LOAD constants + PF_X/W/R flags.
 */

namespace duetos::boot::uefi::elf
{

using u8 = unsigned char;
using u16 = unsigned short;
using u32 = unsigned int;
using u64 = unsigned long long;
using s32 = signed int;
using s64 = signed long long;

using Elf64_Addr = u64;
using Elf64_Off = u64;
using Elf64_Half = u16;
using Elf64_Word = u32;
using Elf64_Sword = s32;
using Elf64_Xword = u64;
using Elf64_Sxword = s64;

// e_ident byte indices.
inline constexpr int EI_MAG0 = 0;
inline constexpr int EI_MAG1 = 1;
inline constexpr int EI_MAG2 = 2;
inline constexpr int EI_MAG3 = 3;
inline constexpr int EI_CLASS = 4;
inline constexpr int EI_DATA = 5;
inline constexpr int EI_VERSION = 6;
inline constexpr int EI_NIDENT = 16;

// ELF magic.
inline constexpr u8 ELFMAG0 = 0x7F;
inline constexpr u8 ELFMAG1 = 'E';
inline constexpr u8 ELFMAG2 = 'L';
inline constexpr u8 ELFMAG3 = 'F';

// e_ident[EI_CLASS]
inline constexpr u8 ELFCLASSNONE = 0;
inline constexpr u8 ELFCLASS32 = 1;
inline constexpr u8 ELFCLASS64 = 2;

// e_ident[EI_DATA]
inline constexpr u8 ELFDATANONE = 0;
inline constexpr u8 ELFDATA2LSB = 1; // little-endian (x86_64 always)
inline constexpr u8 ELFDATA2MSB = 2;

// e_type
inline constexpr Elf64_Half ET_NONE = 0;
inline constexpr Elf64_Half ET_REL = 1;
inline constexpr Elf64_Half ET_EXEC = 2;
inline constexpr Elf64_Half ET_DYN = 3;

// e_machine — only x86_64 is accepted.
inline constexpr Elf64_Half EM_X86_64 = 62;

struct Elf64_Ehdr
{
    u8 e_ident[EI_NIDENT];
    Elf64_Half e_type;
    Elf64_Half e_machine;
    Elf64_Word e_version;
    Elf64_Addr e_entry;
    Elf64_Off e_phoff;
    Elf64_Off e_shoff;
    Elf64_Word e_flags;
    Elf64_Half e_ehsize;
    Elf64_Half e_phentsize;
    Elf64_Half e_phnum;
    Elf64_Half e_shentsize;
    Elf64_Half e_shnum;
    Elf64_Half e_shstrndx;
};

static_assert(sizeof(Elf64_Ehdr) == 64, "Elf64_Ehdr must be 64 bytes");

// ---------------------------------------------------------------
// Phase B.2 — Program headers (Elf64_Phdr) + load-span validator.
// ---------------------------------------------------------------

inline constexpr Elf64_Word PT_NULL = 0;
inline constexpr Elf64_Word PT_LOAD = 1;
inline constexpr Elf64_Word PT_DYNAMIC = 2;
inline constexpr Elf64_Word PT_INTERP = 3;
inline constexpr Elf64_Word PT_NOTE = 4;
inline constexpr Elf64_Word PT_PHDR = 6;

inline constexpr Elf64_Word PF_X = 0x1u;
inline constexpr Elf64_Word PF_W = 0x2u;
inline constexpr Elf64_Word PF_R = 0x4u;

struct Elf64_Phdr
{
    Elf64_Word p_type;
    Elf64_Word p_flags;
    Elf64_Off p_offset;
    Elf64_Addr p_vaddr;
    Elf64_Addr p_paddr;
    Elf64_Xword p_filesz;
    Elf64_Xword p_memsz;
    Elf64_Xword p_align;
};

static_assert(sizeof(Elf64_Phdr) == 56, "Elf64_Phdr must be 56 bytes");

struct ElfLoadSpan
{
    u64 min_paddr;
    u64 max_paddr;
    u64 span_bytes;
    u32 load_segment_count;
};

/// Validate PT_LOAD program headers for overflow-safe physical/virtual
/// bounds, filesz <= memsz, non-empty load set, and expected linked base
/// (`expected_min_paddr`, e.g. 0x100000 for DuetOS).
inline bool ComputeElfLoadSpan(const Elf64_Phdr* phdrs, u16 phnum, u64 expected_min_paddr, u64 max_allowed_paddr,
                               ElfLoadSpan* out)
{
    if (phdrs == nullptr || phnum == 0 || out == nullptr)
    {
        return false;
    }

    bool any_load = false;
    u64 min_p = ~0ULL;
    u64 max_p = 0ULL;
    u32 count = 0;

    for (u16 i = 0; i < phnum; ++i)
    {
        const Elf64_Phdr& ph = phdrs[i];
        if (ph.p_type != PT_LOAD || ph.p_memsz == 0ULL)
        {
            continue;
        }
        if (ph.p_filesz > ph.p_memsz)
        {
            return false;
        }
        if (ph.p_memsz > (~0ULL - ph.p_paddr))
        {
            return false;
        }
        if (ph.p_memsz > (~0ULL - ph.p_vaddr))
        {
            return false;
        }
        if (ph.p_filesz > (~0ULL - ph.p_offset))
        {
            return false;
        }

        const u64 seg_end = ph.p_paddr + ph.p_memsz;
        if (seg_end > max_allowed_paddr)
        {
            return false;
        }

        if (!any_load || ph.p_paddr < min_p)
        {
            min_p = ph.p_paddr;
        }
        if (!any_load || seg_end > max_p)
        {
            max_p = seg_end;
        }
        any_load = true;
        ++count;
    }

    if (!any_load || min_p != expected_min_paddr || max_p <= min_p)
    {
        return false;
    }

    out->min_paddr = min_p;
    out->max_paddr = max_p;
    out->span_bytes = max_p - min_p;
    out->load_segment_count = count;
    return true;
}

/// Verify that `entry_virt` lies inside an executable (PF_X) PT_LOAD segment.
inline bool ValidateEntryInExecutableSegment(const Elf64_Phdr* phdrs, u16 phnum, u64 entry_virt)
{
    if (phdrs == nullptr || phnum == 0)
    {
        return false;
    }
    for (u16 i = 0; i < phnum; ++i)
    {
        const Elf64_Phdr& ph = phdrs[i];
        if (ph.p_type != PT_LOAD || ph.p_memsz == 0ULL)
        {
            continue;
        }
        if ((ph.p_flags & PF_X) == 0u)
        {
            continue;
        }
        if (ph.p_memsz > (~0ULL - ph.p_vaddr))
        {
            continue;
        }
        if (entry_virt >= ph.p_vaddr && entry_virt < ph.p_vaddr + ph.p_memsz)
        {
            return true;
        }
    }
    return false;
}

} // namespace duetos::boot::uefi::elf
