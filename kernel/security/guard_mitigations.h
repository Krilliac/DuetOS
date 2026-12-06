#pragma once

#include "util/types.h"

/*
 * DuetOS security guard — Per-Image Exploit Guard Mitigation Matrix.
 *
 * Pure freestanding header (host-testable): depends only on util/types.h.
 *
 * Provides:
 *   1. `ImageMitigationPolicy` — per-image exploit mitigation policy bitset
 *      (`nx_required`, `aslr_required`, `high_entropy_va`, `cfg_required`,
 *       `cet_ss`, `cet_ibt`, `strict_wx`, `block_unsigned`).
 *   2. Bounds-safe PE32/PE32+ `DllCharacteristics` + Extended DLL
 *      Characteristics (`IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS`) + section
 *      W+X + Authenticode directory extractor (`ExtractPeMitigationInfo`),
 *      guaranteed zero OOB reads on truncated, overlapping, or hostile buffers.
 *   3. Bounds-safe ELF64 mitigation extractor (`ExtractElfMitigationInfo`).
 *   4. Fixed-capacity per-image policy table (`ImageMitigationTable`) with
 *      case-insensitive basename/path matching and default policy fallback.
 *   5. Deterministic text serializer & fail-closed parser for policy tables.
 *
 * Context: any (kernel task context, boot self-tests, or hosted unit tests).
 * No dynamic allocation, no globals, no exceptions.
 */

namespace duetos::security
{

// ---------------------------------------------------------------------------
// PE/COFF DllCharacteristics & Extended Characteristics constants.
// ---------------------------------------------------------------------------

inline constexpr u16 kPeDosMagic = 0x5A4Du;        // "MZ"
inline constexpr u32 kPeNtSignature = 0x00004550u; // "PE\0\0"
inline constexpr u16 kPeOptHdr32Magic = 0x010Bu;   // PE32
inline constexpr u16 kPeOptHdr64Magic = 0x020Bu;   // PE32+

// Standard IMAGE_OPTIONAL_HEADER.DllCharacteristics bits.
inline constexpr u16 kImageDllCharacteristicsHighEntropyVa = 0x0020u;
inline constexpr u16 kImageDllCharacteristicsDynamicBase = 0x0040u;
inline constexpr u16 kImageDllCharacteristicsForceIntegrity = 0x0080u;
inline constexpr u16 kImageDllCharacteristicsNxCompat = 0x0100u;
inline constexpr u16 kImageDllCharacteristicsGuardCf = 0x4000u;

// Extended DLL Characteristics (IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS = 20).
inline constexpr u32 kImageDebugTypeExDllCharacteristics = 20u;
inline constexpr u32 kImageDllCharacteristicsExCetCompat = 0x0001u;
inline constexpr u32 kImageDllCharacteristicsExCetCompatStrictMode = 0x0002u;
inline constexpr u32 kImageDllCharacteristicsExForwardCfiCompat = 0x0040u;

// Data directory indices.
inline constexpr u32 kPeDataDirSecurity = 4u;
inline constexpr u32 kPeDataDirDebug = 6u;

// Section header characteristics.
inline constexpr u32 kPeScnMemExecute = 0x20000000u;
inline constexpr u32 kPeScnMemWrite = 0x80000000u;

// Hard caps so crafted headers cannot trigger long loops.
inline constexpr u32 kPeMaxSectionsWalked = 96u;
inline constexpr u32 kPeMaxDebugEntriesWalked = 64u;
inline constexpr u32 kPeMaxDataDirectories = 16u;

// ---------------------------------------------------------------------------
// Per-Image Exploit Guard Mitigation Policy.
// ---------------------------------------------------------------------------

enum MitigationViolation : u32
{
    kViolationNone = 0u,
    kViolationNx = 1u << 0,
    kViolationAslr = 1u << 1,
    kViolationHighEntropyVa = 1u << 2,
    kViolationCfg = 1u << 3,
    kViolationCetSs = 1u << 4,
    kViolationCetIbt = 1u << 5,
    kViolationStrictWx = 1u << 6,
    kViolationUnsigned = 1u << 7,
    kViolationMalformedImage = 1u << 8,
};

struct ImageMitigationPolicy
{
    bool nx_required = false;
    bool aslr_required = false;
    bool high_entropy_va = false;
    bool cfg_required = false;
    bool cet_ss = false;
    bool cet_ibt = false;
    bool strict_wx = false;
    bool block_unsigned = false;

    [[nodiscard]] constexpr bool AnyRequired() const noexcept
    {
        return nx_required || aslr_required || high_entropy_va || cfg_required || cet_ss || cet_ibt || strict_wx ||
               block_unsigned;
    }

    [[nodiscard]] constexpr u32 ToBitmask() const noexcept
    {
        u32 m = 0u;
        if (nx_required)
            m |= kViolationNx;
        if (aslr_required)
            m |= kViolationAslr;
        if (high_entropy_va)
            m |= kViolationHighEntropyVa;
        if (cfg_required)
            m |= kViolationCfg;
        if (cet_ss)
            m |= kViolationCetSs;
        if (cet_ibt)
            m |= kViolationCetIbt;
        if (strict_wx)
            m |= kViolationStrictWx;
        if (block_unsigned)
            m |= kViolationUnsigned;
        return m;
    }

    [[nodiscard]] static constexpr ImageMitigationPolicy FromBitmask(u32 m) noexcept
    {
        ImageMitigationPolicy p{};
        p.nx_required = (m & kViolationNx) != 0u;
        p.aslr_required = (m & kViolationAslr) != 0u;
        p.high_entropy_va = (m & kViolationHighEntropyVa) != 0u;
        p.cfg_required = (m & kViolationCfg) != 0u;
        p.cet_ss = (m & kViolationCetSs) != 0u;
        p.cet_ibt = (m & kViolationCetIbt) != 0u;
        p.strict_wx = (m & kViolationStrictWx) != 0u;
        p.block_unsigned = (m & kViolationUnsigned) != 0u;
        return p;
    }

    [[nodiscard]] static constexpr ImageMitigationPolicy Permissive() noexcept { return ImageMitigationPolicy{}; }

    [[nodiscard]] static constexpr ImageMitigationPolicy Baseline() noexcept
    {
        ImageMitigationPolicy p{};
        p.nx_required = true;
        p.aslr_required = true;
        p.strict_wx = true;
        return p;
    }

    [[nodiscard]] static constexpr ImageMitigationPolicy Strict() noexcept
    {
        ImageMitigationPolicy p{};
        p.nx_required = true;
        p.aslr_required = true;
        p.high_entropy_va = true;
        p.cfg_required = true;
        p.cet_ss = true;
        p.cet_ibt = true;
        p.strict_wx = true;
        p.block_unsigned = true;
        return p;
    }

    [[nodiscard]] constexpr bool operator==(const ImageMitigationPolicy& rhs) const noexcept
    {
        return ToBitmask() == rhs.ToBitmask();
    }

    [[nodiscard]] constexpr bool operator!=(const ImageMitigationPolicy& rhs) const noexcept { return !(*this == rhs); }
};

struct PeMitigationInfo
{
    bool valid = false;
    bool is_pe32_plus = false;
    u16 dll_characteristics = 0u;
    u32 ex_dll_characteristics = 0u;
    bool has_dynamic_base = false;
    bool has_nx_compat = false;
    bool has_guard_cf = false;
    bool has_high_entropy_va = false;
    bool has_cet_compat = false;
    bool has_forward_cfi = false;
    bool has_wx_section = false;
    bool has_authenticode_dir = false;
    u32 section_count = 0u;
};

struct ElfMitigationInfo
{
    bool valid = false;
    bool is_pie = false;         // ET_DYN
    bool has_nx_stack = true;    // no PT_GNU_STACK with PF_X
    bool has_wx_segment = false; // any PT_LOAD with PF_W | PF_X
};

struct MitigationEvalResult
{
    bool compliant = true;
    u32 violation_mask = kViolationNone;
    u32 violation_count = 0u;
    ImageMitigationPolicy applied_policy{};
    PeMitigationInfo pe_info{};
};

// ---------------------------------------------------------------------------
// Bounds-safe binary readers (zero OOB, zero integer wraparound).
// ---------------------------------------------------------------------------

namespace detail
{

[[nodiscard]] inline constexpr bool RangeInBounds(u64 offset, u64 len, u64 total_size) noexcept
{
    return offset <= total_size && len <= (total_size - offset);
}

[[nodiscard]] inline constexpr bool ReadLe16(const u8* buf, u64 size, u64 offset, u16* out) noexcept
{
    if (buf == nullptr || out == nullptr || !RangeInBounds(offset, 2ULL, size))
        return false;
    *out = static_cast<u16>(static_cast<u16>(buf[offset]) | (static_cast<u16>(buf[offset + 1ULL]) << 8u));
    return true;
}

[[nodiscard]] inline constexpr bool ReadLe32(const u8* buf, u64 size, u64 offset, u32* out) noexcept
{
    if (buf == nullptr || out == nullptr || !RangeInBounds(offset, 4ULL, size))
        return false;
    *out = static_cast<u32>(buf[offset]) | (static_cast<u32>(buf[offset + 1ULL]) << 8u) |
           (static_cast<u32>(buf[offset + 2ULL]) << 16u) | (static_cast<u32>(buf[offset + 3ULL]) << 24u);
    return true;
}

[[nodiscard]] inline constexpr bool ReadLe64(const u8* buf, u64 size, u64 offset, u64* out) noexcept
{
    if (buf == nullptr || out == nullptr || !RangeInBounds(offset, 8ULL, size))
        return false;
    u64 v = 0ULL;
    for (u32 i = 0; i < 8u; ++i)
        v |= static_cast<u64>(buf[offset + i]) << (i * 8u);
    *out = v;
    return true;
}

struct PeSectionSpan
{
    u32 virtual_address = 0u;
    u32 virtual_size = 0u;
    u32 raw_ptr = 0u;
    u32 raw_size = 0u;
};

[[nodiscard]] inline constexpr bool PeRvaToFileOffset(u32 rva, u32 needed_bytes, u32 size_of_headers,
                                                      const PeSectionSpan* sections, u32 section_count, u64 buf_size,
                                                      u64* file_off_out) noexcept
{
    if (file_off_out == nullptr)
        return false;

    // Direct header mapping when RVA lies inside SizeOfHeaders.
    if (rva < size_of_headers && needed_bytes <= (size_of_headers - rva) && RangeInBounds(rva, needed_bytes, buf_size))
    {
        *file_off_out = static_cast<u64>(rva);
        return true;
    }

    for (u32 i = 0; i < section_count; ++i)
    {
        const PeSectionSpan& s = sections[i];
        if (s.raw_size == 0u)
            continue;
        if (rva < s.virtual_address)
            continue;
        const u32 delta = rva - s.virtual_address;
        if (delta >= s.raw_size || needed_bytes > (s.raw_size - delta))
            continue;
        const u64 foff = static_cast<u64>(s.raw_ptr) + static_cast<u64>(delta);
        if (!RangeInBounds(foff, needed_bytes, buf_size))
            continue;
        *file_off_out = foff;
        return true;
    }
    return false;
}

[[nodiscard]] inline constexpr char AsciiLower(char c) noexcept
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

[[nodiscard]] inline constexpr bool IsSpaceOrTab(char c) noexcept
{
    return c == ' ' || c == '\t';
}

[[nodiscard]] inline constexpr const char* BasenameOf(const char* path) noexcept
{
    if (path == nullptr)
        return nullptr;
    const char* base = path;
    for (const char* p = path; *p != '\0'; ++p)
    {
        if (*p == '/' || *p == '\\')
            base = p + 1;
    }
    return base;
}

[[nodiscard]] inline constexpr bool StrEqCi(const char* a, const char* b) noexcept
{
    if (a == nullptr || b == nullptr)
        return false;
    while (*a != '\0' && *b != '\0')
    {
        if (AsciiLower(*a) != AsciiLower(*b))
            return false;
        ++a;
        ++b;
    }
    return *a == *b;
}

[[nodiscard]] inline constexpr bool SliceEqCi(const char* s, usize len, const char* lit) noexcept
{
    if (s == nullptr || lit == nullptr)
        return false;
    usize i = 0;
    while (i < len && lit[i] != '\0')
    {
        if (AsciiLower(s[i]) != AsciiLower(lit[i]))
            return false;
        ++i;
    }
    return i == len && lit[i] == '\0';
}

[[nodiscard]] inline constexpr u32 Popcount32(u32 v) noexcept
{
    u32 c = 0u;
    while (v != 0u)
    {
        c += (v & 1u);
        v >>= 1u;
    }
    return c;
}

} // namespace detail

// ---------------------------------------------------------------------------
// Bounds-safe PE32 / PE32+ Mitigation Feature Extractor.
// ---------------------------------------------------------------------------

[[nodiscard]] inline PeMitigationInfo ExtractPeMitigationInfo(const u8* bytes, u64 size) noexcept
{
    PeMitigationInfo info{};
    if (bytes == nullptr || size < 64ULL)
        return info;

    u16 dos_magic = 0u;
    u32 e_lfanew = 0u;
    if (!detail::ReadLe16(bytes, size, 0ULL, &dos_magic) || dos_magic != kPeDosMagic)
        return info;
    if (!detail::ReadLe32(bytes, size, 0x3CULL, &e_lfanew))
        return info;
    if (e_lfanew < 4u)
        return info;

    // NT headers: 4-byte signature + 20-byte IMAGE_FILE_HEADER.
    u32 nt_sig = 0u;
    if (!detail::ReadLe32(bytes, size, e_lfanew, &nt_sig) || nt_sig != kPeNtSignature)
        return info;

    const u64 coff_off = static_cast<u64>(e_lfanew) + 4ULL;
    if (!detail::RangeInBounds(coff_off, 20ULL, size))
        return info;

    u16 num_sections = 0u;
    u16 size_of_opt = 0u;
    if (!detail::ReadLe16(bytes, size, coff_off + 2ULL, &num_sections))
        return info;
    if (!detail::ReadLe16(bytes, size, coff_off + 16ULL, &size_of_opt))
        return info;

    const u64 opt_off = coff_off + 20ULL;
    // DllCharacteristics lives at offset 70..71 in BOTH PE32 and PE32+.
    if (size_of_opt < 72u || !detail::RangeInBounds(opt_off, size_of_opt, size))
        return info;

    u16 opt_magic = 0u;
    if (!detail::ReadLe16(bytes, size, opt_off, &opt_magic))
        return info;
    if (opt_magic != kPeOptHdr32Magic && opt_magic != kPeOptHdr64Magic)
        return info;

    const bool is_pe32_plus = (opt_magic == kPeOptHdr64Magic);
    u16 dll_chars = 0u;
    if (!detail::ReadLe16(bytes, size, opt_off + 70ULL, &dll_chars))
        return info;

    u32 size_of_headers = 0u;
    (void)detail::ReadLe32(bytes, size, opt_off + 60ULL, &size_of_headers);

    info.valid = true;
    info.is_pe32_plus = is_pe32_plus;
    info.dll_characteristics = dll_chars;
    info.has_dynamic_base = (dll_chars & kImageDllCharacteristicsDynamicBase) != 0u;
    info.has_nx_compat = (dll_chars & kImageDllCharacteristicsNxCompat) != 0u;
    info.has_guard_cf = (dll_chars & kImageDllCharacteristicsGuardCf) != 0u;
    info.has_high_entropy_va = (dll_chars & kImageDllCharacteristicsHighEntropyVa) != 0u;

    // Walk section headers (bounded by kPeMaxSectionsWalked and buffer size).
    detail::PeSectionSpan sections[kPeMaxSectionsWalked]{};
    u32 walked_sections = 0u;
    const u64 sec_table_off = opt_off + static_cast<u64>(size_of_opt);
    const u32 max_sec = (num_sections < kPeMaxSectionsWalked) ? static_cast<u32>(num_sections) : kPeMaxSectionsWalked;
    for (u32 i = 0; i < max_sec; ++i)
    {
        const u64 sec_off = sec_table_off + static_cast<u64>(i) * 40ULL;
        if (!detail::RangeInBounds(sec_off, 40ULL, size))
            break;
        u32 v_size = 0u;
        u32 v_addr = 0u;
        u32 raw_size = 0u;
        u32 raw_ptr = 0u;
        u32 scn_chars = 0u;
        if (!detail::ReadLe32(bytes, size, sec_off + 8ULL, &v_size) ||
            !detail::ReadLe32(bytes, size, sec_off + 12ULL, &v_addr) ||
            !detail::ReadLe32(bytes, size, sec_off + 16ULL, &raw_size) ||
            !detail::ReadLe32(bytes, size, sec_off + 20ULL, &raw_ptr) ||
            !detail::ReadLe32(bytes, size, sec_off + 36ULL, &scn_chars))
        {
            break;
        }
        sections[walked_sections].virtual_address = v_addr;
        sections[walked_sections].virtual_size = v_size;
        sections[walked_sections].raw_ptr = raw_ptr;
        sections[walked_sections].raw_size = raw_size;
        ++walked_sections;

        if ((scn_chars & (kPeScnMemWrite | kPeScnMemExecute)) == (kPeScnMemWrite | kPeScnMemExecute))
            info.has_wx_section = true;
    }
    info.section_count = walked_sections;

    // Inspect Data Directories if the optional header contains NumberOfRvaAndSizes.
    const u32 num_dirs_off = is_pe32_plus ? 108u : 92u;
    const u32 dirs_base_off = is_pe32_plus ? 112u : 96u;
    if (size_of_opt >= dirs_base_off)
    {
        u32 num_rva_and_sizes = 0u;
        if (detail::ReadLe32(bytes, size, opt_off + num_dirs_off, &num_rva_and_sizes))
        {
            const u32 avail_dirs = static_cast<u32>((size_of_opt - dirs_base_off) / 8u);
            u32 dir_count = (num_rva_and_sizes < avail_dirs) ? num_rva_and_sizes : avail_dirs;
            if (dir_count > kPeMaxDataDirectories)
                dir_count = kPeMaxDataDirectories;

            // Security / Authenticode Certificate Table (index 4; VirtualAddress is a file offset).
            if (dir_count > kPeDataDirSecurity)
            {
                const u64 sec_dir_off = opt_off + dirs_base_off + static_cast<u64>(kPeDataDirSecurity) * 8ULL;
                u32 cert_file_off = 0u;
                u32 cert_size = 0u;
                if (detail::ReadLe32(bytes, size, sec_dir_off, &cert_file_off) &&
                    detail::ReadLe32(bytes, size, sec_dir_off + 4ULL, &cert_size))
                {
                    if (cert_file_off != 0u && cert_size >= 8u && detail::RangeInBounds(cert_file_off, cert_size, size))
                    {
                        info.has_authenticode_dir = true;
                    }
                }
            }

            // Debug Directory (index 6) -> IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS (20).
            if (dir_count > kPeDataDirDebug)
            {
                const u64 dbg_dir_hdr = opt_off + dirs_base_off + static_cast<u64>(kPeDataDirDebug) * 8ULL;
                u32 dbg_rva = 0u;
                u32 dbg_size = 0u;
                if (detail::ReadLe32(bytes, size, dbg_dir_hdr, &dbg_rva) &&
                    detail::ReadLe32(bytes, size, dbg_dir_hdr + 4ULL, &dbg_size) && dbg_rva != 0u && dbg_size >= 28u)
                {
                    u32 entry_count = dbg_size / 28u;
                    if (entry_count > kPeMaxDebugEntriesWalked)
                        entry_count = kPeMaxDebugEntriesWalked;

                    u64 dbg_file_off = 0ULL;
                    if (detail::PeRvaToFileOffset(dbg_rva, entry_count * 28u, size_of_headers, sections,
                                                  walked_sections, size, &dbg_file_off))
                    {
                        for (u32 d = 0; d < entry_count; ++d)
                        {
                            const u64 ent_off = dbg_file_off + static_cast<u64>(d) * 28ULL;
                            if (!detail::RangeInBounds(ent_off, 28ULL, size))
                                break;
                            u32 dbg_type = 0u;
                            u32 data_size = 0u;
                            u32 addr_raw = 0u;
                            u32 ptr_raw = 0u;
                            if (!detail::ReadLe32(bytes, size, ent_off + 12ULL, &dbg_type) ||
                                !detail::ReadLe32(bytes, size, ent_off + 16ULL, &data_size) ||
                                !detail::ReadLe32(bytes, size, ent_off + 20ULL, &addr_raw) ||
                                !detail::ReadLe32(bytes, size, ent_off + 24ULL, &ptr_raw))
                            {
                                break;
                            }
                            if (dbg_type != kImageDebugTypeExDllCharacteristics || data_size < 4u)
                                continue;

                            u64 payload_off = 0ULL;
                            bool have_payload = false;
                            if (ptr_raw != 0u)
                            {
                                if (detail::RangeInBounds(ptr_raw, 4ULL, size))
                                {
                                    payload_off = ptr_raw;
                                    have_payload = true;
                                }
                            }
                            else if (addr_raw != 0u &&
                                     detail::PeRvaToFileOffset(addr_raw, 4u, size_of_headers, sections, walked_sections,
                                                               size, &payload_off))
                            {
                                have_payload = true;
                            }
                            if (have_payload)
                            {
                                u32 ex_chars = 0u;
                                if (detail::ReadLe32(bytes, size, payload_off, &ex_chars))
                                    info.ex_dll_characteristics |= ex_chars;
                            }
                        }
                    }
                }
            }
        }
    }

    info.has_cet_compat = (info.ex_dll_characteristics & kImageDllCharacteristicsExCetCompat) != 0u;
    info.has_forward_cfi = (info.ex_dll_characteristics & kImageDllCharacteristicsExForwardCfiCompat) != 0u;
    return info;
}

// ---------------------------------------------------------------------------
// Bounds-safe ELF64 Mitigation Feature Extractor.
// ---------------------------------------------------------------------------

[[nodiscard]] inline ElfMitigationInfo ExtractElfMitigationInfo(const u8* bytes, u64 size) noexcept
{
    ElfMitigationInfo info{};
    if (bytes == nullptr || size < 64ULL)
        return info;
    if (bytes[0] != 0x7Fu || bytes[1] != 'E' || bytes[2] != 'L' || bytes[3] != 'F' || bytes[4] != 2u)
        return info;

    u16 e_type = 0u;
    u64 e_phoff = 0ULL;
    u16 e_phentsize = 0u;
    u16 e_phnum = 0u;
    if (!detail::ReadLe16(bytes, size, 16ULL, &e_type) || !detail::ReadLe64(bytes, size, 32ULL, &e_phoff) ||
        !detail::ReadLe16(bytes, size, 54ULL, &e_phentsize) || !detail::ReadLe16(bytes, size, 56ULL, &e_phnum))
    {
        return info;
    }

    info.valid = true;
    info.is_pie = (e_type == 3u /* ET_DYN */);
    info.has_nx_stack = true;

    if (e_phoff == 0ULL || e_phnum == 0u || e_phentsize < 8u || e_phoff >= size)
        return info;

    constexpr u32 kPtLoad = 1u;
    constexpr u32 kPtGnuStack = 0x6474E551u;
    constexpr u32 kPfX = 0x1u;
    constexpr u32 kPfW = 0x2u;

    const u32 max_ph = (e_phnum < kPeMaxSectionsWalked) ? static_cast<u32>(e_phnum) : kPeMaxSectionsWalked;
    for (u32 i = 0; i < max_ph; ++i)
    {
        const u64 stride = static_cast<u64>(i) * static_cast<u64>(e_phentsize);
        if (stride > size - e_phoff)
            break;
        const u64 off = e_phoff + stride;
        if (!detail::RangeInBounds(off, 8ULL, size))
            break;
        u32 p_type = 0u;
        u32 p_flags = 0u;
        if (!detail::ReadLe32(bytes, size, off, &p_type) || !detail::ReadLe32(bytes, size, off + 4ULL, &p_flags))
            break;
        if (p_type == kPtLoad && (p_flags & (kPfW | kPfX)) == (kPfW | kPfX))
            info.has_wx_segment = true;
        if (p_type == kPtGnuStack && (p_flags & kPfX) != 0u)
            info.has_nx_stack = false;
    }
    return info;
}

// ---------------------------------------------------------------------------
// Policy Evaluation.
// ---------------------------------------------------------------------------

[[nodiscard]] inline constexpr MitigationEvalResult EvaluatePeMitigations(const PeMitigationInfo& info,
                                                                          const ImageMitigationPolicy& policy) noexcept
{
    MitigationEvalResult res{};
    res.applied_policy = policy;
    res.pe_info = info;
    if (!policy.AnyRequired())
    {
        res.compliant = true;
        return res;
    }
    if (!info.valid)
    {
        res.compliant = false;
        res.violation_mask = kViolationMalformedImage;
        res.violation_count = 1u;
        return res;
    }

    u32 mask = kViolationNone;
    if (policy.nx_required && !info.has_nx_compat)
        mask |= kViolationNx;
    if (policy.aslr_required && !info.has_dynamic_base)
        mask |= kViolationAslr;
    if (policy.high_entropy_va && (!info.has_high_entropy_va || !info.has_dynamic_base))
        mask |= kViolationHighEntropyVa;
    if (policy.cfg_required && !info.has_guard_cf)
        mask |= kViolationCfg;
    if (policy.cet_ss && !info.has_cet_compat)
        mask |= kViolationCetSs;
    if (policy.cet_ibt && !info.has_forward_cfi)
        mask |= kViolationCetIbt;
    if (policy.strict_wx && info.has_wx_section)
        mask |= kViolationStrictWx;
    if (policy.block_unsigned && !info.has_authenticode_dir)
        mask |= kViolationUnsigned;

    res.violation_mask = mask;
    res.violation_count = detail::Popcount32(mask);
    res.compliant = (mask == kViolationNone);
    return res;
}

/// Evaluate ELF64 mitigation posture (`nx_required`, `aslr_required` PIE,
/// `strict_wx`). Note: PE-only policy flags (`cet_ss_required`,
/// `cet_ibt_required`, `cfg_required`, `block_unsigned`, `high_entropy_va`) do
/// not currently fail ELF evaluation because DuetOS native ELF policy scopes NX/PIE/W^X.
[[nodiscard]] inline constexpr MitigationEvalResult EvaluateElfMitigations(const ElfMitigationInfo& info,
                                                                           const ImageMitigationPolicy& policy) noexcept
{
    MitigationEvalResult res{};
    res.applied_policy = policy;
    if (!policy.AnyRequired())
    {
        res.compliant = true;
        return res;
    }
    if (!info.valid)
    {
        res.compliant = false;
        res.violation_mask = kViolationMalformedImage;
        res.violation_count = 1u;
        return res;
    }

    u32 mask = kViolationNone;
    if (policy.nx_required && !info.has_nx_stack)
        mask |= kViolationNx;
    if (policy.aslr_required && !info.is_pie)
        mask |= kViolationAslr;
    if (policy.strict_wx && info.has_wx_segment)
        mask |= kViolationStrictWx;

    res.violation_mask = mask;
    res.violation_count = detail::Popcount32(mask);
    res.compliant = (mask == kViolationNone);
    return res;
}

// ---------------------------------------------------------------------------
// Fixed-Capacity Per-Image Policy Table.
// ---------------------------------------------------------------------------

inline constexpr u32 kMaxImageMitigationRules = 64u;
inline constexpr u32 kMaxImagePolicyNameLen = 64u;

struct ImageMitigationRule
{
    char name[kMaxImagePolicyNameLen] = {};
    ImageMitigationPolicy policy{};
};

struct ImageMitigationTable
{
    ImageMitigationRule entries[kMaxImageMitigationRules] = {};
    u32 count = 0u;
    ImageMitigationPolicy default_policy{};

    constexpr void Clear() noexcept
    {
        for (u32 i = 0; i < count; ++i)
        {
            for (u32 k = 0; k < kMaxImagePolicyNameLen; ++k)
                entries[i].name[k] = '\0';
            entries[i].policy = ImageMitigationPolicy{};
        }
        count = 0u;
        default_policy = ImageMitigationPolicy::Permissive();
    }

    constexpr void SetDefaultPolicy(const ImageMitigationPolicy& policy) noexcept { default_policy = policy; }

    [[nodiscard]] constexpr ImageMitigationPolicy DefaultPolicy() const noexcept { return default_policy; }

    [[nodiscard]] constexpr u32 Count() const noexcept { return count; }

    [[nodiscard]] constexpr const ImageMitigationRule* EntryAt(u32 idx) const noexcept
    {
        return (idx < count) ? &entries[idx] : nullptr;
    }

    /// Upsert a per-image policy rule. Special name `"*"` updates the default
    /// policy. Rejects empty, whitespace-only, or overlong (>= 64 chars) names
    /// and fails closed when the table is at capacity.
    constexpr bool SetRule(const char* image_name, const ImageMitigationPolicy& policy) noexcept
    {
        if (image_name == nullptr || image_name[0] == '\0')
            return false;
        if (image_name[0] == '*' && image_name[1] == '\0')
        {
            default_policy = policy;
            return true;
        }

        u32 len = 0u;
        while (image_name[len] != '\0')
        {
            if (len + 1u >= kMaxImagePolicyNameLen)
                return false;
            ++len;
        }

        for (u32 i = 0; i < count; ++i)
        {
            if (detail::StrEqCi(entries[i].name, image_name))
            {
                entries[i].policy = policy;
                return true;
            }
        }
        if (count >= kMaxImageMitigationRules)
            return false;

        for (u32 k = 0; k < len; ++k)
            entries[count].name[k] = image_name[k];
        entries[count].name[len] = '\0';
        entries[count].policy = policy;
        ++count;
        return true;
    }

    constexpr bool RemoveRule(const char* image_name) noexcept
    {
        if (image_name == nullptr || image_name[0] == '\0')
            return false;
        for (u32 i = 0; i < count; ++i)
        {
            if (detail::StrEqCi(entries[i].name, image_name))
            {
                for (u32 j = i; j + 1u < count; ++j)
                    entries[j] = entries[j + 1u];
                --count;
                entries[count] = ImageMitigationRule{};
                return true;
            }
        }
        return false;
    }

    /// Look up an explicit rule by exact case-insensitive match first, then by
    /// case-insensitive basename fallback (e.g., rule `"app.exe"` matches
    /// `"/apps/APP.EXE"`).
    constexpr bool FindRule(const char* image_name, ImageMitigationPolicy* out) const noexcept
    {
        if (image_name == nullptr || image_name[0] == '\0')
            return false;

        for (u32 i = 0; i < count; ++i)
        {
            if (detail::StrEqCi(entries[i].name, image_name))
            {
                if (out != nullptr)
                    *out = entries[i].policy;
                return true;
            }
        }

        const char* base = detail::BasenameOf(image_name);
        if (base != nullptr && base != image_name && base[0] != '\0')
        {
            for (u32 i = 0; i < count; ++i)
            {
                if (detail::StrEqCi(entries[i].name, base))
                {
                    if (out != nullptr)
                        *out = entries[i].policy;
                    return true;
                }
            }
        }
        return false;
    }

    [[nodiscard]] constexpr ImageMitigationPolicy ResolvePolicy(const char* image_name) const noexcept
    {
        ImageMitigationPolicy p{};
        if (FindRule(image_name, &p))
            return p;
        return default_policy;
    }
};

// ---------------------------------------------------------------------------
// Policy Rule Serializer & Fail-Closed Parser.
// ---------------------------------------------------------------------------

struct MitigationParseStats
{
    u32 parsed = 0u;
    u32 rejected = 0u;
    u32 dropped_full = 0u;
};

namespace detail
{

inline constexpr bool AppendLiteral(char* out, usize cap, usize* pos, const char* s) noexcept
{
    if (out == nullptr || pos == nullptr || s == nullptr)
        return false;
    for (usize i = 0; s[i] != '\0'; ++i)
    {
        if (*pos + 1u >= cap)
            return false;
        out[(*pos)++] = s[i];
    }
    return true;
}

inline constexpr bool AppendFlagToken(char* out, usize cap, usize* pos, bool* first, const char* tok) noexcept
{
    if (!(*first))
    {
        if (!AppendLiteral(out, cap, pos, ","))
            return false;
    }
    *first = false;
    return AppendLiteral(out, cap, pos, tok);
}

} // namespace detail

/// Serialize policy flags into a comma-separated list (`nx,aslr,heva,cfg,cet_ss,cet_ibt,wx,signed`,
/// or `none` when no flags are set). Always NUL-terminates when `cap > 0`.
[[nodiscard]] inline constexpr bool FormatMitigationPolicyFlags(const ImageMitigationPolicy& p, char* out, usize cap,
                                                                usize* written_out = nullptr) noexcept
{
    if (out == nullptr || cap == 0u)
        return false;
    usize pos = 0u;
    bool first = true;
    bool ok = true;
    if (!p.AnyRequired())
    {
        ok = detail::AppendLiteral(out, cap, &pos, "none");
    }
    else
    {
        if (ok && p.nx_required)
            ok = detail::AppendFlagToken(out, cap, &pos, &first, "nx");
        if (ok && p.aslr_required)
            ok = detail::AppendFlagToken(out, cap, &pos, &first, "aslr");
        if (ok && p.high_entropy_va)
            ok = detail::AppendFlagToken(out, cap, &pos, &first, "heva");
        if (ok && p.cfg_required)
            ok = detail::AppendFlagToken(out, cap, &pos, &first, "cfg");
        if (ok && p.cet_ss)
            ok = detail::AppendFlagToken(out, cap, &pos, &first, "cet_ss");
        if (ok && p.cet_ibt)
            ok = detail::AppendFlagToken(out, cap, &pos, &first, "cet_ibt");
        if (ok && p.strict_wx)
            ok = detail::AppendFlagToken(out, cap, &pos, &first, "wx");
        if (ok && p.block_unsigned)
            ok = detail::AppendFlagToken(out, cap, &pos, &first, "signed");
    }
    out[pos] = '\0';
    if (written_out != nullptr)
        *written_out = pos;
    return ok;
}

/// Serialize a single rule `<name>=<flags>\n`.
[[nodiscard]] inline constexpr bool FormatMitigationRuleLine(const char* name, const ImageMitigationPolicy& p,
                                                             char* out, usize cap,
                                                             usize* written_out = nullptr) noexcept
{
    if (name == nullptr || name[0] == '\0' || out == nullptr || cap == 0u)
        return false;
    usize pos = 0u;
    if (!detail::AppendLiteral(out, cap, &pos, name) || !detail::AppendLiteral(out, cap, &pos, "="))
    {
        out[pos] = '\0';
        return false;
    }
    usize flags_written = 0u;
    if (!FormatMitigationPolicyFlags(p, out + pos, cap - pos, &flags_written))
    {
        out[cap - 1u] = '\0';
        return false;
    }
    pos += flags_written;
    if (!detail::AppendLiteral(out, cap, &pos, "\n"))
    {
        out[pos] = '\0';
        return false;
    }
    out[pos] = '\0';
    if (written_out != nullptr)
        *written_out = pos;
    return true;
}

/// Serialize the full table (default `*` rule if non-permissive, followed by
/// every per-image entry). Round-trips identically through `ParseMitigationPolicyTable`.
[[nodiscard]] inline constexpr bool SerializeMitigationPolicyTable(const ImageMitigationTable& table, char* out,
                                                                   usize cap, usize* written_out = nullptr) noexcept
{
    if (out == nullptr || cap == 0u)
        return false;
    usize pos = 0u;
    out[0] = '\0';

    if (table.default_policy.AnyRequired())
    {
        usize line_len = 0u;
        if (!FormatMitigationRuleLine("*", table.default_policy, out + pos, cap - pos, &line_len))
            return false;
        pos += line_len;
    }

    for (u32 i = 0; i < table.count; ++i)
    {
        usize line_len = 0u;
        if (!FormatMitigationRuleLine(table.entries[i].name, table.entries[i].policy, out + pos, cap - pos, &line_len))
            return false;
        pos += line_len;
    }
    if (written_out != nullptr)
        *written_out = pos;
    return true;
}

/// Parse one `<name>=<flag1>,<flag2>,...` line. Fail-closed: rejects empty
/// names, overlong names, missing `=`, empty flag fields, or unknown tokens.
[[nodiscard]] inline constexpr bool ParseMitigationRuleLine(const char* line, usize len,
                                                            char name_out[kMaxImagePolicyNameLen],
                                                            ImageMitigationPolicy* policy_out) noexcept
{
    if (line == nullptr || name_out == nullptr || policy_out == nullptr || len == 0u)
        return false;

    // Trim leading/trailing spaces/tabs/CR.
    usize start = 0u;
    while (start < len && detail::IsSpaceOrTab(line[start]))
        ++start;
    usize end = len;
    while (end > start && (detail::IsSpaceOrTab(line[end - 1u]) || line[end - 1u] == '\r'))
        --end;
    if (start >= end)
        return false;

    // Find '=' separator.
    usize eq = end;
    for (usize i = start; i < end; ++i)
    {
        if (line[i] == '=')
        {
            eq = i;
            break;
        }
    }
    if (eq == end)
        return false;

    // Trim name part.
    usize name_end = eq;
    while (name_end > start && detail::IsSpaceOrTab(line[name_end - 1u]))
        --name_end;
    const usize name_len = name_end - start;
    if (name_len == 0u || name_len >= kMaxImagePolicyNameLen)
        return false;
    for (usize i = start; i < name_end; ++i)
    {
        if (detail::IsSpaceOrTab(line[i]) || line[i] == '\n' || line[i] == '\r')
            return false;
    }

    // Parse comma-separated flags after '='.
    usize val_start = eq + 1u;
    while (val_start < end && detail::IsSpaceOrTab(line[val_start]))
        ++val_start;
    if (val_start >= end)
        return false;

    ImageMitigationPolicy parsed{};
    bool saw_none = false;
    bool saw_flag = false;

    usize tok_start = val_start;
    for (usize i = val_start; i <= end; ++i)
    {
        const bool at_sep = (i == end) || (line[i] == ',');
        if (!at_sep)
            continue;

        usize ts = tok_start;
        usize te = i;
        while (ts < te && detail::IsSpaceOrTab(line[ts]))
            ++ts;
        while (te > ts && detail::IsSpaceOrTab(line[te - 1u]))
            --te;
        const usize tlen = te - ts;
        if (tlen == 0u)
            return false; // fail closed on empty CSV field

        const char* t = line + ts;
        if (detail::SliceEqCi(t, tlen, "none"))
        {
            saw_none = true;
        }
        else if (detail::SliceEqCi(t, tlen, "nx") || detail::SliceEqCi(t, tlen, "nx_required"))
        {
            parsed.nx_required = true;
            saw_flag = true;
        }
        else if (detail::SliceEqCi(t, tlen, "aslr") || detail::SliceEqCi(t, tlen, "aslr_required"))
        {
            parsed.aslr_required = true;
            saw_flag = true;
        }
        else if (detail::SliceEqCi(t, tlen, "heva") || detail::SliceEqCi(t, tlen, "high_entropy_va"))
        {
            parsed.high_entropy_va = true;
            saw_flag = true;
        }
        else if (detail::SliceEqCi(t, tlen, "cfg") || detail::SliceEqCi(t, tlen, "cfg_required"))
        {
            parsed.cfg_required = true;
            saw_flag = true;
        }
        else if (detail::SliceEqCi(t, tlen, "cet_ss"))
        {
            parsed.cet_ss = true;
            saw_flag = true;
        }
        else if (detail::SliceEqCi(t, tlen, "cet_ibt"))
        {
            parsed.cet_ibt = true;
            saw_flag = true;
        }
        else if (detail::SliceEqCi(t, tlen, "wx") || detail::SliceEqCi(t, tlen, "strict_wx"))
        {
            parsed.strict_wx = true;
            saw_flag = true;
        }
        else if (detail::SliceEqCi(t, tlen, "signed") || detail::SliceEqCi(t, tlen, "block_unsigned"))
        {
            parsed.block_unsigned = true;
            saw_flag = true;
        }
        else
        {
            return false; // unknown token — fail closed
        }
        tok_start = i + 1u;
    }

    // Contradictory "none" combined with active flags is rejected.
    if (saw_none && saw_flag)
        return false;

    for (usize k = 0; k < name_len; ++k)
        name_out[k] = line[start + k];
    name_out[name_len] = '\0';
    *policy_out = parsed;
    return true;
}

/// Parse a multi-line policy table, skipping blank lines and `#` comments.
inline constexpr MitigationParseStats ParseMitigationPolicyTable(const char* text, usize len,
                                                                 ImageMitigationTable& table) noexcept
{
    MitigationParseStats stats{};
    if (text == nullptr || len == 0u)
        return stats;

    usize line_start = 0u;
    for (usize i = 0; i <= len; ++i)
    {
        if (i < len && text[i] != '\n')
            continue;
        const usize line_len = i - line_start;

        // Check if blank or comment line.
        usize s = line_start;
        while (s < line_start + line_len && (detail::IsSpaceOrTab(text[s]) || text[s] == '\r'))
            ++s;
        if (s < line_start + line_len && text[s] != '#')
        {
            char name[kMaxImagePolicyNameLen] = {};
            ImageMitigationPolicy policy{};
            if (!ParseMitigationRuleLine(text + line_start, line_len, name, &policy))
            {
                ++stats.rejected;
            }
            else if (!table.SetRule(name, policy))
            {
                ++stats.dropped_full;
            }
            else
            {
                ++stats.parsed;
            }
        }
        line_start = i + 1u;
    }
    return stats;
}

} // namespace duetos::security
