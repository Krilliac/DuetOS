#pragma once

#include "loader/pe_delay_import.h"
#include "loader/pe_import_limits.h"
#include "util/types.h"

/*
 * DuetOS security guard - what a PE image imports.
 *
 * Pure freestanding header (host-testable): no globals, no allocation, no
 * logging. guard.cpp turns the summary into a verdict.
 *
 * A PE over 16 MiB is loaded with only a 64 KiB header prefix in memory. The
 * import data of a normally linked program lies behind its code, far outside
 * that prefix, so the walk reads through a callback and never judges from the
 * prefix alone. It reads the import tables and names in pieces, not the whole
 * file, and its work has a ceiling (kPeImportMax* below): it runs before the
 * guard has decided anything, on the task that wants to start the program.
 *
 * The walk follows the loader (pe_loader.cpp ResolveImports and the
 * *FromMappedAs twins): same tables, same choice of name table, same limits
 * (loader/pe_import_limits.h).
 * Where the file alone does not show what the loader will find the summary
 * says `readable = false`, and the guard must not allow on it: an address
 * covered by two sections or by none, a table or a name that runs past its
 * section's file data, set reserved bits, a table longer than the loader's
 * limit, or more work than the ceiling.
 *
 * What the loader itself writes into the mapped image first (relocations, the
 * addresses it binds) is not followed here. It reports the names it bound
 * (PeImportNameMask again), and the guard judges the image once more when one
 * of them is not in this summary (guard.h GateBoundPeImports).
 *
 * Context: any the callback allows. Thread-safety: pure.
 */

namespace duetos::security
{

/// Read exactly `len` bytes at file offset `offset` into `dst`; false when it
/// cannot.
using PeImportReadFn = bool (*)(void* ctx, u64 offset, void* dst, u64 len);

struct PeImportSummary
{
    bool readable;        ///< every table was walked to its end
    bool is_dll;          ///< IMAGE_FILE_DLL is set
    u32 descriptor_count; ///< DLLs named by the import and delay-import tables
    u32 api_mask;         ///< bit i: a function whose name contains names[i] is imported
};

struct PeImportSource
{
    const u8* prefix; ///< the first `prefix_len` bytes of the file (all of it: whole image)
    u64 prefix_len;
    u64 file_len;
    PeImportReadFn read_at; ///< for bytes behind the prefix; null when the prefix is the file
    void* ctx;
    u8* scratch; ///< read-ahead buffer for read_at; not used without one
    u64 scratch_len;
};

namespace detail
{

// Ceilings for one walk, next to the ones in pe_import_limits.h. Far above
// what real programs need: of 186 installed ones over 8 MiB the hungriest
// read 3.1 MiB. The second one is for the search through the section headers,
// which every table entry and every name needs.
inline constexpr u64 kPeImportMaxFetchBytes = 16 * 1024 * 1024;
inline constexpr u32 kPeImportMaxSectionSteps = 4 * 1024 * 1024;
inline constexpr u32 kPeImportDescriptorBytes = 20;
inline constexpr u32 kPeImportNameBytes = 64; // longer than every name looked for
inline constexpr u32 kPeDirImport = 1;
inline constexpr u32 kPeDirDelayImport = 13;

inline u32 PeImpLe(const u8* p, u32 bytes)
{
    u32 v = 0;
    for (u32 i = 0; i < bytes; ++i)
        v |= static_cast<u32>(p[i]) << (8 * i);
    return v;
}

} // namespace detail

/// Bit i: the function name `name` contains names[i] (at most 32). Stops at
/// the NUL, or after `len` or detail::kPeImportNameBytes characters.
inline u32 PeImportNameMask(const char* name, u32 len, const char* const* names, u32 name_count)
{
    u32 mask = 0;
    u32 end = 0;
    while (end < len && end < detail::kPeImportNameBytes && name[end] != '\0')
        ++end;
    for (u32 n = 0; n < name_count && n < 32; ++n)
    {
        for (u32 at = 0; at < end; ++at)
        {
            u32 k = 0;
            while (names[n][k] != '\0' && at + k < end && name[at + k] == names[n][k])
                ++k;
            if (names[n][k] == '\0')
            {
                mask |= 1u << n;
                break;
            }
        }
    }
    return mask;
}

namespace detail
{

class PeImportWalker
{
  public:
    PeImportWalker(const PeImportSource& src, const char* const* names, u32 name_count)
        : m_src(src), m_names(names), m_nameCount(name_count)
    {
    }

    PeImportSummary Run()
    {
        PeImportSummary out{false, false, 0, 0};
        if (!ParseHeaders(&out))
            return out;
        if (!WalkImports(&out))
            return out;
        // Counting only: one import answers the question.
        if (m_nameCount == 0 && out.descriptor_count != 0)
        {
            out.readable = true;
            return out;
        }
        out.readable = WalkDelayImports(&out);
        return out;
    }

  private:
    // Tables and names lie apart and are read in turn: one window each, so
    // neither evicts the other.
    enum Window : u32
    {
        kTables = 0,
        kNames = 1,
        kWindows = 2,
    };

    bool Read(u64 offset, void* dst, u64 len, Window which)
    {
        if (offset > m_src.file_len || len > m_src.file_len - offset)
            return false;
        auto* out = static_cast<u8*>(dst);
        const u8* from = nullptr;
        if (offset <= m_src.prefix_len && len <= m_src.prefix_len - offset)
        {
            from = m_src.prefix + offset;
        }
        else
        {
            const u64 cap = m_src.scratch_len / kWindows;
            if (m_src.read_at == nullptr || m_src.scratch == nullptr || len > cap)
                return false;
            u8* buf = m_src.scratch + cap * which;
            if (offset < m_winOff[which] || offset + len > m_winOff[which] + m_winLen[which])
            {
                // Around the offset, not from it on: many linkers lay the
                // names out so that the walk goes to ever lower offsets.
                u64 back = cap / 2 < cap - len ? cap / 2 : cap - len;
                back = back < offset ? back : offset;
                const u64 start = offset - back;
                const u64 left = m_src.file_len - start;
                const u64 fetch = left < cap ? left : cap;
                m_winLen[which] = 0;
                if (fetch > kPeImportMaxFetchBytes - m_fetched)
                    return false;
                m_fetched += fetch;
                if (!m_src.read_at(m_src.ctx, start, buf, fetch))
                    return false;
                m_winOff[which] = start;
                m_winLen[which] = fetch;
            }
            from = buf + (offset - m_winOff[which]);
        }
        for (u64 i = 0; i < len; ++i)
            out[i] = from[i];
        return true;
    }

    bool Read32(u64 offset, u32* v)
    {
        u8 raw[4];
        if (!Read(offset, raw, sizeof(raw), kTables))
            return false;
        *v = PeImpLe(raw, 4);
        return true;
    }

    bool ParseHeaders(PeImportSummary* out)
    {
        u8 mz[2];
        u32 nt = 0;
        u8 head[24];
        if (!Read(0, mz, sizeof(mz), kTables) || mz[0] != 'M' || mz[1] != 'Z' || !Read32(0x3C, &nt) ||
            !Read(nt, head, sizeof(head), kTables))
            return false;
        if (head[0] != 'P' || head[1] != 'E' || head[2] != 0 || head[3] != 0)
            return false;
        m_sectionCount = PeImpLe(head + 6, 2);
        const u32 opt_size = PeImpLe(head + 20, 2);
        out->is_dll = (PeImpLe(head + 22, 2) & 0x2000u) != 0;
        m_opt = static_cast<u64>(nt) + sizeof(head);
        m_optSize = opt_size;
        m_sections = m_opt + opt_size;

        u8 opt[64];
        if (opt_size < sizeof(opt) || !Read(m_opt, opt, sizeof(opt), kTables))
            return false;
        const u32 magic = PeImpLe(opt, 2);
        if (magic != 0x10B && magic != 0x20B)
            return false;
        m_pe32 = magic == 0x10B;
        m_imageBase =
            m_pe32 ? PeImpLe(opt + 28, 4) : (static_cast<u64>(PeImpLe(opt + 28, 4)) << 32) | PeImpLe(opt + 24, 4);
        m_imageSize = PeImpLe(opt + 56, 4);
        m_dirs = m_pe32 ? 96 : 112;
        return m_optSize >= m_dirs && Read32(m_opt + m_dirs - 4, &m_dirCount);
    }

    // False: the headers cannot be read. An absent directory is rva 0.
    bool Directory(u32 index, u32* rva, u32* size)
    {
        *rva = 0;
        *size = 0;
        if (index >= m_dirCount || m_dirs + (index + 1) * 8 > m_optSize)
            return true;
        return Read32(m_opt + m_dirs + index * 8, rva) && Read32(m_opt + m_dirs + index * 8 + 4, size);
    }

    // Where the bytes at an address lie in the file.
    struct Place
    {
        u64 offset;
        u64 available;   // file data from there on that no other section covers
        bool zero_after; // the byte behind it is zero in memory
    };

    // False unless exactly one section covers the address.
    bool Locate(u64 rva, Place* out)
    {
        if (m_sectionCount > kPeImportMaxSectionSteps - m_sectionSteps)
            return false;
        m_sectionSteps += m_sectionCount;
        bool found = false;
        u64 backed = 0;     // bytes from `rva` to the end of its section's file data
        u64 mapped = 0;     // the same to the end of the section
        u64 next = ~u64{0}; // distance to the next section
        for (u32 i = 0; i < m_sectionCount; ++i)
        {
            u8 sec[40];
            if (!Read(m_sections + static_cast<u64>(i) * sizeof(sec), sec, sizeof(sec), kTables))
                return false;
            const u32 virt_size = PeImpLe(sec + 8, 4);
            const u32 va = PeImpLe(sec + 12, 4);
            const u32 raw_size = PeImpLe(sec + 16, 4);
            const u32 raw_off = PeImpLe(sec + 20, 4);
            const u32 extent = virt_size != 0 ? virt_size : raw_size;
            if (rva < va && extent != 0 && va - rva < next)
                next = va - rva;
            if (rva < va || rva - va >= extent)
                continue;
            if (found)
                return false;
            found = true;
            const u64 delta = rva - va;
            const u64 in_file = extent < raw_size ? extent : raw_size;
            if (delta >= in_file)
                return false; // zero-filled in memory, other bytes in the file
            out->offset = raw_off + delta;
            backed = in_file - delta;
            mapped = extent - delta;
        }
        out->available = backed < next ? backed : next;
        out->zero_after = backed < mapped && backed < next;
        return found;
    }

    bool ReadAt(u64 rva, void* dst, u64 len, Window which)
    {
        Place at{};
        return Locate(rva, &at) && len <= at.available && Read(at.offset, dst, len, which);
    }

    // One DLL's name table. `vc6` entries hold addresses, not RVAs.
    bool WalkFunctions(u32 table_rva, bool vc6, u32* mask)
    {
        const u32 entry_bytes = m_pe32 ? 4 : 8;
        for (u32 i = 0; i < loader::kPeMaxImportsPerDll; ++i)
        {
            u8 raw[8] = {};
            if (!ReadAt(static_cast<u64>(table_rva) + static_cast<u64>(i) * entry_bytes, raw, entry_bytes, kTables))
                return false;
            u64 entry = (static_cast<u64>(PeImpLe(raw + 4, 4)) << 32) | PeImpLe(raw, 4);
            if (entry == 0)
                return true;
            if (++m_functions > loader::kPeMaxImportsTotal)
                return false;
            if ((entry & (u64{1} << (m_pe32 ? 31 : 63))) != 0)
                continue; // by ordinal
            if (vc6 && !loader::delayimp::NormalizeVc6DelayThunkEntry(entry, m_pe32, m_imageBase, m_imageSize, entry))
                return false;
            if (entry > 0x7FFFFFFFu)
                return false; // reserved bits: must be zero
            // IMAGE_IMPORT_BY_NAME: a u16 hint, then the name.
            Place at{};
            if (!Locate(entry + 2, &at))
                return false;
            char name[kPeImportNameBytes];
            const u32 take =
                at.available < sizeof(name) ? static_cast<u32>(at.available) : static_cast<u32>(sizeof(name));
            if (!Read(at.offset, name, take, kNames))
                return false;
            u32 len = 0;
            while (len < take && name[len] != '\0')
                ++len;
            if (len == take && take < sizeof(name) && !at.zero_after)
                return false; // the loader reads on in the next section
            *mask |= PeImportNameMask(name, len, m_names, m_nameCount);
        }
        return false; // the loader stops here; the program would not
    }

    bool WalkImports(PeImportSummary* out)
    {
        u32 rva = 0;
        u32 size = 0;
        if (!Directory(kPeDirImport, &rva, &size))
            return false;
        if (rva == 0 || size == 0)
            return true;
        for (u32 d = 0; d < size / kPeImportDescriptorBytes; ++d)
        {
            if (d == loader::kPeMaxImportDescriptors)
                return false;
            u8 desc[kPeImportDescriptorBytes];
            if (!ReadAt(static_cast<u64>(rva) + d * kPeImportDescriptorBytes, desc, sizeof(desc), kTables))
                return false;
            const u32 lookup = PeImpLe(desc, 4);
            const u32 name = PeImpLe(desc + 12, 4);
            const u32 iat = PeImpLe(desc + 16, 4);
            if (lookup == 0 && name == 0 && iat == 0)
                break;
            ++out->descriptor_count;
            if (m_nameCount != 0 && !WalkFunctions(lookup != 0 ? lookup : iat, false, &out->api_mask))
                return false;
        }
        return true;
    }

    bool WalkDelayImports(PeImportSummary* out)
    {
        using namespace loader::delayimp;
        u32 rva = 0;
        u32 size = 0;
        if (!Directory(kPeDirDelayImport, &rva, &size))
            return false;
        if (rva == 0 || size == 0)
            return true;
        for (u32 d = 0; d < size / kDelayDescriptorSize; ++d)
        {
            if (d == kMaxDelayDescriptors)
                return false;
            u8 raw[kDelayDescriptorSize];
            if (!ReadAt(static_cast<u64>(rva) + d * kDelayDescriptorSize, raw, sizeof(raw), kTables))
                return false;
            DelayDescriptor desc{};
            DelayDescStatus status = ReadDelayDescriptor(raw, sizeof(raw), 0, 0, desc);
            if (status == DelayDescStatus::Terminator)
                break;
            const bool vc6 = status == DelayDescStatus::NotRvaForm;
            if (vc6)
            {
                DelayDescriptor as_rvas{};
                status = NormalizeVc6DelayDescriptor(desc, m_imageBase, m_imageSize, as_rvas);
                desc = as_rvas;
            }
            if (status != DelayDescStatus::Ok)
                return false;
            ++out->descriptor_count;
            if (m_nameCount != 0 && !WalkFunctions(desc.int_rva, vc6, &out->api_mask))
                return false;
        }
        return true;
    }

    const PeImportSource& m_src;
    const char* const* m_names;
    u32 m_nameCount;
    u64 m_winOff[kWindows] = {};
    u64 m_winLen[kWindows] = {};
    u64 m_fetched = 0;      // bytes read_at was asked for
    u32 m_sectionSteps = 0; // section headers looked at
    u32 m_functions = 0;    // over all descriptors
    u64 m_opt = 0;
    u64 m_sections = 0;
    u64 m_imageBase = 0;
    u64 m_imageSize = 0;
    u32 m_optSize = 0;
    u32 m_sectionCount = 0;
    u32 m_dirs = 0;
    u32 m_dirCount = 0;
    bool m_pe32 = false;
};

} // namespace detail

/// Walk the import and delay-import tables. With `name_count` 0 only DLLs are
/// counted. At most 32 names; each shorter than detail::kPeImportNameBytes.
inline PeImportSummary PeSummarizeImports(const PeImportSource& src, const char* const* names, u32 name_count)
{
    return detail::PeImportWalker(src, names, name_count).Run();
}

} // namespace duetos::security
