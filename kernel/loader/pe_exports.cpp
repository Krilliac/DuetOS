/*
 * DuetOS — PE Export Address Table parser: implementation.
 *
 * Companion to pe_exports.h — see there for the public API
 * (`PeParseExports`, `PeExportLookupName`).
 *
 * WHAT
 *   Walks a PE's IMAGE_EXPORT_DIRECTORY and produces three
 *   parallel arrays the resolver uses: name-table, ordinal-
 *   table, EAT (RVAs). Distinguishes own-module entries from
 *   forwarders (`Dll.Func` / `Dll.#N` strings inside .edata).
 *
 * HOW
 *   `LeU16/32` byte-level readers (no packed-struct casts);
 *   header offsets hand-coded rather than pulled from <winnt.h>
 *   to keep the kernel self-contained. `PeExportLookupName` is
 *   a binary search over the (sorted) name table.
 */

#include "loader/pe_exports.h"

#include "arch/x86_64/serial.h"
#include "log/klog.h"
#include "util/string.h"

namespace duetos::core
{

namespace
{

// ---- byte-level readers --------------------------------------------------
// Same contract as pe_loader.cpp's LE* helpers. PE Export
// Directory fields are 4-byte aligned on disk but we still read
// through u8 so an unaligned file pointer can't trap.
inline u16 LeU16(const u8* p)
{
    return u16(p[0]) | (u16(p[1]) << 8);
}
inline u32 LeU32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}
// ---- PE header constants we need for EAT parsing ------------------------
// These duplicate a handful of constants from pe_loader.cpp's
// anon namespace. Deliberately re-declared locally so the EAT
// parser stays usable without dragging in the full loader.
constexpr u16 kDosMagic = 0x5A4D;
constexpr u32 kPeSignature = 0x00004550;
constexpr u16 kMachineAmd64 = 0x8664;
constexpr u16 kMachineI386 = 0x014C;
constexpr u16 kOptMagicPe32Plus = 0x020B;
constexpr u16 kOptMagicPe32 = 0x010B;
constexpr u64 kFileHeaderSize = 20;
constexpr u64 kOptHeaderSizeOfImage = 56; // same offset in PE32 and PE32+
// PE32+ offsets (used when OptHdrMagic == 0x020B).
constexpr u64 kOptHeaderNumberOfRvaAndSizesPe32Plus = 108;
constexpr u64 kOptHeaderDataDirectoriesPe32Plus = 112;
// PE32 offsets (used when OptHdrMagic == 0x010B). Shifted by -16
// because PE32's stack/heap reserve/commit are u32 instead of u64.
constexpr u64 kOptHeaderNumberOfRvaAndSizesPe32 = 92;
constexpr u64 kOptHeaderDataDirectoriesPe32 = 96;
constexpr u64 kDataDirEntrySize = 8; // RVA + Size
constexpr u64 kSectionHeaderSize = 40;
constexpr u64 kSectionHeaderVirtualSize = 8;
constexpr u64 kSectionHeaderVirtualAddress = 12;
constexpr u64 kSectionHeaderSizeOfRawData = 16;
constexpr u64 kSectionHeaderPointerToRawData = 20;

// Export Directory is Data Directory index 0 (PE spec).
constexpr u64 kDirEntryExport = 0;

/*
 * IMAGE_EXPORT_DIRECTORY layout (40 bytes, PE32+):
 *
 *   0x00  u32 Characteristics
 *   0x04  u32 TimeDateStamp
 *   0x08  u16 MajorVersion
 *   0x0A  u16 MinorVersion
 *   0x0C  u32 Name                  (RVA of DLL name NUL-string)
 *   0x10  u32 Base                  (ordinal base)
 *   0x14  u32 NumberOfFunctions     (EAT size)
 *   0x18  u32 NumberOfNames         (ENT/EOT size)
 *   0x1C  u32 AddressOfFunctions    (RVA of u32[NumberOfFunctions] — EAT)
 *   0x20  u32 AddressOfNames        (RVA of u32[NumberOfNames]     — ENT)
 *   0x24  u32 AddressOfNameOrdinals (RVA of u16[NumberOfNames]     — EOT,
 *                                    biased: absolute ord = base + entry)
 */
constexpr u64 kExpDirName = 0x0C;
constexpr u64 kExpDirBase = 0x10;
constexpr u64 kExpDirNumberOfFunctions = 0x14;
constexpr u64 kExpDirNumberOfNames = 0x18;
constexpr u64 kExpDirAddressOfFunctions = 0x1C;
constexpr u64 kExpDirAddressOfNames = 0x20;
constexpr u64 kExpDirAddressOfOrdinals = 0x24;
constexpr u64 kExpDirSize = 0x28; // 40 bytes

// Max string length we will scan through when returning a
// borrowed C string. 512 is generous: real export names top out
// around 200 chars even for C++-mangled templates in MSVCP140.
constexpr u64 kMaxExportStringLen = 512;

// Walk an RVA back to a file offset using the section table.
// Returns u64(-1) on miss. Duplicated here so the EAT parser is
// independent of pe_loader.cpp; swapping to a shared helper is
// one rename when we consolidate in a later slice.
struct PeHeaderShape
{
    u64 opt_base;
    u16 opt_header_size;
    u64 section_base;
    u16 section_count;
    u32 num_rva_and_sizes;
    bool is_pe32;
    u64 data_dir_offset;
    u32 size_of_image;
    // Carried so RvaToFile can bound the (attacker-controlled)
    // section table against the file buffer without threading an
    // extra parameter through every call site.
    u64 file_len;
};

bool ParsePeShape(const u8* file, u64 file_len, PeHeaderShape& out)
{
    if (file == nullptr || file_len < 0x40)
        return false;
    out.file_len = file_len;
    if (LeU16(file) != kDosMagic)
        return false;
    const u32 e_lfanew = LeU32(file + 0x3C);
    if (u64(e_lfanew) + 4 + kFileHeaderSize > file_len)
        return false;
    if (LeU32(file + e_lfanew) != kPeSignature)
        return false;
    const u8* fh = file + e_lfanew + 4;
    {
        const u16 machine = LeU16(fh + 0);
        if (machine != kMachineAmd64 && machine != kMachineI386)
            return false;
    }
    out.section_count = LeU16(fh + 2);
    out.opt_header_size = LeU16(fh + 16);
    out.opt_base = u64(e_lfanew) + 4 + kFileHeaderSize;
    if (out.opt_base + out.opt_header_size > file_len)
        return false;
    // A declared SizeOfOptionalHeader < 2 (or == 0) slips past the
    // bound above when opt_base sits at EOF, then LeU16(opt) reads
    // off the end. Require the header to physically hold at least
    // the 2-byte magic before touching it — the PE fuzzer hits
    // this as a heap-buffer-overflow on a truncated image.
    if (out.opt_header_size < 2)
        return false;
    const u8* opt = file + out.opt_base;
    const u16 opt_magic = LeU16(opt);
    u64 n_rva_off = 0;
    if (opt_magic == kOptMagicPe32Plus)
    {
        out.is_pe32 = false;
        n_rva_off = kOptHeaderNumberOfRvaAndSizesPe32Plus;
        out.data_dir_offset = kOptHeaderDataDirectoriesPe32Plus;
    }
    else if (opt_magic == kOptMagicPe32)
    {
        out.is_pe32 = true;
        n_rva_off = kOptHeaderNumberOfRvaAndSizesPe32;
        out.data_dir_offset = kOptHeaderDataDirectoriesPe32;
    }
    else
    {
        return false;
    }
    if (out.opt_header_size < n_rva_off + 4 || out.opt_header_size < kOptHeaderSizeOfImage + 4)
        return false;
    out.size_of_image = LeU32(opt + kOptHeaderSizeOfImage);
    if (out.size_of_image == 0)
        return false;
    out.num_rva_and_sizes = LeU32(opt + n_rva_off);
    out.section_base = out.opt_base + out.opt_header_size;
    const u64 sect_bytes = u64(out.section_count) * kSectionHeaderSize;
    if (out.section_base + sect_bytes > file_len)
        return false;
    return true;
}

u64 RvaToFile(const u8* file, const PeHeaderShape& h, u32 rva)
{
    if (file == nullptr)
        return ~u64(0); // mirror the pe_loader / dll_loader twins' guard
    for (u16 i = 0; i < h.section_count; ++i)
    {
        // section_count / section_base are attacker-controlled and
        // this runs from PeReport on rejected/truncated PEs, so
        // bound each 40-byte header against the file buffer before
        // reading it (heap-buffer-overflow otherwise). A header
        // past EOF means the rest of the contiguous table is too.
        const u64 sec_off = h.section_base + u64(i) * kSectionHeaderSize;
        if (sec_off + kSectionHeaderSize > h.file_len)
            return ~u64(0);
        const u8* sec = file + sec_off;
        const u32 va = LeU32(sec + kSectionHeaderVirtualAddress);
        const u32 raw_size = LeU32(sec + kSectionHeaderSizeOfRawData);
        const u32 virt_size = LeU32(sec + kSectionHeaderVirtualSize);
        const u32 extent = raw_size > virt_size ? raw_size : virt_size;
        // Subtractive bound: a hostile section with va near
        // UINT32_MAX and a non-zero extent would wrap `va + extent`
        // past zero and bracket every RVA. Mirrors the guard in
        // pe_loader.cpp's RvaToFile.
        if (rva >= va && extent > 0 && rva - va < extent)
        {
            const u32 raw_off = LeU32(sec + kSectionHeaderPointerToRawData);
            return u64(raw_off) + u64(rva - va);
        }
    }
    return ~u64(0);
}

// The part of the header shape RvaToFile needs, as PeParseExports validated it.
PeHeaderShape ParsedShape(const PeExports& exp)
{
    PeHeaderShape h{};
    h.section_base = exp.section_base;
    h.section_count = exp.section_count;
    h.file_len = exp.file_len;
    return h;
}

// Return a validated borrowed C string at `file[off..]`, or
// nullptr if no NUL appears within kMaxExportStringLen bytes.
const char* CStringAt(const u8* file, u64 file_len, u64 off)
{
    if (off >= file_len)
        return nullptr;
    const u64 cap = (file_len - off) < kMaxExportStringLen ? (file_len - off) : kMaxExportStringLen;
    for (u64 i = 0; i < cap; ++i)
    {
        if (file[off + i] == 0)
            return reinterpret_cast<const char*>(file + off);
    }
    return nullptr;
}

} // namespace

const char* PeExportStatusName(PeExportStatus s)
{
    switch (s)
    {
    case PeExportStatus::Ok:
        return "Ok";
    case PeExportStatus::HeaderParseFailed:
        return "HeaderParseFailed";
    case PeExportStatus::NoExportDirectory:
        return "NoExportDirectory";
    case PeExportStatus::BadDirectoryRva:
        return "BadDirectoryRva";
    case PeExportStatus::BadNameRva:
        return "BadNameRva";
    case PeExportStatus::BadArrayRva:
        return "BadArrayRva";
    case PeExportStatus::TooManyExports:
        return "TooManyExports";
    default:
        KLOG_ONCE_WARN("loader/pe_exports", "PeExportStatusName: unrecognised status");
        return "?";
    }
}

PeExportStatus PeParseExports(const u8* file, u64 file_len, PeExports& out)
{
    PeHeaderShape h{};
    if (!ParsePeShape(file, file_len, h))
        return PeExportStatus::HeaderParseFailed;

    // Read data directory 0 (Export). The directory-array offset
    // varies between PE32 (offset 96) and PE32+ (offset 112) because
    // the four stack/heap-reserve/commit slots are u32 vs u64. The
    // shape parser pre-computes the correct offset.
    const u64 dir_bytes = u64(h.num_rva_and_sizes) * kDataDirEntrySize;
    if (h.data_dir_offset + dir_bytes > h.opt_header_size)
        return PeExportStatus::HeaderParseFailed;
    if (kDirEntryExport >= h.num_rva_and_sizes)
        return PeExportStatus::NoExportDirectory;
    const u8* opt = file + h.opt_base;
    const u32 dir_rva = LeU32(opt + h.data_dir_offset + kDirEntryExport * kDataDirEntrySize + 0);
    const u32 dir_size = LeU32(opt + h.data_dir_offset + kDirEntryExport * kDataDirEntrySize + 4);
    if (dir_rva == 0 || dir_size == 0)
        return PeExportStatus::NoExportDirectory;
    // Spec: the directory payload is at least 40 bytes (the
    // fixed IMAGE_EXPORT_DIRECTORY struct). A smaller dir_size
    // is malformed.
    if (dir_size < kExpDirSize || dir_rva > (~u32(0)) - dir_size)
        return PeExportStatus::BadDirectoryRva;

    const u64 dir_off = RvaToFile(file, h, dir_rva);
    if (dir_off == ~u64(0) || dir_off + kExpDirSize > file_len)
        return PeExportStatus::BadDirectoryRva;

    const u8* dir = file + dir_off;
    const u32 name_rva = LeU32(dir + kExpDirName);
    const u32 base_ord = LeU32(dir + kExpDirBase);
    const u32 n_funcs = LeU32(dir + kExpDirNumberOfFunctions);
    const u32 n_names = LeU32(dir + kExpDirNumberOfNames);
    const u32 funcs_rva = LeU32(dir + kExpDirAddressOfFunctions);
    const u32 names_rva = LeU32(dir + kExpDirAddressOfNames);
    const u32 ords_rva = LeU32(dir + kExpDirAddressOfOrdinals);

    if (n_funcs > kPeExportsMax || n_names > kPeExportsMax)
        return PeExportStatus::TooManyExports;

    // Each of the three arrays must land inside the file.
    // NumberOfFunctions == 0 is technically legal (an empty DLL)
    // — in that case we still return Ok, but every lookup will
    // miss. The array-offset check is skipped when the count is
    // 0 since funcs_rva may legitimately be 0 too.
    u64 funcs_off = 0;
    if (n_funcs != 0)
    {
        funcs_off = RvaToFile(file, h, funcs_rva);
        if (funcs_off == ~u64(0) || funcs_off + u64(n_funcs) * 4 > file_len)
            return PeExportStatus::BadArrayRva;
    }
    u64 names_off = 0;
    u64 ords_off = 0;
    if (n_names != 0)
    {
        names_off = RvaToFile(file, h, names_rva);
        ords_off = RvaToFile(file, h, ords_rva);
        if (names_off == ~u64(0) || names_off + u64(n_names) * 4 > file_len)
            return PeExportStatus::BadArrayRva;
        if (ords_off == ~u64(0) || ords_off + u64(n_names) * 2 > file_len)
            return PeExportStatus::BadArrayRva;
    }

    // DLL name: nice-to-have, but a missing/invalid name isn't
    // fatal — we just report nullptr for the DLL name.
    u64 name_off = ~u64(0);
    if (name_rva != 0)
    {
        const u64 off = RvaToFile(file, h, name_rva);
        if (off != ~u64(0))
            name_off = off;
    }

    out.file = file;
    out.file_len = file_len;
    out.base_ordinal = base_ord;
    out.num_funcs = n_funcs;
    out.num_names = n_names;
    out.funcs_file_off = funcs_off;
    out.names_file_off = names_off;
    out.ords_file_off = ords_off;
    out.name_file_off = name_off;
    out.export_dir_lo = dir_rva;
    out.export_dir_hi = dir_rva + dir_size;
    out.size_of_image = h.size_of_image;
    out.section_base = h.section_base;
    out.section_count = h.section_count;
    out.name_hash = PeDllNameHash(PeExportsDllName(out));
    return PeExportStatus::Ok;
}

const char* PeExportsDllName(const PeExports& exp)
{
    if (exp.name_file_off == ~u64(0))
        return nullptr;
    return CStringAt(exp.file, exp.file_len, exp.name_file_off);
}

// Given a name-table index (0..num_names-1), return the absolute
// ordinal the corresponding EOT entry points at. EOT values are
// 0-based indices into the EAT; adding base_ordinal yields the
// absolute ordinal the OS reports (what GetProcAddress compares
// against). Out-of-range indices fail gracefully.
static bool NameIdxToOrdinalIndex(const PeExports& exp, u32 name_idx, u32& out_eat_idx)
{
    if (name_idx >= exp.num_names)
        return false;
    const u16 eot = LeU16(exp.file + exp.ords_file_off + u64(name_idx) * 2);
    out_eat_idx = eot;
    return eot < exp.num_funcs;
}

// Populate `out` from EAT index `idx` + optional name. Name is
// nullptr when the EAT slot has no corresponding ENT entry
// (ordinal-only export).
static bool PopulateFromIndex(const PeExports& exp, u32 idx, const char* name, PeExport& out)
{
    if (idx >= exp.num_funcs)
        return false;
    const u32 rva = LeU32(exp.file + exp.funcs_file_off + u64(idx) * 4);
    if (rva == 0)
        return false; // PE spec: 0 = unused EAT slot.

    out.name = name;
    out.ordinal = exp.base_ordinal + idx;
    out.rva = rva;
    out.is_forwarder = false;
    out.forwarder = nullptr;

    if (rva >= exp.export_dir_lo && rva < exp.export_dir_hi)
    {
        // Forwarder -- the RVA lies inside the export directory,
        // which is how real DLLs encode "this export is an alias
        // for AnotherDll.ActualName". Reject malformed in-directory
        // RVAs instead of letting them fall through as code RVAs.
        const u64 off = RvaToFile(exp.file, ParsedShape(exp), rva);
        if (off == ~u64(0))
            return false;
        const char* fwd = CStringAt(exp.file, exp.file_len, off);
        if (fwd == nullptr)
            return false;
        out.is_forwarder = true;
        out.forwarder = fwd;
        return true;
    }
    // Non-forwarder export RVA must land strictly inside the mapped image
    // extent so base_va + rva can never escape into adjacent mappings or
    // loader-reserved VA regions (gm:s26:00).
    if (exp.size_of_image == 0 || rva >= exp.size_of_image)
        return false;
    return true;
}

bool PeExportAt(const PeExports& exp, u32 idx, PeExport& out)
{
    if (idx >= exp.num_funcs)
        return false;
    // Walk ENT to find a name for this EAT index. Worst-case O(num_names);
    // real DLLs keep num_names ~= num_funcs so this is fine at parse time.
    const char* name = nullptr;
    for (u32 n = 0; n < exp.num_names; ++n)
    {
        u32 eat_idx = 0;
        if (!NameIdxToOrdinalIndex(exp, n, eat_idx))
            continue;
        if (eat_idx == idx)
        {
            const u32 name_rva = LeU32(exp.file + exp.names_file_off + u64(n) * 4);
            const u64 off = RvaToFile(exp.file, ParsedShape(exp), name_rva);
            if (off != ~u64(0))
                name = CStringAt(exp.file, exp.file_len, off);
            break;
        }
    }
    return PopulateFromIndex(exp, idx, name, out);
}

bool PeExportLookupOrdinal(const PeExports& exp, u32 ordinal, PeExport& out)
{
    if (ordinal < exp.base_ordinal)
        return false;
    const u32 idx = ordinal - exp.base_ordinal;
    // Ordinal lookups don't need the ENT-side name attached —
    // the only field a real import resolver uses is rva (or
    // forwarder, populated from rva). Skip the O(num_names)
    // ENT walk that PeExportAt does and populate directly
    // from the EAT row. PeExportAt remains available for
    // callers (PeExportsReport) that actually want the name.
    return PopulateFromIndex(exp, idx, nullptr, out);
}

// 3-way compare two NUL-terminated strings. Returns <0/0/>0 in
// the lexicographic ordering convention. Treats both nullptr as
// equal so a malformed ENT slot doesn't crash the search.
int StrCmp3(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return (a == b) ? 0 : (a == nullptr ? -1 : 1);
    while (*a && *b)
    {
        const int da = static_cast<unsigned char>(*a);
        const int db = static_cast<unsigned char>(*b);
        if (da != db)
            return da - db;
        ++a;
        ++b;
    }
    return static_cast<unsigned char>(*a) - static_cast<unsigned char>(*b);
}

static constinit u64 g_name_lookups = 0;

u64 PeExportLookupNameCount()
{
    return __atomic_load_n(&g_name_lookups, __ATOMIC_RELAXED);
}

bool PeExportLookupName(const PeExports& exp, const char* name, PeExport& out)
{
    (void)__atomic_fetch_add(&g_name_lookups, 1, __ATOMIC_RELAXED);
    if (name == nullptr || exp.num_names == 0)
        return false;
    const PeHeaderShape h = ParsedShape(exp);
    // Binary search. The PE spec requires the Export Name Table
    // (ENT) to be name-sorted in ASCII order, paired index-for-
    // index with the Export Ordinal Table (EOT). An entry whose RVA
    // points nowhere is skipped: the next readable name stands in for
    // it. The skips of one lookup are bounded, because the file may be
    // hostile and GetProcAddress runs hundreds of lookups under a
    // spinlock (kernel/proc/process.cpp).
    constexpr u32 kMaxUnreadableNames = 64;
    u32 skips_left = kMaxUnreadableNames;
    auto load_name = [&](u32 idx) -> const char*
    {
        const u32 name_rva = LeU32(exp.file + exp.names_file_off + u64(idx) * 4);
        const u64 off = RvaToFile(exp.file, h, name_rva);
        if (off == ~u64(0))
            return nullptr;
        return CStringAt(exp.file, exp.file_len, off);
    };

    u32 lo = 0;
    u32 hi = exp.num_names;
    while (lo < hi)
    {
        const u32 mid = lo + (hi - lo) / 2;
        u32 at = mid;
        const char* cand = load_name(at);
        while (cand == nullptr && at + 1 < hi)
        {
            if (skips_left-- == 0)
                return false;
            cand = load_name(++at);
        }
        if (cand == nullptr)
        {
            hi = mid; // no readable name from here on
            continue;
        }
        const int cmp = StrCmp3(cand, name);
        if (cmp == 0)
        {
            u32 eat_idx = 0;
            if (!NameIdxToOrdinalIndex(exp, at, eat_idx))
                return false;
            return PopulateFromIndex(exp, eat_idx, cand, out);
        }
        if (cmp < 0)
            lo = at + 1;
        else
            hi = mid;
    }
    return false;
}

void PeExportsReport(const PeExports& exp)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;

    SerialWrite("  exports: dll=\"");
    const char* dll = PeExportsDllName(exp);
    SerialWrite(dll ? dll : "<unknown>");
    SerialWrite("\" base=");
    SerialWriteHex(exp.base_ordinal);
    SerialWrite(" nfunc=");
    SerialWriteHex(exp.num_funcs);
    SerialWrite(" nname=");
    SerialWriteHex(exp.num_names);
    SerialWrite("\n");

    if (exp.num_funcs == 0)
        return;

    // Walk name-first so ordinal-only slots print without a
    // name (rather than scanning num_funcs slots for each of
    // num_names — same information, cheaper order).
    const u32 cap = exp.num_names < kPeExportsReportMax ? exp.num_names : kPeExportsReportMax;
    for (u32 n = 0; n < cap; ++n)
    {
        u32 eat_idx = 0;
        if (!NameIdxToOrdinalIndex(exp, n, eat_idx))
            continue;
        PeExport e{};
        if (!PeExportAt(exp, eat_idx, e))
            continue;
        SerialWrite("    [");
        SerialWriteHex(e.ordinal);
        SerialWrite("] ");
        SerialWrite(e.name ? e.name : "<ord>");
        if (e.is_forwarder)
        {
            SerialWrite(" -> forwarder=\"");
            SerialWrite(e.forwarder ? e.forwarder : "<bad>");
            SerialWrite("\"\n");
        }
        else
        {
            SerialWrite(" -> rva=");
            SerialWriteHex(e.rva);
            SerialWrite("\n");
        }
    }
    if (exp.num_names > cap)
    {
        SerialWrite("    (truncated at ");
        SerialWriteHex(cap);
        SerialWrite(" of ");
        SerialWriteHex(exp.num_names);
        SerialWrite(")\n");
    }
}

} // namespace duetos::core
