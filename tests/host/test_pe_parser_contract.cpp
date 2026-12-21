// tests/host/test_pe_parser_contract.cpp
//
// Hosted algorithmic contract tests for DuetOS's PE32 / PE32+ parser
// surfaces (Roadmap T10-04):
//   - kernel/loader/exec_meta_rust/src/lib.rs (pe_validate_prefix / pe_validate_image)
//   - kernel/loader/pe_loader.cpp (RvaToFile, ReadDataDir, ApplyRelocations)
//   - kernel/loader/pe_exports.cpp (PeParseExports, PeExportLookupName / Ordinal)
//   - userland/libs/common/pe_resources.h (duet_res_init / duet_res_find)
//
// Exercises PE32 (0x10B / i386) and PE32+ (0x20B / AMD64) header validation,
// section-bounds and wrap rejection, data-directory bounds, export-table
// binary/name/ordinal/forwarder lookup (including malformed-midpoint linear
// fallback), base-relocation block/entry decoding, and .rsrc three-level tree
// bounds on the host under ASan+UBSan without booting QEMU.

#include "host_test_helper.h"

#include "../../userland/libs/common/pe_resources.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace
{

using u8 = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;

constexpr u16 kDosMagic = 0x5A4Du;
constexpr u32 kPeSignature = 0x00004550u;
constexpr u16 kMachineI386 = 0x014Cu;
constexpr u16 kMachineAmd64 = 0x8664u;
constexpr u16 kOptMagicPe32 = 0x010Bu;
constexpr u16 kOptMagicPe32Plus = 0x020Bu;
constexpr u64 kPeUserMax = 0x00007FFFFFFFFFFFULL;
constexpr u32 kSectionHeaderSize = 40u;
constexpr u32 kPeExportsMax = 65536u;

inline u16 LeU16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | static_cast<u16>(static_cast<u16>(p[1]) << 8u));
}

inline u32 LeU32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

inline u64 LeU64(const u8* p)
{
    return static_cast<u64>(LeU32(p)) | (static_cast<u64>(LeU32(p + 4)) << 32u);
}

inline void PutLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

inline void PutLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

inline void PutLe64(u8* p, u64 v)
{
    PutLe32(p, static_cast<u32>(v & 0xFFFFFFFFULL));
    PutLe32(p + 4, static_cast<u32>(v >> 32u));
}

enum class PeContractStatus : u8
{
    Ok = 0,
    TooSmall = 1,
    BadDosMagic = 2,
    BadLfanewBounds = 3,
    BadNtSignature = 4,
    BadMachine = 5,
    NotPe32Plus = 6,
    SectionAlignUnsup = 7,
    FileAlignUnsup = 8,
    SectionCountZero = 9,
    OptHeaderOutOfBounds = 10,
    SectionOutOfBounds = 11,
    ImageBaseOutOfRange = 16,
};
static_assert(static_cast<u8>(PeContractStatus::ImageBaseOutOfRange) == 16u);

struct PeParsedImage
{
    u32 nt_base = 0;
    u16 section_count = 0;
    u16 opt_header_size = 0;
    u32 opt_base = 0;
    u32 image_size = 0;
    u32 entry_rva = 0;
    bool is_pe32 = false;
    u64 image_base = 0;
    u32 section_base = 0;
    u32 data_dir_offset = 0;
    u32 number_of_rva_and_sizes = 0;
};

PeContractStatus ValidatePeImage(const u8* buf, u64 len, PeParsedImage& out)
{
    out = PeParsedImage{};
    if (buf == nullptr || len < 0x40ULL)
        return PeContractStatus::TooSmall;
    if (LeU16(buf) != kDosMagic)
        return PeContractStatus::BadDosMagic;

    const u32 lfanew = LeU32(buf + 0x3Cu);
    if (static_cast<u64>(lfanew) + 24ULL > len)
        return PeContractStatus::BadLfanewBounds;
    if (LeU32(buf + lfanew) != kPeSignature)
        return PeContractStatus::BadNtSignature;

    const u32 file_hdr = lfanew + 4u;
    const u16 machine = LeU16(buf + file_hdr);
    if (machine != kMachineAmd64 && machine != kMachineI386)
        return PeContractStatus::BadMachine;

    out.nt_base = lfanew;
    out.section_count = LeU16(buf + file_hdr + 2u);
    if (out.section_count == 0u)
        return PeContractStatus::SectionCountZero;

    out.opt_header_size = LeU16(buf + file_hdr + 16u);
    out.opt_base = lfanew + 24u;
    if (out.opt_header_size < 2u || static_cast<u64>(out.opt_base) + 2ULL > len)
        return PeContractStatus::OptHeaderOutOfBounds;

    const u16 magic = LeU16(buf + out.opt_base);
    u32 img_base_off = 0u;
    u32 n_rva_off = 0u;
    if (magic == kOptMagicPe32Plus)
    {
        if (machine != kMachineAmd64)
            return PeContractStatus::BadMachine;
        out.is_pe32 = false;
        img_base_off = 24u;
        n_rva_off = 108u;
        out.data_dir_offset = 112u;
    }
    else if (magic == kOptMagicPe32)
    {
        if (machine != kMachineI386)
            return PeContractStatus::BadMachine;
        out.is_pe32 = true;
        img_base_off = 28u;
        n_rva_off = 92u;
        out.data_dir_offset = 96u;
    }
    else
    {
        return PeContractStatus::NotPe32Plus;
    }

    const u64 opt_end = static_cast<u64>(out.opt_base) + static_cast<u64>(out.opt_header_size);
    if (out.opt_header_size < static_cast<u16>(n_rva_off + 4u) || opt_end > len)
        return PeContractStatus::OptHeaderOutOfBounds;

    const u32 sec_align = LeU32(buf + out.opt_base + 32u);
    if (sec_align != 4096u)
        return PeContractStatus::SectionAlignUnsup;
    const u32 file_align = LeU32(buf + out.opt_base + 36u);
    if (file_align != 512u && file_align != 1024u && file_align != 2048u && file_align != 4096u)
        return PeContractStatus::FileAlignUnsup;

    out.image_base = out.is_pe32 ? static_cast<u64>(LeU32(buf + out.opt_base + img_base_off))
                                 : LeU64(buf + out.opt_base + img_base_off);
    out.entry_rva = LeU32(buf + out.opt_base + 16u);
    out.image_size = LeU32(buf + out.opt_base + 56u);
    out.number_of_rva_and_sizes = LeU32(buf + out.opt_base + n_rva_off);

    const u64 dd_bytes = static_cast<u64>(out.number_of_rva_and_sizes) * 8ULL;
    if (static_cast<u64>(out.opt_base) + static_cast<u64>(out.data_dir_offset) + dd_bytes > opt_end)
        return PeContractStatus::OptHeaderOutOfBounds;

    if (out.image_base > kPeUserMax)
        return PeContractStatus::ImageBaseOutOfRange;
    if (out.image_size > 0u && static_cast<u64>(out.image_size - 1u) > (kPeUserMax - out.image_base))
        return PeContractStatus::ImageBaseOutOfRange;

    out.section_base = out.opt_base + static_cast<u32>(out.opt_header_size);
    const u64 sec_table_end =
        static_cast<u64>(out.section_base) + static_cast<u64>(out.section_count) * kSectionHeaderSize;
    if (sec_table_end > len)
        return PeContractStatus::SectionOutOfBounds;

    for (u16 i = 0u; i < out.section_count; ++i)
    {
        const u64 sec = static_cast<u64>(out.section_base) + static_cast<u64>(i) * kSectionHeaderSize;
        const u32 raw_sz = LeU32(buf + sec + 16u);
        const u32 raw_off = LeU32(buf + sec + 20u);
        if (static_cast<u64>(raw_off) + static_cast<u64>(raw_sz) > len)
            return PeContractStatus::SectionOutOfBounds;
    }
    return PeContractStatus::Ok;
}

u64 RvaToFile(const u8* file, u64 file_len, const PeParsedImage& h, u32 rva)
{
    if (file == nullptr)
        return ~u64(0);
    for (u16 i = 0u; i < h.section_count; ++i)
    {
        const u64 sec_off = static_cast<u64>(h.section_base) + static_cast<u64>(i) * kSectionHeaderSize;
        if (sec_off + kSectionHeaderSize > file_len)
            return ~u64(0);
        const u8* sec = file + sec_off;
        const u32 virt_size = LeU32(sec + 8u);
        const u32 va = LeU32(sec + 12u);
        const u32 raw_size = LeU32(sec + 16u);
        const u32 extent = raw_size > virt_size ? raw_size : virt_size;
        if (rva >= va && extent > 0u && (rva - va) < extent)
        {
            const u32 raw_off = LeU32(sec + 20u);
            const u64 out_off = static_cast<u64>(raw_off) + static_cast<u64>(rva - va);
            return out_off < file_len ? out_off : ~u64(0);
        }
    }
    return ~u64(0);
}

struct PeDataDir
{
    u32 rva = 0;
    u32 size = 0;
};

PeDataDir ReadDataDir(const u8* file, u64 file_len, const PeParsedImage& h, u64 idx)
{
    if (file == nullptr || idx >= h.number_of_rva_and_sizes)
        return {};
    const u64 entry_off = static_cast<u64>(h.opt_base) + static_cast<u64>(h.data_dir_offset) + idx * 8ULL;
    if (entry_off + 8ULL > file_len)
        return {};
    if (static_cast<u64>(h.data_dir_offset) + idx * 8ULL + 8ULL > static_cast<u64>(h.opt_header_size))
        return {};
    return {LeU32(file + entry_off), LeU32(file + entry_off + 4u)};
}

const char* BoundedCString(const u8* file, u64 file_len, u64 off, u64 max_len = 512ULL)
{
    if (file == nullptr || off >= file_len)
        return nullptr;
    const u64 rem = file_len - off;
    const u64 cap = rem < max_len ? rem : max_len;
    for (u64 i = 0u; i < cap; ++i)
    {
        if (file[off + i] == 0u)
            return reinterpret_cast<const char*>(file + off);
    }
    return nullptr;
}

enum class ExportStatus : u8
{
    Ok = 0,
    HeaderParseFailed,
    NoExportDirectory,
    BadDirectoryRva,
    BadNameRva,
    BadArrayRva,
    TooManyExports,
};

struct ExportTable
{
    const u8* file = nullptr;
    u64 file_len = 0;
    PeParsedImage hdr{};
    u32 base_ordinal = 0;
    u32 num_funcs = 0;
    u32 num_names = 0;
    u64 funcs_off = 0;
    u64 names_off = 0;
    u64 ords_off = 0;
    u32 dir_lo = 0;
    u32 dir_hi = 0;
};

struct ResolvedExport
{
    const char* name = nullptr;
    u32 ordinal = 0;
    u32 rva = 0;
    bool is_forwarder = false;
    const char* forwarder = nullptr;
};

ExportStatus ParseExports(const u8* file, u64 file_len, ExportTable& out)
{
    out = ExportTable{};
    PeParsedImage h{};
    if (ValidatePeImage(file, file_len, h) != PeContractStatus::Ok)
        return ExportStatus::HeaderParseFailed;
    const PeDataDir dd = ReadDataDir(file, file_len, h, 0u);
    if (dd.rva == 0u || dd.size == 0u)
        return ExportStatus::NoExportDirectory;
    if (dd.size < 40u || static_cast<u64>(dd.rva) + static_cast<u64>(dd.size) > 0xFFFFFFFFULL)
        return ExportStatus::BadDirectoryRva;

    const u64 dir_off = RvaToFile(file, file_len, h, dd.rva);
    if (dir_off == ~u64(0) || dir_off + 40ULL > file_len)
        return ExportStatus::BadDirectoryRva;

    const u8* d = file + dir_off;
    const u32 dll_name_rva = LeU32(d + 0x0Cu);
    const u64 dll_name_off = RvaToFile(file, file_len, h, dll_name_rva);
    if (BoundedCString(file, file_len, dll_name_off) == nullptr)
        return ExportStatus::BadNameRva;

    const u32 n_funcs = LeU32(d + 0x14u);
    const u32 n_names = LeU32(d + 0x18u);
    if (n_funcs > kPeExportsMax || n_names > kPeExportsMax)
        return ExportStatus::TooManyExports;

    const u64 f_off = n_funcs ? RvaToFile(file, file_len, h, LeU32(d + 0x1Cu)) : 0u;
    const u64 nm_off = n_names ? RvaToFile(file, file_len, h, LeU32(d + 0x20u)) : 0u;
    const u64 ord_off = n_names ? RvaToFile(file, file_len, h, LeU32(d + 0x24u)) : 0u;
    if ((n_funcs && (f_off == ~u64(0) || f_off + static_cast<u64>(n_funcs) * 4ULL > file_len)) ||
        (n_names && (nm_off == ~u64(0) || nm_off + static_cast<u64>(n_names) * 4ULL > file_len)) ||
        (n_names && (ord_off == ~u64(0) || ord_off + static_cast<u64>(n_names) * 2ULL > file_len)))
    {
        return ExportStatus::BadArrayRva;
    }

    out.file = file;
    out.file_len = file_len;
    out.hdr = h;
    out.base_ordinal = LeU32(d + 0x10u);
    out.num_funcs = n_funcs;
    out.num_names = n_names;
    out.funcs_off = f_off;
    out.names_off = nm_off;
    out.ords_off = ord_off;
    out.dir_lo = dd.rva;
    out.dir_hi = dd.rva + dd.size;
    return ExportStatus::Ok;
}

bool PopulateExportSlot(const ExportTable& t, u32 eat_idx, const char* name, ResolvedExport& out)
{
    if (eat_idx >= t.num_funcs)
        return false;
    const u32 rva = LeU32(t.file + t.funcs_off + static_cast<u64>(eat_idx) * 4ULL);
    if (rva == 0u)
        return false;
    out = ResolvedExport{name, t.base_ordinal + eat_idx, rva, false, nullptr};
    if (rva >= t.dir_lo && rva < t.dir_hi)
    {
        const char* fwd = BoundedCString(t.file, t.file_len, RvaToFile(t.file, t.file_len, t.hdr, rva));
        if (fwd == nullptr)
            return false;
        out.is_forwarder = true;
        out.forwarder = fwd;
    }
    return true;
}

bool LookupExportByOrdinal(const ExportTable& t, u32 ordinal, ResolvedExport& out)
{
    if (ordinal < t.base_ordinal)
        return false;
    return PopulateExportSlot(t, ordinal - t.base_ordinal, nullptr, out);
}

bool LookupExportByName(const ExportTable& t, const char* want, ResolvedExport& out)
{
    if (want == nullptr || t.num_names == 0u)
        return false;
    auto name_at = [&](u32 idx) -> const char*
    {
        const u32 nrva = LeU32(t.file + t.names_off + static_cast<u64>(idx) * 4ULL);
        return BoundedCString(t.file, t.file_len, RvaToFile(t.file, t.file_len, t.hdr, nrva));
    };

    u32 lo = 0u;
    u32 hi = t.num_names;
    while (lo < hi)
    {
        const u32 mid = lo + (hi - lo) / 2u;
        const char* cand = name_at(mid);
        if (cand == nullptr)
        {
            for (u32 i = 0u; i < t.num_names; ++i)
            {
                const char* c = name_at(i);
                if (c != nullptr && std::strcmp(c, want) == 0)
                {
                    const u16 eat_idx = LeU16(t.file + t.ords_off + static_cast<u64>(i) * 2ULL);
                    return PopulateExportSlot(t, eat_idx, c, out);
                }
            }
            return false;
        }
        const int cmp = std::strcmp(cand, want);
        if (cmp == 0)
        {
            const u16 eat_idx = LeU16(t.file + t.ords_off + static_cast<u64>(mid) * 2ULL);
            return PopulateExportSlot(t, eat_idx, cand, out);
        }
        if (cmp < 0)
            lo = mid + 1u;
        else
            hi = mid;
    }
    return false;
}

bool ApplyBaseRelocations(const u8* file, u64 file_len, const PeParsedImage& h, std::vector<u8>& mapped_image,
                          u64 delta)
{
    const PeDataDir br = ReadDataDir(file, file_len, h, 5u);
    if (br.rva == 0u || br.size == 0u)
        return true;

    const u64 tbl_off = RvaToFile(file, file_len, h, br.rva);
    if (tbl_off == ~u64(0) || static_cast<u64>(br.size) > file_len - tbl_off)
        return false;

    const u64 end = tbl_off + static_cast<u64>(br.size);
    u64 cursor = tbl_off;
    while (cursor < end)
    {
        if (end - cursor < 8ULL)
            return false;
        const u32 page_rva = LeU32(file + cursor);
        const u32 block_sz = LeU32(file + cursor + 4u);
        if (page_rva == 0u && block_sz == 0u)
            break;
        if (block_sz < 8u || ((block_sz - 8u) % 2u) != 0u || static_cast<u64>(block_sz) > end - cursor)
            return false;

        const u32 count = (block_sz - 8u) / 2u;
        for (u32 i = 0u; i < count; ++i)
        {
            const u16 entry = LeU16(file + cursor + 8ULL + static_cast<u64>(i) * 2ULL);
            const u16 type = static_cast<u16>(entry >> 12u);
            const u16 offset = static_cast<u16>(entry & 0x0FFFu);
            if (type == 0u)
                continue;

            if (type == 3u)
            {
                if (!h.is_pe32)
                    return false;
                const u64 patch_rva = static_cast<u64>(page_rva) + static_cast<u64>(offset);
                if (patch_rva + 4ULL > h.image_size || patch_rva + 4ULL > mapped_image.size())
                    return false;
                const u32 cur = LeU32(mapped_image.data() + patch_rva);
                PutLe32(mapped_image.data() + patch_rva, static_cast<u32>(cur + static_cast<u32>(delta)));
            }
            else if (type == 10u)
            {
                if (h.is_pe32)
                    return false;
                const u64 patch_rva = static_cast<u64>(page_rva) + static_cast<u64>(offset);
                if (patch_rva + 8ULL > h.image_size || patch_rva + 8ULL > mapped_image.size())
                    return false;
                const u64 cur = LeU64(mapped_image.data() + patch_rva);
                PutLe64(mapped_image.data() + patch_rva, cur + delta);
            }
            else
            {
                return false;
            }
        }
        cursor += block_sz;
    }
    return true;
}

std::vector<u8> BuildSyntheticPe(bool is_pe32, u16 num_sections = 2u)
{
    std::vector<u8> img(0x4000u, 0u);
    PutLe16(img.data(), kDosMagic);
    PutLe32(img.data() + 0x3Cu, 0x80u);

    u8* nt = img.data() + 0x80u;
    PutLe32(nt, kPeSignature);
    PutLe16(nt + 4u, is_pe32 ? kMachineI386 : kMachineAmd64);
    PutLe16(nt + 6u, num_sections);
    const u16 opt_sz = is_pe32 ? 224u : 240u;
    PutLe16(nt + 20u, opt_sz);

    u8* opt = nt + 24u;
    PutLe16(opt, is_pe32 ? kOptMagicPe32 : kOptMagicPe32Plus);
    PutLe32(opt + 16u, 0x1000u); // AddressOfEntryPoint
    if (is_pe32)
    {
        PutLe32(opt + 28u, 0x00400000u); // ImageBase
        PutLe32(opt + 92u, 16u);         // NumberOfRvaAndSizes
    }
    else
    {
        PutLe64(opt + 24u, 0x0000000140000000ULL); // ImageBase
        PutLe32(opt + 108u, 16u);                  // NumberOfRvaAndSizes
    }
    PutLe32(opt + 32u, 4096u);   // SectionAlignment
    PutLe32(opt + 36u, 512u);    // FileAlignment
    PutLe32(opt + 56u, 0x4000u); // SizeOfImage
    PutLe32(opt + 60u, 0x400u);  // SizeOfHeaders

    u8* sec0 = opt + opt_sz;
    if (num_sections >= 1u)
    {
        std::memcpy(sec0, ".text", 5u);
        PutLe32(sec0 + 8u, 0x1000u);  // VirtualSize
        PutLe32(sec0 + 12u, 0x1000u); // VirtualAddress
        PutLe32(sec0 + 16u, 0x1000u); // SizeOfRawData
        PutLe32(sec0 + 20u, 0x1000u); // PointerToRawData
    }
    if (num_sections >= 2u)
    {
        u8* sec1 = sec0 + kSectionHeaderSize;
        std::memcpy(sec1, ".rdata", 6u);
        PutLe32(sec1 + 8u, 0x2000u);
        PutLe32(sec1 + 12u, 0x2000u);
        PutLe32(sec1 + 16u, 0x2000u);
        PutLe32(sec1 + 20u, 0x2000u);
    }
    return img;
}

void TestDosAndNtHeaderValidation()
{
    PeParsedImage parsed{};
    EXPECT_TRUE(ValidatePeImage(nullptr, 128u, parsed) == PeContractStatus::TooSmall);

    std::vector<u8> tiny(63u, 0u);
    EXPECT_TRUE(ValidatePeImage(tiny.data(), tiny.size(), parsed) == PeContractStatus::TooSmall);

    for (const bool pe32 : {false, true})
    {
        std::vector<u8> ok = BuildSyntheticPe(pe32);
        EXPECT_TRUE(ValidatePeImage(ok.data(), ok.size(), parsed) == PeContractStatus::Ok);
        EXPECT_EQ(parsed.is_pe32, pe32);
        EXPECT_EQ(parsed.data_dir_offset, pe32 ? 96u : 112u);
        EXPECT_EQ(parsed.entry_rva, 0x1000u);
    }

    {
        std::vector<u8> bad_mz = BuildSyntheticPe(false);
        bad_mz[0] = 'X';
        EXPECT_TRUE(ValidatePeImage(bad_mz.data(), bad_mz.size(), parsed) == PeContractStatus::BadDosMagic);
    }
    {
        std::vector<u8> bad_lfa = BuildSyntheticPe(false);
        PutLe32(bad_lfa.data() + 0x3Cu, 0xFFFFF000u);
        EXPECT_TRUE(ValidatePeImage(bad_lfa.data(), bad_lfa.size(), parsed) == PeContractStatus::BadLfanewBounds);
    }
    {
        std::vector<u8> bad_pe = BuildSyntheticPe(true);
        bad_pe[0x80u] = 'N';
        EXPECT_TRUE(ValidatePeImage(bad_pe.data(), bad_pe.size(), parsed) == PeContractStatus::BadNtSignature);
    }
    {
        std::vector<u8> bad_mach = BuildSyntheticPe(false);
        PutLe16(bad_mach.data() + 0x84u, 0xAA64u);
        EXPECT_TRUE(ValidatePeImage(bad_mach.data(), bad_mach.size(), parsed) == PeContractStatus::BadMachine);
    }
    {
        std::vector<u8> cross_mach = BuildSyntheticPe(true);
        PutLe16(cross_mach.data() + 0x84u, kMachineAmd64); // AMD64 machine + 0x10B PE32 magic
        EXPECT_TRUE(ValidatePeImage(cross_mach.data(), cross_mach.size(), parsed) == PeContractStatus::BadMachine);
    }
    {
        std::vector<u8> zero_sec = BuildSyntheticPe(false, 0u);
        EXPECT_TRUE(ValidatePeImage(zero_sec.data(), zero_sec.size(), parsed) == PeContractStatus::SectionCountZero);
    }
    {
        std::vector<u8> bad_magic = BuildSyntheticPe(false);
        PutLe16(bad_magic.data() + 0x98u, 0x0107u);
        EXPECT_TRUE(ValidatePeImage(bad_magic.data(), bad_magic.size(), parsed) == PeContractStatus::NotPe32Plus);
    }
    {
        std::vector<u8> dd_overflow = BuildSyntheticPe(false);
        PutLe32(dd_overflow.data() + 0x98u + 108u, 32u); // 32 * 8 + 112 > 240 opt_header_size
        EXPECT_TRUE(ValidatePeImage(dd_overflow.data(), dd_overflow.size(), parsed) ==
                    PeContractStatus::OptHeaderOutOfBounds);
    }
    {
        std::vector<u8> bad_salign = BuildSyntheticPe(false);
        PutLe32(bad_salign.data() + 0x98u + 32u, 8192u);
        EXPECT_TRUE(ValidatePeImage(bad_salign.data(), bad_salign.size(), parsed) ==
                    PeContractStatus::SectionAlignUnsup);

        std::vector<u8> bad_falign = BuildSyntheticPe(true);
        PutLe32(bad_falign.data() + 0x98u + 36u, 1536u);
        EXPECT_TRUE(ValidatePeImage(bad_falign.data(), bad_falign.size(), parsed) == PeContractStatus::FileAlignUnsup);
    }
    {
        std::vector<u8> kern_base = BuildSyntheticPe(false);
        PutLe64(kern_base.data() + 0x98u + 24u, 0xFFFF800000000000ULL);
        EXPECT_TRUE(ValidatePeImage(kern_base.data(), kern_base.size(), parsed) ==
                    PeContractStatus::ImageBaseOutOfRange);

        std::vector<u8> straddle_top = BuildSyntheticPe(false);
        PutLe64(straddle_top.data() + 0x98u + 24u, kPeUserMax - 0x1000ULL);
        PutLe32(straddle_top.data() + 0x98u + 56u, 0x4000u);
        EXPECT_TRUE(ValidatePeImage(straddle_top.data(), straddle_top.size(), parsed) ==
                    PeContractStatus::ImageBaseOutOfRange);
    }
}

void TestSectionBoundsAndDataDirectories()
{
    PeParsedImage parsed{};
    {
        std::vector<u8> sec_hdr_oob = BuildSyntheticPe(false, 500u);
        EXPECT_TRUE(ValidatePeImage(sec_hdr_oob.data(), sec_hdr_oob.size(), parsed) ==
                    PeContractStatus::SectionOutOfBounds);
    }
    {
        std::vector<u8> raw_wrap = BuildSyntheticPe(true);
        u8* sec0 = raw_wrap.data() + 0x98u + 224u;
        PutLe32(sec0 + 16u, 0x200u);
        PutLe32(sec0 + 20u, 0xFFFFFF80u); // u32 wrap if added narrowly
        EXPECT_TRUE(ValidatePeImage(raw_wrap.data(), raw_wrap.size(), parsed) == PeContractStatus::SectionOutOfBounds);
    }
    {
        std::vector<u8> pe = BuildSyntheticPe(false);
        EXPECT_TRUE(ValidatePeImage(pe.data(), pe.size(), parsed) == PeContractStatus::Ok);
        EXPECT_EQ(RvaToFile(pe.data(), pe.size(), parsed, 0x1123u), 0x1123ULL);
        EXPECT_EQ(RvaToFile(pe.data(), pe.size(), parsed, 0x0500u), ~u64(0));

        // Subtractive wrap guard: va near UINT32_MAX + extent 0x4000 must not bracket low RVAs.
        u8* sec1 = pe.data() + parsed.section_base + kSectionHeaderSize;
        PutLe32(sec1 + 8u, 0x4000u);
        PutLe32(sec1 + 12u, 0xFFFFF000u);
        EXPECT_EQ(RvaToFile(pe.data(), pe.size(), parsed, 0x0010u), ~u64(0));

        // Zero-extent section covers zero RVAs.
        PutLe32(sec1 + 8u, 0u);
        PutLe32(sec1 + 12u, 0x3000u);
        PutLe32(sec1 + 16u, 0u);
        EXPECT_EQ(RvaToFile(pe.data(), pe.size(), parsed, 0x3000u), ~u64(0));
    }
    for (const bool pe32 : {false, true})
    {
        std::vector<u8> pe = BuildSyntheticPe(pe32);
        EXPECT_TRUE(ValidatePeImage(pe.data(), pe.size(), parsed) == PeContractStatus::Ok);
        const u32 dd_off = parsed.opt_base + parsed.data_dir_offset;
        PutLe32(pe.data() + dd_off + 2u * 8u, 0x2200u);
        PutLe32(pe.data() + dd_off + 2u * 8u + 4u, 0x180u);

        const PeDataDir hit = ReadDataDir(pe.data(), pe.size(), parsed, 2u);
        EXPECT_EQ(hit.rva, 0x2200u);
        EXPECT_EQ(hit.size, 0x180u);
        EXPECT_EQ(ReadDataDir(pe.data(), pe.size(), parsed, 16u).rva, 0u);
        // Truncated file buffer before directory entry 2 must fail closed.
        EXPECT_EQ(ReadDataDir(pe.data(), static_cast<u64>(dd_off + 2u * 8u + 4u), parsed, 2u).rva, 0u);
    }
}

void TestExportTableLookupAndForwarders()
{
    std::vector<u8> pe = BuildSyntheticPe(false);
    PeParsedImage parsed{};
    EXPECT_TRUE(ValidatePeImage(pe.data(), pe.size(), parsed) == PeContractStatus::Ok);

    // Export directory at RVA 0x2000..0x2100 inside .rdata.
    const u32 dd0 = parsed.opt_base + parsed.data_dir_offset;
    PutLe32(pe.data() + dd0, 0x2000u);
    PutLe32(pe.data() + dd0 + 4u, 0x100u);

    u8* ed = pe.data() + 0x2000u;
    PutLe32(ed + 0x0Cu, 0x2040u); // Name RVA ("test.dll")
    PutLe32(ed + 0x10u, 10u);     // Base ordinal = 10
    PutLe32(ed + 0x14u, 5u);      // NumberOfFunctions = 5 (slot 1 empty, slot 4 ordinal-only)
    PutLe32(ed + 0x18u, 3u);      // NumberOfNames = 3 ("Alpha", "Gamma", "Omega")
    PutLe32(ed + 0x1Cu, 0x2200u); // EAT outside [0x2000, 0x2100)
    PutLe32(ed + 0x20u, 0x2220u); // ENT
    PutLe32(ed + 0x24u, 0x2240u); // EOT

    std::memcpy(pe.data() + 0x2040u, "test.dll", 9u);
    std::memcpy(pe.data() + 0x2060u, "ntdll.RtlAllocateHeap", 22u); // inside export dir -> forwarder!
    std::memcpy(pe.data() + 0x2300u, "Alpha", 6u);
    std::memcpy(pe.data() + 0x2310u, "Gamma", 6u);
    std::memcpy(pe.data() + 0x2320u, "Omega", 6u);

    // EAT: [0]=0x1010 (Alpha), [1]=0 (unused), [2]=0x2060 (Gamma forwarder), [3]=0x1030 (Omega), [4]=0x1090 (ord 14)
    PutLe32(pe.data() + 0x2200u + 0u, 0x1010u);
    PutLe32(pe.data() + 0x2200u + 4u, 0u);
    PutLe32(pe.data() + 0x2200u + 8u, 0x2060u);
    PutLe32(pe.data() + 0x2200u + 12u, 0x1030u);
    PutLe32(pe.data() + 0x2200u + 16u, 0x1090u);

    PutLe32(pe.data() + 0x2220u + 0u, 0x2300u);
    PutLe32(pe.data() + 0x2220u + 4u, 0x2310u);
    PutLe32(pe.data() + 0x2220u + 8u, 0x2320u);

    PutLe16(pe.data() + 0x2240u + 0u, 0u);
    PutLe16(pe.data() + 0x2240u + 2u, 2u);
    PutLe16(pe.data() + 0x2240u + 4u, 3u);

    ExportTable exp{};
    EXPECT_TRUE(ParseExports(pe.data(), pe.size(), exp) == ExportStatus::Ok);

    ResolvedExport hit{};
    EXPECT_TRUE(LookupExportByName(exp, "Alpha", hit));
    EXPECT_EQ(hit.ordinal, 10u);
    EXPECT_EQ(hit.rva, 0x1010u);
    EXPECT_FALSE(hit.is_forwarder);

    EXPECT_TRUE(LookupExportByName(exp, "Gamma", hit));
    EXPECT_EQ(hit.ordinal, 12u);
    EXPECT_TRUE(hit.is_forwarder);
    EXPECT_STREQ(hit.forwarder, "ntdll.RtlAllocateHeap");

    EXPECT_TRUE(LookupExportByName(exp, "Omega", hit));
    EXPECT_EQ(hit.ordinal, 13u);
    EXPECT_EQ(hit.rva, 0x1030u);

    EXPECT_FALSE(LookupExportByName(exp, "alpha", hit)); // case-sensitive
    EXPECT_FALSE(LookupExportByName(exp, "Beta", hit));

    EXPECT_FALSE(LookupExportByOrdinal(exp, 9u, hit));  // below base
    EXPECT_FALSE(LookupExportByOrdinal(exp, 11u, hit)); // empty slot
    EXPECT_TRUE(LookupExportByOrdinal(exp, 14u, hit));  // ordinal-only export
    EXPECT_EQ(hit.rva, 0x1090u);

    // Corrupt midpoint ENT RVA -> binary search falls back to linear scan cleanly.
    PutLe32(pe.data() + 0x2220u + 4u, 0x99999u);
    EXPECT_TRUE(ParseExports(pe.data(), pe.size(), exp) == ExportStatus::Ok);
    EXPECT_TRUE(LookupExportByName(exp, "Omega", hit));
    EXPECT_EQ(hit.rva, 0x1030u);

    // Hostile count > kPeExportsMax rejected.
    PutLe32(ed + 0x14u, kPeExportsMax + 1u);
    EXPECT_TRUE(ParseExports(pe.data(), pe.size(), exp) == ExportStatus::TooManyExports);
}

void TestBaseRelocationDecoding()
{
    // PE32+ DIR64 relocation (including page-straddling offset 0xFFC) + ABSOLUTE pad + zero terminator.
    {
        std::vector<u8> pe = BuildSyntheticPe(false);
        PeParsedImage parsed{};
        EXPECT_TRUE(ValidatePeImage(pe.data(), pe.size(), parsed) == PeContractStatus::Ok);

        const u32 dd5 = parsed.opt_base + parsed.data_dir_offset + 5u * 8u;
        PutLe32(pe.data() + dd5, 0x2800u);
        PutLe32(pe.data() + dd5 + 4u, 24u);

        PutLe64(pe.data() + 0x1020u, 0x0000000140001234ULL);
        PutLe64(pe.data() + 0x1FFCu, 0x0000000140002000ULL); // straddles 0x1000/0x2000 page boundary

        u8* blk = pe.data() + 0x2800u;
        PutLe32(blk + 0u, 0x1000u);                                  // PageRVA
        PutLe32(blk + 4u, 16u);                                      // 8 header + 4 entries
        PutLe16(blk + 8u, static_cast<u16>((10u << 12u) | 0x020u));  // DIR64 @ +0x20
        PutLe16(blk + 10u, static_cast<u16>((10u << 12u) | 0xFFCu)); // DIR64 @ +0xFFC
        PutLe16(blk + 12u, 0u);                                      // ABSOLUTE pad
        PutLe16(blk + 14u, 0u);                                      // ABSOLUTE pad
        PutLe32(blk + 16u, 0u);                                      // zero terminator block
        PutLe32(blk + 20u, 0u);

        std::vector<u8> mapped = pe;
        EXPECT_TRUE(ApplyBaseRelocations(pe.data(), pe.size(), parsed, mapped, 0x20000ULL));
        EXPECT_EQ(LeU64(mapped.data() + 0x1020u), 0x0000000140021234ULL);
        EXPECT_EQ(LeU64(mapped.data() + 0x1FFCu), 0x0000000140022000ULL);

        // HIGHLOW (type 3) inside PE32+ must fail closed.
        PutLe16(blk + 8u, static_cast<u16>((3u << 12u) | 0x020u));
        EXPECT_FALSE(ApplyBaseRelocations(pe.data(), pe.size(), parsed, mapped, 0x20000ULL));

        // Patch walking past SizeOfImage must fail closed.
        PutLe32(blk + 0u, 0x3FFCu);
        PutLe16(blk + 8u, static_cast<u16>((10u << 12u) | 0x000u));
        EXPECT_FALSE(ApplyBaseRelocations(pe.data(), pe.size(), parsed, mapped, 0x20000ULL));
    }

    // PE32 HIGHLOW relocation + malformed block size / DIR64-in-PE32 rejection.
    {
        std::vector<u8> pe32 = BuildSyntheticPe(true);
        PeParsedImage parsed{};
        EXPECT_TRUE(ValidatePeImage(pe32.data(), pe32.size(), parsed) == PeContractStatus::Ok);

        const u32 dd5 = parsed.opt_base + parsed.data_dir_offset + 5u * 8u;
        PutLe32(pe32.data() + dd5, 0x2800u);
        PutLe32(pe32.data() + dd5 + 4u, 12u);

        PutLe32(pe32.data() + 0x1040u, 0x00401000u);
        u8* blk = pe32.data() + 0x2800u;
        PutLe32(blk + 0u, 0x1000u);
        PutLe32(blk + 4u, 12u);
        PutLe16(blk + 8u, static_cast<u16>((3u << 12u) | 0x040u)); // HIGHLOW
        PutLe16(blk + 10u, 0u);

        std::vector<u8> mapped = pe32;
        EXPECT_TRUE(ApplyBaseRelocations(pe32.data(), pe32.size(), parsed, mapped, 0x10000u));
        EXPECT_EQ(LeU32(mapped.data() + 0x1040u), 0x00411000u);

        // DIR64 (type 10) inside PE32 must fail closed.
        PutLe16(blk + 8u, static_cast<u16>((10u << 12u) | 0x040u));
        EXPECT_FALSE(ApplyBaseRelocations(pe32.data(), pe32.size(), parsed, mapped, 0x10000u));

        // Block size < 8 preamble must fail closed.
        PutLe32(blk + 4u, 4u);
        EXPECT_FALSE(ApplyBaseRelocations(pe32.data(), pe32.size(), parsed, mapped, 0x10000u));
    }
}

void TestResourceTreeBounds()
{
    for (const bool pe32 : {false, true})
    {
        std::vector<u8> pe = BuildSyntheticPe(pe32);
        PeParsedImage parsed{};
        EXPECT_TRUE(ValidatePeImage(pe.data(), pe.size(), parsed) == PeContractStatus::Ok);

        // Resource tree at RVA 0x2000 inside .rdata (0x2000..0x4000).
        const u32 dd2 = parsed.opt_base + parsed.data_dir_offset + 2u * 8u;
        PutLe32(pe.data() + dd2, 0x2000u);
        PutLe32(pe.data() + dd2 + 4u, 0x200u);

        u8* rsrc = pe.data() + 0x2000u;
        // Level 1 (Type): 1 ID entry -> RT_MANIFEST (24) -> subdir @ +0x20
        PutLe16(rsrc + 14u, 1u);
        PutLe32(rsrc + 16u, DUET_RES_TYPE_MANIFEST);
        PutLe32(rsrc + 20u, DUET_RES_HIGH_BIT | 0x20u);

        // Level 2 (Name): 1 ID entry -> ID 1 -> subdir @ +0x40
        PutLe16(rsrc + 0x20u + 14u, 1u);
        PutLe32(rsrc + 0x20u + 16u, 1u);
        PutLe32(rsrc + 0x20u + 20u, DUET_RES_HIGH_BIT | 0x40u);

        // Level 3 (Language): 1 ID entry -> 0x0409 -> data entry @ +0x60
        PutLe16(rsrc + 0x40u + 14u, 1u);
        PutLe32(rsrc + 0x40u + 16u, 0x0409u);
        PutLe32(rsrc + 0x40u + 20u, 0x60u);

        // IMAGE_RESOURCE_DATA_ENTRY @ +0x60 -> payload @ image RVA 0x2100, size 12
        PutLe32(rsrc + 0x60u + 0u, 0x2100u);
        PutLe32(rsrc + 0x60u + 4u, 12u);
        std::memcpy(pe.data() + 0x2100u, "<assembly/>", 12u);

        DUET_RES_VIEW view{};
        EXPECT_TRUE(duet_res_init(pe.data(), &view) == 1);
        const DUET_RES_KEY tkey = duet_res_key_id(DUET_RES_TYPE_MANIFEST);
        const DUET_RES_KEY nkey = duet_res_key_id(1u);
        u32 out_rva = 0u;
        u32 out_sz = 0u;
        EXPECT_TRUE(duet_res_find(&view, &tkey, &nkey, 0x0409u, 1, &out_rva, &out_sz) == 1);
        EXPECT_EQ(out_rva, 0x2100u);
        EXPECT_EQ(out_sz, 12u);

        // Self-referential cycle at level 3 (subdirectory bit set -> points back to 0) terminates and fails closed.
        PutLe32(rsrc + 0x40u + 20u, DUET_RES_HIGH_BIT | 0u);
        EXPECT_EQ(duet_res_find(&view, &tkey, &nkey, 0x0409u, 1, &out_rva, &out_sz), 0);
        PutLe32(rsrc + 0x40u + 20u, 0x60u);

        // Data entry whose payload overruns mapped section / wraps u32 fails closed.
        PutLe32(rsrc + 0x60u + 0u, 0x3FF8u);
        PutLe32(rsrc + 0x60u + 4u, 32u);
        EXPECT_EQ(duet_res_find(&view, &tkey, &nkey, 0x0409u, 1, &out_rva, &out_sz), 0);

        PutLe32(rsrc + 0x60u + 0u, 0x2100u);
        PutLe32(rsrc + 0x60u + 4u, 0xFFFFF000u);
        EXPECT_EQ(duet_res_find(&view, &tkey, &nkey, 0x0409u, 1, &out_rva, &out_sz), 0);

        // Declared directory size larger than mapped section span is rejected at init.
        PutLe32(pe.data() + dd2 + 4u, 0x3000u);
        EXPECT_EQ(duet_res_init(pe.data(), &view), 0);
    }
}

} // namespace

int main()
{
    TestDosAndNtHeaderValidation();
    TestSectionBoundsAndDataDirectories();
    TestExportTableLookupAndForwarders();
    TestBaseRelocationDecoding();
    TestResourceTreeBounds();
    return ::duetos_host_test::finish_main("pe_parser_contract");
}
