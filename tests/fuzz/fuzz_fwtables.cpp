// DuetOS - firmware and boot-loader table fuzz harness.
//
// Four no_std crates read tables the platform firmware, the boot loader or a
// malicious VM host hands the kernel during early boot, before anything can
// catch a panic. None of them had a harness:
//   duetos_dmar        ACPI DMAR (Intel VT-d units, reserved memory)
//   duetos_ivrs        ACPI IVRS (AMD-Vi units, exclusion ranges)
//   duetos_smbios      SMBIOS entry point, structure walk, string lookup
//   duetos_multiboot2  boot information tags and the memory map
//
// Input: byte 0 picks the parser, the rest is the table. Each table is copied
// into an exact-size heap block so ASan sees a read past its end. The loops
// mirror the kernel callers named beside them. The parsers bound what they
// return, so a returned offset outside the buffer is trapped here.

#include "fuzz_fixup.h"
#include "fuzz_input.h"

#include "arch/x86_64/smbios_rust/include/smbios_rust.h"
#include "drivers/iommu/dmar_rust/include/dmar_rust.h"
#include "drivers/iommu/ivrs_rust/include/ivrs_rust.h"
#include "mm/multiboot2_rust/include/multiboot2_rust.h"

#include <cstdint>
#include <memory>

// Referenced by the precompiled `core` in the panic=abort staticlib.
extern "C" void rust_eh_personality() {}

namespace
{
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::usize;

void Dmar(const u8* p, usize n)
{
    using namespace duetos::drivers::iommu::dmar;
    static DuetosDmar out;
    if (!duetos_dmar_parse(p, n, &out))
        return;
    FUZZ_ASSERT(out.n_drhds <= kDmarMaxDrhds && out.n_rmrrs <= kDmarMaxRmrrs);
    for (u32 i = 0; i < out.n_drhds; ++i)
        FUZZ_ASSERT(out.drhds[i].n_scopes <= kDmarMaxScopes);
    for (u32 i = 0; i < out.n_rmrrs; ++i)
        FUZZ_ASSERT(out.rmrrs[i].n_scopes <= kDmarMaxScopes);
    for (u32 i = 0; i < out.n_drhds; ++i)
        for (u32 s = 0; s < out.drhds[i].n_scopes; ++s)
            FUZZ_ASSERT(out.drhds[i].scopes[s].path_len <= kDmarMaxScopePath);
}

void Ivrs(const u8* p, usize n)
{
    using namespace duetos::drivers::iommu::ivrs;
    static DuetosIvrs out;
    if (duetos_ivrs_parse(p, n, &out))
        FUZZ_ASSERT(out.n_ivhds <= kIvrsMaxIvhds && out.n_ivmds <= kIvrsMaxIvmds);
}

// kernel/arch/x86_64/smbios.cpp: entry point probe, then the structure walk.
void Smbios(const u8* p, usize n)
{
    using namespace duetos::arch::smbios_rust;
    DuetosSmbiosEntryPoint ep{};
    (void)duetos_smbios_parse_entry_point(p, n, &ep);
    usize off = 0;
    for (u32 guard = 0; guard < 4096 && off < n; ++guard)
    {
        DuetosSmbiosStructure s{};
        if (!duetos_smbios_parse_structure(p, n, off, &s))
            break;
        FUZZ_ASSERT(s.formatted_offset == off && s.end_offset > off && s.end_offset <= n);
        FUZZ_ASSERT(s.formatted_length >= 4 && s.strings_offset == off + s.formatted_length);
        for (const u32 idx : {1u, 2u, 255u})
        {
            DuetosSmbiosString str{};
            if (duetos_smbios_read_string(p, n, s.strings_offset, s.end_offset, static_cast<u8>(idx), &str))
            {
                FUZZ_ASSERT(u64(str.offset) + str.length <= s.end_offset);
                fuzzin::Touch(p + str.offset, str.length);
            }
        }
        off = s.end_offset;
    }
}

// kernel/mm/frame_allocator.cpp: tag walk plus the memory-map entries.
void Multiboot2(const u8* p, usize n)
{
    using namespace duetos::mm::multiboot2_rust;
    DuetosMultibootInfoHeader hdr{};
    if (!duetos_multiboot2_parse_header(p, n, &hdr))
        return;
    const usize len = hdr.total_size < n ? hdr.total_size : n;
    usize cur = 8;
    for (u32 hop = 0; hop < MULTIBOOT_TAG_HOP_CAP; ++hop)
    {
        DuetosMultibootTag tag{};
        if (!duetos_multiboot2_next_tag(p, len, cur, &tag))
            break;
        FUZZ_ASSERT(tag.next_offset > cur && u64(tag.offset) + tag.size <= len);
        DuetosMultibootMmap mm{};
        if (tag.tag_type == MULTIBOOT_TAG_MMAP && duetos_multiboot2_parse_mmap(p, len, tag.offset, tag.size, &mm))
        {
            FUZZ_ASSERT(mm.entry_size != 0 && u64(mm.entries_offset) + mm.entries_byte_len <= len);
            for (u64 e = 0; e + mm.entry_size <= mm.entries_byte_len; e += mm.entry_size)
            {
                DuetosMultibootMmapEntry ent{};
                if (!duetos_multiboot2_parse_mmap_entry(p, len, mm.entries_offset + e, &ent))
                    break;
            }
        }
        if (tag.tag_type == MULTIBOOT_TAG_END)
            break;
        cur = tag.next_offset;
    }
}
} // namespace

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* data, size_t size, size_t max_size, unsigned int seed)
{
    const size_t n = LLVMFuzzerMutate(data, size, max_size);
    if ((seed & 15u) == 0 || n < 2)
        return n;
    u8* const p = data + 1;
    const usize len = n - 1;
    switch (data[0] & 3u)
    {
    case 0:
    case 1:
        // ACPI table: length field = the whole table, additive checksum.
        if (len >= 36)
        {
            fuzzfix::PutLe32(p + 4, static_cast<u32>(len));
            fuzzfix::FixSum8(p, len, 9);
        }
        break;
    case 2:
        if (len >= 24 && p[0] == '_' && p[3] == '3')
            fuzzfix::FixSum8(p, p[6] <= len ? p[6] : len, 5);
        else if (len >= 31 && p[0] == '_')
        {
            fuzzfix::FixSum8(p + 16, 15, 5);
            fuzzfix::FixSum8(p, p[5] <= len ? p[5] : len, 4);
        }
        break;
    default:
        break;
    }
    return n;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2 || size > 65536)
        return 0;
    const usize n = size - 1;
    const std::unique_ptr<u8[]> table(new u8[n]);
    std::memcpy(table.get(), data + 1, n);
    switch (data[0] & 3u)
    {
    case 0:
        Dmar(table.get(), n);
        break;
    case 1:
        Ivrs(table.get(), n);
        break;
    case 2:
        Smbios(table.get(), n);
        break;
    default:
        Multiboot2(table.get(), n);
        break;
    }
    return 0;
}
