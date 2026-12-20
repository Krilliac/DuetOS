// DuetOS - UEFI loader ELF64 load-span fuzz harness.
//
// boot/uefi/main.cpp trusts ComputeElfLoadSpan to prove, before it
// places any segment, that every PT_LOAD fits inside the physical span
// it allocated: seg_phys = load_phys_base + (p_paddr - min_paddr) must
// stay within span_bytes. This harness re-derives that invariant from
// the accepted program headers, so a gate that accepts a header the
// placement arithmetic cannot honour traps instead of corrupting memory.
//
// Input layout: [0..8) entry virtual address, then Elf64_Phdr[]
// (56 bytes each, at most 64 as in main.cpp kMaxProgramHeaders).

#include "fuzz_input.h"

#include "../../boot/uefi/boot_info.h"
#include "../../boot/uefi/elf_types.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace uelf = duetos::boot::uefi::elf;

namespace
{
// Mirrors boot/uefi/main.cpp kKernelMaxAllowedPaddr.
constexpr unsigned long long kMaxAllowed = 512ULL * 1024ULL * 1024ULL;
// Mirrors main.cpp kMaxProgramHeaders.
constexpr size_t kMaxPhdrs = 64;
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 8 + sizeof(uelf::Elf64_Phdr))
        return 0;
    const size_t cnt = (size - 8) / sizeof(uelf::Elf64_Phdr);
    if (cnt > kMaxPhdrs)
        return 0;

    uelf::Elf64_Phdr ph[kMaxPhdrs];
    std::memcpy(ph, data + 8, cnt * sizeof(ph[0]));
    uelf::u64 entry;
    std::memcpy(&entry, data, 8);

    uelf::ElfLoadSpan span{};
    if (uelf::ComputeElfLoadSpan(ph, static_cast<uelf::u16>(cnt), duetos::boot::kKernelLinkedMinPhys, kMaxAllowed,
                                 &span))
    {
        FUZZ_ASSERT(span.max_paddr <= kMaxAllowed && span.max_paddr > span.min_paddr &&
                    span.span_bytes == span.max_paddr - span.min_paddr);
        for (size_t i = 0; i < cnt; ++i)
        {
            const auto& p = ph[i];
            if (p.p_type != uelf::PT_LOAD || p.p_memsz == 0)
                continue;
            FUZZ_ASSERT(p.p_filesz <= p.p_memsz);
            FUZZ_ASSERT(p.p_paddr >= span.min_paddr);
            const uelf::u64 rel = p.p_paddr - span.min_paddr;
            FUZZ_ASSERT(rel <= span.span_bytes && p.p_memsz <= span.span_bytes - rel);
            FUZZ_ASSERT(p.p_filesz <= ~0ULL - p.p_offset);
        }
    }
    (void)uelf::ValidateEntryInExecutableSegment(ph, static_cast<uelf::u16>(cnt), entry);
    return 0;
}
