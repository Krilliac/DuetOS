// DuetOS - NVIDIA GSP firmware-image parser fuzz harness.
//
// The input is one `gsp_*.bin` blob; hostile when the install media or the
// firmware staging path is. Every parser of drivers/gpu/nvidia_gsp_fw.cpp gets
// it: the nvfw_bin_hdr container (through the Rust crate), the ELF64 RISC-V
// image inside it or on its own, and the high-security header v2 at the
// descriptor and at offset 0. Touch() reads what each parser hands back, so a
// span past the blob is an ASan report. Pure computation; no shimming beyond
// the host_shim no-ops.

#include "drivers/gpu/nvidia_gsp_fw.h"
#include "fuzz_input.h"

#include <cstddef>
#include <cstdint>

using namespace duetos;
using namespace duetos::drivers::gpu::nvidia;

namespace
{

void CheckSpan(const NvidiaGspElfSectionSpan& s, const u8* elf)
{
    FUZZ_ASSERT(s.present && s.data == elf + s.offset);
    FUZZ_ASSERT(std::memchr(s.name, 0, sizeof(s.name)) != nullptr);
    fuzzin::Touch(s.data, s.size);
}

void Elf(const u8* elf, u32 size)
{
    static NvidiaGspElfParsed p;
    const bool ok = NvidiaGspElfParse(elf, size, &p).has_value();
    FUZZ_ASSERT(ok == p.valid && ok == (p.reject_reason == 0));
    const NvidiaGspElfSectionSpan* found = NvidiaGspElfFindSignature(p, "gb20x");
    if (!ok)
    {
        FUZZ_ASSERT(found == nullptr);
        return;
    }
    CheckSpan(p.fwimage, elf);
    FUZZ_ASSERT(p.signature_count <= kNvidiaGspElfMaxSignatures);
    for (u32 i = 0; i < p.signature_count; ++i)
    {
        CheckSpan(p.signatures[i], elf);
        FUZZ_ASSERT(NvidiaGspElfFindSignature(p, p.signatures[i].name) != nullptr);
    }
}

void HsHeader(const u8* blob, u32 size, u32 at)
{
    NvidiaHsHeaderV2Parsed p{};
    const bool ok = NvidiaHsHeaderV2Parse(blob, size, at, &p).has_value();
    FUZZ_ASSERT(ok == p.valid && ok == (p.reject_reason == 0));
    if (!ok)
        return;
    fuzzin::Touch(p.sig_dbg, p.sig_dbg_size);
    fuzzin::Touch(p.sig_prod, p.sig_prod_size);
    fuzzin::Touch(p.meta_data, p.meta_data_size);
    fuzzin::Touch(blob + p.patch_loc, p.num_sig * 4u);
    fuzzin::Touch(blob + p.patch_sig, p.num_sig * 4u);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > (1u << 20))
        return 0;
    const u32 n = static_cast<u32>(size);

    NvidiaGspFwParsed p{};
    const bool ok = NvidiaGspFwParse(data, n, &p).has_value();
    FUZZ_ASSERT(ok == p.valid && ok == (p.reject_reason == 0));
    if (ok)
    {
        fuzzin::Touch(p.payload, p.payload_size);
        Elf(p.payload, p.payload_size);
        HsHeader(data, n, p.descriptor_offset);
    }
    Elf(data, n);
    HsHeader(data, n, 0);
    // An offset from a hostile descriptor can point anywhere.
    if (n >= 4)
        HsHeader(data, n, u32(data[0]) | (u32(data[1]) << 8) | (u32(data[2]) << 16) | (u32(data[3]) << 24));
    return 0;
}
