// DuetOS - AMD microcode-image parser fuzz harness.
//
// The input is one `*.bin` blob of AMD's linux-firmware tree; hostile when the
// install media or the firmware staging path is. Every parser of
// drivers/gpu/amd_gfx_fw.cpp gets it: gfx v1 (through the Rust crate) and v2,
// the PSP table of contents and firmware header, DMCUB and SDMA. They tell
// the formats apart by header version, so one corpus serves them all. Touch()
// reads what each parser hands back, so a span past the blob is an ASan
// report. Pure computation; no shimming beyond the host_shim no-ops.

#include "drivers/gpu/amd_gfx_fw.h"
#include "fuzz_input.h"

#include <cstddef>
#include <cstdint>

using namespace duetos;
using namespace duetos::drivers::gpu::amd;

namespace
{

// A parser either succeeds and says so, or fails with a reason.
template <typename Parsed> bool Accepted(bool ok, const Parsed& p)
{
    FUZZ_ASSERT(ok == p.valid && ok == (p.reject_reason == 0));
    return ok;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > (1u << 20))
        return 0;
    const u32 n = static_cast<u32>(size);

    AmdGfxFwParsed gfx{};
    if (Accepted(AmdGfxFwParse(data, n, &gfx).has_value(), gfx))
        fuzzin::Touch(gfx.ucode, usize(gfx.ucode_dword_count) * 4u);

    AmdGfxFwV2Parsed gfx2{};
    if (Accepted(AmdGfxFwV2Parse(data, n, &gfx2).has_value(), gfx2))
    {
        fuzzin::Touch(gfx2.ucode_data, gfx2.ucode_size_bytes);
        fuzzin::Touch(gfx2.data_section, gfx2.data_size_bytes);
    }

    static AmdPspTocParsed toc;
    if (Accepted(AmdPspTocParse(data, n, &toc).has_value(), toc))
    {
        FUZZ_ASSERT(toc.entry_count >= 1 && toc.entry_count <= kAmdPspTocMaxEntries);
        for (u32 i = 0; i < toc.entry_count; ++i)
            fuzzin::Touch(toc.entries[i].data, toc.entries[i].size_bytes);
    }

    static AmdPspFwParsed psp;
    if (Accepted(AmdPspFwHeaderParse(data, n, &psp).has_value(), psp))
    {
        FUZZ_ASSERT(psp.desc_count >= 1 && psp.desc_count <= kAmdPspMaxBinDescs);
        for (u32 i = 0; i < psp.desc_count; ++i)
            fuzzin::Touch(psp.descs[i].data, psp.descs[i].size_bytes);
    }

    AmdDmcubFwParsed dmcub{};
    if (Accepted(AmdDmcubFwParse(data, n, &dmcub).has_value(), dmcub))
    {
        fuzzin::Touch(dmcub.inst_const_data, dmcub.inst_const_bytes);
        fuzzin::Touch(dmcub.bss_data, dmcub.bss_data_bytes);
    }

    AmdSdmaFwParsed sdma{};
    if (Accepted(AmdSdmaFwParse(data, n, &sdma).has_value(), sdma))
    {
        fuzzin::Touch(sdma.ctx_ucode, sdma.ctx_ucode_bytes);
        fuzzin::Touch(sdma.ctl_ucode, sdma.ctl_ucode_bytes);
    }
    return 0;
}
