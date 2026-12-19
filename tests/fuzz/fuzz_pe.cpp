// DuetOS — PE/COFF loader parser fuzz harness.
//
// Pillar #1 of the project is "run Windows PE executables
// natively." Every untrusted .exe / .dll a guest hands the
// kernel flows through these byte-walking validators before a
// single page is mapped. They are the first place a malicious
// or corrupt PE can drive an OOB read or a length-overflow, so
// they are exactly the surface to fuzz.
//
// Targets (all pure, no allocation, no kernel state):
//   PeValidate          — full header + section-table walk
//   PeIsPe32            — DOS+COFF prefix walk
//   PeIsDynamicBase     — opt-header DllCharacteristics read
//   PePreferredBaseOf   — opt-header ImageBase read
//   PeImageSizeOf       — opt-header SizeOfImage read
//   PeReport            — every-directory diagnostic walker
//   PeQuickSummaryTo    — summary writer (callback sink)
//   PeEnumImportDlls    - static + delay-import DLL name walker
//   PeImportsDll        - import-name matcher over the same walk
//   ApplyRelocations / ApplyRelocationsFromMappedAs /
//   ParseMappedTlsDirectory - phase B, run on a flat fake address
//                         space (host_shim/pe_fake_as.h) holding the
//                         laid-out image (exact-size heap buffer).
//                         User-memory reads/writes outside it fail, and
//                         AddressSpaceLookupUserFrame (called only by the
//                         ImageDirect* patchers, whose contract is
//                         "caller proved the target is in the image")
//                         traps on any page outside it, so a dropped
//                         ImageRangeInBounds guard aborts the harness.
//
// PeLoad / PeResolveImports* are NOT driven here: they mutate an
// AddressSpace and need the mm/proc kernel surface, which the
// host shim only stubs. The validators above gate every call to
// them, so a bug found here is a bug a real spawn path hits
// before the heavyweight path is even reached.
//
// pe_loader.cpp is #included (not linked) so phase B can reach the
// anonymous-namespace walkers without a kernel test seam.

#include "fuzz_input.h"
#include "pe_fake_as.h"

#include "loader/pe_loader.cpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>

using namespace duetos::core;

namespace
{
// PeQuickSummaryTo writes through a function pointer; give it a
// sink that touches every byte so a bad chunk pointer / length
// faults under ASan instead of being silently dropped.
volatile char g_sink;
void SummarySink(const char* chunk)
{
    if (!chunk)
        return;
    for (const char* p = chunk; *p; ++p)
        g_sink = *p;
}

struct ImportCtx
{
    duetos::u32 seen;
};

bool OnImportDll(const char* name, void* ctx)
{
    FUZZ_ASSERT(name != nullptr && name[0] != '\0');
    fuzzin::Touch(name, std::strlen(name) + 1);
    return ++static_cast<ImportCtx*>(ctx)->seen < 512;
}
} // namespace

namespace duetos::core
{
namespace
{
constexpr duetos::u64 kFuzzImageMax = 1u << 20;
// The stubs never dereference the AddressSpace; it only has to be a
// distinct non-null object whose mutation_lock can be named.
alignas(duetos::mm::AddressSpace) unsigned char g_as_storage[sizeof(duetos::mm::AddressSpace)];

// Lay the file out as the loader would (headers + each section's raw
// bytes at its VirtualAddress, clipped to both file and image) and run
// the mapped-image walkers over it.
void FuzzMappedImage(const duetos::u8* file, duetos::u64 len, duetos::u8 delta_seed)
{
    PeHeaders h{};
    const PeStatus st = ParseHeaders(file, len, h);
    if (st != PeStatus::Ok && st != PeStatus::ImportsPresent && st != PeStatus::TlsPresent)
        return;
    if (h.image_size == 0 || h.image_size > kFuzzImageMax)
        return;
    // The loader rejects a non-page-aligned base before it patches anything.
    if ((h.image_base & 4095u) != 0)
        return;
    // Exact-size zeroed heap allocation: ASan's redzone starts at the image
    // end, so a patch that runs past SizeOfImage faults even inside the
    // last page.
    const std::unique_ptr<duetos::u8[]> image(new duetos::u8[h.image_size]());
    duetos::u8* const g_image = image.get();

    const duetos::u64 soh = LeU32(file + h.opt_base + kOptHeaderSizeOfHeaders);
    duetos::u64 hn = soh < len ? soh : len;
    if (hn > h.image_size)
        hn = h.image_size;
    std::memcpy(g_image, file, hn);
    for (duetos::u16 i = 0; i < h.section_count; ++i)
    {
        const duetos::u8* sec = file + h.section_base + duetos::u64(i) * kSectionHeaderSize;
        const duetos::u64 va = LeU32(sec + kSectionHeaderVirtualAddress);
        const duetos::u64 raw_size = LeU32(sec + kSectionHeaderSizeOfRawData);
        const duetos::u64 raw_off = LeU32(sec + kSectionHeaderPointerToRawData);
        if (va >= h.image_size || raw_off >= len)
            continue;
        duetos::u64 n = raw_size;
        if (n > len - raw_off)
            n = len - raw_off;
        if (n > h.image_size - va)
            n = h.image_size - va;
        std::memcpy(g_image + va, file + raw_off, n);
    }

    fuzz_pe::FuzzAs fa{h.image_base, h.image_size, g_image};
    fuzz_pe::g_fuzz_as = &fa;
    auto* as = reinterpret_cast<duetos::mm::AddressSpace*>(g_as_storage);
    const duetos::u64 delta = 0x10000ULL * (delta_seed % 16u);
    (void)ApplyRelocations(file, len, h, as, delta);
    (void)ApplyRelocationsFromMappedAs(file, len, h, as, delta);
    bool present = false;
    TlsModuleDesc desc{};
    if (ParseMappedTlsDirectory(file, len, h, h.image_base, h.image_size, as, &present, &desc) && present)
        FUZZ_ASSERT(desc.cb_count <= kTlsMaxCallbacks);
    fuzz_pe::g_fuzz_as = nullptr;
}
} // namespace
} // namespace duetos::core

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > (1u << 20))
        return 0;

    const auto* file = reinterpret_cast<const duetos::u8*>(data);
    const duetos::u64 len = static_cast<duetos::u64>(size);

    // Cheap prefix walkers first — these run on the spawn path
    // before PeValidate to pick the preload set / ASLR policy.
    (void)PeIsPe32(file, len);
    (void)PeIsDynamicBase(file, len);
    (void)PePreferredBaseOf(file, len);
    (void)PeImageSizeOf(file, len);

    // Full validator — the gate PeLoad sits behind.
    PeStatus st = PeValidate(file, len);
    (void)PeStatusName(st);

    // Diagnostic walkers. PeReport / PeQuickSummaryTo walk every
    // data directory (imports, relocs, TLS, load-config, …) and
    // are documented as "bails out silently on malformed bytes"
    // — fuzz proves that claim.
    PeReport(file, len);
    PeQuickSummaryTo(&SummarySink, file, len);

    // Import-DLL walkers (static and delay-load directories).
    ImportCtx ictx{0};
    const duetos::u32 visited = PeEnumImportDlls(file, len, &OnImportDll, &ictx);
    FUZZ_ASSERT(visited == ictx.seen);
    (void)PeImportsDll(file, len, "kernel32.dll");
    (void)PeImportsDll(file, len, "api-ms-win-core-synch-l1-2-0.dll");
    (void)PeImportsDllOrAlias(file, len, "kernel32.dll");

    // Phase B: mapped-image relocation and TLS walkers.
    if (len != 0)
        FuzzMappedImage(file, len, data[size - 1]);

    return 0;
}
