// core::DllLoadAtFreeBase (declared in loader/dll_loader.h): choose a base with
// loader/dll_base_picker.h, then DllLoad there. A TU of its own so DllLoad
// stays linkable without the PE parser and the random source.
#include "loader/dll_loader.h"

#include "loader/pe_loader.h"
#include "mm/address_space.h"
#include "util/random.h"

namespace duetos::core
{

DllPlacement DllLoadAtFreeBase(const u8* file, u64 file_len, duetos::mm::AddressSpace* as, const DllImage* images,
                               u64 image_count, loader::DllBaseRange exe, loader::DllRollShape roll)
{
    DllPlacement placed{};
    const u64 size = PeImageSizeOf(file, file_len);
    const u64 preferred = PePreferredBaseOf(file, file_len);
    // No extents, nothing to vet: DllLoad parses more leniently and must not map
    // such a file at whatever ImageBase it names.
    if (size == 0)
    {
        placed.load.status = DllLoadStatus::HeaderParseFailed;
        return placed;
    }
    const loader::DllBaseRequest request{
        size, preferred, PeIsDynamicBase(file, file_len), PeIsPe32(file, file_len), roll.step, roll.slots};
    loader::DllBasePick pick{false, 0};
    // Every candidate for a longer image would read as taken, and the scan
    // would walk all of user space, under the loader lock, to learn that.
    if (size <= mm::kMaxOccupantQueryBytes)
    {
        auto taken = [&](u64 i)
        { return i < image_count ? loader::DllBaseRange{images[i].base_va, images[i].size} : exe; };
        auto busy = [&](u64 lo, u64 hi) { return mm::AddressSpaceUserOccupantEnd(as, lo, hi); };
        pick = loader::PickDllBase(request, image_count + 1, taken, [] { return RandomU64(); }, busy);
    }
    if (!pick.found)
    {
        placed.load.status = DllLoadStatus::MapFailed;
        placed.no_base = true;
        return placed;
    }
    placed.delta = pick.base - preferred;
    placed.load = DllLoad(file, file_len, as, placed.delta);
    return placed;
}

} // namespace duetos::core
