// DuetOS - GPT partition-table parser fuzz harness.
//
// GptProbe reads the protective MBR, the primary GPT header and the 128 x 128
// byte entry array off a block device and validates two CRC32s before it
// trusts any LBA. Those bytes come from whatever disk or USB stick is plugged
// in. The input is served as a read-only disk (host_shim/drivers/storage/
// block.h).
//
// Both CRCs stand in front of every field check, so the mutator recomputes
// them; without that no mutated header is ever examined. gpt.cpp is #included
// rather than linked so the disk registry can be emptied after each input: it
// holds eight disks, and GptProbe refuses at once when it is full.

#include "fuzz_fixup.h"
#include "fuzz_input.h"

#include "fs/gpt.cpp"

#include <cstddef>
#include <cstdint>

namespace duetos::fuzz
{
const duetos::u8* g_fuzz_block_img = nullptr;
duetos::u64 g_fuzz_block_len = 0;
} // namespace duetos::fuzz

namespace duetos::fs::gpt
{
namespace
{
void FuzzResetRegistry()
{
    for (Disk& d : g_disks)
        d = Disk{};
    g_disk_count = 0;
    for (MbrDiskViews& d : g_mbr_disks)
        d = MbrDiskViews{};
}
} // namespace
} // namespace duetos::fs::gpt

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* data, size_t size, size_t max_size, unsigned int seed)
{
    constexpr size_t kSector = 512;
    constexpr size_t kEntries = 128u * 128u;
    const size_t n = LLVMFuzzerMutate(data, size, max_size);
    if ((seed & 15u) == 0 || n < 2 * kSector)
        return n;
    duetos::u8* const hdr = data + kSector;
    const duetos::u64 lba = fuzzfix::Le64(hdr + 72);
    if (lba < n / kSector && n - lba * kSector >= kEntries)
        fuzzfix::PutLe32(hdr + 88, fuzzfix::Crc32(data + lba * kSector, kEntries));
    fuzzfix::PutLe32(hdr + 16, 0);
    fuzzfix::PutLe32(hdr + 16, fuzzfix::Crc32(hdr, 92));
    return n;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // Need at least a sector to look like a disk; cap to keep the
    // 128-entry array walk bounded.
    if (size < 512 || size > (1u << 20))
        return 0;

    duetos::fuzz::g_fuzz_block_img = reinterpret_cast<const duetos::u8*>(data);
    duetos::fuzz::g_fuzz_block_len = static_cast<duetos::u64>(size);

    using namespace duetos::fs::gpt;
    duetos::u32 idx = 0;
    if (GptProbe(0, &idx))
    {
        const Disk* d = GptDisk(idx);
        FUZZ_ASSERT(d != nullptr && d->partition_count <= kMaxPartitionsPerDisk);
        for (duetos::u32 i = 0; i < d->partition_count; ++i)
        {
            const Partition& p = d->partitions[i];
            FUZZ_ASSERT(p.first_lba <= p.last_lba && p.last_lba < size / 512);
        }
        duetos::u64 first = 0;
        duetos::u64 count = 0;
        (void)GptFindCrashDumpRegion(0, &first, &count);
    }
    FuzzResetRegistry();

    duetos::fuzz::g_fuzz_block_img = nullptr;
    duetos::fuzz::g_fuzz_block_len = 0;
    return 0;
}
