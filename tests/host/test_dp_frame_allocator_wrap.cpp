// Deep Pass FIX-dp-iommu-dma host test for gm:s27:01:
// Verifies verbatim production functions extracted from
// kernel/mm/frame_allocator.cpp against u64 wraparound inputs in Multiboot2
// memory map entries and ACPI SRAT memory-affinity records:
//   - FrameCountCeil
//   - ReserveRange
//   - ComputeHighestUsableAddr
//   - FindBitmapHome
//   - FreeAvailableMmapEntry
//   - FrameAllocatorBuildNumaRanges

#include "host_test_helper.h"

#include "mm/frame_allocator.h"
#include "mm/multiboot2.h"
#include "mm/page.h"

#include <cstring>
#include <vector>

namespace
{
duetos::u64 g_kernel_end = 0;
duetos::u64 g_blob_start = 0;
duetos::u64 g_blob_end = 0;
std::vector<duetos::mm::MultibootMmapEntry> g_mmap;

struct FakeSratRange
{
    duetos::u8 node;
    duetos::u64 base;
    duetos::u64 length;
    bool enabled;
};
std::vector<FakeSratRange> g_srat;
} // namespace

#define _kernel_end_phys (reinterpret_cast<char*>(g_kernel_end))
#define _kernel_blob_start_phys (reinterpret_cast<char*>(g_blob_start))
#define _kernel_blob_end_phys (reinterpret_cast<char*>(g_blob_end))

#define KLOG_TRACE_SCOPE(area, msg) ((void)0)
#define KLOG_INFO(area, msg) ((void)0)

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::sync
{
struct DummyLock
{
};
struct SpinLockRecursiveGuard
{
    explicit SpinLockRecursiveGuard(DummyLock&) {}
};
} // namespace duetos::sync

namespace duetos::acpi::srat
{
constexpr u8 kMaxNumaNodes = 8u;
struct MemoryRange
{
    u8 node = 0u;
    u64 base = 0ULL;
    u64 length = 0ULL;
    bool enabled = false;
};
u8 SratMemoryRangeCount()
{
    return static_cast<u8>(g_srat.size());
}
bool SratMemoryRange(u8 idx, MemoryRange* out)
{
    if (idx >= g_srat.size() || out == nullptr)
        return false;
    out->node = g_srat[idx].node;
    out->base = g_srat[idx].base;
    out->length = g_srat[idx].length;
    out->enabled = g_srat[idx].enabled;
    return true;
}
} // namespace duetos::acpi::srat

namespace duetos::mm
{
namespace
{
sync::DummyLock g_frame_lock{};
u64 g_bitmap_frames = 0ULL;
u64 g_alloc_ceiling_frames = 0ULL;
std::vector<u8> g_bitmap_storage;
u8* g_bitmap = nullptr;
u64 g_free_count = 0ULL;

u64 g_node_start_frame[acpi::srat::kMaxNumaNodes]{};
u64 g_node_end_frame[acpi::srat::kMaxNumaNodes]{};
u64 g_node_hint[acpi::srat::kMaxNumaNodes]{};
u8 g_numa_node_count = 0u;

void ResetBitmap(u64 frames, bool init_used)
{
    g_bitmap_frames = frames;
    g_alloc_ceiling_frames = frames;
    const u64 bytes = (frames >> 3u) + (((frames & 7ULL) != 0ULL) ? 1ULL : 0ULL);
    g_bitmap_storage.assign(static_cast<usize>(bytes), init_used ? 0xFFu : 0x00u);
    g_bitmap = g_bitmap_storage.data();
    g_free_count = init_used ? 0ULL : frames;
}

bool BitmapIsUsed(u64 frame)
{
    if (frame >= g_bitmap_frames)
        return true;
    return (g_bitmap[frame >> 3u] & (1u << (frame & 7u))) != 0u;
}

void BitmapMarkUsed(u64 frame)
{
    if (frame >= g_bitmap_frames)
        return;
    const u8 mask = static_cast<u8>(1u << (frame & 7u));
    if ((g_bitmap[frame >> 3u] & mask) == 0u)
    {
        g_bitmap[frame >> 3u] |= mask;
        if (g_free_count > 0ULL)
            --g_free_count;
    }
}

void BitmapMarkFree(u64 frame)
{
    if (frame >= g_bitmap_frames)
        return;
    const u8 mask = static_cast<u8>(1u << (frame & 7u));
    if ((g_bitmap[frame >> 3u] & mask) != 0u)
    {
        g_bitmap[frame >> 3u] &= static_cast<u8>(~mask);
        ++g_free_count;
    }
}

template <typename Callback> void ForEachMmapEntry(uptr, Callback&& cb)
{
    for (const MultibootMmapEntry& e : g_mmap)
        cb(e);
}

#include "dp_fa_frame_count_ceil.inc"
#include "dp_fa_reserve_range.inc"
#include "dp_fa_compute_highest.inc"
#include "dp_fa_slid_blob_range.inc"
#include "dp_fa_find_bitmap_home.inc"
#include "dp_fa_free_avail_entry.inc"
} // namespace
#include "dp_fa_build_numa.inc"
} // namespace duetos::mm

namespace
{

using namespace duetos;
using namespace duetos::mm;

constexpr u64 kMiB = 1024ULL * 1024ULL;

void AddMmap(u64 base, u64 len, u32 type = kMmapTypeAvailable)
{
    MultibootMmapEntry e{};
    e.base_addr = base;
    e.length = len;
    e.type = type;
    g_mmap.push_back(e);
}

void TestReserveRangeNearUint64MaxDoesNotWrap()
{
    // 1024 frames = 4 MiB tracked, all initially free.
    ResetBitmap(1024ULL, /*init_used=*/false);
    // Pre-fix: (UINT64_MAX + 4095) >> 12 wrapped to 0, leaving every frame free!
    ReserveRange(0x10000ULL, ~0ULL);
    EXPECT_FALSE(BitmapIsUsed(15ULL));
    EXPECT_TRUE(BitmapIsUsed(16ULL));
    EXPECT_TRUE(BitmapIsUsed(1023ULL));
    EXPECT_EQ(g_free_count, 16ULL);

    // High-base range entirely above g_bitmap_frames must be a safe no-op.
    ResetBitmap(1024ULL, /*init_used=*/false);
    ReserveRange(0xFFFFFFFFFFFFF500ULL, ~0ULL);
    EXPECT_EQ(g_free_count, 1024ULL);
}

void TestComputeHighestUsableAddrRejectsOverflowAndZeroLen()
{
    g_mmap.clear();
    AddMmap(0ULL, 256ULL * kMiB);
    // Zero-length entry near UINT64_MAX (pre-fix set highest = 0xFFFFFFFFFFFFF500
    // and wrapped g_bitmap_frames to 0!).
    AddMmap(0xFFFFFFFFFFFFF500ULL, 0ULL);
    // Non-wrapping tiny entry at top of 64-bit space (> 52-bit physical max).
    AddMmap(0xFFFFFFFFFFFFF500ULL, 0x500ULL);
    // Wrapping base + length entry.
    AddMmap(0xFFFFFFFFFFFF0000ULL, 0x20000ULL);

    const u64 highest = ComputeHighestUsableAddr(0u);
    EXPECT_EQ(highest, 256ULL * kMiB);
}

void TestFindBitmapHomeRejectsHighBaseWraparound()
{
    g_mmap.clear();
    g_kernel_end = 16ULL * kMiB;
    g_blob_start = 32ULL * kMiB;
    g_blob_end = 40ULL * kMiB;

    // Adversarial entries BEFORE the real usable RAM region:
    // Pre-fix: base=0xFFFFFFFFFFFFF500, len=0 wrapped `start` to 0 while `end`
    // clamped to 1 GiB, placing the bitmap at physical address 0!
    AddMmap(0xFFFFFFFFFFFFF500ULL, 0ULL);
    AddMmap(0xFFFFFFFFFFFFF500ULL, 0x500ULL);
    AddMmap(0xFFFFFFFFFFFF0000ULL, 0x20000ULL);
    AddMmap(64ULL * kMiB, 64ULL * kMiB);

    const u64 home = FindBitmapHome(1ULL * kMiB, 4096ULL, 1ULL * kMiB, nullptr);
    EXPECT_EQ(home, 64ULL * kMiB);
}

void TestFreeAvailableMmapEntryRejectsHighBaseWraparound()
{
    // 1024 frames = 4 MiB tracked, all initially USED.
    ResetBitmap(1024ULL, /*init_used=*/true);

    // Pre-fix: first = (0xFFFFFFFFFFFFF500 + 4095) >> 12 wrapped to 0 while
    // last = 0xFFFFFFFFFFFFFA00 >> 12 = 0x000FFFFFFFFFFFFF, freeing EVERY frame
    // in the bitmap and spinning ~2^52 iterations!
    MultibootMmapEntry evil1{};
    evil1.base_addr = 0xFFFFFFFFFFFFF500ULL;
    evil1.length = 0x500ULL;
    evil1.type = kMmapTypeAvailable;
    FreeAvailableMmapEntry(evil1);
    EXPECT_EQ(g_free_count, 0ULL);

    MultibootMmapEntry evil2{};
    evil2.base_addr = 0xFFFFFFFFFFFFF500ULL;
    evil2.length = 0ULL;
    evil2.type = kMmapTypeAvailable;
    FreeAvailableMmapEntry(evil2);
    EXPECT_EQ(g_free_count, 0ULL);

    MultibootMmapEntry evil3{};
    evil3.base_addr = 0xFFFFFFFFFFFF0000ULL;
    evil3.length = 0x20000ULL;
    evil3.type = kMmapTypeAvailable;
    FreeAvailableMmapEntry(evil3);
    EXPECT_EQ(g_free_count, 0ULL);

    // Valid region frees exactly its frames.
    MultibootMmapEntry good{};
    good.base_addr = 0x10000ULL;
    good.length = 0x10000ULL; // 16 frames
    good.type = kMmapTypeAvailable;
    FreeAvailableMmapEntry(good);
    EXPECT_EQ(g_free_count, 16ULL);
}

void TestSratNumaRangesRejectWraparound()
{
    ResetBitmap(65536ULL, /*init_used=*/false); // 256 MiB
    g_srat.clear();
    // Normal node 0 range: [0, 128 MiB) -> [0, 32768) frames.
    g_srat.push_back(FakeSratRange{0u, 0ULL, 128ULL * kMiB, true});
    // Adversarial SRAT entry 1: base + length wraps u64.
    g_srat.push_back(FakeSratRange{1u, 0xFFFFFFFFFFFFF000ULL, 0x2000ULL, true});
    // Adversarial SRAT entry 2: base + length = UINT64_MAX (pre-fix `+ 4095` wrapped hi to 0!).
    g_srat.push_back(FakeSratRange{2u, 0x0000000008000000ULL, 0xFFFFFFFFF7FFFFFFULL, true});

    FrameAllocatorBuildNumaRanges();
    EXPECT_EQ(g_node_start_frame[0], 0ULL);
    EXPECT_EQ(g_node_end_frame[0], 32768ULL);
    // Wrapping entry on node 1 must be skipped cleanly.
    EXPECT_EQ(g_node_start_frame[1], 0ULL);
    EXPECT_EQ(g_node_end_frame[1], 0ULL);
    // Entry 2 starts at 128 MiB (frame 32768) and ends at UINT64_MAX -> must
    // clip to g_bitmap_frames (65536), NOT wrap hi to 0!
    EXPECT_EQ(g_node_start_frame[2], 32768ULL);
    EXPECT_EQ(g_node_end_frame[2], 65536ULL);
}

} // namespace

int main()
{
    TestReserveRangeNearUint64MaxDoesNotWrap();
    TestComputeHighestUsableAddrRejectsOverflowAndZeroLen();
    TestFindBitmapHomeRejectsHighBaseWraparound();
    TestFreeAvailableMmapEntryRejectsHighBaseWraparound();
    TestSratNumaRangesRejectWraparound();
    return ::duetos_host_test::finish_main("dp_frame_allocator_wrap");
}
