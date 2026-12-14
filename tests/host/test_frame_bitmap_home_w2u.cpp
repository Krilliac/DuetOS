// w2u (Mythos review of a053f0d1): the frame bitmap is homed clear of the
// installer kernel-ELF blob on every boot path, including a slid UEFI boot
// whose loader leaves kernel_blob_phys_* empty. FrameAllocatorInit then
// derives the slid blob as the linked blob + kaslr_slide and reserves it;
// FindBitmapHome must avoid exactly that range, or the bitmap overwrites it.
//
// Compiles the production FindBitmapHome (and SlidBlobRange, the shared
// definition of the slid blob range) from kernel/mm/frame_allocator.cpp
// verbatim, against a fake memory map and fake linker symbols.

#include "host_test_helper.h"

#include "mm/frame_allocator.h"
#include "mm/multiboot2.h"
#include "mm/page.h"

#include <vector>

namespace
{
duetos::u64 g_kernel_end = 0;
duetos::u64 g_blob_start = 0;
duetos::u64 g_blob_end = 0;
std::vector<duetos::mm::MultibootMmapEntry> g_mmap;
} // namespace

// The kernel takes the ADDRESSES of these linker symbols; the test supplies
// the values directly.
#define _kernel_end_phys (reinterpret_cast<char*>(g_kernel_end))
#define _kernel_blob_start_phys (reinterpret_cast<char*>(g_blob_start))
#define _kernel_blob_end_phys (reinterpret_cast<char*>(g_blob_end))

namespace duetos::mm
{
namespace
{
template <typename Callback> void ForEachMmapEntry(uptr, Callback&& cb)
{
    for (const MultibootMmapEntry& e : g_mmap)
        cb(e);
}

#include "w2u_slid_blob_range.inc"
#include "w2u_find_bitmap_home.inc"
} // namespace
} // namespace duetos::mm

namespace
{

using namespace duetos;
using namespace duetos::mm;

constexpr u64 kMiB = 1024ull * 1024ull;

void AddAvailable(u64 base, u64 len)
{
    MultibootMmapEntry e{};
    e.base_addr = base;
    e.length = len;
    e.type = kMmapTypeAvailable;
    g_mmap.push_back(e);
}

bool Overlaps(u64 a, u64 a_len, u64 b, u64 b_end)
{
    return a < b_end && a + a_len > b;
}

// A slid UEFI boot whose loader did not fill kernel_blob_phys_*: the derived
// slid blob [blob + slide, blob_end + slide) sits in the one available
// region above every floor. The bitmap must not land on it.
void TestDerivedSlidBlobIsAvoided()
{
    g_mmap.clear();
    g_kernel_end = 16 * kMiB;
    g_blob_start = 32 * kMiB;
    g_blob_end = 40 * kMiB;
    AddAvailable(64 * kMiB, 64 * kMiB); // [64, 128) MiB

    FrameAllocatorBootLayout layout{};
    layout.kaslr_slide = 32 * kMiB;
    layout.kernel_phys_base = 4 * kMiB; // slid kernel [4, 20) MiB, below the region
    layout.kernel_phys_end = 20 * kMiB;
    layout.kernel_linked_end_phys = 16 * kMiB;
    // kernel_blob_phys_* left empty: the reviewer's latent case. Init derives
    // and reserves [64, 72) MiB, the very start of the only free region.
    const u64 derived_base = g_blob_start + layout.kaslr_slide;
    const u64 derived_end = g_blob_end + layout.kaslr_slide;

    const u64 bitmap_bytes = 1 * kMiB;
    const uptr info_phys = 1 * kMiB; // low, out of the way
    const u64 home = FindBitmapHome(info_phys, 4096, bitmap_bytes, &layout);
    EXPECT_TRUE(home != 0);
    EXPECT_FALSE(Overlaps(home, bitmap_bytes, derived_base, derived_end));
    EXPECT_TRUE(home >= derived_end);
}

// The loader-supplied range wins over the derived one, and an unslid boot
// with no blob fields has no slid blob range at all.
void TestSlidBlobRangeSources()
{
    {
        FrameAllocatorBootLayout derived{};
        derived.kaslr_slide = 32 * kMiB;
        g_blob_start = 32 * kMiB;
        g_blob_end = 40 * kMiB;
        u64 db = 0;
        u64 de = 0;
        EXPECT_TRUE(SlidBlobRange(&derived, &db, &de));
        EXPECT_EQ(db, 64 * kMiB);
        EXPECT_EQ(de, 72 * kMiB);
    }
    g_blob_start = 32 * kMiB;
    g_blob_end = 40 * kMiB;
    FrameAllocatorBootLayout layout{};
    u64 b = 1;
    u64 e = 1;
    EXPECT_FALSE(SlidBlobRange(nullptr, &b, &e));
    EXPECT_FALSE(SlidBlobRange(&layout, &b, &e)); // no slide, no fields
    EXPECT_EQ(b, 1u);
    layout.kaslr_slide = 8 * kMiB;
    layout.kernel_blob_phys_base = 200 * kMiB;
    layout.kernel_blob_phys_end = 208 * kMiB;
    EXPECT_TRUE(SlidBlobRange(&layout, &b, &e));
    EXPECT_EQ(b, 200 * kMiB);
    EXPECT_EQ(e, 208 * kMiB);
    // Embed OFF: start == end, nothing derived.
    layout.kernel_blob_phys_base = 0;
    layout.kernel_blob_phys_end = 0;
    g_blob_end = g_blob_start;
    EXPECT_FALSE(SlidBlobRange(&layout, &b, &e));
}

// GRUB / Multiboot path (no layout): the bitmap still lands above the linked
// blob when .bss ends at the blob start (KASAN/UBSAN builds).
void TestMultibootPathAboveLinkedBlob()
{
    g_mmap.clear();
    g_kernel_end = 32 * kMiB;
    g_blob_start = 32 * kMiB;
    g_blob_end = 48 * kMiB;
    AddAvailable(1 * kMiB, 255 * kMiB);
    const u64 home = FindBitmapHome(2 * kMiB, 4096, 1 * kMiB, nullptr);
    EXPECT_TRUE(home >= 48 * kMiB);
}

} // namespace

int main()
{
    TestSlidBlobRangeSources();
    TestDerivedSlidBlobIsAvoided();
    TestMultibootPathAboveLinkedBlob();
    return ::duetos_host_test::finish_main("frame_bitmap_home_w2u");
}
