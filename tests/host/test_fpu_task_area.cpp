// Exercise sched.cpp's AllocFpuState and fpu.cpp's FpuInitTaskArea with
// simulated allocator addresses and CPUID-reported save area sizes.
#include "host_test_helper.h"
#include "arch/x86_64/fpu.h"

#include <algorithm>
#include <array>

namespace duetos::arch
{
static u32 g_save_area_size;
u32 FpuSaveAreaSize()
{
    return g_save_area_size;
}
#include "fpu_init_task_area.inc"
} // namespace duetos::arch

namespace duetos::mm
{
static u8* allocation;
void* KMalloc(u64 bytes)
{
    EXPECT_EQ(bytes, arch::FpuSaveAreaSize() + 63u);
    return allocation;
}
} // namespace duetos::mm

namespace duetos
{
#include "alloc_fpu_state.inc"

void CheckReset(u32 size, size_t skew)
{
    constexpr u8 guard = 0xa5;
    alignas(64) std::array<u8, 64 + 63 + 2688 + 64> storage;
    storage.fill(guard);
    mm::allocation = storage.data() + 64 + skew;
    arch::g_save_area_size = size;
    u8* raw = nullptr;
    u8* aligned = nullptr;
    EXPECT_TRUE(AllocFpuState(&raw, &aligned));
    EXPECT_TRUE(raw == mm::allocation);
    // For an already aligned start no padding is needed. For each of
    // the other 63 residues the next boundary is exactly one line later.
    auto* expected = storage.data() + (skew == 0 ? 64 : 128);
    EXPECT_TRUE(aligned == expected);
    EXPECT_TRUE(std::all_of(storage.data(), expected, [=](u8 b) { return b == guard; }));
    EXPECT_TRUE(std::all_of(expected + size, storage.data() + storage.size(), [=](u8 b) { return b == guard; }));
    std::array<u8, 2688> reset{};
    reset[0] = 0x7f;
    reset[1] = 0x03;
    reset[0x18] = 0x80;
    reset[0x19] = 0x1f;
    // Includes MXCSR's high word, the entire XSAVE header at [512,576),
    // and all extension bytes, even when a recycled frame was nonzero.
    EXPECT_TRUE(std::equal(reset.begin(), reset.begin() + size, expected));
}
} // namespace duetos

int main()
{
    for (const auto size : {512u, 832u, 2688u})
        for (size_t skew = 0; skew < 64; ++skew)
            duetos::CheckReset(size, skew);
    return duetos_host_test::finish_main("fpu_task_area");
}
