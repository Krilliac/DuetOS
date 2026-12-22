#pragma once
// The whole shipped kernel/drivers/video/framebuffer.cpp over exact-size heap
// surfaces, so ASan sees one byte too far. Include it in one source file of a
// test only: framebuffer.cpp is compiled here, not copied.
#include "host_test_helper.h"

#include "drivers/video/framebuffer.cpp"
#include "drivers/video/ttf.h"

#include <cstdlib>
#include <cstring>
#include <map>
#include <vector>

#include "kernel_simd_host.h"

using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::uptr;

namespace fbtest
{
inline int g_fail_allocs = 0; // bit i set: allocation i of a pair fails
inline int g_alloc_index = 0;
inline u64 g_exact_bytes = 0; // bytes the compose surfaces really need
inline u8 g_fill = 0xA5;      // fill of fresh frames (uninitialised data)
inline std::map<u64, u64> g_live_allocs;
inline u8* g_mmio = nullptr;
} // namespace fbtest

namespace duetos::mm
{
void* MapMmioShared(PhysAddr, u64)
{
    return fbtest::g_mmio;
}
::duetos::core::Result<PhysAddr> AllocateContiguousFrames(u64 count)
{
    const int i = fbtest::g_alloc_index++;
    if ((fbtest::g_fail_allocs >> i) & 1)
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    EXPECT_TRUE(count * 4096 >= fbtest::g_exact_bytes);
    void* p = std::malloc(fbtest::g_exact_bytes);
    std::memset(p, fbtest::g_fill, fbtest::g_exact_bytes);
    fbtest::g_live_allocs[reinterpret_cast<u64>(p)] = count;
    return static_cast<PhysAddr>(reinterpret_cast<u64>(p));
}
void FreeContiguousFrames(PhysAddr base, u64 count)
{
    auto it = fbtest::g_live_allocs.find(base);
    EXPECT_TRUE(it != fbtest::g_live_allocs.end() && it->second == count);
    if (it != fbtest::g_live_allocs.end())
    {
        std::free(reinterpret_cast<void*>(base));
        fbtest::g_live_allocs.erase(it);
    }
}
void* PhysToVirt(PhysAddr phys)
{
    return reinterpret_cast<void*>(phys);
}
void SetPteFlags4K(u64, u64) {}
} // namespace duetos::mm

namespace duetos::arch
{
bool ReadMsrSafe(u32, u64*)
{
    return false;
}
extern "C" bool WriteMsrSafe(u32, u64)
{
    return false;
}
void PatPublishFromThisCpu() {}
} // namespace duetos::arch

namespace duetos::cpu
{
u32 IpiCallEach(IpiCallFn, void*, bool)
{
    return 0;
}
bool BspInstalled()
{
    return true;
}
} // namespace duetos::cpu

namespace duetos::drivers::gpu::intel
{
bool IntelBltColorFill(const BltSurfaceDescriptor&, u32, u32, u32, u32, u32)
{
    return false;
}
} // namespace duetos::drivers::gpu::intel

namespace duetos::util
{
void SatLogClamp(const char*, u64, u64, void*) {}
} // namespace duetos::util

namespace duetos::time
{
u64 MonotonicNs()
{
    static u64 t = 0;
    return __atomic_add_fetch(&t, 1000, __ATOMIC_RELAXED);
}
} // namespace duetos::time

namespace fbtest
{
namespace dv = duetos::drivers::video;

struct Mode
{
    u8 bpp;
    bool rgbx;    // 32 bpp with R and B swapped (non-native layout)
    bool compose; // through the shadow
};

// A bound surface: `pitch` bytes per row, last row exact (no slack after it).
struct Surface
{
    u32 w, h, pitch;
    Mode mode;
    u8* mem = nullptr;
    u64 bytes = 0;
    Surface(u32 w_, u32 h_, u32 pad, Mode m) : w(w_), h(h_), pitch(w_ * (m.bpp / 8u) + pad), mode(m)
    {
        bytes = static_cast<u64>(pitch) * h;
        mem = static_cast<u8*>(std::malloc(bytes));
        std::memset(mem, 0xC3, bytes);
        g_exact_bytes = static_cast<u64>(w) * 4 * h;
        g_mmio = mem;
        dv::FramebufferDropComposeBuffers();
        g_alloc_index = 0;
        EXPECT_TRUE(dv::FramebufferRebind(0x1000000, w, h, pitch, m.bpp));
        if (m.rgbx)
            dv::g_color_layout = dv::FramebufferRgbxLayout();
        dv::g_invalidation_count = 0;
    }
    ~Surface()
    {
        dv::FramebufferDropComposeBuffers();
        EXPECT_TRUE(g_live_allocs.empty());
        dv::g_available = false;
        std::free(mem);
    }
    Surface(const Surface&) = delete;
    Surface& operator=(const Surface&) = delete;
    u32 At(u32 x, u32 y) const
    {
        const u8* p = mem + static_cast<u64>(y) * pitch + static_cast<u64>(x) * (mode.bpp / 8u);
        const u32 raw = p[0] | (u32{p[1]} << 8) | (u32{p[2]} << 16);
        return mode.rgbx ? (((raw & 0xFF) << 16) | (raw & 0xFF00) | (raw >> 16)) : raw;
    }
    bool PaddingIntact() const
    {
        for (u32 y = 0; y < h; ++y)
            for (u32 i = w * (mode.bpp / 8u); i < pitch; ++i)
                if (mem[static_cast<u64>(y) * pitch + i] != 0xC3)
                    return false;
        return true;
    }
    std::vector<u32> Pixels() const
    {
        std::vector<u32> v(static_cast<size_t>(w) * h);
        for (u32 y = 0; y < h; ++y)
            for (u32 x = 0; x < w; ++x)
                v[static_cast<size_t>(y) * w + x] = At(x, y);
        return v;
    }
};
} // namespace fbtest
