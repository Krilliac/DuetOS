/*
 * DuetOS - throughput of the compositor's row loops. See blend_bench.h.
 */

#include "drivers/video/blend_bench.h"

#include "drivers/video/blend_rows.h"
#include "mm/kheap.h"
#include "time/timekeeper.h"

namespace duetos::drivers::video
{

namespace
{

constexpr u32 kAreaW = 256;
constexpr u32 kAreaH = 64;
constexpr u64 kAreaPixels = static_cast<u64>(kAreaW) * kAreaH;
constexpr u64 kPitch = kAreaW * 4ULL;

struct BenchCase
{
    const char* name;
    u32 w;
    u32 h;
    void (*run)(u32* dst, const u32* src, u32 w, u32 h);
};

void FillScalar(u32* dst, const u32*, u32 w, u32 h)
{
    SurfaceBlendFillScalar(dst, kPitch, w, h, 0x00336699U, 0x60);
}
void Fill(u32* dst, const u32*, u32 w, u32 h)
{
    SurfaceBlendFill(dst, kPitch, w, h, 0x00336699U, 0x60);
}
void RgbaScalar(u32* dst, const u32* src, u32 w, u32 h)
{
    (void)SurfaceBlendRgbaScalar(dst, kPitch, src, kAreaW, w, h);
}
void Rgba(u32* dst, const u32* src, u32 w, u32 h)
{
    (void)SurfaceBlendRgba(dst, kPitch, src, kAreaW, w, h);
}
void CopyScalar(u32* dst, const u32* src, u32 w, u32 h)
{
    SurfaceCopyScalar(dst, kPitch, src, kPitch, w, h);
}
void Copy(u32* dst, const u32* src, u32 w, u32 h)
{
    SurfaceCopy(dst, kPitch, src, kPitch, w, h);
}

constexpr BenchCase kCases[kBlendBenchRows] = {
    {"blend-fill-scalar", kAreaW, kAreaH, &FillScalar}, {"blend-fill", kAreaW, kAreaH, &Fill},
    {"blend-rgba-scalar", kAreaW, kAreaH, &RgbaScalar}, {"blend-rgba", kAreaW, kAreaH, &Rgba},
    {"row-copy-scalar", kAreaW, kAreaH, &CopyScalar},   {"row-copy", kAreaW, kAreaH, &Copy},
    {"rgba-64x1-scalar", 64, 1, &RgbaScalar},           {"rgba-64x1", 64, 1, &Rgba},
};

} // namespace

bool BlendBenchRun(u64 iters, BlendBenchRow (&out)[kBlendBenchRows], bool (*stop)())
{
    auto* dst = static_cast<u32*>(mm::KMalloc(kAreaPixels * 4ULL));
    auto* src = static_cast<u32*>(mm::KMalloc(kAreaPixels * 4ULL));
    if (dst == nullptr || src == nullptr)
    {
        mm::KFree(dst);
        mm::KFree(src);
        return false;
    }
    for (u64 i = 0; i < kAreaPixels; ++i)
    {
        dst[i] = static_cast<u32>(i * 2654435761ULL) & 0x00FFFFFFU;
        // Alpha 1..254: every pixel takes the full blend path.
        src[i] = ((static_cast<u32>(i % 254U) + 1U) << 24) | (static_cast<u32>(i * 40503ULL) & 0x00FFFFFFU);
    }
    bool stopped = false;
    for (u32 c = 0; c < kBlendBenchRows && !stopped; ++c)
    {
        const BenchCase& bench = kCases[c];
        // Small areas repeat more, so every case covers the same pixels.
        const u64 per_iter = kAreaPixels / (static_cast<u64>(bench.w) * bench.h);
        const u64 repeats = iters * per_iter;
        const u64 start = time::MonotonicNs();
        for (u64 i = 0; i < repeats; ++i)
        {
            if (stop != nullptr && i % per_iter == 0 && stop())
            {
                stopped = true;
                break;
            }
            bench.run(dst, src, bench.w, bench.h);
        }
        if (stopped)
            break;
        out[c] = {bench.name, iters * kAreaPixels, time::MonotonicNs() - start};
    }
    mm::KFree(dst);
    mm::KFree(src);
    return true;
}

} // namespace duetos::drivers::video
