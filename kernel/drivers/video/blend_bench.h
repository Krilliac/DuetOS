#pragma once

/*
 * DuetOS - throughput of the compositor's row loops (blend_rows.h) on heap
 * memory: every loop once as the scalar reference and once the way the
 * compositor calls it. Used by `bench blend` and the `simd_probe=1` boot.
 */

#include "util/types.h"

namespace duetos::drivers::video
{

struct BlendBenchRow
{
    const char* name;
    u64 pixels;
    u64 ns; // 0 when the kernel has no clocksource
};

inline constexpr u32 kBlendBenchRows = 8;

/// Run every case over `iters` x 16384 pixels. Returns false when the heap
/// cannot supply the two 64 KiB bitmaps. Context: a task; busy for the whole
/// run, no lock held. `stop`, when given, is asked before every iteration and
/// ends the run by returning true; the rows that did not finish keep their
/// value.
bool BlendBenchRun(u64 iters, BlendBenchRow (&out)[kBlendBenchRows], bool (*stop)() = nullptr);

constexpr u64 BlendBenchNsPer1000Px(const BlendBenchRow& row)
{
    return (row.pixels != 0) ? row.ns * 1000ULL / row.pixels : 0;
}

constexpr u64 BlendBenchMpixPerSec(const BlendBenchRow& row)
{
    return (row.ns != 0) ? row.pixels * 1000ULL / row.ns : 0;
}

} // namespace duetos::drivers::video
