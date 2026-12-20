// DuetOS fuzz shim: a flat-buffer fake user address space for the
// fuzz_pe mapped-image phase (relocation + TLS walkers).
//
// While `g_fuzz_as` is non-null, pe_stubs.cpp resolves user-VA reads,
// writes against `bytes[0..size)` mapped at `base` (size is the exact
// image size and bytes an exact-size heap allocation, so ASan's redzone
// starts at the image end); an out-of-window read or write fails like an
// unmapped page. AddressSpaceLookupUserFrame is reached only through the
// ImageDirect* patchers, whose contract is that the caller already
// proved the target is in the image, so it TRAPS on a page outside the
// window: a dropped loader::ImageRangeInBounds guard aborts the
// harness. With `g_fuzz_as == nullptr` the stubs keep
// their original abort-on-use behaviour. Single-threaded.
#pragma once

#include "util/types.h"

namespace fuzz_pe
{
struct FuzzAs
{
    duetos::u64 base;
    duetos::u64 size;
    duetos::u8* bytes;
};

extern FuzzAs* g_fuzz_as;
} // namespace fuzz_pe
