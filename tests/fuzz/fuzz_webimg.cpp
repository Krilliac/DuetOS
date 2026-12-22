// DuetOS - browser image decoder fuzz harness.
//
// kernel/web/png.cpp, kernel/web/jpeg.cpp and kernel/apps/browser/favicon.cpp
// decode the images of any page the browser opens, so every byte comes from a
// remote server. They are separate decoders from util/png and util/jpeg
// (fuzz_png / fuzz_jpeg): every PNG colour type and depth, Adam7, APNG frame
// composition, progressive JPEG, and ICO/BMP favicons.
//
// The container's own magic picks the decoder, as the browser does. The
// arena is one exact-size heap block, so ASan sees a write past the end of
// the pool; the output pixels are read back in full.

#include "apps/browser/favicon.h"
#include "fuzz_fixup.h"
#include "fuzz_input.h"
#include "web/jpeg.h"
#include "web/png.h"

#include <cstdint>
#include <cstdlib>
#include <memory>

namespace
{
using duetos::u32;
using duetos::u64;
using duetos::u8;

constexpr u32 kArenaBytes = 4u * 1024u * 1024u;

u8* Arena()
{
    static const std::unique_ptr<u8[]> arena(new u8[kArenaBytes]);
    return arena.get();
}

void TouchImage(u32 w, u32 h, const u8* px)
{
    FUZZ_ASSERT(px != nullptr && w != 0 && h != 0);
    FUZZ_ASSERT(px >= Arena() && u64(px - Arena()) + u64(w) * h * 4u <= kArenaBytes);
    fuzzin::Touch(px, u64(w) * h * 4u);
}
} // namespace

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* data, size_t size, size_t max_size, unsigned int seed)
{
    const size_t n = LLVMFuzzerMutate(data, size, max_size);
    if ((seed & 15u) == 0 || n < 4)
        return n;
    // PNG, or an ICO that carries one: repair the CRCs of the PNG part.
    if (data[0] == 0x89)
        fuzzfix::FixPng(data, n);
    else if (data[0] == 0 && n > 22)
    {
        const u32 off = fuzzfix::Le32(data + 18);
        if (off < n && data[off] == 0x89)
            fuzzfix::FixPng(data + off, n - off);
    }
    return n;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    using namespace duetos::web;
    if (size > (1u << 20))
        return 0;
    const u32 len = static_cast<u32>(size);

    PngArena arena(Arena(), kArenaBytes);
    PngImage png{};
    if (PngDecode(data, len, arena, &png))
        TouchImage(png.width, png.height, png.pixels);
    if (PngIsApng(data, len))
    {
        static ApngAnimation anim;
        anim = ApngAnimation{};
        arena.Reset();
        if (PngDecodeApng(data, len, arena, &anim))
        {
            FUZZ_ASSERT(anim.frameCount <= kApngMaxFrames);
            for (u32 i = 0; i < anim.frameCount; ++i)
                TouchImage(anim.width, anim.height, anim.frames[i].pixels);
        }
    }

    JpegHeaderInfo hdr{};
    if (JpegProbeHeader(data, len, &hdr) && hdr.ok && hdr.supported)
    {
        // The estimate is what the browser sizes its pool with, so a decode
        // must fit in it: give it exactly that and let ASan guard the end.
        const u64 need = JpegEstimateArenaBytes(hdr.width, hdr.height, hdr.components, hdr.progressive);
        if (need != 0 && need <= kArenaBytes)
        {
            const std::unique_ptr<u8[]> exact(new u8[need]);
            PngArena ja(exact.get(), static_cast<u32>(need));
            JpegImage jpg{};
            if (JpegDecode(data, len, ja, &jpg))
            {
                FUZZ_ASSERT(jpg.width == hdr.width && jpg.height == hdr.height);
                fuzzin::Touch(jpg.pixels, u64(jpg.width) * jpg.height * 4u);
            }
        }
    }

    static duetos::apps::browser::TabFavicon icon;
    (void)duetos::apps::browser::FaviconDecodeTo16x16(data, len, &icon);
    return 0;
}
