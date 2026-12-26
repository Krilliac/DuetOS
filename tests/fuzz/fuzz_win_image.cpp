// DuetOS -- image decoder of the Win32 drawing DLLs.
//
// userland/libs/common/duet_image_decode.h turns a BMP or PNG that a program
// hands to GDI+ (from any file, or any byte stream) into pixels, inside that
// program. Bounds errors here are memory corruption in the program. The heap
// limit below keeps a picture that is merely large from counting as a crash.

#include <cstddef>
#include <cstdint>
#include <cstdlib>

namespace
{

void* FuzzAlloc(unsigned long long n)
{
    // At least one byte, exactly sized, so ASan sees the first byte past the end.
    return n > (8u << 20) ? nullptr : std::malloc(n ? static_cast<std::size_t>(n) : 1u);
}

} // namespace

#define DUET_IMG_ALLOC(n) FuzzAlloc(n)
#define DUET_IMG_FREE(p) std::free(p)
#include "../../userland/libs/common/duet_image_decode.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size > (1u << 20))
        return 0;
    duet_img_u32* px = nullptr;
    duet_img_u32 w = 0;
    duet_img_u32 h = 0;
    if (duet_image_decode(data, static_cast<duet_img_u32>(size), &px, &w, &h) != DUET_IMG_OK)
    {
        if (px != nullptr)
            std::abort(); // a failure must not hand out memory
        return 0;
    }
    // Every pixel the caller is told about must exist and be initialised.
    volatile duet_img_u32 sum = 0;
    for (std::size_t i = 0; i < static_cast<std::size_t>(w) * h; ++i)
        sum = sum + px[i];
    std::free(px);
    return 0;
}
