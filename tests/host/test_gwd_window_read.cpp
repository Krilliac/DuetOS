// g-win-draw: BitBlt from a window DC. DoGdiBitBltDC took only a memory DC as
// its source, so a program (or gdiplus.dll, which must blend translucent
// pixels with what the window shows) could not read back its own window.
// Compiles the shipping handler, lifted from gdi_objects.cpp, against a fake
// compositor.
#include "host_test_helper.h"

#include "util/types.h"

#include <cstdlib>

using duetos::i32;
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace duetos
{
namespace arch
{
struct TrapFrame
{
    u64 rax, rdi;
};
} // namespace arch
namespace core
{
struct Process
{
    u64 pid;
};
Process g_process{7};
Process* CurrentProcess()
{
    return &g_process;
}
} // namespace core
namespace mm
{
int g_live = 0;
void* KMalloc(u64 n)
{
    ++g_live;
    return std::malloc(n);
}
void KFree(void* p)
{
    --g_live;
    std::free(p);
}
bool CopyFromUser(void* dst, const void* src, u64 n)
{
    std::memcpy(dst, src, n);
    return true;
}
} // namespace mm
namespace drivers::video
{
inline constexpr u32 kWinBlitMaxPx = 64 * 1024;
inline constexpr u32 kWindowInvalid = 0xFFFFFFFFu;
inline constexpr i32 kClientW = 40;
inline constexpr i32 kClientH = 30;
int g_lock_depth = 0;
int g_blits = 0;
struct Theme
{
    u32 desktop_bg;
};
const Theme& ThemeCurrent()
{
    static const Theme t{0};
    return t;
}
void CompositorLock()
{
    EXPECT_EQ(g_lock_depth, 0);
    ++g_lock_depth;
}
void CompositorUnlock()
{
    --g_lock_depth;
}
void DesktopCompose(u32, const char*) {}
void WindowClientBitBlt(u32, i32, i32, const u32*, u32, u32)
{
    ++g_blits;
}
// Client pixel (x, y) is 0xAA0000 + y * 256 + x.
bool WindowClientReadPixel(u32 h, i32 x, i32 y, u32* out)
{
    EXPECT_EQ(g_lock_depth, 1);
    if (h != 3 || x < 0 || y < 0 || x >= kClientW || y >= kClientH)
        return false;
    *out = 0xAA0000u + static_cast<u32>(y) * 256u + static_cast<u32>(x);
    return true;
}
} // namespace drivers::video

namespace subsystems::win32
{
using namespace duetos::drivers::video;
inline constexpr u64 kGdiTagMask = 0x0F000000u;
inline constexpr u64 kGdiTagMemDC = 0x01000000u;
struct MemDC
{
};
struct Bitmap
{
    u32 width, height, pitch;
    u32* pixels;
};
u32 g_dst[64 * 64];
int g_pins = 0;
// Window 0x51 belongs to pid 7, window 0x52 to somebody else.
u32 HwndToCompositorHandleForCaller(u64 hwnd, u64 pid)
{
    return (hwnd == 0x51 && pid == 7) ? 3u : kWindowInvalid;
}
bool GdiPinMemDcBitmap(u64 hdc, MemDC*, Bitmap* bmp, u32* slot)
{
    if (hdc != 0x01000001u)
        return false;
    *bmp = Bitmap{64, 64, 64 * 4, g_dst};
    *slot = 0;
    ++g_pins;
    return true;
}
void GdiUnpinBitmap(u32)
{
    --g_pins;
}
struct BitmapPinGuard
{
    u32 slot = 0;
    bool pinned = false;
    ~BitmapPinGuard()
    {
        if (pinned)
            GdiUnpinBitmap(slot);
    }
};
void GdiBlitIntoBitmap(Bitmap* bmp, i32 x, i32 y, const u32* src, u32 w, u32 h, u32 stride)
{
    for (u32 j = 0; j < h; ++j)
        for (u32 i = 0; i < w; ++i)
            bmp->pixels[(static_cast<u32>(y) + j) * 64 + static_cast<u32>(x) + i] = src[j * stride + i];
}
struct BitBltArgs
{
    u64 hdc_dst, x, y, cx, cy, hdc_src, x1, y1, rop;
};
#include "gwd_read_window_dc_block.inc"
#include "gwd_bitblt_dc.inc"

u64 Blt(u64 dst, i32 x, i32 y, i32 cx, i32 cy, u64 src, i32 sx, i32 sy)
{
    const auto u = [](i32 v) { return static_cast<u64>(static_cast<u32>(v)); };
    BitBltArgs a{dst, u(x), u(y), u(cx), u(cy), src, u(sx), u(sy), 0x00CC0020u};
    arch::TrapFrame f{};
    f.rdi = reinterpret_cast<u64>(&a);
    DoGdiBitBltDC(&f);
    return f.rax;
}
} // namespace subsystems::win32
} // namespace duetos

int main()
{
    using namespace duetos::subsystems::win32;
    constexpr u64 kMem = 0x01000001u;

    // The window's pixels arrive in the memory DC, at the asked place.
    EXPECT_EQ(Blt(kMem, 2, 1, 5, 4, 0x51, 10, 20), 1u);
    EXPECT_EQ(g_dst[1 * 64 + 2], 0xAA0000u + 20 * 256 + 10);
    EXPECT_EQ(g_dst[4 * 64 + 6], 0xAA0000u + 23 * 256 + 14);
    EXPECT_EQ(g_dst[0], 0u);

    // Outside the client area there is nothing to read: black, not other windows.
    EXPECT_EQ(Blt(kMem, 10, 10, 3, 3, 0x51, 38, 28), 1u);
    EXPECT_EQ(g_dst[10 * 64 + 10], 0xAA0000u + 28 * 256 + 38);
    EXPECT_EQ(g_dst[10 * 64 + 12], 0u);
    EXPECT_EQ(g_dst[12 * 64 + 10], 0u);
    EXPECT_EQ(Blt(kMem, 0, 0, 2, 2, 0x51, 2147483647, 2147483647), 1u);
    EXPECT_EQ(g_dst[0], 0u);

    // Another process's window, a dead handle, and too many pixels are refused.
    EXPECT_EQ(Blt(kMem, 0, 0, 4, 4, 0x52, 0, 0), 0u);
    EXPECT_EQ(Blt(kMem, 0, 0, 4, 4, 0, 0, 0), 0u);
    EXPECT_EQ(Blt(kMem, 0, 0, 257, 256, 0x51, 0, 0), 0u);

    // A memory DC still works as before, bounds included.
    EXPECT_EQ(Blt(kMem, 30, 30, 5, 4, kMem, 2, 1), 1u);
    EXPECT_EQ(g_dst[30 * 64 + 30], 0xAA0000u + 20 * 256 + 10);
    EXPECT_EQ(Blt(kMem, 0, 0, 4, 4, kMem, 61, 0), 0u);
    EXPECT_EQ(Blt(0x51, 0, 0, 4, 4, kMem, 0, 0), 1u);
    EXPECT_EQ(duetos::drivers::video::g_blits, 1);

    EXPECT_EQ(g_pins, 0);
    EXPECT_EQ(duetos::mm::g_live, 0);
    EXPECT_EQ(duetos::drivers::video::g_lock_depth, 0);
    return duetos_host_test::finish_main("gwd_window_read");
}
