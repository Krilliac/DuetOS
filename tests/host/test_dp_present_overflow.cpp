// tests/host/test_dp_present_overflow.cpp
//
// Deep Pass regression test for gm:s44:00:
//   OpPresentClient u64 dimension multiply overflow (w=0x80010001, h=0x7FFF0001
//   wraps w*h*4ULL to 4 bytes mod 2^64, bypassing kWinMaxPresentBytes and causing
//   massive OOB heap reads in FramebufferBlit), plus defensive dimension/pitch
//   validation in WindowSwapPresentBuffer, WindowClientBitBlt,
//   WindowClientBitBltRop, and FramebufferBlit.
// OpClearFramebufferRgba: fills the live screen only while the desktop owns it.
//
// Compiles the VERBATIM kernel function bodies extracted via host_kernel_function.

#include "host_test_helper.h"

#include "drivers/video/blend_rows.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "drivers/video/win_gdi_raster.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

using namespace duetos_host_test;
using duetos::i32;
using duetos::u32;
using duetos::u64;
using duetos::u8;

// ---------------------------------------------------------------------------
// Minimal host harness for verbatim OpPresentClient (kernel/syscall/syscall_vk.cpp)
// ---------------------------------------------------------------------------
namespace duetos::arch
{
struct TrapFrame
{
    u64 rdx;
    u64 r8;
    u64 r9;
    u64 r10;
};
} // namespace duetos::arch

namespace duetos::core
{
struct Process
{
    u64 pid;
};
static Process g_fake_proc{42u};
static Process* CurrentProcess()
{
    return &g_fake_proc;
}
constexpr u32 kCapDebug = 3u;
static void RecordSandboxDenial(u32) {}
} // namespace duetos::core

namespace duetos::mm
{
static u32 g_kfree_calls = 0u;
static void KFree(void* p)
{
    ++g_kfree_calls;
    std::free(p);
}
static u32 g_copy_from_user_calls = 0u;
static bool CopyFromUser(void* dst, const void* src, u64 bytes)
{
    ++g_copy_from_user_calls;
    if (dst == nullptr || src == nullptr || bytes == 0u)
        return false;
    std::memcpy(dst, src, static_cast<std::size_t>(bytes));
    return true;
}
} // namespace duetos::mm

namespace duetos::subsystems::win32
{
static u32 HwndToCompositorHandleForCaller(u64 hwnd, u64)
{
    return (hwnd == 1u) ? 0u : duetos::drivers::video::kWindowInvalid;
}
} // namespace duetos::subsystems::win32

// ---------------------------------------------------------------------------
// Verbatim WindowSwapPresentBuffer, WindowClientBitBlt, WindowClientBitBltRop,
// and FramebufferBlit inside duetos::drivers::video
// ---------------------------------------------------------------------------
namespace duetos::drivers::video
{

static Theme g_theme{};
const Theme& ThemeCurrent()
{
    return g_theme;
}

static bool g_locked = false;
void CompositorLock()
{
    g_locked = true;
}
void CompositorUnlock()
{
    g_locked = false;
}
static bool g_desktop_owns_screen = true;
bool DesktopOwnsScreen()
{
    EXPECT_TRUE(g_locked);
    return g_desktop_owns_screen;
}
struct DisplayInfo
{
    bool available;
    u32 width;
    u32 height;
};
static DisplayInfo Query()
{
    return DisplayInfo{true, 64u, 64u};
}
static u32 g_screen_fills = 0u;
void FramebufferFillRect(u32, u32, u32, u32, u32)
{
    ++g_screen_fills;
}
void FramebufferAddDamage(u32, u32, u32, u32) {}
void FramebufferDropSnapshot() {}
static u32 g_compose_calls = 0u;
void DesktopCompose(u32, const char*)
{
    ++g_compose_calls;
}
static u32 g_present_calls = 0u;
void FramebufferPresent()
{
    ++g_present_calls;
}

#ifndef DUETOS_HOST_SIMD_ROWS
// blend_rows.cpp needs kernel_simd.S, which only a GNU-syntax x86_64
// toolchain assembles.
void SurfaceCopy(u32* dst, u64 dst_pitch, const u32* src, u64 src_pitch, u32 w, u32 h)
{
    for (u32 y = 0; y < h; ++y)
    {
        std::memcpy(reinterpret_cast<u8*>(dst) + y * dst_pitch, reinterpret_cast<const u8*>(src) + y * src_pitch,
                    w * sizeof(u32));
    }
}
#endif

// FramebufferBlit harness state.
static bool g_available = true;
static FramebufferInfo g_info{};
static FramebufferColorLayout g_color_layout = FramebufferDefaultBgrxLayout();
static std::vector<u32> g_fb_mem;
static u32 g_mark_damage_calls = 0u;

struct WriteTarget
{
    u8* base;
    u32 pitch;
};

static bool HeldByOther()
{
    return false;
}
static bool UsingComposeShadow()
{
    return true;
}
static WriteTarget GetWriteTarget()
{
    return WriteTarget{reinterpret_cast<u8*>(g_fb_mem.data()), g_info.pitch};
}
static void WriteLivePixelCanonical(u32, u32, u32) {}
static void MarkDamage(u32, u32, u32, u32)
{
    ++g_mark_damage_calls;
}

#include "dp_framebuffer_blit.inc"

// Widget harness state for WindowSwapPresentBuffer / WindowClientBitBlt / WindowClientBitBltRop.
static constexpr u32 kMaxPrims = 16u;

struct GdiBlitRec
{
    u32 rop3 = 0u;
    u32 rgb = 0u;
    u32 pat_off = kWinGdiNoOffset;
    u32 pat_w = 0u;
    u32 pat_h = 0u;
    i32 org_x = 0;
    i32 org_y = 0;
};

struct RegisteredWindow
{
    bool valid = true;
    u32* present_pixels = nullptr;
    u32 present_w = 0u;
    u32 present_h = 0u;
    u64 gdi_version = 0u;
    bool clip_enabled = false;
    u32 clip_count = 0u;
    u32 blit_pool_used = 0u;
    u8 blit_pool[kWinBlitPoolBytes]{};
    u32 prim_count = 0u;
    WinGdiPrim prims[kMaxPrims]{};
};

static RegisteredWindow g_windows[1]{};
static u64 g_gdi_version_seq = 0u;

static bool WindowValid(WindowHandle h)
{
    return h == 0u && g_windows[0].valid;
}

static u32 GdiPoolAlloc(RegisteredWindow& w, u64 bytes)
{
    if (bytes > kWinBlitPoolBytes || w.blit_pool_used > kWinBlitPoolBytes - bytes)
        return kWinGdiNoOffset;
    const u32 off = w.blit_pool_used;
    w.blit_pool_used += static_cast<u32>(bytes);
    return off;
}

static void GdiPoolCopy(RegisteredWindow& w, u32 off, const void* src, u64 bytes)
{
    std::memcpy(w.blit_pool + off, src, static_cast<std::size_t>(bytes));
}

static bool GdiPoolBrush(RegisteredWindow&, const gdiraster::GdiBrush&, u32* pat_off)
{
    if (pat_off != nullptr)
        *pat_off = kWinGdiNoOffset;
    return true;
}

static bool PrimListAppend(RegisteredWindow& w, const WinGdiPrim& p)
{
    if (w.prim_count >= kMaxPrims)
        return false;
    w.prims[w.prim_count++] = p;
    return true;
}

#include "dp_window_swap_present.inc"
#include "dp_window_client_bitblt.inc"
#include "dp_window_client_bitblt_rop.inc"

} // namespace duetos::drivers::video

// ---------------------------------------------------------------------------
// Verbatim OpPresentClient in duetos::syscall
// ---------------------------------------------------------------------------
namespace duetos::syscall
{

static u32 g_acquire_calls = 0u;
static u64 g_last_acquire_bytes = 0u;
static u32* AcquirePresentStagingBuffer(u64 bytes)
{
    ++g_acquire_calls;
    g_last_acquire_bytes = bytes;
    if (bytes == 0u || bytes > drivers::video::kWinMaxPresentBytes)
        return nullptr;
    return static_cast<u32*>(std::malloc(static_cast<std::size_t>(bytes)));
}

static void RecycleOrFreePresentBuffer(u32* ptr, u64)
{
    std::free(ptr);
}

static bool HasScanoutPrivilege(core::Process*)
{
    return true;
}

#include "dp_op_clear_framebuffer.inc"
#include "dp_op_present_client.inc"

} // namespace duetos::syscall

namespace
{

void TestOpPresentClientOverflowRejected()
{
    using namespace duetos::drivers::video;

    // Reset fake window and framebuffer (64x64).
    g_windows[0] = RegisteredWindow{};
    g_fb_mem.assign(64u * 64u, 0u);
    g_info = FramebufferInfo{};
    g_info.virt = g_fb_mem.data();
    g_info.width = 64u;
    g_info.height = 64u;
    g_info.pitch = 64u * 4u;
    g_info.bpp = 32u;
    g_available = true;
    g_mark_damage_calls = 0u;

    // Exact exploit payload from gm:s44:00:
    //   0x80010001 * 0x7FFF0001 == 0x4000000000000001
    //   * 4ULL wraps mod 2^64 to 4ULL <= kWinMaxPresentBytes (16 MiB)!
    constexpr u32 kExploitW = 0x80010001u;
    constexpr u32 kExploitH = 0x7FFF0001u;
    u32* four_byte_user_buf = static_cast<u32*>(std::malloc(4u));
    *four_byte_user_buf = 0x00FF00FFu;

    duetos::syscall::g_acquire_calls = 0u;
    duetos::mm::g_copy_from_user_calls = 0u;

    duetos::arch::TrapFrame tf{};
    tf.rdx = 1u; // valid hwnd -> h_comp = 0
    tf.r10 = kExploitW;
    tf.r8 = kExploitH;
    tf.r9 = reinterpret_cast<u64>(four_byte_user_buf);

    const u64 rc = duetos::syscall::OpPresentClient(&tf);
    EXPECT_EQ(rc, 0ULL);
    EXPECT_EQ(duetos::syscall::g_acquire_calls, 0u);
    EXPECT_EQ(duetos::mm::g_copy_from_user_calls, 0u);
    EXPECT_EQ(g_windows[0].present_pixels, nullptr);
    EXPECT_EQ(g_windows[0].present_w, 0u);
    EXPECT_EQ(g_windows[0].present_h, 0u);

    // Defensive check on WindowSwapPresentBuffer directly.
    u32* swapped = WindowSwapPresentBuffer(0u, four_byte_user_buf, kExploitW, kExploitH, nullptr, nullptr);
    EXPECT_EQ(swapped, four_byte_user_buf);
    EXPECT_EQ(g_windows[0].present_pixels, nullptr);

    // Defensive check on WindowClientBitBlt and WindowClientBitBltRop with the same wrap pair.
    WindowClientBitBlt(0u, 0, 0, four_byte_user_buf, kExploitW, kExploitH);
    EXPECT_EQ(g_windows[0].prim_count, 0u);

    duetos::drivers::video::gdiraster::GdiBrush brush{};
    EXPECT_FALSE(WindowClientBitBltRop(0u, 0, 0, four_byte_user_buf, kExploitW, kExploitH, 0x00CC0020u, brush));
    EXPECT_EQ(g_windows[0].prim_count, 0u);

    // Defensive check on FramebufferBlit with absurd src_pitch_px (8 GiB stride) or src_pitch_px < src_w.
    FramebufferBlit(0u, 0u, four_byte_user_buf, 16u, 16u, kExploitW);
    EXPECT_EQ(g_mark_damage_calls, 0u);
    FramebufferBlit(0u, 0u, four_byte_user_buf, 16u, 16u, 4u);
    EXPECT_EQ(g_mark_damage_calls, 0u);

    std::free(four_byte_user_buf);

    // Valid small present (4x4 = 64 bytes) must succeed and blit cleanly.
    std::vector<u32> valid_px(16u, 0x00112233u);
    tf.r10 = 4u;
    tf.r8 = 4u;
    tf.r9 = reinterpret_cast<u64>(valid_px.data());
    EXPECT_EQ(duetos::syscall::OpPresentClient(&tf), 1ULL);
    EXPECT_NE(g_windows[0].present_pixels, nullptr);
    EXPECT_EQ(g_windows[0].present_w, 4u);
    EXPECT_EQ(g_windows[0].present_h, 4u);

    FramebufferBlit(0u, 0u, g_windows[0].present_pixels, 4u, 4u, 4u);
    EXPECT_EQ(g_mark_damage_calls, 1u);
    EXPECT_EQ(g_fb_mem[0], 0x00112233u);
    EXPECT_EQ(g_fb_mem[3u * 64u + 3u], 0x00112233u);

    std::free(g_windows[0].present_pixels);
    g_windows[0].present_pixels = nullptr;
}

// The login gate, a security prompt, the secure screen or the text console has
// the screen: a privileged program must not paint over it either.
void TestClearOnlyWhileTheDesktopOwnsTheScreen()
{
    using namespace duetos::drivers::video;
    duetos::arch::TrapFrame tf{};
    tf.rdx = 0xFF102030u;
    for (const bool desktop : {false, true})
    {
        g_desktop_owns_screen = desktop;
        g_screen_fills = 0u;
        EXPECT_EQ(duetos::syscall::OpClearFramebufferRgba(&tf), desktop ? 1ULL : 0ULL);
        EXPECT_EQ(g_screen_fills, desktop ? 1u : 0u);
        EXPECT_FALSE(g_locked);
    }
}

} // namespace

int main()
{
    TestClearOnlyWhileTheDesktopOwnsTheScreen();
    TestOpPresentClientOverflowRejected();
    return duetos_host_test::finish_main("dp_present_overflow");
}
