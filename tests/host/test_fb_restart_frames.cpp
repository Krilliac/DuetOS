// tests/host/test_fb_restart_frames.cpp
//
// `domain restart framebuffer` / `module restart framebuffer` must not lose
// the compose buffers (video-core-4). The compositor's shadow and its
// presented snapshot are two runs of contiguous frames, 2 x width x height
// x 4 bytes together. FramebufferTeardown forgot them instead of freeing
// them and the next compose allocated new ones: about 8 MiB per restart at
// 1280x800.
//
// Compiled verbatim from the kernel sources:
//   kernel/drivers/video/framebuffer.cpp  FramebufferTeardown,
//       FramebufferDropComposeBuffers
//   kernel/core/boot_bringup.cpp          the body of the "framebuffer"
//       driver domain's restart hook
// The frame allocator, the re-init and the compose's lazy allocation are
// stand-ins that count frames.

#include "host_test_helper.h"

#include "drivers/video/framebuffer.h"

#include <map>

using duetos::u32;
using duetos::u64;

namespace
{
std::map<u64, u64> g_live_runs; // phys -> frames
u64 g_next_phys = 0x100000;
u64 g_frames_out = 0;
u32 g_frees = 0;
u32 g_bad_frees = 0;

u64 AllocRun(u64 frames)
{
    const u64 phys = g_next_phys;
    g_next_phys += frames * 4096u;
    g_live_runs[phys] = frames;
    g_frames_out += frames;
    return phys;
}
} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::mm
{
using PhysAddr = u64;
void FreeContiguousFrames(PhysAddr phys, u64 frames)
{
    ++g_frees;
    const auto it = g_live_runs.find(phys);
    if (it == g_live_runs.end() || it->second != frames)
    {
        ++g_bad_frees; // freed twice, or never allocated
        return;
    }
    g_frames_out -= frames;
    g_live_runs.erase(it);
}
} // namespace duetos::mm

namespace duetos::drivers::gpu
{
bool DisplayResyncFramebufferAfterRestart()
{
    return false;
}
} // namespace duetos::drivers::gpu

namespace duetos::drivers::video
{
using arch::SerialWrite;

namespace
{
// framebuffer.cpp's state, as far as teardown and the drop touch it.
bool g_available = false;
bool g_init_called = false;
FramebufferInfo g_info{};
FramebufferColorLayout g_color_layout = FramebufferDefaultBgrxLayout();
bool g_wc_enabled = false;
void* g_shadow_base = nullptr;
u32 g_shadow_pitch = 0;
bool g_compose_active = false;
u64 g_shadow_frames = 0;
u64 g_shadow_phys = 0;
u64 g_presented_phys = 0;
void* g_presented_base = nullptr;
bool g_presented_valid = false;
DamageRect g_damage = {};
u32 g_invalidation_count = 0;
u32 g_damage_rect_count = 0;
FramebufferPresentFn g_present_hook = nullptr;
u32 g_placeholder_pixels[4] = {};
} // namespace

void CompositorLock() {}
void CompositorUnlock() {}
// Tells the holder of the screen that its picture is gone.
u32 g_pixels_lost = 0;
void FramebufferPixelsLost()
{
    ++g_pixels_lost;
}

// The firmware surface comes back at its boot geometry.
void FramebufferReinit()
{
    g_info.width = 1280;
    g_info.height = 800;
    g_available = true;
    g_init_called = true;
}

#include "fbr_teardown.inc"
#include "fbr_drop_compose_buffers.inc"

// FramebufferBeginCompose's lazy allocation: with no shadow, one run for the
// shadow and one for the presented snapshot, sized for the live geometry.
void ComposeOnce()
{
    if (g_shadow_base != nullptr)
    {
        return;
    }
    const u64 frames = (static_cast<u64>(g_info.width) * g_info.height * 4u + 4095u) / 4096u;
    g_shadow_frames = frames;
    g_shadow_phys = AllocRun(frames);
    g_presented_phys = AllocRun(frames);
    g_shadow_base = g_placeholder_pixels;
    g_presented_base = g_placeholder_pixels;
    g_shadow_pitch = g_info.width * 4u;
}

void SetComposeActive(bool active)
{
    g_compose_active = active;
}
} // namespace duetos::drivers::video

namespace
{
// `domain restart framebuffer`: the kernel's own hook body.
void RestartFramebufferDomain()
{
#include "fbr_restart_hook.inc"
}

void TestRestartKeepsTheFrameCount()
{
    namespace video = duetos::drivers::video;
    video::FramebufferReinit();
    video::ComposeOnce();
    const u64 two_buffers = 2u * ((1280u * 800u * 4u + 4095u) / 4096u);
    EXPECT_EQ(g_frames_out, two_buffers);

    for (u32 i = 0; i < 3u; ++i)
    {
        const u32 lost_before = video::g_pixels_lost;
        RestartFramebufferDomain();
        EXPECT_TRUE(video::g_pixels_lost > lost_before); // whoever holds the screen paints again
        video::ComposeOnce();                            // the next frame allocates again
        EXPECT_EQ(g_frames_out, two_buffers);
    }
    EXPECT_EQ(g_bad_frees, 0u);

    // A resolution change after a restart drops the buffers once, not twice.
    video::FramebufferDropComposeBuffers();
    EXPECT_EQ(g_frames_out, 0u);
    video::FramebufferDropComposeBuffers();
    EXPECT_EQ(g_bad_frees, 0u);
}

// A teardown in the middle of a compose cannot free: the frame in flight
// still writes to the shadow. It forgets the runs (and so never frees them
// twice later).
void TestTeardownDuringAComposeDoesNotFree()
{
    namespace video = duetos::drivers::video;
    video::FramebufferReinit();
    video::ComposeOnce();
    const u32 frees_before = g_frees;
    video::SetComposeActive(true);
    video::FramebufferTeardown();
    EXPECT_EQ(g_frees, frees_before);
    video::FramebufferDropComposeBuffers();
    EXPECT_EQ(g_frees, frees_before);
    EXPECT_EQ(g_bad_frees, 0u);
}
} // namespace

int main()
{
    TestRestartKeepsTheFrameCount();
    TestTeardownDuringAComposeDoesNotFree();
    return duetos_host_test::finish_main("fb_restart_frames");
}
