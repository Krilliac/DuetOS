// The Aurora wallpaper's pictures: when they are built, by whom, and when
// their memory goes back (kernel/drivers/video/wallpaper_aurora.cpp).
//
// Compiles the real wallpaper_aurora.cpp over stand-ins for the framebuffer,
// the frame allocator, the compositor lock and ParallelRows. The stand-in for
// ParallelRows runs the real row functions on real threads, in a scrambled
// order, so the TSan build checks that bands do not touch each other's rows.
//
// The functions the fix adds are weak here, so the file also links against a
// tree without them; the behaviour then fails at run time.

#include "host_test_helper.h"

#include "drivers/video/backdrop_blur.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/wallpaper_aurora.h"
#include "drivers/video/widget.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sched/sched.h"
#include "sched/workpool.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <new>
#include <thread>
#include <vector>

using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::drivers::video::ThemeId;

namespace duetos::drivers::video
{
[[gnu::weak]] void AuroraWallpaperNotUsed();
[[gnu::weak]] u64 AuroraWallpaperReleaseUnused();
[[gnu::weak]] u64 AuroraWallpaperBuildStep(bool* published);
} // namespace duetos::drivers::video

namespace
{

u32 g_w = 320;
u32 g_h = 200;
std::vector<u32> g_screen;
bool g_picture_blitted = false; // a full-screen blit reached the screen
bool g_plain_base = false;      // the gradient stand-in did
ThemeId g_theme = ThemeId::Duet;

std::map<u64, u64> g_live; // physical base -> frames
u64 g_live_frames = 0;
u64 g_frame_limit = ~0ULL;
u32 g_allocations = 0;
u32 g_attempts = 0; // allocations asked for, refused ones included
u32 g_frees_under_lock = 0;

bool g_lock_held = false;
u32 g_builds_under_lock = 0;
u32 g_wakes = 0;
u64 g_tick = 1000;
u32 g_threads = 1;
void (*g_during_build)() = nullptr;
bool g_left_worker_cpus = false; // the current task keeps off the pool workers' CPUs
bool g_end_task = false;         // the next sleep of the builder task ends it

struct TaskEnded
{
};

u64 FramesOfScreen()
{
    return (static_cast<u64>(g_w) * g_h * 4u + 4095u) / 4096u;
}

} // namespace

// ----- Kernel stand-ins ------------------------------------------------------

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
} // namespace duetos::core

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::time
{
u64 MonotonicNs()
{
    return g_tick * 10'000'000ULL;
}
} // namespace duetos::time

namespace duetos::mm
{

core::Result<PhysAddr> TryAllocateContiguousFrames(u64 count)
{
    ++g_attempts;
    if (g_live_frames + count > g_frame_limit)
    {
        return core::Err{core::ErrorCode::OutOfMemory};
    }
    void* p = ::operator new(count * 4096u, std::align_val_t{4096});
    const u64 phys = reinterpret_cast<std::uintptr_t>(p);
    g_live[phys] = count;
    g_live_frames += count;
    ++g_allocations;
    return PhysAddr{phys};
}

core::Result<PhysAddr> AllocateContiguousFrames(u64 count)
{
    return TryAllocateContiguousFrames(count);
}

void FreeContiguousFrames(PhysAddr base, u64 count)
{
    // The kernel fills every freed page: 8 MiB at 1280x800, 63 MiB at 4K.
    g_frees_under_lock += g_lock_held ? 1u : 0u;
    const auto it = g_live.find(base);
    EXPECT_TRUE(it != g_live.end() && it->second == count);
    if (it == g_live.end())
    {
        return;
    }
    g_live_frames -= it->second;
    g_live.erase(it);
    ::operator delete(reinterpret_cast<void*>(static_cast<std::uintptr_t>(base)), std::align_val_t{4096});
}

void* PhysToVirt(PhysAddr phys)
{
    return reinterpret_cast<void*>(static_cast<std::uintptr_t>(phys));
}

PhysAddr VirtToPhys(const void* virt)
{
    return reinterpret_cast<std::uintptr_t>(virt);
}

void* KMalloc(u64 bytes)
{
    return std::malloc(bytes);
}

void KFree(void* p)
{
    std::free(p);
}

} // namespace duetos::mm

namespace duetos::sched
{

void SchedExemptCurrentFromHungTask() {}

u64 SchedNowTicks()
{
    return g_tick;
}

u64 WaitQueueWakeAll(WaitQueue*)
{
    ++g_wakes;
    return 1;
}

void SystemWorkPoolLeaveWorkerCpus()
{
    g_left_worker_cpus = true;
}

bool WaitQueueBlockIfSequenceUnchanged(WaitQueue*, const u64*, u64)
{
    if (g_end_task)
    {
        throw TaskEnded{};
    }
    return false;
}

WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64*, u64, u64)
{
    return WaitQueueBlockResult::SequenceChanged;
}

WorkPool* SystemWorkPool()
{
    return reinterpret_cast<WorkPool*>(0x1000); // never dereferenced
}

u32 ParallelRowsSlots(const WorkPool* p)
{
    return (p == nullptr) ? 1u : g_threads;
}

void ParallelRows(WorkPool* p, u32 begin, u32 end, u32 grain, void (*fn)(void*, u32, u32, u32), void* ctx)
{
    g_builds_under_lock += g_lock_held ? 1u : 0u;
    if (p != nullptr && g_during_build != nullptr)
    {
        auto* hook = g_during_build;
        g_during_build = nullptr;
        hook();
    }
    std::vector<std::pair<u32, u32>> chunks;
    for (u32 b = begin; b < end; b += grain)
    {
        chunks.emplace_back(b, std::min(end, b + grain));
    }
    // Neighbouring bands go to different threads, last rows first.
    std::reverse(chunks.begin(), chunks.end());
    const u32 threads = ParallelRowsSlots(p);
    std::atomic<std::size_t> next{0};
    auto run = [&](u32 slot)
    {
        for (std::size_t i = next.fetch_add(1); i < chunks.size(); i = next.fetch_add(1))
        {
            fn(ctx, chunks[i].first, chunks[i].second, slot);
        }
    };
    std::vector<std::thread> helpers;
    for (u32 t = 1; t < threads; ++t)
    {
        helpers.emplace_back(run, t);
    }
    run(0);
    for (std::thread& t : helpers)
    {
        t.join();
    }
}

} // namespace duetos::sched

namespace duetos::drivers::video
{

bool FramebufferAvailable()
{
    return true;
}

FramebufferInfo FramebufferGet()
{
    FramebufferInfo info{};
    info.width = g_w;
    info.height = g_h;
    return info;
}

void FramebufferBlit(u32 x, u32 y, const u32* src, u32 w, u32 h, u32 src_pitch_px)
{
    g_screen.resize(static_cast<std::size_t>(g_w) * g_h);
    g_picture_blitted = g_picture_blitted || (w == g_w && h == g_h);
    for (u32 row = 0; row < h; ++row)
    {
        for (u32 col = 0; col < w; ++col)
        {
            if (x + col < g_w && y + row < g_h)
            {
                g_screen[static_cast<std::size_t>(y + row) * g_w + x + col] =
                    src[static_cast<std::size_t>(row) * src_pitch_px + col];
            }
        }
    }
}

void FramebufferFillRectGradient(u32, u32, u32 w, u32 h, u32, u32)
{
    g_plain_base = g_plain_base || (w == g_w && h == g_h);
}

void FramebufferPutPixel(u32, u32, u32) {}
void FramebufferBlendFill(u32, u32, u32, u32, u32) {}
void FramebufferBlendRoundRect(u32, u32, u32, u32, u32, u32) {}

ThemeId ThemeCurrentId()
{
    return g_theme;
}

const Theme& ThemeCurrent()
{
    static Theme theme{};
    return theme;
}

void CompositorLock()
{
    EXPECT_FALSE(g_lock_held);
    g_lock_held = true;
}

bool CompositorTryLock()
{
    if (g_lock_held)
    {
        return false;
    }
    g_lock_held = true;
    return true;
}

void CompositorUnlock()
{
    EXPECT_TRUE(g_lock_held);
    g_lock_held = false;
}
void CompositorUnlockOnly()
{
    CompositorUnlock();
}

void DesktopCompose(u32, const char*) {}
void CursorHide() {}
void CursorShow() {}
DisplayMode GetDisplayMode()
{
    return DisplayMode::Desktop;
}

} // namespace duetos::drivers::video

namespace
{

using namespace duetos::drivers::video;

// One desktop compose under the lock: the wallpaper, then a glass surface that
// asks for the blurred copy if `glass`.
bool Compose(ThemeId theme, bool glass = false)
{
    g_theme = theme;
    g_picture_blitted = false;
    g_plain_base = false;
    CompositorLock();
    bool blurred = false;
    if (theme == ThemeId::Classic)
    {
        if (&AuroraWallpaperNotUsed != nullptr)
        {
            AuroraWallpaperNotUsed();
        }
    }
    else
    {
        const bool violet = theme == ThemeId::DuetViolet;
        EXPECT_TRUE(AuroraWallpaperPaint(violet ? 0x8B5CF6u : 0x2DD4BFu, 0xF59E0Bu,
                                         theme == ThemeId::DuetLight || theme == ThemeId::DuetAeroLight));
    }
    if (glass)
    {
        blurred = AuroraWallpaperHasPreblurred();
    }
    CompositorUnlock();
    return blurred;
}

// What the builder task does until it has nothing left to do.
u64 RunBuilder()
{
    u64 wait = 0;
    if (&AuroraWallpaperBuildStep != nullptr)
    {
        for (u32 i = 0; i < 4; ++i)
        {
            bool published = false;
            wait = AuroraWallpaperBuildStep(&published);
            if (!published)
            {
                break;
            }
        }
    }
    return wait;
}

std::vector<u32> Picture(ThemeId theme)
{
    Compose(theme);
    RunBuilder();
    Compose(theme);
    EXPECT_TRUE(g_picture_blitted);
    return g_screen;
}

void LeaveAurora()
{
    Compose(ThemeId::Classic);
    RunBuilder();
    g_tick += 301;
    RunBuilder();
}

u64 Fnv(const std::vector<u32>& px)
{
    u64 h = 1469598103934665603ULL;
    for (const u32 p : px)
    {
        h = (h ^ p) * 1099511628211ULL;
    }
    return h;
}

// The pictures themselves, pinned from the tree before the generator was split
// into bands of rows.
void TestPicturesAreTheSame()
{
    struct Want
    {
        ThemeId theme;
        u64 hash;
    };
    const Want wants[] = {
        {ThemeId::Duet, 0xF38E175755CA3973ULL},          {ThemeId::DuetViolet, 0x85A5E5B143DEDFC6ULL},
        {ThemeId::DuetLight, 0xCA7A9FCA93325588ULL},     {ThemeId::DuetAero, 0xA7AF38F7B8404FECULL},
        {ThemeId::DuetAeroLight, 0x0116E190D46229A0ULL},
    };
    for (const u32 threads : {1u, 2u, 8u})
    {
        g_threads = threads;
        for (const Want& want : wants)
        {
            const u64 got = Fnv(Picture(want.theme));
            if (got != want.hash)
            {
                std::fprintf(stderr, "theme %u, %u threads: 0x%016llX\n", static_cast<u32>(want.theme), threads,
                             static_cast<unsigned long long>(got));
            }
            EXPECT_EQ(got, want.hash);
        }
    }
    EXPECT_EQ(g_builds_under_lock, 0u);
}

// A theme change must not build inside the compose, which holds the
// compositor lock: the old picture stays up until the new one is published.
void TestThemeChangeDoesNotBuildInTheCompose()
{
    const std::vector<u32> duet = Picture(ThemeId::Duet);
    const u32 allocations = g_allocations;
    const u32 wakes = g_wakes;
    Compose(ThemeId::DuetViolet);
    EXPECT_EQ(g_allocations, allocations);
    EXPECT_TRUE(g_wakes > wakes);
    EXPECT_TRUE(g_picture_blitted);
    EXPECT_TRUE(g_screen == duet);
    RunBuilder();
    Compose(ThemeId::DuetViolet);
    EXPECT_FALSE(g_screen == duet);
    EXPECT_EQ(g_builds_under_lock, 0u);

    // Back before the build ended: the picture on screen is the right one and
    // the finished one is thrown away.
    const u64 frames = g_live_frames;
    const std::vector<u32> violet = g_screen;
    Compose(ThemeId::Duet);
    g_during_build = [] { Compose(ThemeId::DuetViolet); };
    RunBuilder();
    Compose(ThemeId::DuetViolet);
    EXPECT_TRUE(g_screen == violet);
    EXPECT_EQ(g_live_frames, frames);
}

// One builder step, and whether it put something new on the screen.
bool BuildStep()
{
    bool published = false;
    AuroraWallpaperBuildStep(&published);
    return published;
}

// The windows change their colours at once, so between a dark and a light
// theme the old picture must not stay: dark labels on a dark wallpaper cannot
// be read. The base colours of the new picture stand in, and the picture goes
// on screen before its blurred copy is built.
void TestLightChromeNeverStandsOnADarkPicture()
{
    const std::vector<u32> light = Picture(ThemeId::DuetLight);
    const std::vector<u32> dark = Picture(ThemeId::Duet);
    struct Change
    {
        ThemeId from;
        ThemeId to;
        const std::vector<u32>& want;
    };
    const Change changes[] = {{ThemeId::Duet, ThemeId::DuetLight, light}, {ThemeId::DuetLight, ThemeId::Duet, dark}};
    for (const Change& c : changes)
    {
        LeaveAurora();
        const std::vector<u32> old = Picture(c.from);
        Compose(c.from, true);
        RunBuilder();
        EXPECT_TRUE(Compose(c.from, true));

        EXPECT_FALSE(Compose(c.to, true)); // no glass from the old picture either
        EXPECT_FALSE(g_picture_blitted);
        EXPECT_TRUE(g_plain_base);

        // Back before anything was built: the old picture is right again.
        EXPECT_TRUE(Compose(c.from, true));
        EXPECT_TRUE(g_picture_blitted);
        EXPECT_TRUE(g_screen == old);

        EXPECT_FALSE(Compose(c.to, true));
        EXPECT_TRUE(BuildStep());
        EXPECT_FALSE(Compose(c.to, true));
        EXPECT_TRUE(g_picture_blitted);
        EXPECT_TRUE(g_screen == c.want);
        EXPECT_EQ(g_live_frames, FramesOfScreen());
        EXPECT_TRUE(BuildStep());
        EXPECT_TRUE(Compose(c.to, true));
        EXPECT_FALSE(BuildStep());
        EXPECT_EQ(g_live_frames, 2u * FramesOfScreen());
    }
    LeaveAurora();
}

// What the builder task does: sleep unless somebody woke it since the step
// before the last one began.
void RunBuilderWhileWoken(u32 seen)
{
    for (u32 i = 0; i < 8 && g_wakes != seen; ++i)
    {
        seen = g_wakes;
        BuildStep();
    }
}

// A change of mind while the builder works must not leave the glass without
// its blurred copy: whoever comes back to the picture wakes the builder.
void TestBlurredCopyAfterAChangeOfMind()
{
    // To another theme and back while the other theme's picture is built.
    LeaveAurora();
    Compose(ThemeId::Duet, true);
    EXPECT_TRUE(BuildStep()); // Duet's picture; its copy is the next step
    g_during_build = [] { Compose(ThemeId::DuetViolet, true); };
    BuildStep(); // the copy for Duet is thrown away
    u32 seen = g_wakes;
    g_during_build = [] { Compose(ThemeId::Duet, true); };
    BuildStep(); // so is Violet's picture
    RunBuilderWhileWoken(seen);
    EXPECT_TRUE(Compose(ThemeId::Duet, true));

    // The same, back before the builder came to the other picture at all.
    LeaveAurora();
    Compose(ThemeId::Duet, true);
    EXPECT_TRUE(BuildStep());
    seen = g_wakes;
    Compose(ThemeId::DuetViolet, true);
    Compose(ThemeId::Duet, true);
    RunBuilderWhileWoken(seen);
    EXPECT_TRUE(Compose(ThemeId::Duet, true));

    // To a theme without the picture while the copy is built. The builder then
    // sleeps out the grace time; coming back within it wakes it.
    LeaveAurora();
    Compose(ThemeId::Duet, true);
    EXPECT_TRUE(BuildStep());
    g_during_build = [] { Compose(ThemeId::Classic); };
    BuildStep();
    BuildStep();
    seen = g_wakes;
    Compose(ThemeId::Duet, true);
    RunBuilderWhileWoken(seen);
    EXPECT_TRUE(Compose(ThemeId::Duet, true));

    // With the copy there, coming back is no work for the builder.
    Compose(ThemeId::Classic);
    BuildStep();
    seen = g_wakes;
    EXPECT_TRUE(Compose(ThemeId::Duet, true));
    EXPECT_EQ(g_wakes, seen);
    LeaveAurora();
    EXPECT_EQ(g_live_frames, 0u);
}

// The picture was refused twice, then another wallpaper was up for a while:
// coming back asks for the memory again.
void TestRefusedPictureIsAskedForAgain()
{
    const std::vector<u32> duet = Picture(ThemeId::Duet);
    for (const bool stay : {false, true})
    {
        LeaveAurora();
        g_frame_limit = 0;
        Compose(ThemeId::Duet);
        RunBuilder();
        CompositorLock();
        EXPECT_FALSE(AuroraWallpaperPaint(0x2DD4BFu, 0xF59E0Bu, false));
        CompositorUnlock();
        g_frame_limit = ~0ULL;
        // Without a detour the refusal stands: no attempt on every compose.
        const u32 attempts = g_attempts;
        CompositorLock();
        EXPECT_FALSE(AuroraWallpaperPaint(0x2DD4BFu, 0xF59E0Bu, false));
        CompositorUnlock();
        RunBuilder();
        EXPECT_EQ(g_attempts, attempts);
        Compose(ThemeId::Classic);
        if (stay)
        {
            RunBuilder();
            g_tick += 1000;
            RunBuilder();
        }
        EXPECT_TRUE(Picture(ThemeId::Duet) == duet);
    }
    LeaveAurora();
    EXPECT_EQ(g_live_frames, 0u);
}

void TestBlurredCopyIsBuiltOnDemand()
{
    LeaveAurora();
    Picture(ThemeId::Duet);
    EXPECT_EQ(g_live_frames, FramesOfScreen());
    const std::vector<u32> picture = g_screen;

    // The first glass surface gets "not yet" and has the copy built.
    EXPECT_FALSE(Compose(ThemeId::Duet, true));
    for (const u32 threads : {1u, 2u, 8u})
    {
        g_threads = threads;
        RunBuilder();
        EXPECT_TRUE(Compose(ThemeId::Duet, true));
        EXPECT_EQ(g_live_frames, 2u * FramesOfScreen());

        std::vector<u32> want = picture;
        std::vector<u32> line(kBackdropBlurMaxLine);
        EXPECT_TRUE(
            BackdropBlurAndTintRect(want.data(), g_w, g_h, g_w, 0, 0, g_w, g_h, 10, 2, 0, line.data(), line.size())
                .applied);
        u32 wrong = 0;
        for (u32 y = 0; y < g_h; ++y)
        {
            for (u32 x = 0; x < g_w; ++x)
            {
                wrong += (AuroraWallpaperPreblurredSample(x, y) != want[static_cast<std::size_t>(y) * g_w + x]) ? 1 : 0;
            }
        }
        EXPECT_EQ(wrong, 0u);
        LeaveAurora();
        EXPECT_FALSE(Compose(ThemeId::Duet, true));
    }
    RunBuilder();
}

void TestUnusedPicturesAreReleased()
{
    g_threads = 2;
    const std::vector<u32> before = Picture(ThemeId::Duet);
    Compose(ThemeId::Duet, true);
    RunBuilder();
    EXPECT_EQ(g_live_frames, 2u * FramesOfScreen());

    // A short look at another theme keeps them, but no glass surface of that
    // theme gets the old wallpaper.
    EXPECT_FALSE(Compose(ThemeId::Classic, true));
    const u64 wait = RunBuilder();
    EXPECT_TRUE(wait > 0 && wait <= 300);
    g_tick += 100;
    RunBuilder();
    EXPECT_EQ(g_live_frames, 2u * FramesOfScreen());
    const u32 allocations = g_allocations;
    EXPECT_TRUE(Compose(ThemeId::Duet, true));
    RunBuilder();
    EXPECT_EQ(g_allocations, allocations);

    // Staying there gives both screen images back.
    LeaveAurora();
    EXPECT_EQ(g_live_frames, 0u);
    EXPECT_TRUE(Picture(ThemeId::Duet) == before);

    // A shrinker frees them at once, but never a picture in use.
    if (&AuroraWallpaperReleaseUnused != nullptr)
    {
        EXPECT_EQ(AuroraWallpaperReleaseUnused(), 0u);
        Compose(ThemeId::Classic);
        EXPECT_EQ(AuroraWallpaperReleaseUnused(), FramesOfScreen() * 4096u);
        EXPECT_EQ(g_live_frames, 0u);
    }

    for (u32 i = 0; i < 20; ++i)
    {
        Compose(ThemeId::Duet, true);
        RunBuilder();
        Compose(ThemeId::Duet, true);
        LeaveAurora();
        EXPECT_EQ(g_live_frames, 0u);
    }
}

void TestResolutionChange()
{
    Picture(ThemeId::Duet);
    Compose(ThemeId::Duet, true);
    RunBuilder();
    g_w = 333;
    g_h = 211;
    // No picture of this size yet: its base colours, and no glass from the
    // old one.
    EXPECT_FALSE(Compose(ThemeId::Duet, true));
    EXPECT_FALSE(g_picture_blitted);
    EXPECT_TRUE(g_plain_base);
    RunBuilder();
    EXPECT_TRUE(Compose(ThemeId::Duet, true));
    EXPECT_TRUE(g_picture_blitted);
    EXPECT_EQ(g_live_frames, 2u * FramesOfScreen());
    LeaveAurora();
    EXPECT_EQ(g_live_frames, 0u);
    g_w = 320;
    g_h = 200;
}

void TestShortOfMemory()
{
    // Room for one picture only: the old one goes first.
    Picture(ThemeId::Duet);
    g_frame_limit = FramesOfScreen();
    const std::vector<u32> violet = Picture(ThemeId::DuetViolet);
    EXPECT_EQ(g_live_frames, FramesOfScreen());
    // No room for the blurred copy: the live blur stands, the builder does not
    // try again on every compose.
    EXPECT_FALSE(Compose(ThemeId::DuetViolet, true));
    RunBuilder();
    const u32 attempts = g_attempts;
    for (u32 i = 0; i < 10; ++i)
    {
        EXPECT_FALSE(Compose(ThemeId::DuetViolet, true));
        RunBuilder();
    }
    EXPECT_EQ(g_attempts, attempts);

    // Room for none: the flat painter takes over until the theme changes.
    LeaveAurora();
    g_frame_limit = 0;
    Compose(ThemeId::Duet);
    RunBuilder();
    CompositorLock();
    EXPECT_FALSE(AuroraWallpaperPaint(0x2DD4BFu, 0xF59E0Bu, false));
    CompositorUnlock();
    g_frame_limit = ~0ULL;
    EXPECT_TRUE(Picture(ThemeId::DuetViolet) == violet);
    LeaveAurora();
    EXPECT_EQ(g_live_frames, 0u);
}

// A theme change holds the old pair while it builds the new one: four screen
// images at the peak. With room for two or three the blurred copy does not fit
// the first time, but it does as soon as the old pair is gone, so the glass
// must not stay on the live blur.
void TestGlassSurvivesAThemeChangeInTightMemory()
{
    for (const u32 images : {2u, 3u, 4u})
    {
        LeaveAurora();
        g_frame_limit = images * FramesOfScreen();
        Picture(ThemeId::Duet);
        Compose(ThemeId::Duet, true);
        RunBuilder();
        EXPECT_TRUE(Compose(ThemeId::Duet, true));
        EXPECT_EQ(g_live_frames, 2u * FramesOfScreen());

        (void)Compose(ThemeId::DuetViolet, true); // still the old pair
        RunBuilder();
        EXPECT_TRUE(Compose(ThemeId::DuetViolet, true));
        EXPECT_EQ(g_live_frames, 2u * FramesOfScreen());

        // The same when only the plain picture was there before.
        LeaveAurora();
        Picture(ThemeId::Duet);
        EXPECT_FALSE(Compose(ThemeId::DuetViolet, true));
        RunBuilder();
        EXPECT_TRUE(Compose(ThemeId::DuetViolet, true));
        EXPECT_EQ(g_live_frames, 2u * FramesOfScreen());
    }
    g_frame_limit = ~0ULL;
    LeaveAurora();
    EXPECT_EQ(g_live_frames, 0u);
}

// The builder reads the picture without the lock while it blurs it, so nobody
// may free it then, a memory shrinker included.
void TestPictureStaysWhileItIsBlurred()
{
    static bool ran = false;
    Picture(ThemeId::Duet);
    EXPECT_FALSE(Compose(ThemeId::Duet, true));
    g_during_build = []
    {
        ran = true;
        const u64 frames = g_live_frames;
        Compose(ThemeId::Classic);
        EXPECT_EQ(AuroraWallpaperReleaseUnused(), 0u);
        EXPECT_EQ(g_live_frames, frames);
    };
    RunBuilder();
    EXPECT_TRUE(ran);
    LeaveAurora();
    EXPECT_EQ(g_live_frames, 0u);
}

// The glass blit with rounded corners: outside the arcs nothing is written,
// inside every pixel is the blurred wallpaper under the tint. Also for panels
// that hang over the right and the bottom edge, whose arcs lie off screen.
void TestGlassBlitKeepsRoundCorners()
{
    Picture(ThemeId::Duet);
    Compose(ThemeId::Duet, true);
    RunBuilder();
    EXPECT_TRUE(Compose(ThemeId::Duet, true));

    struct Panel
    {
        u32 x, y, w, h, radius;
    };
    const Panel panels[] = {
        {20, 10, 120, 60, 12}, {40, 30, 33, 21, 40}, {250, 150, 120, 90, 12}, {310, 20, 300, 40, 12}, {5, 5, 90, 50, 0},
    };
    constexpr u32 kTint = 0x0E141Du;
    constexpr u8 kAlpha = 168;
    constexpr u32 kUntouched = 0xDEADBEEFu;
    for (const Panel& p : panels)
    {
        g_screen.assign(static_cast<std::size_t>(g_w) * g_h, kUntouched);
        AuroraWallpaperBlitPreblurredGlass(p.x, p.y, p.w, p.h, kTint, kAlpha, p.radius);
        const u32 r = RoundedCornerClampRadius(p.w, p.h, p.radius);
        u32 wrong = 0;
        for (u32 y = 0; y < g_h; ++y)
        {
            for (u32 x = 0; x < g_w; ++x)
            {
                bool in = x >= p.x && x - p.x < p.w && y >= p.y && y - p.y < p.h;
                if (in)
                {
                    const u32 dy = std::min(y - p.y, p.h - 1 - (y - p.y));
                    const u32 dx = std::min(x - p.x, p.w - 1 - (x - p.x));
                    in = dy >= r || dx >= RoundedCornerRowInset(r, dy);
                }
                const u32 want = in ? BlendOver(AuroraWallpaperPreblurredSample(x, y), kTint, kAlpha) : kUntouched;
                wrong += (g_screen[static_cast<std::size_t>(y) * g_w + x] != want) ? 1 : 0;
            }
        }
        EXPECT_EQ(wrong, 0u);
    }
    LeaveAurora();
}

} // namespace

void TestBuilderLeavesTheWorkersTheirCpus()
{
    g_end_task = true;
    try
    {
        AuroraWallpaperBuilderTask(nullptr);
    }
    catch (const TaskEnded&)
    {
    }
    g_end_task = false;
    EXPECT_TRUE(g_left_worker_cpus);
}

int main()
{
    // Boot: the first paint has no builder yet and builds in place.
    Compose(ThemeId::Duet);
    EXPECT_TRUE(g_picture_blitted);
    g_builds_under_lock = 0;
    RunBuilder();

    TestPicturesAreTheSame();
    TestThemeChangeDoesNotBuildInTheCompose();
    TestBlurredCopyIsBuiltOnDemand();
    TestUnusedPicturesAreReleased();
    TestResolutionChange();
    if (&AuroraWallpaperBuildStep != nullptr)
    {
        TestLightChromeNeverStandsOnADarkPicture();
        TestBlurredCopyAfterAChangeOfMind();
        TestRefusedPictureIsAskedForAgain();
        TestShortOfMemory();
        TestGlassSurvivesAThemeChangeInTightMemory();
        TestPictureStaysWhileItIsBlurred();
        TestGlassBlitKeepsRoundCorners();
        TestBuilderLeavesTheWorkersTheirCpus();
        EXPECT_EQ(g_frees_under_lock, 0u);
    }
    return ::duetos_host_test::finish_main("wallpaper_release");
}
