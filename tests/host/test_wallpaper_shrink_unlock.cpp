// AuroraWallpaperShrink (mm/reclaim) runs inside whatever asked for memory, for
// example a page fault under an address-space lock. It takes the compositor lock,
// and an ordinary CompositorUnlock runs work others left behind: heap frees, waking
// message and redraw waiters, sound cues. None of that may run there; it waits for the next
// ordinary unlock. The functions are the kernel's own, taken verbatim.

#include "host_test_helper.h"

#include "util/types.h"

using duetos::u32;
using duetos::u64;

namespace duetos
{
namespace mm
{
constexpr u64 kPageSize = 4096;
struct ReclaimRequest
{
    u64 bytes;
    bool low_only;
};
int g_frees = 0;
void KFree(void*)
{
    ++g_frees;
}
} // namespace mm

namespace sched
{
struct Mutex
{
    bool held;
};
void MutexLock(Mutex* m)
{
    EXPECT_FALSE(m->held);
    m->held = true;
}
bool MutexTryLock(Mutex* m)
{
    if (m->held)
    {
        return false;
    }
    m->held = true;
    return true;
}
void MutexUnlock(Mutex* m)
{
    EXPECT_TRUE(m->held);
    m->held = false;
}
struct WaitQueue
{
};
} // namespace sched

namespace i18n
{
int g_defer = 0;
bool g_cue_pending = false;
int g_cues_played = 0;
void UiEnterAudioCueDefer()
{
    ++g_defer;
}
void UiLeaveAudioCueDefer()
{
    --g_defer;
}
bool UiHasPendingAudioCue()
{
    return g_cue_pending;
}
bool UiFlushPendingAudioCues()
{
    g_cue_pending = false;
    ++g_cues_played;
    return true;
}
} // namespace i18n

namespace drivers::video
{
sched::Mutex g_compositor_mutex{};
bool g_msg_wake_pending = false;
constexpr u32 kMaxPendingPresentFrees = 64;
void* g_pending_present_free[kMaxPendingPresentFrees] = {};
u32 g_pending_present_free_count = 0;
int g_wakes = 0;
void WakeWindowMsgWaitersNow()
{
    ++g_wakes;
}
bool g_cadence_kick_pending = false;
sched::WaitQueue g_cadence_wq{};
u64 g_cadence_sequence = 1;
int g_cadence_wakes = 0;
void WakeWaitersNow(sched::WaitQueue*)
{
    ++g_cadence_wakes;
}

struct Surface
{
    u32* px;
    u64 frames;
};
Surface g_picture{};
Surface g_blurred{};
bool g_unused = false;
bool g_builder_reads_cache = false;
bool g_failed = false;
bool g_freed_under_lock = false;
void DetachSurfaces(Surface* picture, Surface* blurred)
{
    EXPECT_TRUE(g_compositor_mutex.held);
    *picture = g_picture;
    *blurred = g_blurred;
    g_picture = Surface{};
    g_blurred = Surface{};
}
void FreeSurface(Surface* s)
{
    g_freed_under_lock = g_freed_under_lock || (s->frames != 0 && g_compositor_mutex.held);
    *s = Surface{};
}

#include "wsu_lock.inc"
#include "wsu_try_lock.inc"
#include "wsu_unlock_only.inc"
#include "wsu_unlock.inc"
#include "wsu_release_unused.inc"
#include "wsu_unused_bytes.inc"
#include "wsu_shrink.inc"
} // namespace drivers::video
} // namespace duetos

int main()
{
    using namespace duetos;
    using namespace duetos::drivers::video;
    int buffer = 0;
    g_picture.frames = 8;
    g_blurred.frames = 2;
    g_unused = true;
    g_pending_present_free[0] = &buffer;
    g_pending_present_free_count = 1;
    g_msg_wake_pending = true;
    g_cadence_kick_pending = true;
    i18n::g_cue_pending = true;

    EXPECT_EQ(AuroraWallpaperUnusedBytes(), 10 * mm::kPageSize);
    EXPECT_EQ(AuroraWallpaperShrink({mm::kPageSize, false}), 10 * mm::kPageSize);
    EXPECT_FALSE(g_freed_under_lock);
    EXPECT_EQ(AuroraWallpaperUnusedBytes(), u64{0});
    EXPECT_FALSE(g_compositor_mutex.held);
    EXPECT_EQ(i18n::g_defer, 0);
    EXPECT_EQ(mm::g_frees, 0);
    EXPECT_EQ(g_wakes, 0);
    EXPECT_EQ(g_cadence_wakes, 0);
    EXPECT_EQ(g_cadence_sequence, u64{1});
    EXPECT_EQ(i18n::g_cues_played, 0);

    // Nothing is lost: the next ordinary unlock does it.
    CompositorLock();
    CompositorUnlock();
    EXPECT_EQ(mm::g_frees, 1);
    EXPECT_EQ(g_wakes, 1);
    EXPECT_EQ(g_cadence_wakes, 1);
    EXPECT_EQ(g_cadence_sequence, u64{2});
    EXPECT_EQ(i18n::g_cues_played, 1);
    EXPECT_EQ(i18n::g_defer, 0);

    // Somebody else holds the lock: leave it alone.
    g_picture.frames = 10;
    CompositorLock();
    EXPECT_EQ(AuroraWallpaperShrink({mm::kPageSize, false}), u64{0});
    EXPECT_TRUE(g_compositor_mutex.held);
    CompositorUnlock();

    // On the screen, or being blurred by the builder right now: kept.
    g_unused = false;
    EXPECT_EQ(AuroraWallpaperUnusedBytes(), u64{0});
    EXPECT_EQ(AuroraWallpaperShrink({mm::kPageSize, false}), u64{0});
    g_unused = true;
    g_builder_reads_cache = true;
    EXPECT_EQ(AuroraWallpaperUnusedBytes(), u64{0});
    EXPECT_EQ(AuroraWallpaperShrink({mm::kPageSize, false}), u64{0});
    EXPECT_EQ(g_picture.frames, u64{10});
    return ::duetos_host_test::finish_main("wallpaper_shrink_unlock");
}
