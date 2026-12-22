// What WallpaperTick tells its caller, and which regions it marks as damaged
// (review finding AAG-3).
//
// The tick advances the wallpaper's two motions: the pulse (a slow change of
// brightness) and the topo drift (a sideways shift). Only the pre-Aurora
// painters draw them. The Aurora backdrop is a cached picture with arcs at a
// fixed angle, so while it is what the desktop shows:
//   - the tick must report that nothing visible changed, so the UI ticker
//     does not recompose the whole desktop for it,
//   - the tick must not mark the topo band or the arcs' box as damaged.
// On every other wallpaper, and on an Aurora theme whose backdrop could not
// be produced (the pre-Aurora painter draws instead), it reports a change
// and marks both regions.
//
// The production body of WallpaperTick is compiled verbatim, with the two
// phase helpers it calls. Everything around it is a stand-in defined here.

#include "host_test_helper.h"

#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"

#include <type_traits>
#include <vector>

namespace
{

struct Rect
{
    duetos::u32 x;
    duetos::u32 y;
    duetos::u32 w;
    duetos::u32 h;
    bool operator==(const Rect& o) const { return x == o.x && y == o.y && w == o.w && h == o.h; }
};

std::vector<Rect> g_damage;
duetos::drivers::video::Theme g_theme{};
bool g_fb_available = true;
duetos::u8 g_motion_intensity = 255;
duetos::u64 g_now_ms = 0;
bool g_arcs_covered = false;
duetos::u32 g_clock_refreshes = 0;

constexpr duetos::u32 kWidth = 1024u;
constexpr duetos::u32 kHeight = 768u;

} // namespace

namespace duetos::time
{

u64 MonotonicNs()
{
    return g_now_ms * 1'000'000ULL;
}

} // namespace duetos::time

namespace duetos::arch
{

u64 TimerTicks()
{
    return g_now_ms / 10ULL;
}

} // namespace duetos::arch

namespace duetos::core
{

void LoginRefreshClock()
{
    ++g_clock_refreshes;
}

} // namespace duetos::core

namespace duetos::drivers::video
{

bool FramebufferAvailable()
{
    return g_fb_available;
}

FramebufferInfo FramebufferGet()
{
    FramebufferInfo info{};
    info.width = kWidth;
    info.height = kHeight;
    return info;
}

void FramebufferAddDamage(u32 x, u32 y, u32 w, u32 h)
{
    g_damage.push_back(Rect{x, y, w, h});
}

const Theme& ThemeCurrent()
{
    return g_theme;
}

u8 ThemeEffectiveMotionIntensity()
{
    return g_motion_intensity;
}

namespace
{

// wallpaper.cpp's motion state and cadences, as the tick uses them.
struct MotionState
{
    u64 base_ms;
    u64 last_minute;
    i32 topo_drift_px;
    double pulse_boost;
};
MotionState g_motion = {0, 0, 0, 0.0};

constexpr u64 kPulsePeriodMs = 6000;
constexpr double kPulsePeak = 0.20;
constexpr i32 kTopoDriftPxPerSec = 15;

// Set by WallpaperPaint in the kernel: the last paint drew the Aurora
// backdrop. A tree whose tick does not ask simply never reads it.
bool g_aurora_backdrop_painted = false;

bool AnyOpaqueWindowCoversRect(u32 /*rx*/, u32 /*ry*/, u32 /*rw*/, u32 /*rh*/)
{
    return g_arcs_covered;
}

#include "wp_tick_pulse_boost.inc"
#include "wp_tick_topo_drift.inc"

} // namespace

// Exactly one of the two holds the function: a tree whose tick returns
// nothing has the first, a tree whose tick reports has the second.
#include "wp_tick_void.inc"
#include "wp_tick_bool.inc"

} // namespace duetos::drivers::video

namespace
{

using namespace duetos;
using namespace duetos::drivers::video;

// The tick's verdict. A tick that returns nothing leaves its caller no
// choice but to recompose after every one, which is a verdict of "changed".
template <typename Tick> bool Verdict(Tick tick)
{
    if constexpr (std::is_void_v<decltype(tick())>)
    {
        tick();
        return true;
    }
    else
    {
        return tick();
    }
}

bool TickAt(u64 now_ms)
{
    g_now_ms = now_ms;
    return Verdict([] { return WallpaperTick(); });
}

// What the wallpaper shows: `theme_aurora` is the theme's flag, `painted`
// whether the Aurora backdrop really was drawn by the last paint.
void Start(bool theme_aurora, bool painted)
{
    g_motion = MotionState{0, 0, 0, 0.0};
    g_damage.clear();
    g_theme.aurora_wallpaper = theme_aurora;
    g_aurora_backdrop_painted = painted;
    g_fb_available = true;
    g_motion_intensity = 255;
    g_arcs_covered = false;
    g_clock_refreshes = 0;
}

bool Marked(const Rect& r)
{
    for (const Rect& d : g_damage)
    {
        if (d == r)
        {
            return true;
        }
    }
    return false;
}

// The pre-Aurora arcs: a 340 px box centred at 50 % / 48 % of the screen.
constexpr Rect kArcsBox{kWidth / 2u - 170u, (kHeight * 48u) / 100u - 170u, 340u, 340u};
// The topo contour band.
constexpr Rect kTopoBand{0u, 200u, kWidth, 400u};

// The first tick sets the time base; two seconds later the drift has moved
// 30 px at full intensity.
constexpr u64 kFirstMs = 1000;
constexpr u64 kSecondMs = 3000;

} // namespace

int main()
{
    // ---- Aurora backdrop on screen: nothing to report, nothing to mark ---
    {
        Start(/*theme_aurora=*/true, /*painted=*/true);
        EXPECT_TRUE(!TickAt(kFirstMs));
        EXPECT_TRUE(!TickAt(kSecondMs));
        EXPECT_TRUE(g_damage.empty());
        EXPECT_TRUE(!Marked(kTopoBand));
        EXPECT_TRUE(!Marked(kArcsBox));
        // The phases still advance, so a theme that shows them picks up
        // where the clock is, not where the last such theme left off.
        EXPECT_EQ(g_motion.topo_drift_px, 30);
        EXPECT_TRUE(g_motion.pulse_boost > 0.0);
    }

    // ---- A pre-Aurora wallpaper: a change, and both regions marked -------
    {
        Start(/*theme_aurora=*/false, /*painted=*/false);
        EXPECT_TRUE(TickAt(kFirstMs));
        EXPECT_TRUE(Marked(kArcsBox));
        EXPECT_TRUE(!Marked(kTopoBand)); // the drift has not moved yet
        g_damage.clear();
        EXPECT_TRUE(TickAt(kSecondMs));
        EXPECT_TRUE(Marked(kArcsBox));
        EXPECT_TRUE(Marked(kTopoBand));
        EXPECT_EQ(g_damage.size(), 2u);
        EXPECT_EQ(g_motion.topo_drift_px, 30);
    }

    // ---- Aurora theme, backdrop not produced: the old painter draws ------
    // It draws the pulsing arcs and the drifting topo, so this is the
    // pre-Aurora case whatever the theme's flag says.
    {
        Start(/*theme_aurora=*/true, /*painted=*/false);
        EXPECT_TRUE(TickAt(kFirstMs));
        EXPECT_TRUE(TickAt(kSecondMs));
        EXPECT_TRUE(Marked(kArcsBox));
        EXPECT_TRUE(Marked(kTopoBand));
    }

    // ---- An opaque window over the arcs: their box is not marked ---------
    {
        Start(/*theme_aurora=*/false, /*painted=*/false);
        g_arcs_covered = true;
        EXPECT_TRUE(TickAt(kFirstMs));
        EXPECT_TRUE(TickAt(kSecondMs));
        EXPECT_TRUE(!Marked(kArcsBox));
        EXPECT_TRUE(Marked(kTopoBand));
    }

    // ---- Motion off, or no framebuffer: no change, no marks, no state ----
    {
        Start(/*theme_aurora=*/false, /*painted=*/false);
        g_motion_intensity = 0;
        EXPECT_TRUE(!TickAt(kFirstMs));
        EXPECT_TRUE(!TickAt(kSecondMs));
        EXPECT_TRUE(g_damage.empty());
        EXPECT_EQ(g_motion.base_ms, 0u);

        Start(/*theme_aurora=*/false, /*painted=*/false);
        g_fb_available = false;
        EXPECT_TRUE(!TickAt(kFirstMs));
        EXPECT_TRUE(g_damage.empty());
        EXPECT_EQ(g_motion.base_ms, 0u);
    }

    // ---- The minute roll runs whatever the wallpaper is ------------------
    {
        Start(/*theme_aurora=*/true, /*painted=*/true);
        (void)TickAt(kFirstMs);
        EXPECT_EQ(g_clock_refreshes, 0u);
        (void)TickAt(kFirstMs + 60'000u);
        EXPECT_EQ(g_clock_refreshes, 1u);
        (void)TickAt(kFirstMs + 62'000u);
        EXPECT_EQ(g_clock_refreshes, 1u);
    }

    return ::duetos_host_test::finish_main(__FILE__);
}
