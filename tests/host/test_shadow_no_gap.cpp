// No gap between an object and its soft shadow (lane fx-bar-shadow).
//
// RenderSoftShadow / RenderSoftShadowRounded paint only OUTSIDE the rect they
// are given, so that rect has to be the object that casts the shadow. Two
// places broke the rule and left a strip of clean wallpaper with a dark
// outline around it:
//   - the taskbar handed over a 6 px strip above the bar instead of the bar,
//   - RenderShadowProfile handed over the window moved down by its
//     `offset_y`, which uncovered the rows right under every Aero window.
//
// shadow.cpp is compiled as it is, with the real baked atlas, and the
// taskbar's shadow helper is lifted out of taskbar.cpp. Every blend is
// recorded as an alpha per pixel. The property: walking outward from the
// object's outline the alpha starts at the ring's inner strength and never
// rises again, nothing inside the outline is painted, and no pixel is
// blended twice.

#include "host_test_helper.h"

#include "drivers/video/backdrop_blur.h" // RoundedCornerRowInset: the outline FramebufferFillRoundRect paints
#include "drivers/video/framebuffer.h"
#include "drivers/video/shadow.h"
#include "drivers/video/taskbar_island.h" // the dock's bloom, used by the lifted helper

#include <vector>

namespace duetos::arch
{

void SerialWrite(const char* /*str*/) {}

} // namespace duetos::arch

namespace
{

duetos::u32 g_fb_w = 0;
duetos::u32 g_fb_h = 0;
std::vector<duetos::u32> g_alpha;  // alpha blended at each pixel
std::vector<duetos::u32> g_writes; // how many blends touched each pixel
duetos::u64 g_out_of_bounds = 0;

void Record(duetos::u32 x, duetos::u32 y, duetos::u32 argb)
{
    const duetos::u32 a = argb >> 24;
    if (a == 0u)
    {
        return;
    }
    if (x >= g_fb_w || y >= g_fb_h)
    {
        ++g_out_of_bounds;
        return;
    }
    g_alpha[static_cast<size_t>(y) * g_fb_w + x] = a;
    ++g_writes[static_cast<size_t>(y) * g_fb_w + x];
}

} // namespace

namespace duetos::drivers::video
{

bool FramebufferAvailable()
{
    return true;
}

FramebufferInfo FramebufferGet()
{
    FramebufferInfo info{};
    info.width = g_fb_w;
    info.height = g_fb_h;
    info.pitch = g_fb_w * 4u;
    info.bpp = 32;
    return info;
}

void FramebufferBlendFill(u32 x, u32 y, u32 w, u32 h, u32 argb)
{
    for (u32 row = 0; row < h; ++row)
    {
        for (u32 col = 0; col < w; ++col)
        {
            Record(x + col, y + row, argb);
        }
    }
}

usize FramebufferBlendRgba(u32 x, u32 y, u32 w, u32 h, const u32* src_rgba, u32 src_pitch_px)
{
    for (u32 row = 0; row < h; ++row)
    {
        for (u32 col = 0; col < w; ++col)
        {
            Record(x + col, y + row, src_rgba[row * src_pitch_px + col]);
        }
    }
    return static_cast<usize>(w) * h;
}

void FramebufferBlendPixel(u32 x, u32 y, u32 argb)
{
    Record(x, y, argb);
}

// Strokes are not under test.
void FramebufferFillRect(u32 /*x*/, u32 /*y*/, u32 /*w*/, u32 /*h*/, u32 /*rgb*/) {}
void FramebufferDrawRoundRect(u32 /*x*/, u32 /*y*/, u32 /*w*/, u32 /*h*/, u32 /*radius*/, u32 /*rgb*/) {}

// The taskbar's shadow call, as taskbar.cpp has it.
#include "taskbar_shadow.inc"

} // namespace duetos::drivers::video

namespace
{

using namespace duetos;
using namespace duetos::drivers::video;

void Screen(u32 w, u32 h)
{
    g_fb_w = w;
    g_fb_h = h;
    g_alpha.assign(static_cast<size_t>(w) * h, 0u);
    g_writes.assign(static_cast<size_t>(w) * h, 0u);
    g_out_of_bounds = 0;
}

bool OnScreen(i32 x, i32 y)
{
    return x >= 0 && y >= 0 && x < static_cast<i32>(g_fb_w) && y < static_cast<i32>(g_fb_h);
}

u32 A(i32 x, i32 y)
{
    return OnScreen(x, y) ? g_alpha[static_cast<size_t>(y) * g_fb_w + static_cast<size_t>(x)] : 0u;
}

// The object that casts the shadow: its rect and its corner radius (0 = square).
struct Object
{
    i32 x;
    i32 y;
    i32 w;
    i32 h;
    u32 cr;
};

// Columns cut off the row `py` of the object by its rounded corners.
u32 RowInset(const Object& o, i32 py)
{
    const u32 from_top = static_cast<u32>(py - o.y);
    const u32 from_bottom = static_cast<u32>(o.y + o.h - 1 - py);
    if (from_top < o.cr)
    {
        return RoundedCornerRowInset(o.cr, from_top);
    }
    return (from_bottom < o.cr) ? RoundedCornerRowInset(o.cr, from_bottom) : 0u;
}

// True for the pixels the object itself paints (FramebufferFillRoundRect's outline).
bool InsideOutline(const Object& o, i32 px, i32 py)
{
    if (px < o.x || px >= o.x + o.w || py < o.y || py >= o.y + o.h)
    {
        return false;
    }
    const i32 inset = static_cast<i32>(RowInset(o, py));
    return px - o.x >= inset && o.x + o.w - 1 - px >= inset;
}

struct Tally
{
    u32 walks = 0;       // walks that started on the screen
    u32 weak_starts = 0; // first pixel outside the outline is not at the inner strength
    u32 rises = 0;       // alpha went up while walking away from the object
};

// Walk from (px, py), the first pixel outside the outline, to the edge of the
// screen. The first pixel must carry at least `first_min` and at most `inner`.
void Walk(i32 px, i32 py, i32 sx, i32 sy, u32 inner, u32 first_min, Tally& tally)
{
    if (!OnScreen(px, py))
    {
        return;
    }
    ++tally.walks;
    u32 prev = A(px, py);
    if (prev < first_min || prev > inner)
    {
        ++tally.weak_starts;
    }
    for (px += sx, py += sy; OnScreen(px, py); px += sx, py += sy)
    {
        const u32 cur = A(px, py);
        if (cur > prev)
        {
            ++tally.rises;
        }
        prev = cur;
    }
}

// Alpha one pixel out from a straight edge for this bloom and opacity, read
// off a plain square shadow. It is the weakest start a walk across a rounded
// corner may see: the first pixel outside an arc is less than a pixel from it.
u32 FalloffOnePixelOut(u32 bloom, u8 opacity)
{
    Screen(200, 200);
    RenderSoftShadow(80, 80, 40u, 40u, bloom, opacity, 0u);
    return A(78, 100);
}

// The no-gap property for the shadow now on the screen. `inner` is the
// alpha of the ring next to the object, `one_out` the alpha one pixel out.
void ExpectNoGap(const Object& o, u32 inner, u32 one_out, const char* what)
{
    u32 twice = 0;
    u32 inside = 0;
    for (i32 py = 0; py < static_cast<i32>(g_fb_h); ++py)
    {
        for (i32 px = 0; px < static_cast<i32>(g_fb_w); ++px)
        {
            const size_t at = static_cast<size_t>(py) * g_fb_w + static_cast<size_t>(px);
            twice += (g_writes[at] > 1u) ? 1u : 0u;
            inside += (g_alpha[at] != 0u && InsideOutline(o, px, py)) ? 1u : 0u;
        }
    }

    Tally tally;
    const i32 cr = static_cast<i32>(o.cr);
    // Left and right of every row of the object.
    for (i32 py = o.y; py < o.y + o.h; ++py)
    {
        const i32 inset = static_cast<i32>(RowInset(o, py));
        const bool corner_row = (py - o.y < cr) || (o.y + o.h - 1 - py < cr);
        const u32 first_min = corner_row ? one_out : inner;
        Walk(o.x + inset - 1, py, -1, 0, inner, first_min, tally);
        Walk(o.x + o.w - inset, py, +1, 0, inner, first_min, tally);
    }
    // Above and below every column: a corner is the same arc seen sideways.
    const Object turned{o.y, o.x, o.h, o.w, o.cr};
    for (i32 px = o.x; px < o.x + o.w; ++px)
    {
        const i32 inset = static_cast<i32>(RowInset(turned, px));
        const bool corner_col = (px - o.x < cr) || (o.x + o.w - 1 - px < cr);
        const u32 first_min = corner_col ? one_out : inner;
        Walk(px, o.y + inset - 1, 0, -1, inner, first_min, tally);
        Walk(px, o.y + o.h - inset, 0, +1, inner, first_min, tally);
    }
    // Straight out of each corner, along its diagonal.
    const i32 r1 = (cr > 0) ? cr - 1 : 0;
    const i32 corners[4][4] = {
        {o.x + r1, o.y + r1, -1, -1},
        {o.x + o.w - 1 - r1, o.y + r1, +1, -1},
        {o.x + r1, o.y + o.h - 1 - r1, -1, +1},
        {o.x + o.w - 1 - r1, o.y + o.h - 1 - r1, +1, +1},
    };
    for (const auto& c : corners)
    {
        i32 px = c[0];
        i32 py = c[1];
        while (InsideOutline(o, px, py))
        {
            px += c[2];
            py += c[3];
        }
        Walk(px, py, c[2], c[3], inner, one_out, tally);
    }

    if (twice != 0u || inside != 0u || tally.weak_starts != 0u || tally.rises != 0u || g_out_of_bounds != 0u)
    {
        std::fprintf(stderr,
                     "%s (corner radius %u, inner %u): %u of %u walks do not start at the inner strength, "
                     "%u rises, %u pixels painted inside the object, %u blended twice\n",
                     what, o.cr, inner, tally.weak_starts, tally.walks, tally.rises, inside, twice);
    }
    EXPECT_EQ(g_out_of_bounds, 0u);
    EXPECT_EQ(twice, 0u);
    EXPECT_EQ(inside, 0u);
    EXPECT_TRUE(tally.walks > 0u);
    EXPECT_EQ(tally.weak_starts, 0u);
    EXPECT_EQ(tally.rises, 0u);
}

// One taskbar on a 1024x768 screen, through taskbar.cpp's own helper.
// `bloom` is how far its shadow reaches.
void ExpectTaskbarShadow(const Object& bar, u8 opacity, u32 bloom, const char* what)
{
    const u32 one_out = FalloffOnePixelOut(bloom, opacity);
    Screen(1024, 768);
    DrawTaskbarShadow(static_cast<u32>(bar.x), static_cast<u32>(bar.y), static_cast<u32>(bar.w),
                      static_cast<u32>(bar.h), bar.cr, opacity);
    ExpectNoGap(bar, opacity, one_out, what);
    const i32 mid = bar.x + bar.w / 2;
    EXPECT_EQ(A(mid, bar.y - 1), static_cast<u32>(opacity));
    EXPECT_TRUE(A(mid, bar.y - static_cast<i32>(bloom) / 2) > 0u);
    EXPECT_EQ(A(mid, bar.y - 1 - static_cast<i32>(bloom)), 0u);
}

} // namespace

int main()
{
    // ---- Shadows with an offset: Aero windows, the Alt-Tab panel, the snap popover ----
    const ShadowProfile profiles[] = {kAeroActiveShadowProfile, kAeroInactiveShadowProfile,
                                      kAeroLightActiveShadowProfile, kAeroLightInactiveShadowProfile};
    const u32 corner_radii[] = {0u, 8u, 10u, 16u};
    const Object window{100, 80, 200, 120, 0u};
    for (ShadowProfile profile : profiles)
    {
        for (const u32 cr : corner_radii)
        {
            profile.corner_radius = cr;
            const u32 one_out = FalloffOnePixelOut(profile.radius, profile.opacity);
            Screen(400, 300);
            RenderShadowProfile(window.x, window.y, static_cast<u32>(window.w), static_cast<u32>(window.h), profile);
            ExpectNoGap(Object{window.x, window.y, window.w, window.h, cr}, profile.opacity, one_out, "window");

            // The rows the offset uncovers carry the inner strength, the ring
            // goes on from there, and above the window it starts at the edge.
            const i32 mid = window.x + window.w / 2;
            const i32 below = window.y + window.h;
            const i32 bloom = static_cast<i32>(profile.radius);
            for (i32 k = 0; k <= profile.offset_y; ++k)
            {
                EXPECT_EQ(A(mid, below + k), static_cast<u32>(profile.opacity));
            }
            EXPECT_TRUE(A(mid, below + profile.offset_y + bloom / 2) > 0u);
            EXPECT_EQ(A(mid, below + profile.offset_y + bloom), 0u);
            EXPECT_EQ(A(mid, window.y - 1), static_cast<u32>(profile.opacity));
            EXPECT_EQ(A(mid, window.y - 1 - bloom), 0u);
        }
    }

    // ---- An offset upwards is the mirror image ----
    {
        ShadowProfile lifted = kAeroActiveShadowProfile;
        lifted.offset_y = -4;
        const u32 one_out = FalloffOnePixelOut(lifted.radius, lifted.opacity);
        Screen(400, 300);
        RenderShadowProfile(window.x, window.y, static_cast<u32>(window.w), static_cast<u32>(window.h), lifted);
        ExpectNoGap(Object{window.x, window.y, window.w, window.h, lifted.corner_radius}, lifted.opacity, one_out,
                    "window, offset upwards");
        EXPECT_EQ(A(window.x + window.w / 2, window.y - 4), static_cast<u32>(lifted.opacity));
    }

    // ---- A window hanging off the screen is clipped ----
    {
        Screen(400, 300);
        RenderShadowProfile(-30, 250, 500u, 100u, kAeroActiveShadowProfile);
        EXPECT_EQ(g_out_of_bounds, 0u);
        Screen(400, 300);
        RenderShadowProfile(380, -60, 60u, 58u, kAeroLightInactiveShadowProfile);
        EXPECT_EQ(g_out_of_bounds, 0u);
    }

    // ---- The taskbar ----
    // Full width on the bottom edge: the Aero glass bar (dark, light) and the classic strip.
    ExpectTaskbarShadow(Object{0, 768 - 44, 1024, 44, 0u}, 84u, 8u, "aero taskbar");
    ExpectTaskbarShadow(Object{0, 768 - 44, 1024, 44, 0u}, 44u, 8u, "aero light taskbar");
    ExpectTaskbarShadow(Object{0, 768 - 28, 1024, 28, 0u}, 100u, 8u, "classic taskbar");
    // The rounded dock, lifted 12 px off the bottom edge (dark, light).
    ExpectTaskbarShadow(Object{232, 768 - 44 - 12, 560, 44, 12u}, 170u, 14u, "dock");
    ExpectTaskbarShadow(Object{232, 768 - 44 - 12, 560, 44, 12u}, 66u, 14u, "light dock");

    return ::duetos_host_test::finish_main(__FILE__);
}
