#include "drivers/video/wallpaper_aurora.h"

#include "arch/x86_64/timer.h"
#include "drivers/video/backdrop_blur.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sched/sched.h"
#include "sched/workpool.h"
#include "time/timekeeper.h"

namespace duetos::drivers::video
{

namespace
{

// ----- Design tokens (docs/aurora-theme/README.md "Dark (default)") --
//
// Only the backdrop's own tokens live here; the accent pair is passed
// in so an accent-variant palette (DuetBlue / DuetViolet / DuetGreen)
// recolours the blobs without a second token table.
struct Palette
{
    u32 bg0, bg1, bg2;
    u32 hairline;      // --line, pre-opacity
    u8 hairline_alpha; // --line alpha * layer opacity
    u32 vignette;      // --vignette colour
    u8 vignette_alpha; // --vignette alpha
};

constexpr Palette kDark = {
    0x0004060A, 0x00080C12, 0x000E141D, 0x00FFFFFF, 13, 0x00000000, 56,
};

constexpr Palette kLight = {
    0x00DFE5EE, 0x00EAEEF4, 0x00F2F5F9, 0x00091426, 13, 0x00182C50, 31,
};

// Duet Aero Studio wallpaper palettes (Wave 17 — deep cobalt night & daylight sky).
constexpr Palette kAeroDark = {
    0x00070D19, 0x000D1A30, 0x00091322, 0x00FFFFFF, 10, 0x00020612, 64,
};

constexpr Palette kAeroLight = {
    0x00D2E4F8, 0x00E7F1FC, 0x00D8E8FA, 0x001E3A5F, 10, 0x0014305C, 24,
};

constexpr u32 kPreblurredBlurRadius = 10U;
constexpr u32 kPreblurredBlurPasses = 2U;

// Q12 fixed point is used for every normalised coordinate below:
// 4096 == 1.0. Chosen so a squared distance still fits comfortably in
// 32 bits (4096^2 == 2^24) and the whole generator stays integer-only.
constexpr i32 kOne = 4096;

// Linear interpolation between two packed 0x00RRGGBB colours.
// `t` is Q12 and is clamped by the caller.
u32 LerpRgb(u32 a, u32 b, i32 t)
{
    const i32 it = kOne - t;
    const u32 r = static_cast<u32>((((a >> 16) & 0xFF) * it + ((b >> 16) & 0xFF) * t) >> 12);
    const u32 g = static_cast<u32>((((a >> 8) & 0xFF) * it + ((b >> 8) & 0xFF) * t) >> 12);
    const u32 bl = static_cast<u32>(((a & 0xFF) * it + (b & 0xFF) * t) >> 12);
    return (r << 16) | (g << 8) | bl;
}

// Squared normalised distance from (x, y) to an ellipse centred at
// (cx, cy) with radii (rx, ry), in Q12. 0 at the centre, 4096 on the
// ellipse boundary. Saturates rather than overflowing for far pixels.
i32 EllipseD2(i32 x, i32 y, i32 cx, i32 cy, i32 rx, i32 ry)
{
    if (rx <= 0 || ry <= 0)
    {
        return kOne;
    }
    const i64 dx = (static_cast<i64>(x - cx) * kOne) / rx;
    const i64 dy = (static_cast<i64>(y - cy) * kOne) / ry;
    const i64 d2 = ((dx * dx) + (dy * dy)) >> 12;
    return (d2 > 4 * kOne) ? 4 * kOne : static_cast<i32>(d2);
}

// ----- Cache -------------------------------------------------------

// Everything a finished picture depends on.
struct BackdropKey
{
    u32 w;
    u32 h;
    u32 accent;
    u32 peer;
    bool light;
    bool aero;

    bool operator==(const BackdropKey&) const = default;
};

struct Surface
{
    u32* px;
    u64 frames;
};

// All state below is read and written under the CompositorLock, the sequence
// aside. Once the builder task runs (`g_builder_live`) it alone replaces the
// two surfaces, and nobody frees them while `g_builder_reads_cache` is set, so
// it may read `g_picture` without the lock while it blurs it. Until then (boot, one CPU, nobody else paints) AuroraWallpaperPaint
// builds in place.
constinit Surface g_picture{};
constinit Surface g_blurred{};
constinit BackdropKey g_key{}; // what `g_picture` shows
constinit bool g_cache_valid = false;
constinit bool g_preblurred_valid = false;

constinit bool g_builder_live = false;
constinit bool g_request_pending = false; // the builder owes a picture for g_request_key
constinit BackdropKey g_request_key{};
constinit bool g_blur_wanted = false; // a glass surface asked for the blurred copy
constinit bool g_blur_failed = false; // no memory for it; live blur stands until the next request or release
constinit bool g_failed = false;      // no memory for g_failed_key; the flat painter stands
constinit BackdropKey g_failed_key{};
constinit bool g_builder_reads_cache = false; // the builder is blurring g_picture right now

constinit bool g_unused = false; // the last wallpaper paint was not Aurora
constinit u64 g_unused_since_tick = 0;

// How long an unused picture is kept: long enough to step through the themes
// and come back without a rebuild.
constexpr u64 kReleaseGraceTicks = 3 * arch::kTickFrequencyHz;

constinit sched::WaitQueue g_builder_wait{};
constinit u64 g_builder_seq = 0; // bumped before every wake of g_builder_wait

// Fixed BSS scanline scratch for the pre-blurred glass row blitting
// (compositor-thread only, zero heap).
constinit u32 g_blur_line_scratch[kBackdropBlurMaxLine]{};

void KickBuilder()
{
    __atomic_fetch_add(&g_builder_seq, 1ULL, __ATOMIC_RELEASE);
    // The wait compares the sequence under the scheduler lock, so a wake
    // between its check and its sleep is not lost.
    (void)sched::WaitQueueWakeAll(&g_builder_wait);
}

bool AllocSurface(u32 w, u32 h, Surface* out)
{
    const u64 bytes = static_cast<u64>(w) * 4ULL * h;
    const u64 frames = (bytes + (mm::kPageSize - 1ULL)) >> mm::kPageSizeLog2;
    auto phys = mm::TryAllocateContiguousFrames(frames);
    if (!phys)
    {
        return false;
    }
    *out = Surface{static_cast<u32*>(mm::PhysToVirt(phys.value())), frames};
    return true;
}

void FreeSurface(Surface* s)
{
    if (s->px != nullptr)
    {
        mm::FreeContiguousFrames(mm::VirtToPhys(s->px), s->frames);
        *s = Surface{};
    }
}

void SwapSurfaces(Surface* a, Surface* b)
{
    const Surface t = *a;
    *a = *b;
    *b = t;
}

// Blend `src` at `alpha` over one picture pixel.
inline void PixelBlend(u32* p, u32 src, u32 alpha)
{
    if (alpha == 0)
    {
        return;
    }
    *p = BlendOver(*p, src, static_cast<u8>(alpha > 255 ? 255 : alpha));
}

// Every layer below paints rows [y0, y1) of a `w` x `h` picture and reads no
// other row, so bands of rows can be painted at the same time and one band
// takes all its layers while it is still in the CPU cache.

// ----- Layer 1: the 158-degree base gradient -----------------------
//
// CSS gradient angles run clockwise from "up", so 158 degrees points
// down and slightly right: (sin 158, -cos 158) = (0.3746, 0.9272).
// The stops are --bg-2 at 0 %, --bg-1 at 52 % and --bg-0 at 100 %.
void PaintBaseGradient(u32* px, u32 w, u32 h, u32 y0, u32 y1, const Palette& pal)
{
    // Projection onto the gradient axis, scaled by 1024 so the whole
    // span fits an i32 without a divide in the inner loop.
    const i64 span = (static_cast<i64>(w) * 374) + (static_cast<i64>(h) * 927);
    if (span == 0)
    {
        return;
    }
    for (u32 y = y0; y < y1; ++y)
    {
        const i64 row = static_cast<i64>(y) * 927;
        u32* dst = &px[static_cast<u64>(y) * w];
        for (u32 x = 0; x < w; ++x)
        {
            const i64 proj = row + (static_cast<i64>(x) * 374);
            const i32 t = static_cast<i32>((proj * kOne) / span);
            // 52 % of 4096 == 2130.
            dst[x] = (t < 2130) ? LerpRgb(pal.bg2, pal.bg1, (t * kOne) / 2130)
                                : LerpRgb(pal.bg1, pal.bg0, ((t - 2130) * kOne) / (kOne - 2130));
        }
    }
}

// ----- Layer 2: the aurora blobs -----------------------------------
//
// Each blob is a radial gradient that reaches `peak` alpha at its
// centre and zero on the ellipse boundary. The design blurs the layer
// by 10 px; a squared falloff (1 - d^2)^2 produces the same soft
// shoulder without a separate blur pass. Peaks are the design's literal
// CSS alphas — see the call site in PaintPictureRows for why they are no
// longer scaled up.
void PaintBlob(u32* px, u32 w, u32 h, u32 row0, u32 row1, u32 rgb, u32 cx_pct, u32 cy_pct, u32 rx_pct, u32 ry_pct,
               u32 peak)
{
    const i32 cx = static_cast<i32>((w * cx_pct) / 100);
    const i32 cy = static_cast<i32>((h * cy_pct) / 100);
    const i32 rx = static_cast<i32>((w * rx_pct) / 100);
    const i32 ry = static_cast<i32>((h * ry_pct) / 100);
    const i32 x0 = (cx - rx > 0) ? cx - rx : 0;
    const i32 band0 = static_cast<i32>(row0);
    const i32 band1 = static_cast<i32>(row1);
    const i32 y0 = (cy - ry > band0) ? cy - ry : band0;
    const i32 x1 = (cx + rx < static_cast<i32>(w)) ? cx + rx : static_cast<i32>(w);
    const i32 y1 = (cy + ry < band1) ? cy + ry : band1;
    for (i32 y = y0; y < y1; ++y)
    {
        u32* dst = &px[static_cast<u64>(static_cast<u32>(y)) * w];
        for (i32 x = x0; x < x1; ++x)
        {
            const i32 d2 = EllipseD2(x, y, cx, cy, rx, ry);
            if (d2 >= kOne)
            {
                continue;
            }
            const i64 f = kOne - d2;           // Q12, 1.0 at the centre
            const i64 falloff = (f * f) >> 12; // squared shoulder
            const u32 a = static_cast<u32>((static_cast<i64>(peak) * falloff) >> 12);
            PixelBlend(&dst[x], rgb, a);
        }
    }
}

// ----- Layer 3: the hairline grid ----------------------------------
//
// 60 px at the 1920 design canvas; 32 px here so the cell count reads
// the same at 1024 wide. --line is white at 10 %, the layer sits at
// 50 % opacity, and a radial mask (80 % x 70 % at 50 % / 45 %) fades
// it out toward the screen edges.
void PaintGrid(u32* px, u32 w, u32 h, u32 y0, u32 y1, const Palette& pal)
{
    constexpr u32 kStep = 32;
    const u32 kLineAlpha = pal.hairline_alpha; // --line alpha * layer opacity
    const i32 cx = static_cast<i32>(w / 2);
    const i32 cy = static_cast<i32>((h * 45) / 100);
    const i32 rx = static_cast<i32>((w * 80) / 200);
    const i32 ry = static_cast<i32>((h * 70) / 200);
    auto mask = [&](i32 x, i32 y) -> u32
    {
        const i32 d2 = EllipseD2(x, y, cx, cy, rx, ry);
        if (d2 >= kOne)
        {
            return 0;
        }
        return static_cast<u32>((static_cast<i64>(kLineAlpha) * (kOne - d2)) >> 12);
    };
    for (u32 y = y0; y < y1; ++y)
    {
        u32* dst = &px[static_cast<u64>(y) * w];
        if (y % kStep == 0)
        {
            for (u32 x = 0; x < w; ++x)
            {
                PixelBlend(&dst[x], pal.hairline, mask(static_cast<i32>(x), static_cast<i32>(y)));
            }
        }
        // The vertical lines go over the horizontal one: a crossing is
        // blended twice.
        for (u32 x = 0; x < w; x += kStep)
        {
            PixelBlend(&dst[x], pal.hairline, mask(static_cast<i32>(x), static_cast<i32>(y)));
        }
    }
}

// Layer 4 of the design, a hex-dump band in the 8x8 font down the left
// side, is deliberately not painted: it ran under the desktop icons and
// read as stray debug text, not as a motif (wiki/reference/
// Design-Decisions.md, "Duet start menu, popup restyle, island dock
// surface, no frame rate in the chrome, no hex band").

// ----- Layer 6: the vignette ---------------------------------------
//
// radial-gradient(120% 100% at 50% 50%, transparent 40%, --vignette).
void PaintVignette(u32* px, u32 w, u32 h, u32 y0, u32 y1, const Palette& pal)
{
    const u32 kVignetteAlpha = pal.vignette_alpha;
    const i32 cx = static_cast<i32>(w / 2);
    const i32 cy = static_cast<i32>(h / 2);
    const i32 rx = static_cast<i32>((w * 120) / 200);
    const i32 ry = static_cast<i32>(h / 2);
    // The stop runs from 40 % to 100 % of the radius; comparing
    // squared distances keeps the loop free of a square root, at the
    // cost of a slightly steeper ramp than the CSS original.
    constexpr i32 kInner = (kOne * 16) / 100; // 0.40^2
    for (u32 y = y0; y < y1; ++y)
    {
        u32* dst = &px[static_cast<u64>(y) * w];
        for (u32 x = 0; x < w; ++x)
        {
            const i32 d2 = EllipseD2(static_cast<i32>(x), static_cast<i32>(y), cx, cy, rx, ry);
            if (d2 <= kInner)
            {
                continue;
            }
            const i32 clamped = (d2 > kOne) ? kOne : d2;
            const u32 a = static_cast<u32>((static_cast<i64>(kVignetteAlpha) * (clamped - kInner)) / (kOne - kInner));
            PixelBlend(&dst[x], pal.vignette, a);
        }
    }
}

const Palette& PaletteFor(const BackdropKey& key)
{
    if (key.aero)
    {
        return key.light ? kAeroLight : kAeroDark;
    }
    return key.light ? kLight : kDark;
}

void PaintPictureRows(u32* px, const BackdropKey& key, u32 y0, u32 y1)
{
    const u32 w = key.w;
    const u32 h = key.h;
    const Palette& pal = PaletteFor(key);
    auto blob = [&](u32 rgb, u32 cx_pct, u32 cy_pct, u32 rx_pct, u32 ry_pct, u32 peak)
    { PaintBlob(px, w, h, y0, y1, rgb, cx_pct, cy_pct, rx_pct, ry_pct, peak); };

    PaintBaseGradient(px, w, h, y0, y1, pal);
    if (key.aero)
    {
        // Duet Aero Studio radial aurora washes (teal + cobalt-sky + violet)
        // tuned for clean frosted refraction behind pre-blurred glass windows.
        if (key.light)
        {
            blob(0x002DD4BFU, 20, 24, 44, 38, 86);
            blob(0x003B82F6U, 80, 22, 42, 38, 86);
            blob(0x008B5CF6U, 55, 88, 38, 34, 52);
        }
        else
        {
            blob(key.peer, 18, 22, 46, 38, 92);
            blob(key.accent, 82, 28, 42, 36, 102);
            blob(0x007C3AEDU, 52, 88, 38, 34, 72);
        }
    }
    else
    {
        // README §1 layer 2: 46% 44% at 74% 20% accent 34%,
        //                    42% 40% at 16% 86% accent-2 22%,
        //                    34% 32% at 22% 14% accent 14%.
        //
        // Those percentages are NOT viewport percentages, which is why the
        // literal transcription read as an overall teal-green field instead
        // of the reference's near-black-with-two-glows. Two corrections, both
        // read off the design's own CSS in `DuetOS Aurora.dc.html`:
        //
        //  * the blob layer is `inset:-10%`, so its box is 120 % of the
        //    viewport on each axis. A centre at 74 % of that box is 74 x 1.2
        //    - 10 = 79 % of the screen, and a radius is 1.2x what it looks.
        //  * each gradient ends at `transparent 70%` (72 % for the amber),
        //    not at 100 %, so the visible radius is 0.70x the stated size.
        //
        // Net: centre = pct x 1.2 - 10, radius = pct x 0.84. Peaks are the
        // literal CSS alphas (.34/.22/.14 -> 87/56/36); the squared falloff
        // tracks the CSS ramp closely enough in the mid-range that it needs
        // no compensation once the geometry is right.
        blob(key.accent, 79, 14, 39, 37, 87);
        blob(key.peer, 9, 93, 36, 35, 56);
        blob(key.accent, 16, 7, 29, 27, 36);
    }
    PaintGrid(px, w, h, y0, y1, pal);
    PaintVignette(px, w, h, y0, y1, pal);
}

// Rows per chunk: a 1280-wide band is 80 KiB, inside a core's L2 cache.
constexpr u32 kBandRows = 16;

struct PictureJob
{
    u32* px;
    BackdropKey key;
};

void BuildPicture(sched::WorkPool* pool, u32* px, const BackdropKey& key)
{
    PictureJob job{px, key};
    sched::ParallelRows(
        pool, 0, key.h, kBandRows,
        [](void* ctx, u32 y0, u32 y1, u32)
        {
            const auto* j = static_cast<const PictureJob*>(ctx);
            PaintPictureRows(j->px, j->key, y0, y1);
        },
        &job);
}

struct BlurJob
{
    const u32* src; // copied into dst on the first pass, nullptr afterwards
    u32* dst;
    u32 w;
    u32 h;
    u32 strip;
    u32* scratch; // `line` pixels per slot
    u32 line;
};

// Blur `src` (w x h, no padding) into `dst`. Same pixels as
// BackdropBlurAndTintRect over the whole surface. False without scratch
// memory; `dst` is then not usable.
bool BuildBlurred(sched::WorkPool* pool, const u32* src, u32* dst, u32 w, u32 h)
{
    BlurJob job{src, dst, w, h, 0, nullptr, (w > kBackdropBlurMaxLine) ? w : kBackdropBlurMaxLine};
    job.strip = BackdropBlurStripWidth(job.line, kPreblurredBlurRadius);
    job.scratch =
        static_cast<u32*>(mm::KMalloc(static_cast<u64>(job.line) * sizeof(u32) * sched::ParallelRowsSlots(pool)));
    if (job.scratch == nullptr)
    {
        pool = nullptr; // one thread needs one line
        job.scratch = static_cast<u32*>(mm::KMalloc(static_cast<u64>(job.line) * sizeof(u32)));
    }
    if (job.scratch == nullptr)
    {
        return false;
    }
    for (u32 pass = 0; pass < kPreblurredBlurPasses; ++pass)
    {
        sched::ParallelRows(
            pool, 0, h, kBandRows,
            [](void* ctx, u32 y0, u32 y1, u32 slot)
            {
                const auto* j = static_cast<const BlurJob*>(ctx);
                for (u32 y = y0; y < y1; ++y)
                {
                    u32* row = j->dst + static_cast<u64>(y) * j->w;
                    if (j->src != nullptr)
                    {
                        const u32* from = j->src + static_cast<u64>(y) * j->w;
                        for (u32 x = 0; x < j->w; ++x)
                        {
                            row[x] = from[x];
                        }
                    }
                    BackdropBlurRow(row, j->w, kPreblurredBlurRadius, j->scratch + static_cast<u64>(slot) * j->line);
                }
            },
            &job);
        job.src = nullptr;
        // "Rows" are column strips here.
        sched::ParallelRows(
            pool, 0, (w + job.strip - 1U) / job.strip, 1,
            [](void* ctx, u32 s0, u32 s1, u32 slot)
            {
                const auto* j = static_cast<const BlurJob*>(ctx);
                for (u32 strip = s0; strip < s1; ++strip)
                {
                    const u32 x = strip * j->strip;
                    const u32 n = (j->w - x < j->strip) ? (j->w - x) : j->strip;
                    BackdropBlurColumns(j->dst + x, j->w, n, j->h, kPreblurredBlurRadius, 0U, u8{0},
                                        j->scratch + static_cast<u64>(slot) * j->line);
                }
            },
            &job);
    }
    mm::KFree(job.scratch);
    return true;
}

// The picture on screen is `g_picture`: not another wallpaper, and not the
// stand-in for one of another size or on the other side of light and dark. The
// windows take their new colours at once, and dark labels on the dark picture
// (or light ones on the light picture) cannot be read until the next is built.
bool PictureShown()
{
    const auto fb = FramebufferGet();
    return g_cache_valid && !g_unused && g_key.w == fb.width && g_key.h == fb.height &&
           (!g_request_pending || g_request_key.light == g_key.light);
}

bool BlurredReady()
{
    return g_preblurred_valid && PictureShown();
}

u64 ElapsedMs(u64 since_ns)
{
    return (time::MonotonicNs() - since_ns) / 1000000ULL;
}

// Take both surfaces out of use, under the lock. The caller frees them after it
// has dropped the lock: freeing fills every page, many MiB for one screen.
void DetachSurfaces(Surface* picture, Surface* blurred)
{
    *picture = g_picture;
    *blurred = g_blurred;
    g_picture = Surface{};
    g_blurred = Surface{};
    g_cache_valid = false;
    g_preblurred_valid = false;
    g_blur_wanted = false;
}

// Boot path: no builder task yet, nothing else runs. The blurred copy is left
// to the builder, because no glass surface is on screen before it starts.
bool BuildInPlace(const BackdropKey& key)
{
    if (g_picture.px != nullptr && (g_key.w != key.w || g_key.h != key.h))
    {
        Surface picture{};
        Surface blurred{};
        DetachSurfaces(&picture, &blurred);
        FreeSurface(&picture);
        FreeSurface(&blurred);
    }
    if (g_picture.px == nullptr && !AllocSurface(key.w, key.h, &g_picture))
    {
        return false;
    }
    const u64 t0 = time::MonotonicNs();
    BuildPicture(nullptr, g_picture.px, key);
    g_key = key;
    g_cache_valid = true;
    g_preblurred_valid = false;
    KLOG_INFO_2V("video/aurora", "backdrop built", "ms", ElapsedMs(t0), "threads", 1ULL);
    return true;
}

} // namespace

bool AuroraWallpaperPaint(u32 accent_native, u32 accent_peer, bool light)
{
    if (!FramebufferAvailable())
    {
        return false;
    }
    const auto info = FramebufferGet();
    if (info.width == 0 || info.height == 0)
    {
        return false;
    }
    const BackdropKey key{info.width,
                          info.height,
                          accent_native & 0x00FFFFFFu,
                          accent_peer & 0x00FFFFFFu,
                          light,
                          IsDuetAeroTheme(ThemeCurrentId())};
    const bool came_back = g_unused || g_request_pending;
    g_unused = false;
    if (!g_cache_valid || g_key != key)
    {
        if (g_failed && g_failed_key == key)
        {
            return false;
        }
        if (!g_builder_live)
        {
            if (!BuildInPlace(key))
            {
                g_failed = true;
                g_failed_key = key;
                KLOG_WARN("video/aurora", "no memory for the backdrop, flat wallpaper stands");
                return false;
            }
        }
        else if (!g_request_pending || g_request_key != key)
        {
            g_request_pending = true;
            g_request_key = key;
            g_failed = false;
            g_blur_failed = false;
            // The glass surfaces of this compose ask again if they need it.
            g_blur_wanted = false;
            KickBuilder();
        }
    }
    else
    {
        g_request_pending = false; // back to the picture on screen before another one was ready
        if (came_back && g_blur_wanted && !g_blur_failed && !g_preblurred_valid)
        {
            // The builder throws away what it is making, and glass that has
            // asked for the blurred copy once does not wake it again.
            KickBuilder();
        }
    }
    // While a build runs the old picture stays up. Where it cannot, the new
    // picture's own base colours stand in for it (see PictureShown).
    if (PictureShown())
    {
        FramebufferBlit(0, 0, g_picture.px, key.w, key.h, key.w);
    }
    else
    {
        const Palette& pal = PaletteFor(key);
        FramebufferFillRectGradient(0, 0, key.w, key.h, pal.bg2, pal.bg0);
    }
    return true;
}

void AuroraWallpaperNotUsed()
{
    // A refusal holds only while the wallpaper stays on screen: when it comes
    // back the memory may be there. Before the return below, because after a
    // refusal there is no picture and no request.
    g_failed = false;
    g_blur_failed = false;
    if (g_unused || (g_picture.px == nullptr && !g_request_pending))
    {
        return;
    }
    g_unused = true;
    g_unused_since_tick = sched::SchedNowTicks();
    g_request_pending = false;
    KickBuilder();
}

u64 AuroraWallpaperReleaseUnused()
{
    if (!CompositorTryLock())
    {
        return 0;
    }
    Surface picture{};
    Surface blurred{};
    if (g_unused && !g_builder_reads_cache)
    {
        DetachSurfaces(&picture, &blurred);
    }
    CompositorUnlockOnly(); // a shrinker may be inside a page fault: no work for others here
    const u64 bytes = (picture.frames + blurred.frames) * mm::kPageSize;
    FreeSurface(&picture);
    FreeSurface(&blurred);
    return bytes;
}

u64 AuroraWallpaperUnusedBytes()
{
    // Unlocked estimate; AuroraWallpaperReleaseUnused decides under the compositor lock.
    return g_unused && !g_builder_reads_cache ? (g_picture.frames + g_blurred.frames) * mm::kPageSize : 0;
}

u64 AuroraWallpaperShrink(const mm::ReclaimRequest&)
{
    return AuroraWallpaperReleaseUnused();
}

u64 AuroraWallpaperBuildStep(bool* published)
{
    *published = false;
    CompositorLock();
    g_builder_live = true;
    if (g_unused)
    {
        const u64 age = sched::SchedNowTicks() - g_unused_since_tick;
        if (g_picture.px == nullptr || age < kReleaseGraceTicks)
        {
            const u64 wait = (g_picture.px == nullptr) ? 0 : kReleaseGraceTicks - age;
            CompositorUnlock();
            return wait;
        }
        CompositorUnlock();
        // Somebody may hold the lock again already; then look again next tick.
        const u64 bytes = AuroraWallpaperReleaseUnused();
        if (bytes == 0)
        {
            return 1;
        }
        KLOG_INFO_V("video/aurora", "backdrop not in use, KiB released", bytes >> 10);
        return 0;
    }
    const bool want_picture = g_request_pending;
    // One of the two per step: a new picture goes on screen, and the old pair's
    // memory back, before its blurred copy is made.
    const bool want_blur = !want_picture && g_blur_wanted && !g_blur_failed && g_cache_valid && !g_preblurred_valid;
    const BackdropKey key = want_picture ? g_request_key : g_key;
    const u32* current = g_picture.px;
    g_builder_reads_cache = want_blur;
    CompositorUnlock();
    if (!want_picture && !want_blur)
    {
        return 0;
    }

    Surface picture{};
    Surface blurred{};
    if (want_picture && !AllocSurface(key.w, key.h, &picture))
    {
        // No room for the old and the new picture at once: give the old one
        // back first. The desktop shows the plain base colours meanwhile.
        Surface old_picture{};
        Surface old_blurred{};
        CompositorLock();
        const bool blur_wanted = g_blur_wanted;
        DetachSurfaces(&old_picture, &old_blurred);
        g_blur_wanted = blur_wanted;
        CompositorUnlock();
        FreeSurface(&old_picture);
        FreeSurface(&old_blurred);
        if (!AllocSurface(key.w, key.h, &picture))
        {
            CompositorLock();
            g_failed = true;
            g_failed_key = key;
            g_request_pending = g_request_pending && g_request_key != key;
            CompositorUnlock();
            KLOG_WARN("video/aurora", "no memory for the backdrop, flat wallpaper stands");
            *published = true; // let the flat painter draw
            return 0;
        }
    }

    sched::WorkPool* pool = sched::SystemWorkPool();
    const u64 t0 = time::MonotonicNs();
    if (want_picture)
    {
        BuildPicture(pool, picture.px, key);
    }
    const bool blur_ok =
        want_blur && AllocSurface(key.w, key.h, &blurred) && BuildBlurred(pool, current, blurred.px, key.w, key.h);
    const u64 build_ms = ElapsedMs(t0);
    if (!blur_ok)
    {
        FreeSurface(&blurred);
    }

    CompositorLock();
    g_builder_reads_cache = false;
    // The theme or the resolution may have changed again since the build
    // began; the request that came with it has bumped the sequence.
    const bool wanted = !g_unused && (want_picture ? (g_request_pending && g_request_key == key) : !g_request_pending);
    if (wanted && want_picture)
    {
        SwapSurfaces(&g_picture, &picture);
        SwapSurfaces(&g_blurred, &blurred); // the old picture's copy goes with it
        g_key = key;
        g_cache_valid = true;
        g_preblurred_valid = false;
        g_request_pending = false;
        if (g_blur_wanted)
        {
            KickBuilder(); // the copy is the next step
        }
        *published = true;
    }
    else if (wanted)
    {
        if (blur_ok)
        {
            SwapSurfaces(&g_blurred, &blurred);
        }
        g_preblurred_valid = blur_ok;
        // The old pair was given back in the step before, so this is final
        // until the theme changes or the wallpaper leaves the screen.
        g_blur_failed = !blur_ok;
        *published = true;
    }
    CompositorUnlock();
    FreeSurface(&picture);
    FreeSurface(&blurred);

    const u64 threads = sched::ParallelRowsSlots(pool);
    if (want_picture)
    {
        KLOG_INFO_2V("video/aurora", "backdrop built", "ms", build_ms, "threads", threads);
    }
    if (blur_ok)
    {
        KLOG_INFO_2V("video/aurora", "blurred copy built", "ms", build_ms, "threads", threads);
    }
    return 0;
}

void AuroraWallpaperBuilderTask(void*)
{
    // Between two theme changes there is nothing to build, for hours if need be.
    sched::SchedExemptCurrentFromHungTask();
    sched::SystemWorkPoolLeaveWorkerCpus();
    for (;;)
    {
        // Read before the step: a request that comes in during it changes the
        // sequence, and the wait below returns at once.
        const u64 seen = __atomic_load_n(&g_builder_seq, __ATOMIC_ACQUIRE);
        bool published = false;
        const u64 wait_ticks = AuroraWallpaperBuildStep(&published);
        if (published)
        {
            CompositorLock();
            if (GetDisplayMode() != DisplayMode::Tty)
            {
                CursorHide();
                DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
                CursorShow();
            }
            CompositorUnlock();
        }
        if (wait_ticks == 0)
        {
            (void)sched::WaitQueueBlockIfSequenceUnchanged(&g_builder_wait, &g_builder_seq, seen);
        }
        else
        {
            (void)sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(&g_builder_wait, &g_builder_seq, seen,
                                                                             wait_ticks);
        }
    }
}

void AuroraWallpaperRestoreCorners(u32 x, u32 y, u32 w, u32 h, u32 radius)
{
    if (!PictureShown() || radius == 0 || w == 0 || h == 0)
    {
        return;
    }
    const u32 r = RoundedCornerClampRadius(w, h, radius);
    if (r <= 1U)
    {
        return;
    }
    // Replay exact outside-arc columns from the cached backdrop using the
    // shared RoundedCornerRowInset formula (matching FramebufferFillRoundRect
    // and FramebufferDrawRoundRect bit-for-bit).
    const u64 cw = static_cast<u64>(g_key.w);
    const u64 ch = static_cast<u64>(g_key.h);
    for (u32 row = 0; row < r; ++row)
    {
        const u32 inset = RoundedCornerRowInset(r, row);
        if (inset == 0U)
        {
            continue;
        }
        const u64 top = static_cast<u64>(y) + static_cast<u64>(row);
        const u64 bottom = static_cast<u64>(y) + static_cast<u64>(h - 1U - row);
        for (u32 i = 0; i < inset; ++i)
        {
            const u64 lx = static_cast<u64>(x) + static_cast<u64>(i);
            const u64 rx = static_cast<u64>(x) + static_cast<u64>(w - 1U - i);
            if (top < ch)
            {
                if (lx < cw)
                {
                    FramebufferPutPixel(static_cast<u32>(lx), static_cast<u32>(top), g_picture.px[top * cw + lx]);
                }
                if (rx < cw)
                {
                    FramebufferPutPixel(static_cast<u32>(rx), static_cast<u32>(top), g_picture.px[top * cw + rx]);
                }
            }
            if (bottom < ch)
            {
                if (lx < cw)
                {
                    FramebufferPutPixel(static_cast<u32>(lx), static_cast<u32>(bottom), g_picture.px[bottom * cw + lx]);
                }
                if (rx < cw)
                {
                    FramebufferPutPixel(static_cast<u32>(rx), static_cast<u32>(bottom), g_picture.px[bottom * cw + rx]);
                }
            }
        }
    }
}

bool AuroraWallpaperHasPreblurred() noexcept
{
    if (g_unused)
    {
        return false;
    }
    if (!g_blur_wanted && !g_blur_failed)
    {
        // The copy is built only when a glass surface asks for it. The caller
        // paints its live-blur fallback until it is there.
        g_blur_wanted = true;
        if (!g_preblurred_valid || g_request_pending)
        {
            KickBuilder();
        }
    }
    return BlurredReady();
}

u32 AuroraWallpaperPreblurredSample(u32 x, u32 y) noexcept
{
    if (!BlurredReady())
    {
        return 0U;
    }
    const u32 cx = (x < g_key.w) ? x : (g_key.w - 1U);
    const u32 cy = (y < g_key.h) ? y : (g_key.h - 1U);
    return g_blurred.px[static_cast<u64>(cy) * static_cast<u64>(g_key.w) + static_cast<u64>(cx)];
}

void AuroraWallpaperBlitPreblurredGlass(u32 x, u32 y, u32 w, u32 h, u32 tint_argb, u8 glass_alpha,
                                        u32 corner_radius) noexcept
{
    if (w == 0U || h == 0U || !FramebufferAvailable())
    {
        return;
    }
    const auto fb = FramebufferGet();
    u32 cx = 0U;
    u32 cy = 0U;
    u32 cw = 0U;
    u32 ch = 0U;
    if (!BackdropBlurClipRect(fb.width, fb.height, x, y, w, h, &cx, &cy, &cw, &ch))
    {
        return;
    }

    if (!BlurredReady())
    {
        const u32 argb_a = (tint_argb >> 24) & 0xFFU;
        const u8 eff_a = (argb_a == 0U || argb_a == 255U)
                             ? glass_alpha
                             : static_cast<u8>((argb_a * static_cast<u32>(glass_alpha) + 127U) / 255U);
        if (eff_a != 0U)
        {
            FramebufferBlendRoundRect(cx, cy, cw, ch, corner_radius,
                                      (static_cast<u32>(eff_a) << 24) | (tint_argb & 0x00FFFFFFU));
        }
        return;
    }

    // BlurredReady: the copy has the size of the framebuffer, so the clipped
    // rect is inside it. The arcs belong to the unclipped rect.
    const u32 r = RoundedCornerClampRadius(w, h, corner_radius);
    for (u32 ry = 0U; ry < ch; ++ry)
    {
        const u32 dy = (ry < r) ? ry : ((h - 1U - ry < r) ? h - 1U - ry : r);
        const u32 inset = RoundedCornerRowInset(r, dy);
        if (inset >= cw)
        {
            continue;
        }
        // The clip may already have cut (part of) the right corner off.
        const u32 end = (w - inset < cw) ? (w - inset) : cw;
        const u32* src_row = g_blurred.px + static_cast<u64>(cy + ry) * g_key.w + cx;
        for (u32 off = inset; off < end;)
        {
            const u32 chunk = (end - off < kBackdropBlurMaxLine) ? (end - off) : kBackdropBlurMaxLine;
            AeroGlassBlendRow(g_blur_line_scratch, src_row + off, chunk, tint_argb, glass_alpha);
            FramebufferBlit(cx + off, cy + ry, g_blur_line_scratch, chunk, 1U, chunk);
            off += chunk;
        }
    }
}

} // namespace duetos::drivers::video
