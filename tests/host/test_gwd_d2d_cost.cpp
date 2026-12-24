// g-win-draw: what a Direct2D shape costs, counted in pixels and never in time.
//  - an outline, a line and a filled shape look at the pixels near their edge
//    or in their area, not at the whole box around them, for shapes on the
//    scale of the target. That is a saving, not a bound: what always holds is
//    that a command looks at no pixel twice and at none outside the clip, so it
//    costs at most what filling the clip would;
//  - a killed thread stops inside one large command, not only between two;
//  - letters whose place in a line is not known are not drawn on top of each other;
//  - skipping pixels loses none: ellipses and lines against their true distance,
//    and every shape again under a clip.
#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "subsystems/graphics/d2d_dwrite.h"
#include "subsystems/graphics/d2d_syscall.h"

#include <cmath>
#include <cstring>
#include <vector>

using namespace duetos;
using namespace duetos::subsystems::graphics::d2d;

namespace
{

constexpr u32 kRed = 0xFFFF0000u;
constexpr u32 kWhite = 0xFFFFFFFFu;

struct Canvas
{
    std::vector<u32> pixels;
    D2dRenderTarget rt{};
    u32 width;
    u32 height;

    Canvas(u32 w, u32 h) : pixels(static_cast<usize>(w) * h, kWhite), width(w), height(h)
    {
        EXPECT_TRUE(rt.Init(D2dSurfaceView{pixels.data(), w, h, w}));
    }
    double Red(u32 x, u32 y) const
    {
        return (255.0 - static_cast<double>(pixels[static_cast<usize>(y) * width + x] & 0xFFu)) / 255.0;
    }
};

Fx16_16 Fx(double v)
{
    return static_cast<Fx16_16>(std::lround(v * 65536.0));
}

struct Shape
{
    double x, y, w, h, rx, ry;
};

Shape Ellipse(double cx, double cy, double rx, double ry)
{
    return Shape{cx - rx, cy - ry, 2 * rx, 2 * ry, rx, ry};
}

// Draws the shape, filled for stroke 0. True if it looked at few enough pixels:
// a fixed multiple of those it drew, and some at the ends of each row.
bool CheapEnough(u32 width, u32 height, const Shape& s, double stroke)
{
    Canvas c(width, height);
    const D2dBrush red = D2dBrush::MakeSolid(kRed);
    if (stroke > 0)
    {
        EXPECT_TRUE(D2dDrawRoundedRect(c.rt, Fx(s.x), Fx(s.y), Fx(s.w), Fx(s.h), Fx(s.rx), Fx(s.ry), red, Fx(stroke)));
    }
    else
    {
        EXPECT_TRUE(D2dFillRoundedRect(c.rt, Fx(s.x), Fx(s.y), Fx(s.w), Fx(s.h), Fx(s.rx), Fx(s.ry), red));
    }
    const u64 allowed = 3u * c.rt.pixels_blended + 16u * height;
    if (c.rt.pixels_visited <= allowed)
    {
        return true;
    }
    std::printf("%ux%u: box %.0f %.0f %.0f %.0f radii %.0f %.0f stroke %.1f: FAIL: %llu visited, %llu blended\n", width,
                height, s.x, s.y, s.w, s.h, s.rx, s.ry, stroke, static_cast<unsigned long long>(c.rt.pixels_visited),
                static_cast<unsigned long long>(c.rt.pixels_blended));
    return false;
}

void TestShapesCostTheirEdge()
{
    const Shape shapes[] = {
        Ellipse(960, 540, 960, 540),         // the window
        Ellipse(960, 540, 540, 540),         // a circle
        Ellipse(-384, 540, 1920, 540),       // centre left of the window, then right, above, below
        Ellipse(2304, 540, 1920, 540),       //
        Ellipse(960, -200, 960, 700),        //
        Ellipse(960, 1300, 960, 700),        //
        Ellipse(-2000, 540, 2500, 2500),     // a large circle, only its right side in view
        Ellipse(960, 540, 900, 15),          // flat
        Ellipse(960, 540, 15, 500),          // tall
        Ellipse(960, 540, 3000, 3000),       // all of the window lies inside
        Ellipse(-3000, -3000, 1000, 1000),   // all of it outside
        Shape{0, 0, 1920, 1080, 12, 12},     // a window frame
        Shape{0, 0, 1920, 1080, 500, 100},   //
        Shape{0, 0, 1920, 1080, 0, 0},       //
        Shape{-16000, 100, 32000, 800, 9, 9} // as wide as the coordinates allow
    };
    for (const Shape& s : shapes)
    {
        for (const double stroke : {0.0, 0.5, 2.0, 60.0})
        {
            EXPECT_TRUE(CheapEnough(1920, 1080, s, stroke));
        }
    }
    EXPECT_TRUE(CheapEnough(3840, 2160, Ellipse(1920, 1080, 1920, 1080), 2));
}

void TestLinesCostTheirLength()
{
    const double lines[][5] = {
        {0, 0, 1920, 1080, 2},
        {1920, 0, 0, 1080, 5},
        {0, 540, 1920, 545, 3},
        {960, 0, 965, 1080, 3},
        {5, 5, 1900, 5, 8},
        {5, 5, 5, 1000, 8},
        {-30000, -30000, 30000, 30000, 4},
        {700, 500, 700, 500, 9},
        {0, 0, 1920, 1080, 90},
        {30000, 540, -30000, 539, 3},
    };
    for (const auto& l : lines)
    {
        Canvas c(1920, 1080);
        EXPECT_TRUE(D2dDrawLine(c.rt, Fx(l[0]), Fx(l[1]), Fx(l[2]), Fx(l[3]), D2dBrush::MakeSolid(kRed), Fx(l[4])));
        EXPECT_TRUE(c.rt.pixels_blended > 0u);
        const u64 allowed = 3u * c.rt.pixels_blended + 16u * c.height;
        if (c.rt.pixels_visited > allowed)
        {
            std::printf("line %.0f %.0f %.0f %.0f width %.0f: FAIL: %llu visited, %llu blended\n", l[0], l[1], l[2],
                        l[3], l[4], static_cast<unsigned long long>(c.rt.pixels_visited),
                        static_cast<unsigned long long>(c.rt.pixels_blended));
        }
        EXPECT_TRUE(c.rt.pixels_visited <= allowed);
    }
}

// Shapes made to look at many pixels and draw few. No bound in terms of what
// they draw holds for them; the clip's area does, for every command.
void TestNoCommandCostsMoreThanTheClip()
{
    constexpr u32 kW = 3840u, kH = 2160u;
    const D2dBrush red = D2dBrush::MakeSolid(kRed);
    const D2dRect clips[] = {{0, 0, static_cast<i32>(kW), static_cast<i32>(kH)}, {100, 50, 1300, 90}, {7, 7, 8, 8}};
    for (const D2dRect& clip : clips)
    {
        const u64 area = static_cast<u64>(clip.right - clip.left) * static_cast<u64>(clip.bottom - clip.top);
        for (u32 kind = 0; kind < 7u; ++kind)
        {
            Canvas c(kW, kH);
            EXPECT_TRUE(c.rt.PushClip(clip));
            bool done = false;
            switch (kind)
            {
            case 0: // passes the corner of the target at half its width: looks at millions, draws none
                done = D2dDrawLine(c.rt, Fx(-27529.96), Fx(5300.68), Fx(16384), Fx(26538.81), red, Fx(26203.1));
                break;
            case 1:
                done = D2dDrawRoundedRect(c.rt, Fx(-1542), Fx(-8983), Fx(10277), Fx(14954), Fx(3825), Fx(6766), red,
                                          Fx(2288));
                break;
            case 2: // a stroke of one unit draws nothing at all
                done = D2dDrawRoundedRect(c.rt, 0, 0, Fx(3840), Fx(2160), Fx(1920), Fx(1080), red, 1);
                break;
            case 3:
                done = D2dDrawRoundedRect(c.rt, kFxMin, kFxMin, kFxMax, kFxMax, kFxMax, 1, red, kFxMax);
                break;
            case 4:
                done = D2dDrawLine(c.rt, kFxMin, kFxMin, kFxMax, kFxMax, red, kFxMax);
                break;
            case 5:
                done = D2dDrawLine(c.rt, kFxMin, kFxMax, kFxMax, kFxMin, red, kFxOne + 1);
                break;
            default:
                done = D2dFillRoundedRect(c.rt, kFxMin, kFxMin, kFxMax, kFxMax, kFxMax, kFxMax, red);
                break;
            }
            EXPECT_TRUE(done);
            if (c.rt.pixels_visited > area)
            {
                std::printf("command %u: FAIL: %llu visited in a clip of %llu\n", kind,
                            static_cast<unsigned long long>(c.rt.pixels_visited),
                            static_cast<unsigned long long>(area));
            }
            EXPECT_TRUE(c.rt.pixels_visited <= area);
        }
    }
}

// Corner radii below half a pixel cannot be seen; they are drawn as square
// corners, not as an ellipse whose slope is out of range.
void TestHairThinCornersAreSquare()
{
    const D2dBrush red = D2dBrush::MakeSolid(kRed);
    const Fx16_16 radii[][2] = {{1, 32767}, {32767, 1}, {1, 1}, {100, 32767}, {1, Fx(40)}, {Fx(40), 1}};
    for (const auto& r : radii)
    {
        for (const Fx16_16 stroke : {Fx(20), Fx(3), kFxZero})
        {
            Canvas thin(200, 150);
            Canvas square(200, 150);
            const auto draw = [&](Canvas& c, Fx16_16 rx, Fx16_16 ry)
            {
                return stroke == kFxZero
                           ? D2dFillRoundedRect(c.rt, Fx(30), Fx(30), Fx(120), Fx(90), rx, ry, red)
                           : D2dDrawRoundedRect(c.rt, Fx(30), Fx(30), Fx(120), Fx(90), rx, ry, red, stroke);
            };
            EXPECT_TRUE(draw(thin, r[0], r[1]));
            EXPECT_TRUE(draw(square, 0, 0));
            u32 wrong = 0;
            for (usize i = 0; i < thin.pixels.size(); ++i)
            {
                wrong += (thin.pixels[i] != square.pixels[i]) ? 1u : 0u;
            }
            if (wrong != 0u)
            {
                std::printf("radii %d %d units, stroke %.0f: FAIL: %u pixels are not those of square corners\n", r[0],
                            r[1], stroke / 65536.0, wrong);
            }
            EXPECT_EQ(wrong, 0u);
        }
    }
}

// The middle of a shape can lie past the largest coordinate. It must not be
// pulled back onto the range: the stroke would come back with it.
void TestAShapePastTheRangeStaysThere()
{
    const D2dBrush red = D2dBrush::MakeSolid(kRed);
    const auto blended = [&](Fx16_16 x, Fx16_16 y, Fx16_16 w, Fx16_16 h, Fx16_16 r, Fx16_16 stroke)
    {
        Canvas c(200, 150);
        EXPECT_TRUE(D2dDrawRoundedRect(c.rt, x, y, w, h, r, r, red, stroke));
        return c.rt.pixels_blended;
    };
    // Left edge at 30000, half a stroke of 16383.5: nothing left of 13616.
    EXPECT_EQ(blended(Fx(30000), Fx(-100), Fx(32767), Fx(400), 0, Fx(32767)), 0u);
    EXPECT_EQ(blended(Fx(30000), Fx(-100), Fx(32767), Fx(400), Fx(50), Fx(32767)), 0u);
    EXPECT_EQ(blended(Fx(-100), Fx(30000), Fx(400), Fx(32767), Fx(50), Fx(32767)), 0u);
    // Left edge at 16400: the stroke reaches column 16.5, as it does for a
    // narrow box with the same left edge and its middle in range.
    const u64 far = blended(Fx(16400), Fx(-1000), Fx(32767), Fx(4000), 0, Fx(32767));
    EXPECT_TRUE(far > 0u);
    EXPECT_EQ(far, blended(Fx(16400), Fx(-1000), Fx(1000), Fx(4000), 0, Fx(32767)));
}

double Coverage(double distance)
{
    return distance <= -0.5 ? 1.0 : (distance >= 0.5 ? 0.0 : 0.5 - distance);
}

// Skipping pixels must not lose any. With round corners the distance to the edge
// has a simple exact form, so every pixel can be compared with it.
void TestRoundShapesPixelByPixel()
{
    const Shape shapes[] = {
        Ellipse(100, 75, 60, 60),        Ellipse(100.3, 75.7, 60.2, 60.2), Ellipse(-20, 75, 60, 60),
        Ellipse(230, 75, 60, 60),        Ellipse(100, 200, 90, 90),        Ellipse(100, 75, 0.5, 0.5),
        Ellipse(100.5, 75.5, 2, 2),      Shape{10, 10, 150, 100, 20, 20},  Shape{10.5, 10.25, 150, 100, 1, 1},
        Shape{-50, -50, 150, 100, 7, 7}, Shape{10, 70, 180, 3, 1.5, 1.5},  Shape{90, 5, 1, 140, 0.5, 0.5},
        Ellipse(-900, 75, 1000, 1000),   Shape{20, 20, 100, 100, 0, 0},
    };
    for (const Shape& s : shapes)
    {
        for (const double stroke : {0.0, 0.25, 1.0, 2.0, 7.5, 40.0, 500.0})
        {
            if (stroke == 0.0 && s.rx == 0)
            {
                continue; // a plain rectangle is filled by pixel centres
            }
            Canvas c(200, 150);
            const D2dBrush red = D2dBrush::MakeSolid(kRed);
            EXPECT_TRUE(
                stroke > 0
                    ? D2dDrawRoundedRect(c.rt, Fx(s.x), Fx(s.y), Fx(s.w), Fx(s.h), Fx(s.rx), Fx(s.ry), red, Fx(stroke))
                    : D2dFillRoundedRect(c.rt, Fx(s.x), Fx(s.y), Fx(s.w), Fx(s.h), Fx(s.rx), Fx(s.ry), red));
            u32 wrong = 0;
            for (u32 y = 0; y < c.height; ++y)
            {
                for (u32 x = 0; x < c.width; ++x)
                {
                    const double qx = std::fabs(x + 0.5 - s.x - s.w / 2) - (s.w / 2 - s.rx);
                    const double qy = std::fabs(y + 0.5 - s.y - s.h / 2) - (s.h / 2 - s.ry);
                    const double edge = (qx > 0 && qy > 0) ? std::hypot(qx, qy) - s.rx : std::fmax(qx, qy) - s.rx;
                    const double want =
                        stroke > 0 ? Coverage(edge - stroke / 2) - Coverage(edge + stroke / 2) : Coverage(edge);
                    wrong += std::fabs(c.Red(x, y) - want) > 0.012 ? 1u : 0u;
                }
            }
            if (wrong != 0u)
            {
                std::printf("box %.1f %.1f %.1f %.1f radius %.1f stroke %.2f: FAIL: %u wrong pixels\n", s.x, s.y, s.w,
                            s.h, s.rx, stroke, wrong);
            }
            EXPECT_EQ(wrong, 0u);
        }
    }
}

// The tip of a flat ellipse is as sharp when it is filled as when it is drawn.
void TestFlatFilledEllipseHasSharpTips()
{
    Canvas c(800, 100);
    EXPECT_TRUE(D2dFillRoundedRect(c.rt, Fx(50), Fx(35), Fx(700), Fx(30), Fx(350), Fx(15), D2dBrush::MakeSolid(kRed)));
    u32 partial = 0;
    for (u32 x = 0; x < 400; ++x)
    {
        const double ink = c.Red(x, 50);
        partial += (ink > 0.01 && ink < 0.99) ? 1u : 0u;
    }
    EXPECT_TRUE(partial <= 2u);
    EXPECT_TRUE(c.Red(48, 50) < 0.01);
    EXPECT_TRUE(c.Red(53, 50) > 0.99);
}

u32 g_asked = 0u;
bool StopAtSecondQuestion() noexcept
{
    return ++g_asked >= 2u;
}

void TestOneCommandCanBeStopped()
{
    const D2dBrush red = D2dBrush::MakeSolid(kRed);
    for (int kind = 0; kind < 5; ++kind)
    {
        Canvas c(1920, 1080);
        c.rt.should_stop = StopAtSecondQuestion;
        g_asked = 0u;
        bool finished = true;
        switch (kind)
        {
        case 0:
            finished = D2dFillRect(c.rt, 0, 0, Fx(1920), Fx(1080), red);
            break;
        case 1:
            finished = D2dFillRoundedRect(c.rt, 0, 0, Fx(1920), Fx(1080), Fx(9), Fx(9), red);
            break;
        case 2:
            finished = D2dDrawRoundedRect(c.rt, 0, 0, Fx(1920), Fx(1080), Fx(9), Fx(9), red, Fx(4000));
            break;
        case 3:
            finished = D2dDrawLine(c.rt, 0, Fx(540), Fx(1920), Fx(540), red, Fx(4000));
            break;
        case 4:
        {
            D2dPathBuilder path{};
            static D2dPolyline line;
            path.Reset();
            EXPECT_TRUE(path.MoveTo(0, 0) && path.LineTo(Fx(1920), 0) && path.LineTo(Fx(1920), Fx(1080)) &&
                        path.LineTo(0, Fx(1080)) && path.Close());
            finished = D2dFillPath(c.rt, path, red, D2dFillRule::NonZero, line);
            break;
        }
        default:
            break;
        }
        if (finished || c.rt.pixels_blended > 256u * 1024u)
        {
            std::printf("command %d: FAIL: %llu pixels blended after the stop\n", kind,
                        static_cast<unsigned long long>(c.rt.pixels_blended));
        }
        EXPECT_FALSE(finished);
        EXPECT_TRUE(c.rt.pixels_blended <= 256u * 1024u);
    }
}

u64 Call(D2dSyscallOp op, void* req, u64 bytes)
{
    return D2dSyscallDispatch(static_cast<u64>(op), static_cast<u64>(reinterpret_cast<uptr>(req)), bytes);
}

// backlog d2d-overlapping-glyphs-hold-global-lock: an em size at the limit puts
// every letter from the third on at the largest coordinate. The origin -32767
// then brought them all back onto the target.
void TestLettersPastTheCoordinateRangeAreNotDrawn()
{
    constexpr u32 kSide = 256u;
    constexpr u32 kLetters = 256u;
    for (const char letter : {'\x7F', '\n'})
    {
        D2dHostResetAll();
        D2dHostSetCurrentPid(100ULL);
        D2dCreateTargetReq create{};
        create.width = kSide;
        create.height = kSide;
        EXPECT_EQ(Call(D2dSyscallOp::CreateTarget, &create, sizeof(create)), 0ULL);

        std::vector<char> text(4u * kLetters, letter);
        D2dWireCmd cmds[4]{};
        for (u32 i = 0u; i < 4u; ++i)
        {
            if (letter == '\n')
            {
                for (u32 k = 1u; k < kLetters; k += 2u)
                {
                    text[i * kLetters + k] = '\x7F';
                }
            }
            cmds[i].kind = static_cast<u32>(D2dWireCmdKind::DrawText);
            cmds[i].flags = kD2dWireFlagMonospace;
            cmds[i].color0 = 0x40FF8020u;
            cmds[i].p0 = (letter == '\n') ? 0 : kFxMin;
            cmds[i].p1 = (letter == '\n') ? kFxMin : 0;
            cmds[i].p4 = kFxMax;
            cmds[i].text_offset = i * kLetters;
            cmds[i].text_length = kLetters;
        }
        D2dExecuteBatchReq batch{};
        batch.target_handle = create.out_handle;
        batch.cmds_user_ptr = static_cast<u64>(reinterpret_cast<uptr>(cmds));
        batch.cmd_count = 4u;
        batch.text_user_ptr = static_cast<u64>(reinterpret_cast<uptr>(text.data()));
        batch.text_bytes = static_cast<u32>(text.size());
        EXPECT_EQ(Call(D2dSyscallOp::ExecuteBatch, &batch, sizeof(batch)), 0ULL);
        if (batch.out_pixels_blended > 16ULL * kSide * kSide)
        {
            std::printf("text of 0x%02X: FAIL: %llu pixels blended\n", static_cast<unsigned>(letter),
                        static_cast<unsigned long long>(batch.out_pixels_blended));
        }
        EXPECT_TRUE(batch.out_pixels_blended <= 16ULL * kSide * kSide);
        // Whatever is drawn, no other program waits for it.
        EXPECT_EQ(D2dHostWorkDone().max_pixels_per_hold, 0ULL);
        D2dReapByOwner(100ULL);
    }
}

// The distance from (px, py), both >= 0, to the ellipse with the radii (a, b)
// around the origin, exact: Eberly, "Distance from a Point to an Ellipse".
double DistanceToEllipse(double a, double b, double px, double py)
{
    if (a < b)
    {
        return DistanceToEllipse(b, a, py, px);
    }
    if (py > 0)
    {
        if (px <= 0)
        {
            return std::fabs(py - b);
        }
        const double z0 = px / a, z1 = py / b, over = z0 * z0 + z1 * z1 - 1;
        const double r0 = (a / b) * (a / b), n0 = r0 * z0;
        double low = z1 - 1, high = (over < 0) ? 0 : std::hypot(n0, z1) - 1, s = 0;
        for (int i = 0; i < 200; ++i)
        {
            s = (low + high) / 2;
            if (s == low || s == high)
            {
                break;
            }
            const double g = (n0 / (s + r0)) * (n0 / (s + r0)) + (z1 / (s + 1)) * (z1 / (s + 1)) - 1;
            (g > 0 ? low : high) = s;
        }
        return std::hypot(r0 * px / (s + r0) - px, py / (s + 1) - py);
    }
    const double along = a * px, focus = a * a - b * b;
    if (along < focus)
    {
        return std::hypot(a * along / focus - px, b * std::sqrt(1 - (along / focus) * (along / focus)));
    }
    return std::fabs(px - a);
}

// The estimate that EllipseDistance documents, for a point in the corner (both
// coordinates > 0): the ellipse equation over its slope, and inside not deeper
// than straight up or straight across.
double EstimatedDistance(double qx, double qy, double rx, double ry)
{
    if (rx == ry)
    {
        return std::hypot(qx, qy) - rx;
    }
    const double least = std::fmin(rx, ry), nx = qx / rx, ny = qy / ry, len = std::hypot(nx, ny);
    const double slope = std::hypot(nx * least / rx, ny * least / ry);
    const double dist = (slope == 0) ? -least : (len - 1) * least * len / slope;
    if (len >= 1)
    {
        return dist;
    }
    return std::fmax(dist, std::fmax(qy - ry * std::sqrt(1 - nx * nx), qx - rx * std::sqrt(1 - ny * ny)));
}

// Ellipses and corners that are not circles. Two things are held, pixel by pixel:
//  - Rows are cut by the true shape, so nothing near the edge may be lost: a
//    pixel within half the stroke and half a pixel of the true edge has the ink
//    of the estimate, and one further away has that or none (full ink inside a
//    filled shape).
//  - Where the estimate is good, the picture is the true one within 1.5 pixels
//    (the slack of gwd_d2d1's flat ellipses) or, for a small radius above 50,
//    within 3 % of it: every filled shape, and outlines
//    up to 3:1 with a stroke up to half the small radius. The GAP at
//    EllipseDistance names what lies beyond; this test printed its numbers.
void TestEllipsesLoseNothingAndFollowTheirEdge()
{
    const double radii[][2] = {{60, 40}, {80, 40}, {90, 30},     {200, 20}, {350, 30},
                               {300, 8}, {40, 4},  {33.3, 20.1}, {450, 150}};
    constexpr u32 kPairs = sizeof(radii) / sizeof(radii[0]);
    for (u32 n = 0; n < 2u * kPairs + 2u; ++n)
    {
        // Each pair of radii lying and upright as an ellipse, then two boxes with such corners.
        const bool box = n >= 2u * kPairs;
        const double rx = box ? (n == 2u * kPairs ? 90.0 : 12.5) : radii[n / 2u][n % 2u];
        const double ry = box ? (n == 2u * kPairs ? 30.0 : 40.0) : radii[n / 2u][1u - n % 2u];
        const double inner_x = box ? 55.25 : 0.0, inner_y = box ? 20.0 : 0.0;
        const double lesser = std::fmin(rx, ry);
        const double slack = std::fmax(1.5, 0.03 * lesser); // the error grows with the shape
        for (const double share : {0.0, 0.1, 0.25, 0.5, 1.0, 3.0})
        {
            const double stroke = share * lesser, half = stroke / 2;
            const u32 w = static_cast<u32>(2 * (inner_x + rx + half) + 9);
            const u32 h = static_cast<u32>(2 * (inner_y + ry + half) + 9);
            const double cx = w / 2 + 0.3, cy = h / 2 + 0.7;
            Canvas c(w, h);
            const D2dBrush red = D2dBrush::MakeSolid(kRed);
            const Shape s{cx - inner_x - rx, cy - inner_y - ry, 2 * (inner_x + rx), 2 * (inner_y + ry), rx, ry};
            EXPECT_TRUE(
                share > 0
                    ? D2dDrawRoundedRect(c.rt, Fx(s.x), Fx(s.y), Fx(s.w), Fx(s.h), Fx(s.rx), Fx(s.ry), red, Fx(stroke))
                    : D2dFillRoundedRect(c.rt, Fx(s.x), Fx(s.y), Fx(s.w), Fx(s.h), Fx(s.rx), Fx(s.ry), red));
            const bool good = share == 0 || (std::fmax(rx, ry) <= 3 * lesser && share <= 0.5);
            u32 lost = 0, wrong = 0;
            double worst = 0;
            for (u32 y = 0; y < h; ++y)
            {
                for (u32 x = 0; x < w; ++x)
                {
                    const double qx = std::fabs(x + 0.5 - cx) - inner_x, qy = std::fabs(y + 0.5 - cy) - inner_y;
                    const bool corner = qx > 0 && qy > 0;
                    const bool in_corner = corner && (qx / rx) * (qx / rx) + (qy / ry) * (qy / ry) < 1;
                    const double side = std::fmax(qx - rx, qy - ry);
                    const double truth =
                        corner ? (in_corner ? -1 : 1) * DistanceToEllipse(rx, ry, qx, qy) : side; // < 0 inside
                    const double estimate = corner ? EstimatedDistance(qx, qy, rx, ry) : side;
                    const double ink = c.Red(x, y);

                    const double estimated_ink =
                        share > 0 ? Coverage(estimate - half) - Coverage(estimate + half) : Coverage(estimate);
                    const double far_ink = (share == 0 && truth < 0) ? 1.0 : 0.0;
                    const bool near_edge = std::fabs(truth) <= half + 0.5;
                    if (std::fabs(ink - estimated_ink) > 0.06 && (near_edge || std::fabs(ink - far_ink) > 0.004))
                    {
                        ++lost;
                    }

                    // How far the pixel is into the ink, or (negative) away from it.
                    const double depth = share > 0 ? half - std::fabs(truth) : -truth;
                    if ((depth > slack && ink < 0.99) || (depth < -slack && ink > 0.01))
                    {
                        ++wrong;
                        worst = std::fmax(worst, std::fabs(depth));
                    }
                }
            }
            if (lost != 0u || (good && wrong != 0u))
            {
                std::printf("box %.1f %.1f radii %.1f %.1f stroke %.2f: FAIL: %u pixels not as estimated, %u more "
                            "than %.2f from the true edge (up to %.2f)\n",
                            inner_x, inner_y, rx, ry, stroke, lost, wrong, slack, worst);
            }
            EXPECT_EQ(lost, 0u);
            EXPECT_TRUE(!good || wrong == 0u);
        }
    }
}

struct Line
{
    double x0, y0, x1, y1, width;
};

bool DrawShapeOrLine(Canvas& c, const Shape* s, const Line* l, double stroke)
{
    const D2dBrush red = D2dBrush::MakeSolid(kRed);
    if (l != nullptr)
    {
        return D2dDrawLine(c.rt, Fx(l->x0), Fx(l->y0), Fx(l->x1), Fx(l->y1), red, Fx(l->width));
    }
    return stroke > 0
               ? D2dDrawRoundedRect(c.rt, Fx(s->x), Fx(s->y), Fx(s->w), Fx(s->h), Fx(s->rx), Fx(s->ry), red, Fx(stroke))
               : D2dFillRoundedRect(c.rt, Fx(s->x), Fx(s->y), Fx(s->w), Fx(s->h), Fx(s->rx), Fx(s->ry), red);
}

// A wide line is the set of points within half its width of the segment.
void TestLinesPixelByPixel()
{
    const Line lines[] = {
        {10, 10, 190, 140, 2},       {190, 10, 10, 140, 5},  {10.3, 75.2, 189.6, 77.9, 3}, {100.5, 5, 103, 145, 3},
        {5, 5, 195, 5, 8},           {5, 5, 5, 145, 8},      {-300, -200, 500, 350, 4},    {70, 50, 70, 50, 9},
        {20, 20, 180, 130, 40},      {500, 75, -300, 74, 3}, {100, -50, 100, 200, 1.5},    {0, 0, 200, 150, 1.01},
        {199.5, 149.5, 0.5, 0.5, 2}, {-5, 75, 3, 75, 6},     {60, 60, 61, 61, 500},        {3, 140, 197, 141, 2.5},
    };
    for (const Line& l : lines)
    {
        Canvas c(200, 150);
        EXPECT_TRUE(DrawShapeOrLine(c, nullptr, &l, 0));
        const double vx = l.x1 - l.x0, vy = l.y1 - l.y0, len_sq = vx * vx + vy * vy;
        u32 wrong = 0;
        for (u32 y = 0; y < c.height; ++y)
        {
            for (u32 x = 0; x < c.width; ++x)
            {
                const double px = x + 0.5 - l.x0, py = y + 0.5 - l.y0;
                const double t = len_sq > 0 ? std::fmin(1.0, std::fmax(0.0, (px * vx + py * vy) / len_sq)) : 0.0;
                const double want = Coverage(std::hypot(px - t * vx, py - t * vy) - l.width / 2);
                wrong += std::fabs(c.Red(x, y) - want) > 0.03 ? 1u : 0u;
            }
        }
        if (wrong != 0u)
        {
            std::printf("line %.1f %.1f %.1f %.1f width %.2f: FAIL: %u wrong pixels\n", l.x0, l.y0, l.x1, l.y1, l.width,
                        wrong);
        }
        EXPECT_EQ(wrong, 0u);
    }
}

// A clip leaves pixels out and changes none: inside it the picture is the one
// drawn without it, outside it nothing is written, and no more is looked at.
void TestAClipOnlyLeavesOut()
{
    const D2dRect clips[] = {{37, 21, 150, 99}, {0, 0, 1, 1},        {199, 149, 200, 150}, {60, 0, 61, 150},
                             {0, 70, 200, 71},  {120, 90, 120, 140}, {-50, -50, 500, 500}, {100, 75, 101, 76}};
    const Shape shapes[] = {Ellipse(100, 75, 60, 60), Ellipse(100, 75, 90, 30), Shape{10, 10, 150, 100, 20, 20},
                            Shape{-50, -50, 150, 100, 7, 7}};
    const Line lines[] = {{5, 5, 190, 140, 6}, {10, 75, 190, 75, 9}, {150, -20, 160, 170, 30}};
    for (u32 kind = 0; kind < 3u * 4u + 3u; ++kind)
    {
        const Shape* s = (kind < 12u) ? &shapes[kind / 3u] : nullptr;
        const Line* l = (kind < 12u) ? nullptr : &lines[kind - 12u];
        const double stroke = (kind % 3u == 0u) ? 0.0 : ((kind % 3u == 1u) ? 2.0 : 40.0);
        Canvas whole(200, 150);
        EXPECT_TRUE(DrawShapeOrLine(whole, s, l, stroke));
        EXPECT_TRUE(whole.rt.pixels_blended > 0u);
        for (const D2dRect& clip : clips)
        {
            Canvas part(200, 150);
            EXPECT_TRUE(part.rt.PushClip(clip));
            EXPECT_TRUE(DrawShapeOrLine(part, s, l, stroke));
            u32 wrong = 0;
            for (i32 y = 0; y < 150; ++y)
            {
                for (i32 x = 0; x < 200; ++x)
                {
                    const bool in = x >= clip.left && x < clip.right && y >= clip.top && y < clip.bottom;
                    const usize at = static_cast<usize>(y) * 200u + static_cast<usize>(x);
                    wrong += (part.pixels[at] != (in ? whole.pixels[at] : kWhite)) ? 1u : 0u;
                }
            }
            if (wrong != 0u || part.rt.pixels_visited > whole.rt.pixels_visited)
            {
                std::printf("kind %u clip %d %d %d %d: FAIL: %u wrong pixels, %llu visited (%llu without the clip)\n",
                            kind, clip.left, clip.top, clip.right, clip.bottom, wrong,
                            static_cast<unsigned long long>(part.rt.pixels_visited),
                            static_cast<unsigned long long>(whole.rt.pixels_visited));
            }
            EXPECT_EQ(wrong, 0u);
            EXPECT_TRUE(part.rt.pixels_visited <= whole.rt.pixels_visited);
        }
    }
}

// The same question for every alignment, both kinds of advance, a layout box and
// several origins: however the pen is started, letters that it can no longer
// tell apart are left out, so a batch draws each place a bounded number of times.
void TestNoOriginStacksLetters()
{
    constexpr u32 kSide = 256u;
    constexpr u32 kLetters = 256u;
    const Fx16_16 origins[] = {kFxMin, kFxMin + kFxOne, Fx(-16384), Fx(-16383.5), Fx(-100), 0};
    const Fx16_16 boxes[] = {0, kFxOne, Fx(256), kFxMax};
    for (u32 flags = 0u; flags < 8u; ++flags)
    {
        if ((flags & kD2dWireFlagAlignMask) == kD2dWireFlagAlignMask)
        {
            continue; // not an alignment
        }
        for (const Fx16_16 origin : origins)
        {
            for (u32 variant = 0u; variant < 12u; ++variant)
            {
                const Fx16_16 box = boxes[variant % 4u];
                const Fx16_16 em = (variant < 4u) ? kFxMax : ((variant < 8u) ? Fx(5000) : Fx(300));
                D2dHostResetAll();
                D2dHostSetCurrentPid(100ULL);
                D2dCreateTargetReq create{};
                create.width = kSide;
                create.height = kSide;
                EXPECT_EQ(Call(D2dSyscallOp::CreateTarget, &create, sizeof(create)), 0ULL);

                std::vector<char> text(kLetters, '\x7F');
                D2dWireCmd cmd{};
                cmd.kind = static_cast<u32>(D2dWireCmdKind::DrawText);
                cmd.flags = flags;
                cmd.color0 = 0x40FF8020u;
                cmd.p0 = origin;
                cmd.p1 = origin;
                cmd.p2 = box;
                cmd.p3 = box;
                cmd.p4 = em;
                cmd.text_length = kLetters;
                D2dExecuteBatchReq batch{};
                batch.target_handle = create.out_handle;
                batch.cmds_user_ptr = static_cast<u64>(reinterpret_cast<uptr>(&cmd));
                batch.cmd_count = 1u;
                batch.text_user_ptr = static_cast<u64>(reinterpret_cast<uptr>(text.data()));
                batch.text_bytes = static_cast<u32>(text.size());
                EXPECT_EQ(Call(D2dSyscallOp::ExecuteBatch, &batch, sizeof(batch)), 0ULL);
                if (batch.out_pixels_blended > 8ULL * kSide * kSide)
                {
                    std::printf("flags %u origin %d box %d em %d: FAIL: %llu pixels blended\n", flags, origin, box, em,
                                static_cast<unsigned long long>(batch.out_pixels_blended));
                }
                EXPECT_TRUE(batch.out_pixels_blended <= 8ULL * kSide * kSide);
                D2dReapByOwner(100ULL);
            }
        }
    }
}

} // namespace

int main()
{
    TestShapesCostTheirEdge();
    TestLinesCostTheirLength();
    TestNoCommandCostsMoreThanTheClip();
    TestHairThinCornersAreSquare();
    TestAShapePastTheRangeStaysThere();
    TestRoundShapesPixelByPixel();
    TestFlatFilledEllipseHasSharpTips();
    TestOneCommandCanBeStopped();
    TestLettersPastTheCoordinateRangeAreNotDrawn();
    TestEllipsesLoseNothingAndFollowTheirEdge();
    TestLinesPixelByPixel();
    TestAClipOnlyLeavesOut();
    TestNoOriginStacksLetters();
    return duetos_host_test::finish_main("gwd_d2d_cost");
}
