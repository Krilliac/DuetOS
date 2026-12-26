// tests/host/test_ttf_subpixel.cpp
//
// Where the ink of each letter lands, with the shipped chrome fonts
// (kernel/drivers/video/ttf_raster.cpp).
//
// A string's letters must sit where the font puts them: the pen (advances
// plus kerning) plus each glyph's own left side bearing. Two things broke
// that at 11 and 13 px, and words came out as "DI SK", "APP S", "Tue sday":
//   - every glyph's bitmap was put at the pen, so its left side bearing was
//     dropped and the whole of both bearings fell to its right;
//   - the pen was rounded to a whole pixel per glyph, another half pixel
//     either way.
// The test draws a word one prefix at a time. The difference between two
// prefixes is one glyph's coverage, and the weighted mean column of that
// coverage is the glyph's position to a fraction of a pixel (area coverage
// keeps the first moment). It is compared with the same glyph rendered
// alone at eight times the size, placed by this test's own reading of hmtx,
// glyf and the kern pairs.

#include "host_test_helper.h"

#include "drivers/video/ttf.h"
#include "drivers/video/ttf_raster.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#ifndef DUETOS_SOURCE_DIR
#error "DUETOS_SOURCE_DIR must name the repository root"
#endif

namespace
{

constexpr int kCanvasW = 512;
constexpr int kCanvasH = 96;

// Coverage summed per pixel since the last ClearCanvas(), 1.0 = opaque.
std::vector<double> g_canvas(static_cast<std::size_t>(kCanvasW) * kCanvasH, 0.0);

void ClearCanvas()
{
    std::fill(g_canvas.begin(), g_canvas.end(), 0.0);
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char* /*str*/) {}
} // namespace duetos::arch

namespace duetos::drivers::video
{
void FramebufferBlendFill(u32 x, u32 y, u32 w, u32 h, u32 argb)
{
    const double alpha = static_cast<double>(argb >> 24) / 255.0;
    for (u32 row = y; row < y + h && row < static_cast<u32>(kCanvasH); ++row)
    {
        for (u32 col = x; col < x + w && col < static_cast<u32>(kCanvasW); ++col)
            g_canvas[static_cast<std::size_t>(row) * kCanvasW + col] += alpha;
    }
}
} // namespace duetos::drivers::video

namespace
{

using namespace duetos::drivers::video;

std::vector<duetos::u8> ReadFile(const char* path)
{
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file.is_open())
        return {};
    const std::streamsize size = file.tellg();
    file.seekg(0, std::ios::beg);
    std::vector<duetos::u8> bytes(static_cast<std::size_t>(size));
    file.read(reinterpret_cast<char*>(bytes.data()), size);
    return bytes;
}

// Weighted mean column of an image (pixel i covers [i, i + 1)), and its
// total coverage.
struct Mass
{
    double total = 0.0;
    double mean_x = 0.0;
};

Mass MassOf(const std::vector<double>& image, int width)
{
    Mass m;
    double moment = 0.0;
    for (std::size_t i = 0; i < image.size(); ++i)
    {
        const double a = image[i];
        if (a == 0.0)
            continue;
        m.total += a;
        moment += a * (static_cast<double>(i % static_cast<std::size_t>(width)) + 0.5);
    }
    if (m.total > 0.0)
        m.mean_x = moment / m.total;
    return m;
}

// The glyph alone at `scale` times `px`: where the middle of its ink is,
// measured from the left edge of its outline box, in pixels of size `px`.
bool InkMiddleFromBoxLeft(const TtfFont& font, duetos::u32 cp, duetos::u32 px, double* out)
{
    constexpr duetos::u32 kScale = 8;
    static std::vector<duetos::u8> pixels(256U * 256U);
    static std::vector<TtfPoint> points(1024);
    static std::vector<duetos::u16> endpoints(64);
    TtfRenderedGlyph rg{};
    if (!TtfRenderGlyph(font, cp, px * kScale, pixels.data(), static_cast<duetos::u32>(pixels.size()), points.data(),
                        static_cast<duetos::u32>(points.size()), endpoints.data(),
                        static_cast<duetos::u16>(endpoints.size()), &rg))
        return false;
    if (rg.width == 0 || rg.height == 0)
        return false;
    std::vector<double> image(static_cast<std::size_t>(rg.width) * rg.height);
    for (std::size_t i = 0; i < image.size(); ++i)
        image[i] = static_cast<double>(pixels[i]) / 255.0;
    const Mass m = MassOf(image, static_cast<int>(rg.width));
    if (m.total <= 0.0)
        return false;
    // The rasteriser keeps the outline a quarter pixel inside its bitmap.
    *out = (m.mean_x - 0.25) / static_cast<double>(kScale);
    return true;
}

// Left edge of the glyph's outline box in design units, read from glyf.
bool OutlineBoxLeft(const TtfFont& font, duetos::u32 cp, int* out)
{
    static std::vector<TtfPoint> points(1024);
    static std::vector<duetos::u16> endpoints(64);
    auto glyph = TtfDecodeGlyph(font, TtfGlyphIndex(font, cp), points.data(), static_cast<duetos::u32>(points.size()),
                                endpoints.data(), static_cast<duetos::u16>(endpoints.size()));
    if (!glyph.has_value())
        return false;
    *out = glyph.value().x_min;
    return true;
}

// Largest placement error of one letter, and of the distance between two
// neighbours, over every word, in pixels.
struct Worst
{
    double letter = 0.0;
    double gap = 0.0;
};

int CheckWord(const char* face_name, const TtfFont& font, const char* word, duetos::u32 px, Worst* worst)
{
    const duetos::u32 x0 = 40;
    const double unit = static_cast<double>(px) / static_cast<double>(font.units_per_em);
    const std::size_t count = std::strlen(word);

    std::vector<double> before(g_canvas.size(), 0.0);
    double pen_units = 0.0;
    double previous_error = 0.0;
    for (std::size_t k = 0; k < count; ++k)
    {
        const duetos::u32 cp = static_cast<duetos::u8>(word[k]);
        const duetos::u16 gid = TtfGlyphIndex(font, cp);
        if (k > 0)
        {
            const duetos::u16 left = TtfGlyphIndex(font, static_cast<duetos::u8>(word[k - 1]));
            pen_units += static_cast<double>(TtfGetHMetric(font, left).value().advance_width);
            pen_units += static_cast<double>(TtfKernAdjust(font, left, gid));
        }

        // This glyph's coverage: the prefix that ends with it, less the
        // prefix before.
        const std::string prefix(word, k + 1);
        ClearCanvas();
        EXPECT_TRUE(TtfDrawStringFont(font, x0, 10, prefix.c_str(), 0x00FFFFFF, px));
        std::vector<double> glyph(g_canvas.size());
        for (std::size_t i = 0; i < glyph.size(); ++i)
            glyph[i] = g_canvas[i] - before[i];
        before = g_canvas;
        const Mass drawn = MassOf(glyph, kCanvasW);
        EXPECT_TRUE(drawn.total > 0.5);

        int box_left = 0;
        double middle = 0.0;
        ASSERT_TRUE(OutlineBoxLeft(font, cp, &box_left));
        ASSERT_TRUE(InkMiddleFromBoxLeft(font, cp, px, &middle));
        const double want = static_cast<double>(x0) + (pen_units + static_cast<double>(box_left)) * unit + middle;
        const double error = drawn.mean_x - want;

        // A quarter-pixel placement grid leaves an eighth of a pixel; the
        // rest is the 1/64 px pen and the two renders' sampling.
        if (std::fabs(error) > 0.3)
            std::fprintf(stderr, "%s %u px \"%s\": '%c' is drawn %.2f px from where the font puts it\n", face_name, px,
                         word, word[k], error);
        EXPECT_TRUE(std::fabs(error) <= 0.3);
        if (std::fabs(error) > worst->letter)
            worst->letter = std::fabs(error);
        if (k > 0)
        {
            const double gap_error = error - previous_error;
            if (std::fabs(gap_error) > 0.35)
                std::fprintf(stderr, "%s %u px \"%s\": the gap before '%c' is off by %.2f px\n", face_name, px, word,
                             word[k], gap_error);
            EXPECT_TRUE(std::fabs(gap_error) <= 0.35);
            if (std::fabs(gap_error) > worst->gap)
                worst->gap = std::fabs(gap_error);
        }
        previous_error = error;
    }
    return 0;
}

int TestFace(const char* face_name, const char* path)
{
    const std::vector<duetos::u8> bytes = ReadFile(path);
    ASSERT_TRUE(!bytes.empty());
    auto loaded = TtfLoad(bytes.data(), static_cast<duetos::u32>(bytes.size()));
    ASSERT_TRUE(loaded.has_value());
    const TtfFont font = loaded.value();

    Worst worst;
    for (const duetos::u32 px : {11U, 13U})
    {
        for (const char* word : {"DISK", "APPS", "06:35", "Tuesday", "KERNEL.THK",
                                 "DISPLAY:", "HEAP:", "UPTIME:", "win32", "LongFile.txt"})
        {
            (void)CheckWord(face_name, font, word, px, &worst);
        }
    }
    std::printf("%s: worst letter placement %.3f px, worst gap %.3f px\n", face_name, worst.letter, worst.gap);
    return 0;
}

} // namespace

int main()
{
    (void)TestFace("regular", DUETOS_SOURCE_DIR "/userland/assets/fonts/duet-chrome.ttf");
    (void)TestFace("bold", DUETOS_SOURCE_DIR "/userland/assets/fonts/duet-chrome-bold.ttf");
    return ::duetos_host_test::finish_main("tests/host/test_ttf_subpixel.cpp");
}
