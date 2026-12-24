// test_chrome_text_bold.cpp -- bold text on the 8x8 themes.
//
// ChromeTextDraw makes bold by drawing the string twice, one pixel apart. Both
// passes painted an opaque cell behind every glyph, so the second one erased
// the first: the text came out in regular weight, one pixel to the right. Runs
// the shipping ChromeTextDraw against a small pixel buffer: every ink pixel of
// the regular text, and the pixel to its right, must be ink in the bold text.

#include "host_test_helper.h"

#include "drivers/video/chrome_text.h"
#include "drivers/video/font8x8.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/ttf.h"
#include "drivers/video/ttf_raster.h"

#include <vector>

namespace
{

using duetos::u32;

constexpr u32 kW = 96;
constexpr u32 kH = 24;
constexpr u32 kFg = 0x00F0F0F0;
constexpr u32 kBg = 0x00102030;
constexpr u32 kGround = 0x00778899;
std::vector<u32> g_px;

void Put(u32 x, u32 y, u32 rgb)
{
    if (x < kW && y < kH)
    {
        g_px[y * kW + x] = rgb;
    }
}

// A stem of one pixel and a bar: enough to see weight.
bool GlyphBit(char ch, u32 col, u32 row)
{
    return ch != ' ' && row < 7u && (col == 1u || (row == 3u && col < 6u));
}

void DrawString(u32 x, u32 y, const char* text, u32 fg, const u32* bg, u32 scale)
{
    for (u32 n = 0; text[n] != '\0'; ++n)
    {
        for (u32 row = 0; row < 8u * scale; ++row)
        {
            for (u32 col = 0; col < 8u * scale; ++col)
            {
                if (GlyphBit(text[n], col / scale, row / scale))
                {
                    Put(x + n * 8u * scale + col, y + row, fg);
                }
                else if (bg != nullptr)
                {
                    Put(x + n * 8u * scale + col, y + row, *bg);
                }
            }
        }
    }
}

} // namespace

namespace duetos::drivers::video
{

void FramebufferDrawStringScaled(u32 x, u32 y, const char* text, u32 fg, u32 bg, u32 scale)
{
    DrawString(x, y, text, fg, &bg, scale);
}

void FramebufferDrawStringScaledTransparent(u32 x, u32 y, const char* text, u32 fg, u32 scale)
{
    DrawString(x, y, text, fg, nullptr, scale);
}

namespace
{

struct RoleSpec
{
    u32 ttf_px;
    u32 bitmap_scale;
};

const RoleSpec& Spec(ChromeTextRole role)
{
    static constexpr RoleSpec kTitle{13, 2};
    static constexpr RoleSpec kBody{13, 1};
    return role == ChromeTextRole::Title ? kTitle : kBody;
}

bool UseTtf(ChromeTextWeight /*weight*/)
{
    return false;
}

} // namespace

const TtfFont* TtfChromeFontGet()
{
    return nullptr;
}

const TtfFont* TtfChromeBoldGet()
{
    return nullptr;
}

bool TtfDrawStringFont(const TtfFont& /*font*/, u32 /*x*/, u32 /*y*/, const char* /*text*/, u32 /*fg*/, u32 /*px*/)
{
    return false;
}

bool TtfDrawStringFontClipped(const TtfFont& /*font*/, u32 /*x*/, u32 /*y*/, const char* /*text*/, u32 /*fg*/,
                              u32 /*px*/, const TtfClipRect& /*clip*/)
{
    return false;
}

// ChromeTextDraw hands the string to DrawImpl, which does the work.
#include "ctb_bitmap_cut.inc"
#include "ctb_draw_impl.inc"

#include "ctb_draw.inc"

} // namespace duetos::drivers::video

namespace
{

using namespace duetos::drivers::video;

std::vector<u32> Paint(ChromeTextRole role, ChromeTextWeight weight)
{
    g_px.assign(kW * kH, kGround);
    ChromeTextDraw(role, 4, 4, "Not", kFg, kBg, weight);
    return g_px;
}

} // namespace

int main()
{
    for (const ChromeTextRole role : {ChromeTextRole::Body, ChromeTextRole::Title})
    {
        const std::vector<u32> regular = Paint(role, ChromeTextWeight::Regular);
        const std::vector<u32> bold = Paint(role, ChromeTextWeight::Bold);
        u32 ink = 0;
        u32 thin = 0;
        for (u32 i = 0; i + 1u < regular.size(); ++i)
        {
            if (regular[i] == kFg)
            {
                ++ink;
                thin += (bold[i] == kFg && bold[i + 1u] == kFg) ? 0u : 1u;
            }
        }
        EXPECT_TRUE(ink > 20u);
        EXPECT_EQ(thin, 0u);
    }
    return ::duetos_host_test::finish_main("tests/host/test_chrome_text_bold.cpp");
}
