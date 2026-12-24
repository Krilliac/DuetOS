// The desktop gadget cards (kernel/drivers/video/desktop_gadgets.cpp): which
// glass they are painted with, what they say, and that it fits.
//
// Compiles the real desktop_gadgets.cpp over a recording framebuffer. The cards
// sit on the wallpaper, so with the pre-blurred wallpaper at hand a compose
// must not blur the frame again for them.

#include "host_test_helper.h"

#include "arch/x86_64/rtc.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/desktop_gadgets.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/shadow.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"
#include "drivers/video/top_strip.h"
#include "sched/sched.h"

#include <string>
#include <vector>

using duetos::i32;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

struct Rect
{
    u32 x, y, w, h;
    u32 radius;
};

struct Text
{
    u32 x, y, w, h;
    u32 ink;
    bool bold;
    std::string s;
};

bool g_preblurred = false;
u32 g_live_blurs = 0;
std::vector<Rect> g_cards; // glass panels, however they were painted
std::vector<Text> g_texts;
u64 g_ticks = 0;
u32 g_caption_px = 11; // the caption size of the UI metrics step

u32 TextWidth(const char* s)
{
    return static_cast<u32>(std::string(s).size()) * 6u; // about Liberation Sans at 11 px
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
u64 TimerTicks()
{
    return g_ticks;
}
void RtcRead(RtcTime* out)
{
    *out = RtcTime{};
    out->year = 2026;
    out->month = 12;
    out->day = 21;
    out->hour = 21;
    out->minute = 7;
}
} // namespace duetos::arch

namespace duetos::sched
{
void SchedStatsSampleSnapshotRead(SchedStatsSampleSnapshot* out)
{
    *out = SchedStatsSampleSnapshot{};
    out->count = 1;
    out->samples[0].valid = true;
    out->samples[0].cpu_busy_pct = 5;
}
} // namespace duetos::sched

namespace duetos::drivers::video
{

FramebufferInfo FramebufferGet()
{
    FramebufferInfo info{};
    info.width = 1280;
    info.height = 800;
    return info;
}

bool FramebufferApplyBackdropBlur(u32 x, u32 y, u32 w, u32 h, u32, u32, u32, u32 radius)
{
    ++g_live_blurs;
    g_cards.push_back({x, y, w, h, radius});
    return true;
}

TopStripTelemetry TopStripTelemetryRead()
{
    TopStripTelemetry t{};
    t.ram_total_mb = 1022;
    t.ram_used_mb = 90;
    return t;
}

bool AuroraWallpaperHasPreblurred() noexcept
{
    return g_preblurred;
}

void AuroraWallpaperBlitPreblurredGlass(u32 x, u32 y, u32 w, u32 h, u32, u8, u32 radius) noexcept
{
    g_cards.push_back({x, y, w, h, radius});
}

void FramebufferDrawRoundRect(u32, u32, u32, u32, u32, u32) {}
void FramebufferBlendFill(u32, u32, u32, u32, u32) {}
void FramebufferFillRect(u32, u32, u32, u32, u32) {}
void FramebufferDrawCircle(i32, i32, u32, u32) {}
void FramebufferDrawLine(i32, i32, i32, i32, u32) {}
void RenderSoftShadowRounded(i32, i32, u32, u32, u32, u8, u32, u32) {}

u32 ShellTopStripHeight() noexcept
{
    return 0;
}

u32 TaskbarHeight()
{
    return 56;
}

bool ThemeTactilityEffective()
{
    return true;
}

u8 ThemeIntensityEffective(u8 v)
{
    return v;
}

const Theme& ThemeCurrent()
{
    static const Theme theme = []
    {
        Theme t{};
        t.surface_radius = 12;
        t.glass_alpha = 200;
        t.taskbar_bg = 0x0E141D;
        t.taskbar_fg = 0xE6EDF6;
        t.taskbar_border = 0x2A3442;
        t.taskbar_accent = 0x2DD4BF;
        t.accent_peer = 0xF59E0B;
        return t;
    }();
    return theme;
}

u32 ChromeTextRoleHeight(ChromeTextRole role)
{
    return (role == ChromeTextRole::Caption) ? g_caption_px : 13u;
}

u32 ChromeTextMeasure(ChromeTextRole, const char* s, ChromeTextWeight)
{
    return TextWidth(s);
}

void ChromeTextDraw(ChromeTextRole role, u32 x, u32 y, const char* s, u32 fg, u32, ChromeTextWeight weight)
{
    g_texts.push_back({x, y, TextWidth(s), ChromeTextRoleHeight(role), fg, weight == ChromeTextWeight::Bold, s});
}

} // namespace duetos::drivers::video

namespace
{

void Paint(bool preblurred)
{
    g_preblurred = preblurred;
    g_live_blurs = 0;
    g_cards.clear();
    g_texts.clear();
    duetos::drivers::video::DesktopGadgetsPaint();
}

const Text* Find(const char* s)
{
    for (const Text& t : g_texts)
    {
        if (t.s == s)
        {
            return &t;
        }
    }
    return nullptr;
}

void TestGlassPath()
{
    Paint(true);
    EXPECT_FALSE(g_cards.empty());
    EXPECT_EQ(g_live_blurs, 0u);
    for (const Rect& card : g_cards)
    {
        EXPECT_EQ(card.radius, 12u); // round corners on this path too
    }

    // Not built yet, or no memory for it: the live blur stands in, on the same
    // rectangles.
    const std::vector<Rect> with = g_cards;
    Paint(false);
    EXPECT_EQ(g_live_blurs, static_cast<u32>(g_cards.size()));
    EXPECT_EQ(g_cards.size(), with.size());
    for (std::size_t i = 0; i < g_cards.size() && i < with.size(); ++i)
    {
        EXPECT_TRUE(g_cards[i].x == with[i].x && g_cards[i].y == with[i].y && g_cards[i].w == with[i].w &&
                    g_cards[i].h == with[i].h);
    }
}

void TestCardsSpeakPlainly()
{
    g_ticks = (3600u + 12u * 60u) * 100u;
    Paint(true);
    EXPECT_EQ(g_cards.size(), 2u); // clock and System

    // No scheduler counters and no subsystem table on the desktop.
    for (const char* s :
         {"Kernel", "ABI peers", "cpu", "ram", "live", "sleep", "block", "ctx", "native", "win32", "linux", "total"})
    {
        EXPECT_TRUE(Find(s) == nullptr);
    }
    const Text* heading = Find("System");
    EXPECT_TRUE(heading != nullptr);
    const char* const rows[3][2] = {{"Processor", "5 %"}, {"Memory", "90 MB of 1022 MB"}, {"Up", "1 h 12 min"}};
    u32 value_x = 0;
    for (const auto& row : rows)
    {
        const Text* label = Find(row[0]);
        const Text* value = Find(row[1]);
        EXPECT_TRUE(label != nullptr);
        EXPECT_TRUE(value != nullptr);
        if (label == nullptr || value == nullptr || heading == nullptr)
        {
            return;
        }
        EXPECT_EQ(label->y, value->y);
        EXPECT_EQ(label->x, heading->x);             // one left edge
        EXPECT_TRUE(label->x + label->w < value->x); // and they do not touch
        EXPECT_TRUE(value_x == 0 || value->x == value_x);
        value_x = value->x;
        // The label is muted, the value and the bold heading carry the ink.
        EXPECT_NE(label->ink, value->ink);
        EXPECT_EQ(heading->ink, value->ink);
    }
    EXPECT_TRUE(heading->bold);

    // Every text lies inside a card, and the last row keeps 12 px below it.
    for (const Text& t : g_texts)
    {
        bool inside = false;
        for (const Rect& card : g_cards)
        {
            inside = inside || (t.x >= card.x + 12u && t.x + t.w <= card.x + card.w && t.y >= card.y &&
                                t.y + t.h + 12u <= card.y + card.h);
        }
        EXPECT_TRUE(inside);
    }
    const Rect& system = g_cards.back();
    const Text* last = Find("Up");
    EXPECT_TRUE(last != nullptr && last->y + last->h + 12u == system.y + system.h);
}

} // namespace

int main()
{
    TestGlassPath();
    // The caption size of both rows of the UI metrics table: the card follows.
    for (const u32 caption : {11u, 12u})
    {
        g_caption_px = caption;
        TestCardsSpeakPlainly();
    }
    return ::duetos_host_test::finish_main("gadget_glass_path");
}
