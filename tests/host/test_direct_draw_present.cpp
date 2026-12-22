// tests/host/test_direct_draw_present.cpp
//
// Two screens draw straight into the live framebuffer, outside the
// compositor: the security guard's prompt and the boot splash. On an adapter
// with a present hook (virtio-gpu, VMware SVGA II) such pixels stay invisible
// until the hook is told about them; nobody may answer a prompt they cannot
// see, and it times out into a denial.
//
// The guard's two drawing functions are lifted out of security/guard.cpp;
// drivers/video/splash.cpp is linked whole.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/splash.h"
#include "drivers/video/theme.h"
#include "drivers/video/wallpaper.h"
#include "security/guard.h"

using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{
// Bounding box of what was drawn and not sent to the host yet.
struct Unsent
{
    u32 x0 = 0u, y0 = 0u, x1 = 0u, y1 = 0u;
    bool any = false;
    void Add(u32 x, u32 y, u32 w, u32 h)
    {
        if (!any)
        {
            x0 = x;
            y0 = y;
            x1 = x + w;
            y1 = y + h;
            any = true;
            return;
        }
        x0 = x < x0 ? x : x0;
        y0 = y < y0 ? y : y0;
        x1 = x + w > x1 ? x + w : x1;
        y1 = y + h > y1 ? y + h : y1;
    }
};
Unsent g_unsent;
u32 g_draws = 0u;

void Drew(u32 x, u32 y, u32 w, u32 h)
{
    ++g_draws;
    g_unsent.Add(x, y, w, h);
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
    FramebufferInfo fb{};
    fb.width = 1280u;
    fb.height = 800u;
    fb.pitch = 1280u * 4u;
    fb.bpp = 32u;
    return fb;
}
void FramebufferFillRect(u32 x, u32 y, u32 w, u32 h, u32)
{
    Drew(x, y, w, h);
}
void FramebufferDrawRect(u32 x, u32 y, u32 w, u32 h, u32, u32)
{
    Drew(x, y, w, h);
}
void FramebufferDrawString(u32 x, u32 y, const char* text, u32, u32)
{
    u32 n = 0u;
    while (text[n] != '\0')
        ++n;
    Drew(x, y, n * 8u, 8u);
}
void FramebufferPresent()
{
    g_unsent = Unsent{};
}
void FramebufferPresentRect(u32 x, u32 y, u32 w, u32 h)
{
    if (g_unsent.any && x <= g_unsent.x0 && y <= g_unsent.y0 && x + w >= g_unsent.x1 && y + h >= g_unsent.y1)
        g_unsent = Unsent{};
}
const Theme& ThemeCurrent()
{
    static const Theme kTheme{};
    return kTheme;
}
void ChromeTextDraw(ChromeTextRole, u32 x, u32 y, const char*, u32, u32, ChromeTextWeight)
{
    Drew(x, y, 100u, 12u);
}
void WallpaperPaint(u32)
{
    Drew(0u, 0u, 1280u, 800u);
}
bool WallpaperTick()
{
    return false;
}
} // namespace duetos::drivers::video

namespace duetos::security
{
namespace
{
const char* KindName(ImageKind)
{
    return "kind";
}
const char* VerdictName(Verdict)
{
    return "verdict";
}
const char* FindingName(u32)
{
    return "finding";
}
#include "ddp_draw_modal.inc"
#include "ddp_draw_modal_decision.inc"
} // namespace

void TestGuardPromptIsShown()
{
    ImageDescriptor desc{};
    desc.name = "app.exe";
    Report r{};
    r.finding_count = 2u;
    g_draws = 0u;
    g_unsent = Unsent{};
    DrawModal(desc, r);
    EXPECT_TRUE(g_draws != 0u);
    EXPECT_FALSE(g_unsent.any);

    g_draws = 0u;
    DrawModalDecision("allowed", 0x00FFFFFFu);
    EXPECT_TRUE(g_draws != 0u);
    EXPECT_FALSE(g_unsent.any);
}
} // namespace duetos::security

namespace
{
void TestSplashPhasesAreShown()
{
    using namespace duetos::drivers::video;
    g_unsent = Unsent{};
    SplashInit();
    g_draws = 0u;
    SplashAdvancePhase("compositor up");
    EXPECT_TRUE(g_draws != 0u);
    EXPECT_FALSE(g_unsent.any);
    g_draws = 0u;
    SplashDismiss();
    EXPECT_TRUE(g_draws != 0u);
    EXPECT_FALSE(g_unsent.any);
}
} // namespace

int main()
{
    duetos::security::TestGuardPromptIsShown();
    TestSplashPhasesAreShown();
    return ::duetos_host_test::finish_main("direct_draw_present");
}
