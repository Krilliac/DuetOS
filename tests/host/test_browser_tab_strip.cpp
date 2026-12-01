// Hosted unit tests for the DuetOS Browser TabStrip model, active-index
// preservation, cycling, metadata updates, and horizontal overflow scroll
// layout/hit-testing.
//
// Covers kernel/apps/browser/tab_strip.h + kernel/apps/browser/tab_strip.cpp.

#include "apps/browser/tab_strip.h"
#include "host_test_helper.h"

namespace
{

using namespace duetos::apps::browser;
using duetos::u32;

void TestCreateAndCapacityBounds()
{
    TabStrip ts;
    EXPECT_EQ(ts.count, 0U);
    EXPECT_EQ(ts.active, 0U);

    // Null/empty title defaults to "New Tab"; null URL becomes "".
    EXPECT_EQ(ts.AddTab("http://one.test/", "One", TabAccent::Native), 0U);
    EXPECT_EQ(ts.AddTab(nullptr, nullptr, TabAccent::Doc), 1U);
    EXPECT_EQ(ts.AddTab("", "", TabAccent::Native), 2U);

    EXPECT_EQ(ts.count, 3U);
    EXPECT_EQ(ts.active, 2U);
    EXPECT_STREQ(ts.tabs[0].url, "http://one.test/");
    EXPECT_STREQ(ts.tabs[0].title, "One");
    EXPECT_STREQ(ts.tabs[1].url, "");
    EXPECT_STREQ(ts.tabs[1].title, "New Tab");
    EXPECT_STREQ(ts.tabs[2].title, "New Tab");
    EXPECT_FALSE(ts.tabs[0].live);
    EXPECT_FALSE(ts.tabs[1].live);
    EXPECT_TRUE(ts.tabs[2].live);

    // Fill up to kMaxTabs; adding past capacity is a safe no-op returning count.
    for (u32 i = ts.count; i < kMaxTabs; ++i)
    {
        const u32 idx = ts.AddTab("http://fill.test/", "Fill", TabAccent::Native);
        EXPECT_EQ(idx, i);
        EXPECT_EQ(ts.active, i);
    }
    EXPECT_EQ(ts.count, kMaxTabs);
    EXPECT_EQ(ts.AddTab("http://overflow.test/", "Overflow", TabAccent::Native), kMaxTabs);
    EXPECT_EQ(ts.count, kMaxTabs);
    EXPECT_EQ(ts.active, kMaxTabs - 1U);

    // Oversized URL and title are cleanly NUL-terminated at capacity - 1.
    char longUrl[kTabUrlCap + 32];
    for (u32 i = 0; i < sizeof(longUrl) - 1; ++i)
        longUrl[i] = 'a';
    longUrl[sizeof(longUrl) - 1] = '\0';
    char longTitle[kTabTitleCap + 32];
    for (u32 i = 0; i < sizeof(longTitle) - 1; ++i)
        longTitle[i] = 'T';
    longTitle[sizeof(longTitle) - 1] = '\0';
    ts.SetTabMeta(0, longUrl, longTitle, TabAccent::Doc);
    EXPECT_EQ(std::strlen(ts.tabs[0].url), kTabUrlCap - 1U);
    EXPECT_EQ(std::strlen(ts.tabs[0].title), kTabTitleCap - 1U);
    EXPECT_TRUE(ts.tabs[0].accent == TabAccent::Doc);
}

void TestCloseAndActivePreservation()
{
    TabStrip ts;
    ts.AddTab("http://0", "T0", TabAccent::Native);
    ts.AddTab("http://1", "T1", TabAccent::Native);
    ts.AddTab("http://2", "T2", TabAccent::Native);
    ts.AddTab("http://3", "T3", TabAccent::Native);
    ts.Select(2);
    EXPECT_EQ(ts.active, 2U);

    // Closing a tab AFTER active preserves active index & identity.
    ts.CloseTab(3);
    EXPECT_EQ(ts.count, 3U);
    EXPECT_EQ(ts.active, 2U);
    EXPECT_STREQ(ts.tabs[2].url, "http://2");
    EXPECT_TRUE(ts.tabs[2].live);
    // Vacated trailing slot is zeroed.
    EXPECT_STREQ(ts.tabs[3].url, "");
    EXPECT_FALSE(ts.tabs[3].live);

    // Closing a tab BEFORE active shifts active left so the same tab stays active.
    ts.CloseTab(0);
    EXPECT_EQ(ts.count, 2U);
    EXPECT_EQ(ts.active, 1U);
    EXPECT_STREQ(ts.tabs[1].url, "http://2");
    EXPECT_TRUE(ts.tabs[1].live);

    // Closing the active last tab re-homes active to the new last tab (0).
    ts.CloseTab(1);
    EXPECT_EQ(ts.count, 1U);
    EXPECT_EQ(ts.active, 0U);
    EXPECT_STREQ(ts.tabs[0].url, "http://1");
    EXPECT_TRUE(ts.tabs[0].live);

    // Never drops below 1 tab; out-of-range close is a no-op.
    ts.CloseTab(0);
    ts.CloseTab(99);
    EXPECT_EQ(ts.count, 1U);
    EXPECT_EQ(ts.active, 0U);

    // Closing an active middle tab re-homes active to the tab that slid into its slot.
    ts.AddTab("http://a", "A", TabAccent::Native);
    ts.AddTab("http://b", "B", TabAccent::Native);
    ts.Select(1);
    ts.CloseTab(1);
    EXPECT_EQ(ts.count, 2U);
    EXPECT_EQ(ts.active, 1U);
    EXPECT_STREQ(ts.tabs[1].url, "http://b");
}

void TestSelectAndCycle()
{
    TabStrip ts;
    ts.AddTab("http://0", "T0", TabAccent::Native);
    EXPECT_EQ(ts.CycleActive(false), 0U);
    EXPECT_EQ(ts.CycleActive(true), 0U);

    ts.AddTab("http://1", "T1", TabAccent::Native);
    ts.AddTab("http://2", "T2", TabAccent::Native);
    ts.Select(0);
    EXPECT_EQ(ts.active, 0U);
    ts.Select(99); // out of range -> no-op
    EXPECT_EQ(ts.active, 0U);

    // Forward wrap: 0 -> 1 -> 2 -> 0
    EXPECT_EQ(ts.CycleActive(false), 1U);
    EXPECT_TRUE(ts.tabs[1].live && !ts.tabs[0].live);
    EXPECT_EQ(ts.CycleActive(false), 2U);
    EXPECT_EQ(ts.CycleActive(false), 0U);

    // Reverse wrap: 0 -> 2 -> 1 -> 0
    EXPECT_EQ(ts.CycleActive(true), 2U);
    EXPECT_EQ(ts.CycleActive(true), 1U);
    EXPECT_EQ(ts.CycleActive(true), 0U);
}

void TestNonOverflowLayoutCompatibility()
{
    // Mirrors kernel TabStripSelfTest() exact layout & hit-testing assertions.
    const Rect strip{0, 0, 500, 30};
    TabStrip ts;
    ts.AddTab("http://a", "A", TabAccent::Native);
    ts.AddTab("http://b", "B", TabAccent::Doc);
    ts.AddTab("http://c", nullptr, TabAccent::Native);

    EXPECT_FALSE(ts.HasOverflow(strip));
    EXPECT_EQ(ts.TabWidth(strip), 158U);
    EXPECT_EQ(ts.ScrollLeftRect(strip).w, 0U);
    EXPECT_EQ(ts.ScrollRightRect(strip).w, 0U);
    EXPECT_EQ(ts.TabRect(0, strip).w, 158U);
    EXPECT_EQ(ts.TabRect(1, strip).x, 158U);
    EXPECT_EQ(ts.NewTabRect(strip).x, 474U);
    EXPECT_EQ(ts.NewTabRect(strip).w, 26U);

    const TabHit h1 = ts.HitTest(strip, 237, 15);
    EXPECT_TRUE(h1.kind == TabHitKind::Tab && h1.index == 1U);

    const TabHit hNew = ts.HitTest(strip, 487, 15);
    EXPECT_TRUE(hNew.kind == TabHitKind::NewTab);

    const TabHit hClose = ts.HitTest(strip, 146, 15);
    EXPECT_TRUE(hClose.kind == TabHitKind::Close && hClose.index == 0U);

    // Outside strip always misses.
    const TabHit hOut = ts.HitTest(strip, 237, 35);
    EXPECT_TRUE(hOut.kind == TabHitKind::None);
}

void TestOverflowScrollAndHitTest()
{
    // Strip width 400: non-overflow capacity is (400 - 26) / 120 = 3 tabs.
    // With 6 tabs we enter overflow mode:
    //   ScrollLeft  = [10, 30)   (w=20)
    //   Tabs area   = [30, 364)  (w=334 -> 2 full 120px tabs + 1 clipped 94px tab)
    //   ScrollRight = [364, 384) (w=20)
    //   NewTab      = [384, 410) (w=26)
    const Rect strip{10, 5, 400, 30};
    TabStrip ts;
    for (u32 i = 0; i < 6; ++i)
        ts.AddTab("http://site.test/", "Site", TabAccent::Native);

    EXPECT_TRUE(ts.HasOverflow(strip));
    EXPECT_EQ(ts.TabWidth(strip), kTabMin);
    EXPECT_EQ(ts.VisibleCapacity(strip), 2U); // floor(334 / 120) == 2
    EXPECT_EQ(ts.MaxScrollOffset(strip), 4U); // 6 - 2

    const Rect sl = ts.ScrollLeftRect(strip);
    const Rect sr = ts.ScrollRightRect(strip);
    const Rect nt = ts.NewTabRect(strip);
    EXPECT_EQ(sl.x, 10U);
    EXPECT_EQ(sl.w, kTabScrollBtnW);
    EXPECT_EQ(nt.x, 384U);
    EXPECT_EQ(nt.w, kNewBtnW);
    EXPECT_EQ(sr.x, 364U);
    EXPECT_EQ(sr.w, kTabScrollBtnW);

    // Initially scrollOffset == 0: can scroll right, cannot scroll left.
    EXPECT_EQ(ts.scrollOffset, 0U);
    EXPECT_FALSE(ts.CanScrollLeft(strip));
    EXPECT_TRUE(ts.CanScrollRight(strip));
    EXPECT_FALSE(ts.ScrollLeft(strip));

    // Visible tabs start at sl.x + sl.w == 30; tab 2 is clipped cleanly to sr.x == 364;
    // tabs 3..5 are off-right (empty rects).
    const Rect t0 = ts.TabRect(0, strip);
    const Rect t1 = ts.TabRect(1, strip);
    const Rect t2 = ts.TabRect(2, strip);
    const Rect t3 = ts.TabRect(3, strip);
    EXPECT_EQ(t0.x, 30U);
    EXPECT_EQ(t0.w, 120U);
    EXPECT_EQ(t1.x, 150U);
    EXPECT_EQ(t1.w, 120U);
    EXPECT_EQ(t2.x, 270U);
    EXPECT_EQ(t2.w, 94U); // clipped at 364 - 270 = 94, zero bleed over ScrollRight!
    EXPECT_EQ(t3.w, 0U);

    // Hit-test scroll arrows, new tab, and visible tabs.
    EXPECT_TRUE(ts.HitTest(strip, 18, 20).kind == TabHitKind::ScrollLeft);
    EXPECT_TRUE(ts.HitTest(strip, 370, 20).kind == TabHitKind::ScrollRight);
    EXPECT_TRUE(ts.HitTest(strip, 395, 20).kind == TabHitKind::NewTab);
    const TabHit ht0 = ts.HitTest(strip, 60, 20);
    EXPECT_TRUE(ht0.kind == TabHitKind::Tab && ht0.index == 0U);

    // EnsureVisible(5, strip) scrolls right so tab 5 is inside [scrollOffset, scrollOffset + cap).
    ts.EnsureVisible(5, strip);
    EXPECT_EQ(ts.scrollOffset, 4U);
    EXPECT_TRUE(ts.CanScrollLeft(strip));
    EXPECT_FALSE(ts.CanScrollRight(strip));
    EXPECT_FALSE(ts.ScrollRight(strip));
    // Tabs 0..3 are now off-left (empty rects), tabs 4..5 are visible at 30 and 150.
    EXPECT_EQ(ts.TabRect(0, strip).w, 0U);
    EXPECT_EQ(ts.TabRect(3, strip).w, 0U);
    EXPECT_EQ(ts.TabRect(4, strip).x, 30U);
    EXPECT_EQ(ts.TabRect(5, strip).x, 150U);
    const TabHit ht4 = ts.HitTest(strip, 60, 20);
    EXPECT_TRUE(ht4.kind == TabHitKind::Tab && ht4.index == 4U);
    const TabHit hc5 = ts.HitTest(strip, 255, 20);
    EXPECT_TRUE(hc5.kind == TabHitKind::Close && hc5.index == 5U);

    // ScrollLeft steps back one tab at a time; EnsureVisible(0) snaps to 0.
    EXPECT_TRUE(ts.ScrollLeft(strip));
    EXPECT_EQ(ts.scrollOffset, 3U);
    ts.EnsureVisible(0, strip);
    EXPECT_EQ(ts.scrollOffset, 0U);

    // Closing tabs until overflow disappears resets scroll state cleanly.
    ts.EnsureVisible(5, strip);
    EXPECT_EQ(ts.scrollOffset, 4U);
    ts.CloseTab(5);
    ts.CloseTab(4);
    ts.CloseTab(3);
    EXPECT_EQ(ts.count, 3U);
    EXPECT_FALSE(ts.HasOverflow(strip));
    EXPECT_EQ(ts.ClampedScrollOffset(strip), 0U);
    ts.EnsureVisible(ts.active, strip);
    EXPECT_EQ(ts.scrollOffset, 0U);
}

void TestDegenerateStripWidthsNoUnderflow()
{
    TabStrip ts;
    ts.AddTab("http://a", "A", TabAccent::Native);
    ts.AddTab("http://b", "B", TabAccent::Native);
    ts.AddTab("http://c", "C", TabAccent::Native);

    const u32 widths[] = {0U, 1U, 10U, 26U, 40U, 65U, 66U, 67U, 100U, 150U};
    for (u32 w : widths)
    {
        const Rect strip{0, 0, w, 30};
        (void)ts.HasOverflow(strip);
        (void)ts.TabWidth(strip);
        (void)ts.VisibleCapacity(strip);
        (void)ts.MaxScrollOffset(strip);
        const Rect sl = ts.ScrollLeftRect(strip);
        const Rect sr = ts.ScrollRightRect(strip);
        const Rect nt = ts.NewTabRect(strip);
        EXPECT_TRUE(sl.x + sl.w <= strip.x + strip.w);
        EXPECT_TRUE(sr.x + sr.w <= strip.x + strip.w);
        EXPECT_TRUE(nt.x + nt.w <= strip.x + strip.w);
        for (u32 i = 0; i < ts.count; ++i)
        {
            const Rect t = ts.TabRect(i, strip);
            EXPECT_TRUE(t.x + t.w <= strip.x + strip.w);
            const Rect c = ts.CloseRect(i, strip);
            if (c.w > 0)
                EXPECT_TRUE(c.x >= t.x && c.x + c.w <= t.x + t.w);
        }
        ts.EnsureVisible(2, strip);
        (void)ts.ScrollRight(strip);
        (void)ts.ScrollLeft(strip);
        (void)ts.HitTest(strip, w / 2U, 15U);
    }

    // Zero-height strip returns empty rects and None hits.
    const Rect flat{0, 0, 500, 0};
    EXPECT_EQ(ts.TabRect(0, flat).h, 0U);
    EXPECT_EQ(ts.NewTabRect(flat).h, 0U);
    EXPECT_TRUE(ts.HitTest(flat, 10, 0).kind == TabHitKind::None);

    // Empty TabStrip (count == 0) on a narrow strip clamps NewTabRect to strip.w.
    TabStrip empty;
    const Rect narrowEmpty{4, 0, 10, 30};
    const Rect emptyNt = empty.NewTabRect(narrowEmpty);
    EXPECT_EQ(emptyNt.x, 4U);
    EXPECT_EQ(emptyNt.w, 10U);
    EXPECT_TRUE(emptyNt.x + emptyNt.w <= narrowEmpty.x + narrowEmpty.w);
}

} // namespace

int main()
{
    TestCreateAndCapacityBounds();
    TestCloseAndActivePreservation();
    TestSelectAndCycle();
    TestNonOverflowLayoutCompatibility();
    TestOverflowScrollAndHitTest();
    TestDegenerateStripWidthsNoUnderflow();
    return ::duetos_host_test::finish_main("browser_tab_strip");
}
