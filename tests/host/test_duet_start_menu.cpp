// Duet start menu: the pure state machine and layout
// (kernel/drivers/video/duet_start_menu_core.h).
//
// What a person can do with the menu, driven the way the kernel wrapper
// drives it: open it, type to find an app / a window / a settings panel /
// a path, move with the arrows, activate with Enter or a click, close with
// Esc or a click outside, reach the power section, and page the app list
// with the pointer alone. Every activation must come out as the
// QuickLaunchAction the shared executor (boot_tasks.cpp
// ExecuteQuickLaunchAction) already understands.
#include "host_test_helper.h"

#include "drivers/video/duet_start_menu_core.h"

#include <cstring>
#include <initializer_list>

namespace
{
using namespace duetos::drivers::video;
using duetos::u16;
using duetos::u32;

// The default desktop: 1024x768, island Start cell at (124, 718) 44x28.
DuetStartLayout Layout(const DuetStartMenuState& st, u32 w = 1024u, u32 h = 768u)
{
    const u32 start_y = h - 50u;
    return ComputeDuetStartLayout(w, h, 124u, start_y, 34u, 0u, st.Searching());
}

void Key(DuetStartMenuState& st, u16 key)
{
    (void)st.FeedKey(key, 0u, Layout(st));
}

void Type(DuetStartMenuState& st, const char* text)
{
    for (const char* c = text; *c != '\0'; ++c)
    {
        EXPECT_TRUE(st.FeedChar(*c, Layout(st)));
    }
}

DuetStartMenuState Opened()
{
    DuetStartMenuState st{};
    st.BeginCatalog();
    st.AddWindow("Budget.txt - Notepad", 0x1001u, true, true);
    st.AddUserShortcut("Studio3D", 205u);
    st.SetUserLabel("ada");
    st.Open();
    return st;
}

bool RectInside(const DuetStartRect& inner, const DuetStartRect& outer)
{
    return inner.x >= outer.x && inner.y >= outer.y && inner.x + inner.w <= outer.x + outer.w &&
           inner.y + inner.h <= outer.y + outer.h;
}

bool Overlap(const DuetStartRect& a, const DuetStartRect& b)
{
    return a.w != 0u && b.w != 0u && a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
}

void TestOpensOnHomeViewWithSearchReady()
{
    DuetStartMenuState st = Opened();
    EXPECT_TRUE(st.IsOpen());
    EXPECT_FALSE(st.Searching());
    EXPECT_EQ(st.Query()[0], '\0');
    EXPECT_TRUE(st.Focus() == DuetStartFocus::Pinned);
    EXPECT_EQ(st.SelectedPinned(), 0u);
    EXPECT_TRUE(std::strcmp(st.UserLabel(), "ada") == 0);
    // The app list holds apps (a user shortcut included), not windows,
    // settings panels or shell commands.
    EXPECT_TRUE(st.HomeRowCount() >= 20u);
    bool saw_shortcut = false;
    bool saw_osk = false;
    for (u32 i = 0; i < st.HomeRowCount(); ++i)
    {
        const QuickLaunchItem* it = st.HomeRowItem(i);
        EXPECT_TRUE(it != nullptr);
        if (it == nullptr)
        {
            continue;
        }
        EXPECT_TRUE(it->kind == QuickLaunchKind::App);
        EXPECT_TRUE(it->cmd == QuickLaunchCommand::OpenRoleApp || it->cmd == QuickLaunchCommand::DispatchMenuActionId);
        saw_shortcut = saw_shortcut || std::strcmp(it->title, "Studio3D") == 0;
        saw_osk = saw_osk || (it->menu_action_id == 51u);
    }
    EXPECT_TRUE(saw_shortcut);
    // The on-screen keyboard must be reachable without typing its name.
    EXPECT_TRUE(saw_osk);
}

void TestTypeToFindAppAndLaunch()
{
    DuetStartMenuState st = Opened();
    Type(st, "calc");
    EXPECT_TRUE(st.Searching());
    EXPECT_TRUE(std::strcmp(st.Query(), "calc") == 0);
    EXPECT_TRUE(st.Search().MatchCount() >= 1u);
    const QuickLaunchItem* top = st.Search().MatchedItem(0);
    EXPECT_TRUE(top != nullptr && std::strcmp(top->title, "Calculator") == 0);

    Key(st, kQuickKeyEnter);
    EXPECT_FALSE(st.IsOpen());
    const QuickLaunchAction act = st.TakePendingAction();
    EXPECT_TRUE(act.IsValid());
    EXPECT_TRUE(act.kind == QuickLaunchKind::App);
    EXPECT_TRUE(act.cmd == QuickLaunchCommand::OpenRoleApp);
    EXPECT_EQ(act.target, 0u); // ThemeRole::Calculator
    EXPECT_TRUE(std::strcmp(act.label, "Calculator") == 0);
    // One-shot.
    EXPECT_FALSE(st.TakePendingAction().IsValid());
}

void TestFindsWindowsSettingsAndPaths()
{
    {
        DuetStartMenuState st = Opened();
        Type(st, "budget");
        const QuickLaunchItem* top = st.Search().MatchedItem(0);
        EXPECT_TRUE(top != nullptr && top->kind == QuickLaunchKind::Window);
        Key(st, kQuickKeyEnter);
        const QuickLaunchAction act = st.TakePendingAction();
        EXPECT_TRUE(act.cmd == QuickLaunchCommand::FocusWindow);
        EXPECT_EQ(act.target, 0x1001u);
    }
    {
        DuetStartMenuState st = Opened();
        Type(st, "display");
        const QuickLaunchItem* top = st.Search().MatchedItem(0);
        EXPECT_TRUE(top != nullptr && top->cmd == QuickLaunchCommand::OpenSettingsPanel);
        Key(st, kQuickKeyEnter);
        const QuickLaunchAction act = st.TakePendingAction();
        EXPECT_TRUE(act.cmd == QuickLaunchCommand::OpenSettingsPanel);
        EXPECT_EQ(act.target, 1u); // settings::Panel::Display
    }
    {
        DuetStartMenuState st = Opened();
        Type(st, "/duetfs/home");
        const QuickLaunchItem* top = st.Search().MatchedItem(0);
        EXPECT_TRUE(top != nullptr && top->kind == QuickLaunchKind::Path);
        Key(st, kQuickKeyEnter);
        EXPECT_TRUE(st.TakePendingAction().cmd == QuickLaunchCommand::OpenPath);
    }
    {
        // A query nothing matches: Enter does nothing and the menu stays.
        DuetStartMenuState st = Opened();
        Type(st, "zzqqxx");
        EXPECT_EQ(st.Search().MatchCount(), 0u);
        Key(st, kQuickKeyEnter);
        EXPECT_TRUE(st.IsOpen());
        EXPECT_FALSE(st.TakePendingAction().IsValid());
    }
}

// The catalog used to carry eight fixed "/duetfs/..." folders; the boot
// volume has three of them, so "home" offered a folder that Files then
// could not find. A path is in the catalog only when the wrapper put it
// there from the drive's own listing.
void TestNoFolderIsOfferedThatTheDriveDoesNotHave()
{
    {
        const DuetStartMenuState st = Opened();
        for (u32 i = 0; i < st.Search().ItemCount(); ++i)
        {
            EXPECT_TRUE(st.Search().ItemAt(i).kind != QuickLaunchKind::Path);
        }
    }
    for (const char* query : {"home", "projects", "snapshots"})
    {
        DuetStartMenuState st = Opened();
        Type(st, query);
        for (u32 i = 0; i < st.Search().MatchCount(); ++i)
        {
            const QuickLaunchItem* it = st.Search().MatchedItem(i);
            EXPECT_TRUE(it != nullptr && it->kind != QuickLaunchKind::Path);
        }
    }
}

void TestBackspaceReturnsToHomeAndEscCloses()
{
    DuetStartMenuState st = Opened();
    Type(st, "fi");
    EXPECT_TRUE(st.Searching());
    Key(st, kQuickKeyBackspace);
    Key(st, kQuickKeyBackspace);
    EXPECT_FALSE(st.Searching());
    EXPECT_TRUE(st.IsOpen());
    EXPECT_TRUE(st.Focus() == DuetStartFocus::Pinned);
    // A leading space does not start an all-blank query.
    Type(st, " ");
    EXPECT_FALSE(st.Searching());

    Type(st, "files");
    Key(st, kQuickKeyEsc);
    EXPECT_FALSE(st.IsOpen());
    EXPECT_FALSE(st.TakePendingAction().IsValid());
    // Closed: keys and characters are not the menu's any more.
    EXPECT_FALSE(st.FeedKey(kQuickKeyEnter, 0u, Layout(st)));
    EXPECT_FALSE(st.FeedChar('a', Layout(st)));
}

void TestArrowKeysWalkGridListAndPower()
{
    DuetStartMenuState st = Opened();
    // Grid: right, then down a row.
    Key(st, kAeroStartKeyArrowRight);
    EXPECT_EQ(st.SelectedPinned(), 1u);
    Key(st, kQuickKeyArrowDown);
    EXPECT_EQ(st.SelectedPinned(), 1u + kDuetStartPinnedCols);
    Key(st, kAeroStartKeyArrowLeft);
    EXPECT_EQ(st.SelectedPinned(), kDuetStartPinnedCols);
    // Down off the last grid row lands in the list.
    Key(st, kQuickKeyArrowDown);
    EXPECT_TRUE(st.Focus() == DuetStartFocus::List);
    EXPECT_EQ(st.SelectedRow(), 0u);
    // Walking down scrolls once the selection passes the visible rows.
    const u32 vis = Layout(st).visible_rows;
    EXPECT_TRUE(vis >= 3u);
    for (u32 i = 0; i < vis; ++i)
    {
        Key(st, kQuickKeyArrowDown);
    }
    EXPECT_EQ(st.SelectedRow(), vis);
    EXPECT_EQ(st.HomeScroll(), 1u);
    // End, then one more Down, reaches the power section.
    Key(st, kQuickKeyEnd);
    EXPECT_EQ(st.SelectedRow(), st.HomeRowCount() - 1u);
    Key(st, kQuickKeyArrowDown);
    EXPECT_TRUE(st.Focus() == DuetStartFocus::Power);
    for (u32 i = 0; i < kDuetStartPowerCount + 1u; ++i)
    {
        Key(st, kAeroStartKeyArrowRight); // one more than there are buttons: clamps at the last
    }
    EXPECT_EQ(st.SelectedPower(), kDuetStartPowerCount - 1u);
    // Up goes back to the list, Home to its top, Up again to the grid.
    Key(st, kQuickKeyArrowUp);
    EXPECT_TRUE(st.Focus() == DuetStartFocus::List);
    Key(st, kQuickKeyHome);
    EXPECT_EQ(st.SelectedRow(), 0u);
    EXPECT_EQ(st.HomeScroll(), 0u);
    Key(st, kQuickKeyArrowUp);
    EXPECT_TRUE(st.Focus() == DuetStartFocus::Pinned);
    // Tab cycles the three zones.
    Key(st, kQuickKeyTab);
    EXPECT_TRUE(st.Focus() == DuetStartFocus::List);
    Key(st, kQuickKeyTab);
    EXPECT_TRUE(st.Focus() == DuetStartFocus::Power);
    Key(st, kQuickKeyTab);
    EXPECT_TRUE(st.Focus() == DuetStartFocus::Pinned);
}

void TestEnterOnPinnedListAndPower()
{
    {
        DuetStartMenuState st = Opened();
        Key(st, kAeroStartKeyArrowRight); // Files
        Key(st, kQuickKeyEnter);
        const QuickLaunchAction act = st.TakePendingAction();
        EXPECT_TRUE(act.cmd == QuickLaunchCommand::OpenRoleApp);
        EXPECT_EQ(act.target, kAeroStartPinnedApps[1].role_id);
        EXPECT_EQ(act.menu_action_id, 100u + kAeroStartPinnedApps[1].role_id);
        EXPECT_FALSE(st.IsOpen());
    }
    {
        DuetStartMenuState st = Opened();
        Key(st, kQuickKeyTab); // list
        const QuickLaunchItem* row0 = st.HomeRowItem(0);
        EXPECT_TRUE(row0 != nullptr);
        Key(st, kQuickKeyEnter);
        const QuickLaunchAction act = st.TakePendingAction();
        EXPECT_TRUE(act.IsValid());
        EXPECT_TRUE(row0 != nullptr && std::strcmp(act.label, row0->title) == 0);
    }
    {
        // Power: Lock and Sleep are launcher commands; Log out, Restart
        // and Shut down are the menu dispatcher's actions 43, 40 and 41.
        const QuickLaunchCommand want_cmd[kDuetStartPowerCount] = {
            QuickLaunchCommand::LockScreen, QuickLaunchCommand::DispatchMenuActionId, QuickLaunchCommand::SleepS3,
            QuickLaunchCommand::DispatchMenuActionId, QuickLaunchCommand::DispatchMenuActionId};
        const u32 want_action[kDuetStartPowerCount] = {0u, 43u, 0u, 40u, 41u};
        for (u32 i = 0; i < kDuetStartPowerCount; ++i)
        {
            DuetStartMenuState st = Opened();
            Key(st, kQuickKeyTab);
            Key(st, kQuickKeyTab);
            for (u32 k = 0; k < i; ++k)
            {
                Key(st, kAeroStartKeyArrowRight);
            }
            Key(st, kQuickKeyEnter);
            const QuickLaunchAction act = st.TakePendingAction();
            EXPECT_TRUE(act.IsValid());
            EXPECT_TRUE(act.cmd == want_cmd[i]);
            EXPECT_EQ(act.menu_action_id, want_action[i]);
        }
    }
}

void TestMouse()
{
    DuetStartMenuState st = Opened();
    const DuetStartLayout lay = Layout(st);
    // Hover a tile: it becomes the selection, and a second move over the
    // same tile changes nothing.
    const DuetStartRect& t5 = lay.pinned[5];
    EXPECT_TRUE(st.TrackHover(t5.x + 4u, t5.y + 4u, lay));
    EXPECT_FALSE(st.TrackHover(t5.x + 6u, t5.y + 6u, lay));
    EXPECT_EQ(st.SelectedPinned(), 5u);
    // Click it.
    EXPECT_TRUE(st.HandleClick(t5.x + 4u, t5.y + 4u, lay));
    QuickLaunchAction act = st.TakePendingAction();
    EXPECT_EQ(act.target, kAeroStartPinnedApps[5].role_id);
    EXPECT_FALSE(st.IsOpen());

    // Click a list row.
    st = Opened();
    {
        const DuetStartLayout l2 = Layout(st);
        const DuetStartRect& r1 = l2.rows[1];
        EXPECT_TRUE(st.HitTest(r1.x + 30u, r1.y + 5u, l2).zone == DuetStartZone::Row);
        EXPECT_TRUE(st.HandleClick(r1.x + 30u, r1.y + 5u, l2));
        act = st.TakePendingAction();
        const QuickLaunchItem* want = st.HomeRowItem(1);
        EXPECT_TRUE(act.IsValid() && want != nullptr && std::strcmp(act.label, want->title) == 0);
    }

    // Click a search result that is not the keyboard selection.
    st = Opened();
    Type(st, "set");
    {
        const DuetStartLayout l3 = Layout(st);
        EXPECT_TRUE(l3.searching);
        EXPECT_TRUE(st.Search().MatchCount() >= 2u);
        const QuickLaunchItem* second = st.Search().MatchedItem(1);
        const DuetStartRect& r1 = l3.rows[1];
        EXPECT_TRUE(st.HandleClick(r1.x + 30u, r1.y + 5u, l3));
        act = st.TakePendingAction();
        EXPECT_TRUE(act.IsValid() && second != nullptr && std::strcmp(act.label, second->title) == 0);
    }

    // The Shut down button.
    st = Opened();
    {
        const DuetStartLayout l4 = Layout(st);
        const DuetStartRect& b = l4.power[static_cast<u32>(DuetStartPower::Shutdown)];
        EXPECT_TRUE(b.w != 0u);
        EXPECT_TRUE(st.HandleClick(b.x + 3u, b.y + 3u, l4));
        act = st.TakePendingAction();
        EXPECT_EQ(act.menu_action_id, kDuetStartMenuActionShutdown);
    }

    // A click outside closes without an action; the search field and the
    // empty gaps inside keep the menu open.
    st = Opened();
    {
        const DuetStartLayout l5 = Layout(st);
        EXPECT_TRUE(st.HandleClick(l5.search.x + 5u, l5.search.y + 5u, l5));
        EXPECT_TRUE(st.IsOpen());
        EXPECT_TRUE(st.HandleClick(l5.panel.x + 2u, l5.panel.y + 2u, l5));
        EXPECT_TRUE(st.IsOpen());
        EXPECT_TRUE(st.HandleClick(5u, 5u, l5));
        EXPECT_FALSE(st.IsOpen());
        EXPECT_FALSE(st.TakePendingAction().IsValid());
    }
}

void TestListPagesWithPointerAlone()
{
    DuetStartMenuState st = Opened();
    const DuetStartLayout lay = Layout(st);
    EXPECT_TRUE(st.HomeListScrolls(lay));
    EXPECT_TRUE(st.HitTest(lay.scroll_down.x + 3u, lay.scroll_down.y + 3u, lay).zone == DuetStartZone::ScrollDown);
    u32 clicks = 0;
    // Page down until the last app is on screen: every app is reachable.
    while (st.HomeScroll() + lay.visible_rows < st.HomeRowCount() && clicks < 64u)
    {
        const u32 before = st.HomeScroll();
        EXPECT_TRUE(st.HandleClick(lay.scroll_down.x + 3u, lay.scroll_down.y + 3u, lay));
        EXPECT_TRUE(st.HomeScroll() > before);
        EXPECT_TRUE(st.IsOpen());
        ++clicks;
    }
    EXPECT_EQ(st.HomeScroll() + lay.visible_rows, st.HomeRowCount());
    // The last visible row is the last app, and it is clickable.
    const DuetStartRect& last = lay.rows[lay.visible_rows - 1u];
    EXPECT_EQ(st.HitTest(last.x + 30u, last.y + 5u, lay).index, st.HomeRowCount() - 1u);
    EXPECT_TRUE(st.HandleClick(lay.scroll_up.x + 3u, lay.scroll_up.y + 3u, lay));
    EXPECT_TRUE(st.HomeScroll() + lay.visible_rows < st.HomeRowCount());
    // Wheel: one row at a time, clamped at both ends.
    while (st.ScrollHome(-1, lay.visible_rows))
    {
    }
    EXPECT_EQ(st.HomeScroll(), 0u);
    EXPECT_TRUE(st.ScrollHome(1, lay.visible_rows));
    EXPECT_EQ(st.HomeScroll(), 1u);
}

void TestRecentlyUsedComesFirst()
{
    DuetStartMenuState st = Opened();
    Type(st, "hex");
    Key(st, kQuickKeyEnter);
    const QuickLaunchAction hex = st.TakePendingAction();
    EXPECT_TRUE(hex.IsValid());
    st.NoteLaunched(hex);

    st.BeginCatalog();
    st.Open();
    Type(st, "clock");
    Key(st, kQuickKeyEnter);
    const QuickLaunchAction clock = st.TakePendingAction();
    st.NoteLaunched(clock);
    st.NoteLaunched(hex);   // again: moves to the front, no duplicate
    st.NoteLaunched(clock); // and back
    EXPECT_EQ(st.RecentCount(), 2u);

    // Not app launches: never "recently used".
    QuickLaunchAction lock{};
    lock.kind = QuickLaunchKind::Action;
    lock.cmd = QuickLaunchCommand::LockScreen;
    st.NoteLaunched(lock);
    EXPECT_EQ(st.RecentCount(), 2u);

    st.BeginCatalog();
    st.Open();
    EXPECT_TRUE(st.HomeRowIsRecent(0));
    EXPECT_TRUE(st.HomeRowIsRecent(1));
    EXPECT_FALSE(st.HomeRowIsRecent(2));
    const QuickLaunchItem* r0 = st.HomeRowItem(0);
    const QuickLaunchItem* r1 = st.HomeRowItem(1);
    EXPECT_TRUE(r0 != nullptr && std::strcmp(r0->title, "Clock") == 0);
    EXPECT_TRUE(r1 != nullptr && std::strcmp(r1->title, "Hex Viewer") == 0);
    // No app is listed twice.
    u32 clocks = 0;
    for (u32 i = 0; i < st.HomeRowCount(); ++i)
    {
        const QuickLaunchItem* it = st.HomeRowItem(i);
        if (it != nullptr && std::strcmp(it->title, "Clock") == 0)
        {
            ++clocks;
        }
    }
    EXPECT_EQ(clocks, 1u);

    // The list keeps at most kDuetStartRecentMax, newest first.
    const u32 roles[] = {0u, 1u, 2u, 3u, 4u, 6u};
    for (const u32 role : roles)
    {
        QuickLaunchAction a{};
        a.kind = QuickLaunchKind::App;
        a.cmd = QuickLaunchCommand::OpenRoleApp;
        a.target = role;
        a.menu_action_id = 100u + role;
        st.NoteLaunched(a);
    }
    EXPECT_EQ(st.RecentCount(), kDuetStartRecentMax);
    st.BeginCatalog();
    st.Open();
    const QuickLaunchItem* newest = st.HomeRowItem(0);
    EXPECT_TRUE(newest != nullptr && newest->target == 6u);
}

void TestLayoutFitsEveryCheckedResolution()
{
    struct Mode
    {
        u32 w;
        u32 h;
    };
    const Mode modes[] = {{1024u, 768u}, {1280u, 800u}, {1920u, 1080u}, {800u, 600u}};
    for (const Mode& m : modes)
    {
        for (const bool searching : {false, true})
        {
            const u32 start_y = m.h - 50u;
            const DuetStartLayout lay = ComputeDuetStartLayout(m.w, m.h, 124u, start_y, 34u, 0u, searching);
            const DuetStartRect screen{0u, 0u, m.w, m.h};
            EXPECT_TRUE(lay.panel.w != 0u && lay.panel.h != 0u);
            EXPECT_TRUE(RectInside(lay.panel, screen));
            // Above the bar, never over it.
            EXPECT_TRUE(lay.panel.y + lay.panel.h <= start_y);
            EXPECT_TRUE(RectInside(lay.search, lay.panel));
            EXPECT_TRUE(RectInside(lay.footer, lay.panel));
            EXPECT_TRUE(lay.visible_rows >= 1u);
            EXPECT_EQ(lay.searching, searching);
            for (u32 i = 0; i < lay.visible_rows; ++i)
            {
                EXPECT_TRUE(RectInside(lay.rows[i], lay.panel));
                EXPECT_FALSE(Overlap(lay.rows[i], lay.footer));
                EXPECT_FALSE(Overlap(lay.rows[i], lay.search));
            }
            for (u32 i = 0; i < kDuetStartPinnedCount; ++i)
            {
                if (searching)
                {
                    EXPECT_EQ(lay.pinned[i].w, 0u);
                    continue;
                }
                EXPECT_TRUE(RectInside(lay.pinned[i], lay.panel));
                EXPECT_FALSE(Overlap(lay.pinned[i], lay.rows[0]));
                for (u32 j = i + 1u; j < kDuetStartPinnedCount; ++j)
                {
                    EXPECT_FALSE(Overlap(lay.pinned[i], lay.pinned[j]));
                }
            }
            for (u32 i = 0; i < kDuetStartPowerCount; ++i)
            {
                EXPECT_TRUE(lay.power[i].w != 0u);
                EXPECT_TRUE(RectInside(lay.power[i], lay.footer));
                EXPECT_FALSE(Overlap(lay.power[i], lay.user));
            }
            // The panel keeps one size whether or not a query is typed.
            const DuetStartLayout other = ComputeDuetStartLayout(m.w, m.h, 124u, start_y, 34u, 0u, !searching);
            EXPECT_EQ(lay.panel.h, other.panel.h);
            EXPECT_EQ(lay.panel.y, other.panel.y);
        }
    }
    // Search results get the full eight rows the search core pages by.
    EXPECT_EQ(ComputeDuetStartLayout(1024u, 768u, 124u, 718u, 34u, 0u, true).visible_rows, kDuetStartSearchRows);
    EXPECT_EQ(ComputeDuetStartLayout(1024u, 768u, 124u, 718u, 34u, 0u, false).visible_rows, kDuetStartHomeRows);

    // A bar docked at the top: the panel opens below it.
    const DuetStartLayout top = ComputeDuetStartLayout(1024u, 768u, 8u, 4u, 28u, 0u, false);
    EXPECT_TRUE(top.panel.h != 0u);
    EXPECT_TRUE(top.panel.y >= 4u + 28u);

    // A framebuffer too small for the menu: no panel, and the state copes.
    const DuetStartLayout tiny = ComputeDuetStartLayout(200u, 150u, 4u, 120u, 28u, 0u, false);
    EXPECT_EQ(tiny.panel.w, 0u);
    DuetStartMenuState st = Opened();
    EXPECT_TRUE(st.HitTest(10u, 10u, tiny).zone == DuetStartZone::Outside);
    (void)st.FeedKey(kQuickKeyArrowDown, 0u, tiny);
    (void)st.FeedKey(kQuickKeyEnter, 0u, tiny);
}

void TestShortScreenDropsTheGridNotTheFocus()
{
    // 360 px tall: no room for the pinned grid. The focus must not rest on
    // a tile nobody can see, and Enter must not launch one.
    const u32 w = 640u;
    const u32 h = 360u;
    DuetStartMenuState st = Opened();
    const DuetStartLayout lay = ComputeDuetStartLayout(w, h, 8u, h - 32u, 28u, 0u, false);
    EXPECT_TRUE(lay.panel.h != 0u);
    EXPECT_EQ(lay.pinned[0].w, 0u);
    EXPECT_TRUE(lay.visible_rows >= 1u);
    st.SyncLayout(lay);
    EXPECT_TRUE(st.Focus() == DuetStartFocus::List);
    (void)st.FeedKey(kQuickKeyArrowUp, 0u, lay);
    EXPECT_TRUE(st.Focus() == DuetStartFocus::List);
    (void)st.FeedKey(kQuickKeyEnter, 0u, lay);
    const QuickLaunchAction act = st.TakePendingAction();
    const QuickLaunchItem* row0 = st.HomeRowItem(0);
    EXPECT_TRUE(act.IsValid() && row0 != nullptr && std::strcmp(act.label, row0->title) == 0);
}

void TestIconsForCatalogEntries()
{
    DuetStartMenuState st = Opened();
    Type(st, "terminal");
    const QuickLaunchItem* term = st.Search().MatchedItem(0);
    EXPECT_TRUE(term != nullptr && DuetStartIconFor(*term) == ShellIconId::Terminal);
    QuickLaunchItem it{};
    it.kind = QuickLaunchKind::Window;
    EXPECT_TRUE(DuetStartIconFor(it) == ShellIconId::Window);
    it.kind = QuickLaunchKind::Path;
    EXPECT_TRUE(DuetStartIconFor(it) == ShellIconId::Files);
    // A file of the main drive is a document, a folder is a folder.
    QuickLauncherCoreState paths;
    paths.ResetCatalog();
    const u32 first = paths.ItemCount();
    EXPECT_TRUE(paths.AddDrivePath("/duetfs/etc", true) && paths.AddDrivePath("/duetfs/etc/version", false));
    EXPECT_TRUE(DuetStartIconFor(paths.ItemAt(first)) == ShellIconId::Files);
    EXPECT_TRUE(DuetStartIconFor(paths.ItemAt(first + 1u)) == ShellIconId::Notes);
    it.kind = QuickLaunchKind::App;
    it.cmd = QuickLaunchCommand::OpenSettingsPanel;
    EXPECT_TRUE(DuetStartIconFor(it) == ShellIconId::Settings);
    it.cmd = QuickLaunchCommand::DispatchMenuActionId;
    it.menu_action_id = 205u; // a /APPS shortcut
    EXPECT_TRUE(DuetStartIconFor(it) == ShellIconId::App);
    it.menu_action_id = 51u;
    EXPECT_TRUE(DuetStartIconFor(it) == ShellIconId::Keyboard);
    EXPECT_TRUE(ShellIconForRole(17u) == ShellIconId::Terminal);
    EXPECT_TRUE(ShellIconForRole(99u) == ShellIconId::App);
}
} // namespace

int main()
{
    TestOpensOnHomeViewWithSearchReady();
    TestTypeToFindAppAndLaunch();
    TestFindsWindowsSettingsAndPaths();
    TestNoFolderIsOfferedThatTheDriveDoesNotHave();
    TestBackspaceReturnsToHomeAndEscCloses();
    TestArrowKeysWalkGridListAndPower();
    TestEnterOnPinnedListAndPower();
    TestMouse();
    TestListPagesWithPointerAlone();
    TestRecentlyUsedComesFirst();
    TestLayoutFitsEveryCheckedResolution();
    TestShortScreenDropsTheGridNotTheFocus();
    TestIconsForCatalogEntries();
    return ::duetos_host_test::finish_main("duet_start_menu");
}
