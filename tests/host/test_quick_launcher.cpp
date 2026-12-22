/*
 * Host-side unit tests for `kernel/drivers/video/quick_launcher_index.h`
 * and `kernel/drivers/video/taskbar.h` (fuzzy catalog search, open-window
 * jump/un-minimize entries, keyboard/mouse navigation, one-shot pending
 * action dispatch, layout bounds, and taskbar tab state / tooltip formatting).
 */

#include "drivers/video/quick_launcher_index.h"
#include "drivers/video/taskbar.h"

#include <cstdio>
#include <cstring>

namespace
{

int g_failures = 0;

void Check(bool cond, const char* expr, int line)
{
    if (!cond)
    {
        std::fprintf(stderr, "FAIL [test_quick_launcher.cpp:%d]: %s\n", line, expr);
        ++g_failures;
    }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

using duetos::u32;
using duetos::drivers::video::ClassifyTaskbarTabState;
using duetos::drivers::video::ComputeQuickLauncherLayout;
using duetos::drivers::video::FormatTaskbarTooltipText;
using duetos::drivers::video::kQuickKeyArrowDown;
using duetos::drivers::video::kQuickKeyArrowUp;
using duetos::drivers::video::kQuickKeyBackspace;
using duetos::drivers::video::kQuickKeyDelete;
using duetos::drivers::video::kQuickKeyEnd;
using duetos::drivers::video::kQuickKeyEnter;
using duetos::drivers::video::kQuickKeyEsc;
using duetos::drivers::video::kQuickKeyHome;
using duetos::drivers::video::kQuickKeyPageDown;
using duetos::drivers::video::kQuickKeyPageUp;
using duetos::drivers::video::kQuickKeyTab;
using duetos::drivers::video::kQuickLaunchBuiltInAppCount;
using duetos::drivers::video::kQuickLauncherMaxEntries;
using duetos::drivers::video::kQuickLauncherQueryCap;
using duetos::drivers::video::kQuickLauncherVisibleRows;
using duetos::drivers::video::kQuickLaunchSystemActionCount;
using duetos::drivers::video::kQuickModShift;
using duetos::drivers::video::QuickLaunchAction;
using duetos::drivers::video::QuickLaunchCommand;
using duetos::drivers::video::QuickLauncherCoreState;
using duetos::drivers::video::QuickLauncherLayout;
using duetos::drivers::video::QuickLaunchFuzzyScore;
using duetos::drivers::video::QuickLaunchItem;
using duetos::drivers::video::QuickLaunchKind;
using duetos::drivers::video::TaskbarTabState;

bool StrEq(const char* a, const char* b)
{
    return a != nullptr && b != nullptr && std::strcmp(a, b) == 0;
}

bool ContainsTitle(const QuickLauncherCoreState& state, QuickLaunchKind kind, const char* title)
{
    for (u32 i = 0; i < state.ItemCount(); ++i)
    {
        const QuickLaunchItem& it = state.ItemAt(i);
        if (it.kind == kind && StrEq(it.title, title))
        {
            return true;
        }
    }
    return false;
}

void TypeString(QuickLauncherCoreState& state, const char* s)
{
    for (u32 i = 0; s[i] != '\0'; ++i)
    {
        CHECK(state.FeedChar(s[i]));
    }
}

void TestBuiltInCatalogAndActions()
{
    CHECK(kQuickLaunchBuiltInAppCount >= 28U);
    CHECK(kQuickLaunchSystemActionCount == 8U);

    QuickLauncherCoreState s{};
    s.OpenWithBuiltInCatalog();
    CHECK(s.IsOpen());
    CHECK(s.ItemCount() == kQuickLaunchBuiltInAppCount + kQuickLaunchSystemActionCount);

    // Every ThemeRole app + bespoke viewer + Settings panel + desktop applet present.
    const char* expected_apps[] = {
        "Calculator",
        "Notes",
        "Task Manager",
        "Kernel Log",
        "Files",
        "Clock",
        "GFX Demo",
        "Settings",
        "Image Viewer",
        "About DuetOS",
        "Help",
        "Browser",
        "Calendar",
        "Notifications",
        "System Monitor",
        "Hex Viewer",
        "Character Map",
        "Terminal",
        "Network Status",
        "Device Manager",
        "Firewall",
        "DuetOS Debugger",
        "General Settings",
        "Display Settings",
        "Sound Settings",
        "Keyboard Settings",
        "Mouse Settings",
        "Date & Time Settings",
        "Magnifier",
        "Volume Control",
        "Network Flyout",
        "Calendar Popup",
    };
    for (const char* name : expected_apps)
    {
        CHECK(ContainsTitle(s, QuickLaunchKind::App, name));
    }

    const char* expected_actions[] = {
        "Theme: Aurora Dark", "Theme: Aurora Light", "Theme: Classic", "Show Desktop",
        "Screenshot",         "Lock Screen",         "Tile Left",      "Tile Right",
    };
    for (const char* act : expected_actions)
    {
        CHECK(ContainsTitle(s, QuickLaunchKind::Action, act));
    }
}

void TestFuzzyScoringHierarchy()
{
    const auto exact = QuickLaunchFuzzyScore("terminal", "Terminal");
    const auto prefix = QuickLaunchFuzzyScore("term", "Terminal");
    const auto wb_sub = QuickLaunchFuzzyScore("Dark", "Theme: Aurora Dark");
    const auto mid_sub = QuickLaunchFuzzyScore("minal", "Terminal");
    const auto subseq = QuickLaunchFuzzyScore("tml", "Terminal");
    const auto kwd = QuickLaunchFuzzyScore("dmesg", "Kernel Log", "klog dmesg");
    const auto miss = QuickLaunchFuzzyScore("xyz123", "Terminal", "shell cli");

    CHECK(exact == 1000);
    CHECK(exact > prefix);
    CHECK(prefix > wb_sub);
    CHECK(wb_sub > mid_sub);
    CHECK(mid_sub > subseq);
    CHECK(subseq > kwd);
    CHECK(kwd > 0);
    CHECK(miss == 0);

    // Case-insensitivity + whitespace trimming + non-subsequence out-of-order rejection.
    CHECK(QuickLaunchFuzzyScore("  CaLcUlAtOr  ", "Calculator") == 1000);
    CHECK(QuickLaunchFuzzyScore("klog", "Kernel Log") > 0);
    CHECK(QuickLaunchFuzzyScore("gol", "Kernel Log") == 0);
    CHECK(QuickLaunchFuzzyScore(nullptr, "Terminal") == 0);
    CHECK(QuickLaunchFuzzyScore("", "Terminal") == 1);
    CHECK(QuickLaunchFuzzyScore("   ", "Terminal") == 1);
    CHECK(QuickLaunchFuzzyScore("t", nullptr) == 0);

    // "display" launches Display Settings panel (`OpenSettingsPanel`, target=1).
    {
        QuickLauncherCoreState s_disp{};
        s_disp.OpenWithBuiltInCatalog();
        TypeString(s_disp, "display");
        CHECK(s_disp.MatchCount() >= 1U);
        CHECK(s_disp.FeedKey(kQuickKeyEnter));
        const QuickLaunchAction disp_act = s_disp.TakePendingAction();
        CHECK(disp_act.IsValid());
        CHECK(disp_act.kind == QuickLaunchKind::App);
        CHECK(disp_act.cmd == QuickLaunchCommand::OpenSettingsPanel);
        CHECK(disp_act.target == 1U);
    }

    // "theme" must rank Theme: Aurora Dark/Light/Classic above keyword matches.
    QuickLauncherCoreState s{};
    s.OpenWithBuiltInCatalog();
    TypeString(s, "theme");
    CHECK(s.MatchCount() >= 3U);
    const QuickLaunchItem* top0 = s.MatchedItem(0);
    const QuickLaunchItem* top1 = s.MatchedItem(1);
    const QuickLaunchItem* top2 = s.MatchedItem(2);
    CHECK(top0 != nullptr && top1 != nullptr && top2 != nullptr);
    CHECK(top0->kind == QuickLaunchKind::Action);
    CHECK(top1->kind == QuickLaunchKind::Action);
    CHECK(top2->kind == QuickLaunchKind::Action);
}

void TestOpenWindowsAndCapacityBounds()
{
    QuickLauncherCoreState s{};
    s.ResetCatalog();
    CHECK(s.AddWindowEntry("Notepad", 0x1001U, true, true));
    CHECK(s.AddWindowEntry("Browser", 0x1002U, true, false));
    CHECK(s.AddWindowEntry("Files", 0x1003U, false, false)); // minimized
    CHECK(s.AddWindowEntry("WINMINE.EXE", 0x2001U, false, false));

    // Reject duplicates and invalid inputs.
    CHECK(!s.AddWindowEntry("Notepad", 0x1001U, true, true));
    CHECK(!s.AddWindowEntry("", 0x1004U, true, false));
    CHECK(!s.AddWindowEntry(nullptr, 0x1005U, true, false));
    CHECK(!s.AddWindowEntry("Zero", 0U, true, false));

    s.FinalizeOpen();
    CHECK(s.MatchCount() == s.ItemCount());

    // Empty query places active -> visible -> minimized windows ahead of apps.
    CHECK(s.MatchedItem(0)->kind == QuickLaunchKind::Window && StrEq(s.MatchedItem(0)->title, "Notepad"));
    CHECK(s.MatchedItem(1)->kind == QuickLaunchKind::Window && StrEq(s.MatchedItem(1)->title, "Browser"));
    CHECK(StrEq(s.MatchedItem(0)->subtitle, "Active window"));
    CHECK(StrEq(s.MatchedItem(1)->subtitle, "Open window"));
    CHECK(s.MatchedItem(2)->kind == QuickLaunchKind::Window && StrEq(s.MatchedItem(2)->title, "Files"));
    CHECK(StrEq(s.MatchedItem(2)->subtitle, "Minimized"));
    CHECK(s.MatchedItem(2)->window_minimized);

    // Search jumps directly to minimized PE window.
    TypeString(s, "winmine");
    CHECK(s.MatchCount() == 1U);
    CHECK(s.FeedKey(kQuickKeyEnter));
    CHECK(!s.IsOpen());
    const QuickLaunchAction act = s.TakePendingAction();
    CHECK(act.IsValid());
    CHECK(act.kind == QuickLaunchKind::Window);
    CHECK(act.cmd == QuickLaunchCommand::FocusWindow);
    CHECK(act.target == 0x2001U);
    // One-shot clear verified.
    CHECK(!s.TakePendingAction().IsValid());

    // Verify hard entry cap cannot be overflowed.
    u32 added = 0;
    while (s.ItemCount() < kQuickLauncherMaxEntries)
    {
        CHECK(s.AddUserShortcut("Extra", 200U + added));
        ++added;
    }
    CHECK(s.ItemCount() == kQuickLauncherMaxEntries);
    CHECK(!s.AddWindowEntry("Overflow", 0x9999U, true, false));
    CHECK(!s.AddUserShortcut("Overflow", 250U));
}

void TestKeyboardNavOpenCloseReset()
{
    QuickLauncherCoreState s{};
    // Closed state rejects all inputs cleanly.
    CHECK(!s.FeedKey(kQuickKeyArrowDown));
    CHECK(!s.FeedChar('c'));
    CHECK(!s.FeedMouse(200U, 200U, true, 1024U, 768U));

    s.OpenWithBuiltInCatalog();
    // Printable ASCII returns false from FeedKey so caller delegates to FeedChar cleanly.
    CHECK(!s.FeedKey('c'));
    TypeString(s, "cal");
    CHECK(StrEq(s.Query(), "cal"));
    CHECK(s.MatchCount() >= 2U);
    CHECK(s.SelectedIndex() == 0U);

    // Arrow wrap + Tab / Shift+Tab.
    CHECK(s.FeedKey(kQuickKeyArrowUp));
    CHECK(s.SelectedIndex() == s.MatchCount() - 1U);
    CHECK(s.FeedKey(kQuickKeyArrowDown));
    CHECK(s.SelectedIndex() == 0U);
    CHECK(s.FeedKey(kQuickKeyTab));
    CHECK(s.SelectedIndex() == 1U);
    CHECK(s.FeedKey(kQuickKeyTab, kQuickModShift));
    CHECK(s.SelectedIndex() == 0U);

    // Backspace edits and re-filters; Delete clears query cleanly.
    CHECK(s.FeedKey(kQuickKeyBackspace));
    CHECK(StrEq(s.Query(), "ca"));
    CHECK(s.FeedKey(kQuickKeyDelete));
    CHECK(StrEq(s.Query(), ""));
    CHECK(s.MatchCount() == s.ItemCount());

    // Scroll window tracking across PageDown / End / Home / ArrowDown.
    CHECK(s.FeedKey(kQuickKeyPageDown));
    CHECK(s.SelectedIndex() == kQuickLauncherVisibleRows);
    CHECK(s.ScrollOffset() >= 1U);
    CHECK(s.FeedKey(kQuickKeyEnd));
    CHECK(s.SelectedIndex() == s.MatchCount() - 1U);
    CHECK(s.ScrollOffset() + kQuickLauncherVisibleRows >= s.MatchCount());
    CHECK(s.FeedKey(kQuickKeyHome));
    CHECK(s.SelectedIndex() == 0U);
    CHECK(s.ScrollOffset() == 0U);

    // Esc cancels cleanly and clears query without leaving pending action.
    TypeString(s, "lock screen");
    CHECK(s.FeedKey(kQuickKeyEsc));
    CHECK(!s.IsOpen());
    CHECK(StrEq(s.Query(), ""));
    CHECK(!s.TakePendingAction().IsValid());

    // Re-open resets cleanly even past query capacity limit.
    s.OpenWithBuiltInCatalog();
    for (u32 i = 0; i < kQuickLauncherQueryCap + 20U; ++i)
    {
        CHECK(s.FeedChar('z'));
    }
    CHECK(s.QueryLength() == kQuickLauncherQueryCap - 1U);
    CHECK(s.MatchCount() == 0U);
    CHECK(s.FeedKey(kQuickKeyEnter)); // no matches -> benignly stays open
    CHECK(s.IsOpen());
    CHECK(!s.TakePendingAction().IsValid());
    s.OpenWithBuiltInCatalog();
    CHECK(s.QueryLength() == 0U);
    CHECK(s.MatchCount() == s.ItemCount());
}

void TestMouseGeometryAndActions()
{
    QuickLauncherCoreState s{};
    s.OpenWithBuiltInCatalog();
    TypeString(s, "tile");
    CHECK(s.MatchCount() >= 2U); // Tile Left, Tile Right

    // Small degenerate viewport returns zero rect safely.
    const QuickLauncherLayout tiny = ComputeQuickLauncherLayout(80U, 80U, 4U);
    CHECK(tiny.panel_w == 0U && tiny.panel_h == 0U);

    // Short viewport clamps visible_count cleanly below requested rows.
    const QuickLauncherLayout short_vp = ComputeQuickLauncherLayout(640U, 260U, 8U);
    CHECK(short_vp.visible_count >= 1U && short_vp.visible_count < 8U);
    CHECK(short_vp.panel_y + short_vp.panel_h <= 260U);

    const QuickLauncherLayout lay = ComputeQuickLauncherLayout(1024U, 768U, s.VisibleRowCount());
    CHECK(lay.panel_w == 540U);
    CHECK(lay.panel_x + lay.panel_w <= 1024U);
    CHECK(lay.panel_y + lay.panel_h <= 768U);
    CHECK(lay.visible_count == s.VisibleRowCount());

    // Hover motion updates row once; repeating inside same row returns false.
    const u32 row1_x = lay.list_x + 20U;
    const u32 row1_y = lay.list_y + lay.row_h + 10U;
    CHECK(s.FeedMouse(row1_x, row1_y, false, 1024U, 768U));
    CHECK(s.HoverVisibleRow() == 1);
    CHECK(s.SelectedIndex() == 1U);
    CHECK(!s.FeedMouse(row1_x + 5U, row1_y, false, 1024U, 768U));

    // Clicking inside search input keeps launcher open.
    CHECK(s.FeedMouse(lay.input_x + 12U, lay.input_y + 12U, true, 1024U, 768U));
    CHECK(s.IsOpen());

    // Clicking row 1 executes Tile Right and closes launcher.
    CHECK(s.FeedMouse(row1_x, row1_y, true, 1024U, 768U));
    CHECK(!s.IsOpen());
    const QuickLaunchAction act = s.TakePendingAction();
    CHECK(act.IsValid());
    CHECK(act.cmd == QuickLaunchCommand::TileRight);

    // Clicking outside panel dismisses without pending action.
    s.OpenWithBuiltInCatalog();
    CHECK(s.FeedMouse(2U, 2U, true, 1024U, 768U));
    CHECK(!s.IsOpen());
    CHECK(!s.TakePendingAction().IsValid());
}

void TestSystemActionDispatchMetadata()
{
    struct Expected
    {
        const char* query;
        QuickLaunchCommand cmd;
    };
    const Expected cases[] = {
        {"theme: aurora dark", QuickLaunchCommand::ThemeAuroraDark},
        {"theme: aurora light", QuickLaunchCommand::ThemeAuroraLight},
        {"theme: classic", QuickLaunchCommand::ThemeClassic},
        {"show desktop", QuickLaunchCommand::ShowDesktop},
        {"screenshot", QuickLaunchCommand::Screenshot},
        {"lock screen", QuickLaunchCommand::LockScreen},
        {"tile left", QuickLaunchCommand::TileLeft},
        {"tile right", QuickLaunchCommand::TileRight},
    };
    QuickLauncherCoreState s{};
    for (const Expected& c : cases)
    {
        s.OpenWithBuiltInCatalog();
        TypeString(s, c.query);
        CHECK(s.MatchCount() >= 1U);
        CHECK(s.FeedKey(kQuickKeyEnter));
        const QuickLaunchAction act = s.TakePendingAction();
        CHECK(act.IsValid());
        CHECK(act.cmd == c.cmd);
    }
}

void TestTaskbarTabStateAndTooltipFormatting()
{
    CHECK(ClassifyTaskbarTabState(true, true, false) == TaskbarTabState::Active);
    CHECK(ClassifyTaskbarTabState(true, false, false) == TaskbarTabState::Running);
    CHECK(ClassifyTaskbarTabState(false, false, true) == TaskbarTabState::Minimized);
    CHECK(ClassifyTaskbarTabState(false, false, false) == TaskbarTabState::PinnedIdle);
    // Inactive visible wins over stray active=false / visible invariant.
    CHECK(ClassifyTaskbarTabState(false, true, true) == TaskbarTabState::Minimized);

    char buf[96] = {};
    FormatTaskbarTooltipText("Terminal", TaskbarTabState::Active, buf, sizeof(buf));
    CHECK(StrEq(buf, "Terminal (Active)"));

    FormatTaskbarTooltipText("Browser", TaskbarTabState::Running, buf, sizeof(buf));
    CHECK(StrEq(buf, "Browser (Running)"));

    FormatTaskbarTooltipText("Notepad", TaskbarTabState::Minimized, buf, sizeof(buf));
    CHECK(StrEq(buf, "Notepad (Minimized)"));

    FormatTaskbarTooltipText("Files", TaskbarTabState::PinnedIdle, buf, sizeof(buf));
    CHECK(StrEq(buf, "Files (Pinned)"));

    FormatTaskbarTooltipText(nullptr, TaskbarTabState::Running, buf, sizeof(buf));
    CHECK(StrEq(buf, "Window (Running)"));

    // Tiny destination buffer truncates cleanly without overflow or losing suffix.
    char tiny[16] = {};
    FormatTaskbarTooltipText("VeryLongWindowTitle", TaskbarTabState::Active, tiny, sizeof(tiny));
    CHECK(std::strlen(tiny) < sizeof(tiny));
    CHECK(StrEq(tiny, "VeryLo (Active)"));
}

void TestFriendlySearchAliases()
{
    QuickLauncherCoreState st{};
    st.OpenWithBuiltInCatalog();

    auto assert_top_is = [&](const char* q, const char* expected_title)
    {
        st.SetQuery(q);
        CHECK(st.MatchCount() > 0);
        const QuickLaunchItem* top = st.MatchedItem(0);
        CHECK(top != nullptr && StrEq(top->title, expected_title));
    };

    assert_top_is("cmd", "Terminal");
    assert_top_is("bash", "Terminal");
    assert_top_is("folder", "Files");
    assert_top_is("prefs", "Settings");
    assert_top_is("perf", "System Monitor");
}

} // namespace

int main()
{
    TestBuiltInCatalogAndActions();
    TestFuzzyScoringHierarchy();
    TestOpenWindowsAndCapacityBounds();
    TestKeyboardNavOpenCloseReset();
    TestMouseGeometryAndActions();
    TestSystemActionDispatchMetadata();
    TestTaskbarTabStateAndTooltipFormatting();
    TestFriendlySearchAliases();

    if (g_failures != 0)
    {
        std::fprintf(stderr, "test_quick_launcher: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_quick_launcher: all checks passed\n");
    return 0;
}
