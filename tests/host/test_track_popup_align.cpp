// TrackPopupMenu alignment against the popup's real geometry.
//
// TPM_BOTTOMALIGN / TPM_VCENTERALIGN / TPM_RIGHTALIGN / TPM_CENTERALIGN shift
// the anchor by the panel's size before the menu opens. The syscall kept a
// private copy of the old sizes (22 px rows, 4 px padding); rows are 28 px
// now, separators 9 px and the padding 5 + 5, so a bottom-aligned menu of 8
// rows ran 54 px past its anchor and covered the pointer.
//
// Compiled verbatim from kernel/subsystems/win32/window_syscall.cpp: the
// TPM_* alignment bits and DoWinTrackPopup's alignment lines, over the real
// kernel/drivers/video/menu_layout.h. The private size constants are taken
// too while the tree still has them, so the fixture builds either way.
//
// Also the syscall's label sanitiser: a label may carry its shortcut after a
// TAB ("Copy\tCtrl+C", menu_layout.h draws it right-aligned), but every byte
// below 0x20 became '?', so a PE menu showed "Copy?Ctrl+C".
//
// And the lines that open the popup: while the drop-down console is open the
// popup is refused. Closing the console for it let any program whose window
// is active take the kernel shell's surface down and collect the keys the
// user was typing there.
#include "host_test_helper.h"

#include "drivers/video/menu_layout.h"
#include "drivers/video/overlay_order.h"
#include "util/types.h"

#include <cstring>
#include <initializer_list>
#include <string>

namespace duetos::subsystems::win32
{
using namespace duetos::drivers::video;

#include "tpa_flags.inc"
#include "tpa_private_geometry.inc"

namespace
{

struct Request
{
    u32 root_count;
    i32 screen_x;
    i32 screen_y;
    u32 flags;
};

MenuItem g_tp_items[16] = {};

struct Origin
{
    i64 x;
    i64 y;
};

// Top-left corner DoWinTrackPopup hands to MenuOpen (before its screen clamp).
Origin Align(const Request& req)
{
#include "tpa_align.inc"
    return {ax, ay};
}

u32 FillRows(u32 count, u32 separator_a, u32 separator_b)
{
    for (u32 i = 0; i < count; ++i)
    {
        g_tp_items[i] = {};
        g_tp_items[i].label = "Row";
        g_tp_items[i].action_id = 100u + i;
        if (i == separator_a || i == separator_b)
        {
            g_tp_items[i].label = nullptr;
            g_tp_items[i].action_id = 0;
            g_tp_items[i].flags = kMenuItemFlagSeparator;
        }
    }
    return MenuPanelHeightFor(g_tp_items, count);
}

// The label of one wire item as DoWinTrackPopup stores it for the menu.
constexpr u32 kTpLabelMax = 32;
struct TpItemWire
{
    char label[kTpLabelMax];
};
char g_tp_labels[1][kTpLabelMax + 1] = {};

std::string StoredLabel(const char* wire_label)
{
    struct
    {
        TpItemWire items[1];
    } req{};
    std::strncpy(req.items[0].label, wire_label, kTpLabelMax);
    const u32 i = 0;
    const TpItemWire& w = req.items[i];
#include "tpa_label_sanitise.inc"
    return g_tp_labels[0];
}

// ---- the lines that open the popup ----------------------------------------
struct Shell
{
    duetos::drivers::video::OverlaySurface keyboard_owner = duetos::drivers::video::OverlaySurface::Desktop;
    bool net_preview = false;
    u32 menus_opened = 0;
    u32 composes = 0;
    u32 completions = 0;
    u32 completed_with = 99;
    bool cancel_heard = false; // the menu tells the syscall when it is closed without a pick
};
Shell g_shell;

constexpr u32 kTrackPopupSentinelCtx = 0xFFFF0001u;
using duetos::drivers::video::OverlaySurface;
// Function objects, for the same reason as MenuOpen below.
const auto OverlayKeyboardOwner = []() { return g_shell.keyboard_owner; };
const auto OverlayAllowsProgramPopup = [](OverlaySurface owner)
{ return duetos::drivers::video::OverlayAllowsProgramPopup(owner); };
enum class NetPanelMode : duetos::u8
{
    Closed,
    Preview,
    Full,
};
NetPanelMode NetPanelCurrentMode()
{
    return g_shell.net_preview ? NetPanelMode::Preview : NetPanelMode::Closed;
}
void NetPanelClose()
{
    g_shell.net_preview = false;
}
// A function object: a call that finds one does not go on to look in the
// namespace of its arguments, where menu.h declares the real MenuOpen.
const auto MenuOpen = [](const MenuItem*, u32, u32, u32, u32)
{
    ++g_shell.menus_opened;
    g_shell.cancel_heard = false; // menu.cpp: an open drops the notify of the menu before it
};
void TrackPopupMenuCancelled(u32) {}
const auto MenuSetCancelNotify = [](void (*notify)(u32)) { g_shell.cancel_heard = notify == &TrackPopupMenuCancelled; };
struct FakeTheme
{
    u32 desktop_bg;
};
[[maybe_unused]] FakeTheme ThemeCurrent()
{
    return {0u};
}
[[maybe_unused]] void DesktopCompose(u32, const char*)
{
    ++g_shell.composes;
}
[[maybe_unused]] void CompositorUnlock() {}
[[maybe_unused]] void TrackPopupCompleteFromKernel(u32 action)
{
    ++g_shell.completions;
    g_shell.completed_with = action;
}

// DoWinTrackPopup from the last line of its anchor clamp to the end of its
// "open the menu" step, under the compositor lock.
void OpenPopup()
{
    const Request req{4, 0, 0, 0};
    const i64 ax = 100;
    i64 ay = 100;
    const i64 max_ay = 767;
    if (ay < 0)
        ay = 0;
#include "tpa_open.inc"
}

// sv2-3, sv3-4: the program asked for a popup while the user has something of
// the shell's open. It neither takes that down nor puts a popup under it.
void TestAPopupIsRefusedWhileTheUserHasAnOverlayOpen()
{
    for (const OverlaySurface open :
         {OverlaySurface::QuakeShell, OverlaySurface::DuetStart, OverlaySurface::AeroStart,
          OverlaySurface::QuickLauncher, OverlaySurface::AltTabHud, OverlaySurface::Calendar, OverlaySurface::NetPanel,
          OverlaySurface::Dialog, OverlaySurface::SignInGate})
    {
        g_shell = {};
        g_shell.keyboard_owner = open;
        OpenPopup();
        EXPECT_EQ(g_shell.menus_opened, 0u);
        // The caller is answered at once with 0, as for an owner that is not
        // eligible, and nothing on the screen changed for it.
        EXPECT_EQ(g_shell.completions, 1u);
        EXPECT_EQ(g_shell.completed_with, 0u);
        EXPECT_EQ(g_shell.composes, 0u);
    }
    // Control: a free desktop. The popup opens, and the dock's hover card goes.
    g_shell = {};
    g_shell.net_preview = true;
    OpenPopup();
    EXPECT_EQ(g_shell.menus_opened, 1u);
    EXPECT_EQ(g_shell.completions, 0u);
    EXPECT_TRUE(g_shell.cancel_heard);
    EXPECT_FALSE(g_shell.net_preview);
}

void TestOneTabReachesTheShortcutColumn()
{
    EXPECT_TRUE(StoredLabel("Copy\tCtrl+C") == "Copy\tCtrl+C");
    // Only the first one is a separator; control bytes still never reach the renderer.
    EXPECT_TRUE(StoredLabel("A\tB\tC") == "A\tB?C");
    EXPECT_TRUE(StoredLabel("Bell\x07\n\x7f") == "Bell???");
    EXPECT_TRUE(StoredLabel("Plain row") == "Plain row");
    // A label that fills the wire field is cut at the field, not read past it.
    EXPECT_EQ(StoredLabel("0123456789012345678901234567890\tXYZ").size(), static_cast<size_t>(kTpLabelMax));
}

void TestABottomAlignedPopupEndsAtItsAnchor()
{
    constexpr u32 kNone = 99u;
    for (const u32 rows : {1u, 4u, 8u, 16u})
    {
        const i64 h = FillRows(rows, kNone, kNone);
        const Origin o = Align({rows, 640, 500, kTpFlagBottomAlign});
        EXPECT_EQ(o.y + h, static_cast<i64>(500));
        EXPECT_EQ(o.x, static_cast<i64>(640));
    }
    // Separators are short rows: the height is a sum, not rows * height.
    const i64 h = FillRows(8, 2, 5);
    EXPECT_EQ(h, static_cast<i64>(6u * duetos::drivers::video::kMenuRowHeight + 2u * kMenuSeparatorHeight +
                                  2u * kMenuPanelPadY));
    const Origin o = Align({8, 640, 720, kTpFlagBottomAlign});
    EXPECT_EQ(o.y + h, static_cast<i64>(720));
}

void TestTheOtherAlignments()
{
    constexpr u32 kNone = 99u;
    const i64 h = FillRows(8, 3, kNone);
    const Origin centred = Align({8, 640, 500, kTpFlagVCenterAlign | kTpFlagCenterAlign});
    EXPECT_EQ(centred.y + h / 2, static_cast<i64>(500));
    EXPECT_EQ(centred.x + static_cast<i64>(kMenuPanelWidth / 2), static_cast<i64>(640));
    const Origin right = Align({8, 640, 500, kTpFlagRightAlign});
    EXPECT_EQ(right.x + static_cast<i64>(kMenuPanelWidth), static_cast<i64>(640));
    EXPECT_EQ(right.y, static_cast<i64>(500));
    // TPM_LEFTALIGN | TPM_TOPALIGN: the anchor is the top-left corner.
    const Origin plain = Align({8, 640, 500, 0});
    EXPECT_EQ(plain.x, static_cast<i64>(640));
    EXPECT_EQ(plain.y, static_cast<i64>(500));
}

} // namespace
} // namespace duetos::subsystems::win32

int main()
{
    duetos::subsystems::win32::TestABottomAlignedPopupEndsAtItsAnchor();
    duetos::subsystems::win32::TestTheOtherAlignments();
    duetos::subsystems::win32::TestOneTabReachesTheShortcutColumn();
    duetos::subsystems::win32::TestAPopupIsRefusedWhileTheUserHasAnOverlayOpen();
    return ::duetos_host_test::finish_main("track_popup_align");
}
