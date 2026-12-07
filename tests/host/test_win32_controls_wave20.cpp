// tests/host/test_win32_controls_wave20.cpp
//
// Wave 20 Track 7 hosted regression tests for kernel/subsystems/win32/win32_controls.{h,cpp}:
//   1. Win32 Menubar & Accelerator Tree (`WinMenuBar`): mnemonic extraction (ASCII, &&
//      escaping, UTF-8 passthrough, truncation), hierarchical Menu/Submenu/Item/Separator
//      creation, cycle prevention, layout & z-ordered hit-testing, arrow/mnemonic keyboard
//      navigation, and `AcceleratorEntry` translation with disabled-item gating.
//   2. Modal Dialog Loop State Machine (`ModalDialogState`): all control kinds (Button,
//      CheckBox, RadioButton, Edit, Label, ListBox), `DM_GETDEFID`/`DM_SETDEFID`, `Tab`/
//      `Shift+Tab` focus cycling, multi-group radio mutual exclusion, ListBox arrow clamping,
//      Enter/Escape (`IDOK`/`IDCANCEL`) and `EndDialog(result)` lifecycle.
//   3. Scrollbar Geometry & Tracking Math (`ScrollBarInfo` + `ComputeScrollThumb`):
//      vertical & horizontal proportional thumb sizing/offset, min-thumb clamping, degenerate
//      zero-division resistance (`max <= min`, `page >= range`, `page == 0`, empty track,
//      extreme `i32` ranges), line/page stepping, and pointer drag `SB_THUMBTRACK` /
//      `SB_THUMBPOSITION`.
//   4. Multi-Thread Message Queue Routing (`ThreadQueueRouter`): per-thread FIFO queues,
//      strict priority (`QS_SENDMESSAGE` > `QS_POSTMESSAGE` > `QS_PAINT` > `QS_TIMER`),
//      `PeekMessage`/`GetMessage` filtering & `WM_QUIT` handling, and cycle-free
//      `AttachThreadInput` foreground/focus/capture sharing + detach + unregister reparenting.
//   5. `Win32ControlsSelfTest()` emitting `[win32-controls-selftest] PASS (all)` in
//      `g_crypto_serial`.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "subsystems/win32/win32_controls.h"

#include <limits>
#include <memory>
#include <string>

namespace
{

using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::subsystems::win32::controls;

// ---------------------------------------------------------------------------
// 1. Win32 Menubar & Accelerator Tree
// ---------------------------------------------------------------------------

void TestMnemonicExtraction()
{
    char disp[kMaxMenuLabelLen] = {};
    char mn = '\0';
    u8 pos = kMnemonicPosNone;

    ExtractMnemonic("&File", disp, sizeof(disp), &mn, &pos);
    EXPECT_STREQ(disp, "File");
    EXPECT_EQ(mn, 'F');
    EXPECT_EQ(pos, static_cast<u8>(0u));

    ExtractMnemonic("Save &As...", disp, sizeof(disp), &mn, &pos);
    EXPECT_STREQ(disp, "Save As...");
    EXPECT_EQ(mn, 'A');
    EXPECT_EQ(pos, static_cast<u8>(5u));

    // Escaped && produces literal & and skips to real mnemonic.
    ExtractMnemonic("Cut && &Paste", disp, sizeof(disp), &mn, &pos);
    EXPECT_STREQ(disp, "Cut & Paste");
    EXPECT_EQ(mn, 'P');
    EXPECT_EQ(pos, static_cast<u8>(6u));

    // UTF-8 bytes pass through untouched alongside ASCII mnemonic.
    ExtractMnemonic("Caf\xC3\xA9 &Options", disp, sizeof(disp), &mn, &pos);
    EXPECT_STREQ(disp, "Caf\xC3\xA9 Options");
    EXPECT_EQ(mn, 'O');
    EXPECT_EQ(pos, static_cast<u8>(6u));

    // Trailing ampersand & null input are handled safely.
    ExtractMnemonic("Help&", disp, sizeof(disp), &mn, &pos);
    EXPECT_STREQ(disp, "Help");
    EXPECT_EQ(mn, '\0');
    EXPECT_EQ(pos, kMnemonicPosNone);

    ExtractMnemonic(nullptr, disp, sizeof(disp), &mn, &pos);
    EXPECT_STREQ(disp, "");
    EXPECT_EQ(mn, '\0');
    EXPECT_EQ(pos, kMnemonicPosNone);

    // Truncation always NUL-terminates.
    char tiny[5] = {};
    ExtractMnemonic("Very&LongLabel", tiny, sizeof(tiny), &mn, &pos);
    EXPECT_STREQ(tiny, "Very");
    EXPECT_EQ(mn, 'L');
}

void TestMenuBarLayoutNavigationAndAccelerators()
{
    auto bar = std::make_unique<WinMenuBar>();
    bar->Reset();

    const u32 root = bar->CreateMenuBar();
    const u32 file_h = bar->CreatePopupMenu();
    const u32 edit_h = bar->CreatePopupMenu();
    const u32 recent_h = bar->CreatePopupMenu();
    EXPECT_NE(root, kHmenuInvalid);
    EXPECT_NE(file_h, kHmenuInvalid);
    EXPECT_NE(edit_h, kHmenuInvalid);
    EXPECT_NE(recent_h, kHmenuInvalid);
    EXPECT_EQ(bar->RootHmenu(), root);
    EXPECT_EQ(bar->MenuCount(), 4u);

    u32 idx_file = kMenuItemInvalid;
    u32 idx_edit = kMenuItemInvalid;
    u32 idx_new = kMenuItemInvalid;
    u32 idx_sep = kMenuItemInvalid;
    u32 idx_save = kMenuItemInvalid;
    u32 idx_recent = kMenuItemInvalid;
    u32 idx_doc1 = kMenuItemInvalid;
    u32 idx_exit = kMenuItemInvalid;
    u32 idx_copy = kMenuItemInvalid;

    EXPECT_TRUE(bar->AppendSubmenu(root, file_h, "&File", kMfEnabled, &idx_file));
    EXPECT_TRUE(bar->AppendSubmenu(root, edit_h, "&Edit", kMfEnabled, &idx_edit));
    EXPECT_TRUE(bar->AppendItem(file_h, 101u, "&New", kMfEnabled, &idx_new));
    EXPECT_TRUE(bar->AppendSeparator(file_h, &idx_sep));
    EXPECT_TRUE(bar->AppendItem(file_h, 102u, "&Save", kMfGrayed, &idx_save));
    EXPECT_TRUE(bar->AppendSubmenu(file_h, recent_h, "&Recent", kMfEnabled, &idx_recent));
    EXPECT_TRUE(bar->AppendItem(file_h, 103u, "E&xit", kMfEnabled, &idx_exit));
    EXPECT_TRUE(bar->AppendItem(recent_h, 104u, "Project &1", kMfChecked, &idx_doc1));
    EXPECT_TRUE(bar->AppendItem(edit_h, 201u, "&Copy", kMfEnabled, &idx_copy));

    // Cycle & double-attach prevention.
    EXPECT_FALSE(bar->AppendSubmenu(recent_h, recent_h, "Self", kMfEnabled));
    EXPECT_FALSE(bar->AppendSubmenu(recent_h, file_h, "Ancestor", kMfEnabled));
    EXPECT_FALSE(bar->AppendSubmenu(edit_h, recent_h, "AlreadyAttached", kMfEnabled));

    // Layout horizontal bar & verify non-overlapping bounds.
    bar->Layout();
    const MenuItemNode* file_node = bar->GetItem(idx_file);
    const MenuItemNode* edit_node = bar->GetItem(idx_edit);
    EXPECT_TRUE(file_node != nullptr && edit_node != nullptr);
    if (file_node == nullptr || edit_node == nullptr)
    {
        return;
    }
    EXPECT_FALSE(file_node->bounds.IsEmpty());
    EXPECT_FALSE(edit_node->bounds.IsEmpty());
    EXPECT_EQ(file_node->bounds.x + file_node->bounds.w, edit_node->bounds.x);

    // Click File on menubar to open popup.
    MenuNavResult nav = bar->HandleClick(file_node->bounds.x + 4, file_node->bounds.y + 4);
    EXPECT_TRUE(nav.handled);
    EXPECT_FALSE(nav.activated);
    EXPECT_TRUE(bar->IsMenuOpen());
    EXPECT_EQ(bar->OpenDepth(), 1u);
    EXPECT_EQ(bar->OpenMenuAtDepth(0u), file_h);
    EXPECT_EQ(bar->SelectedItem(), idx_new);

    // Hit-test separator & grayed item: hit is detected, is_selectable is false, click does not activate.
    const MenuItemNode* sep_node = bar->GetItem(idx_sep);
    const MenuItemNode* save_node = bar->GetItem(idx_save);
    EXPECT_TRUE(sep_node != nullptr && save_node != nullptr);
    if (sep_node == nullptr || save_node == nullptr)
    {
        return;
    }
    const MenuHitResult hit_sep = bar->HitTest(sep_node->bounds.x + 5, sep_node->bounds.y + 2);
    EXPECT_TRUE(hit_sep.hit);
    EXPECT_EQ(hit_sep.item_index, idx_sep);
    EXPECT_FALSE(hit_sep.is_selectable);

    nav = bar->HandleClick(save_node->bounds.x + 5, save_node->bounds.y + 5);
    EXPECT_TRUE(nav.handled);
    EXPECT_FALSE(nav.activated);
    EXPECT_TRUE(bar->IsMenuOpen());

    // Keyboard Down skips separator & grayed Save -> lands on Recent; Up wraps back to New.
    nav = bar->HandleKeyDown(kVkDown, 0u);
    EXPECT_TRUE(nav.handled);
    EXPECT_EQ(bar->SelectedItem(), idx_recent);
    nav = bar->HandleKeyDown(kVkDown, 0u);
    EXPECT_EQ(bar->SelectedItem(), idx_exit);
    nav = bar->HandleKeyDown(kVkDown, 0u);
    EXPECT_EQ(bar->SelectedItem(), idx_new);
    nav = bar->HandleKeyDown(kVkUp, 0u);
    EXPECT_EQ(bar->SelectedItem(), idx_exit);
    nav = bar->HandleKeyDown(kVkUp, 0u);
    EXPECT_EQ(bar->SelectedItem(), idx_recent);

    // Right opens cascaded Recent submenu; click on Project 1 activates and closes.
    nav = bar->HandleKeyDown(kVkRight, 0u);
    EXPECT_TRUE(nav.handled);
    EXPECT_EQ(bar->OpenDepth(), 2u);
    EXPECT_EQ(bar->OpenMenuAtDepth(1u), recent_h);
    EXPECT_EQ(bar->SelectedItem(), idx_doc1);

    const MenuItemNode* doc1_node = bar->GetItem(idx_doc1);
    EXPECT_TRUE(doc1_node != nullptr);
    if (doc1_node == nullptr)
    {
        return;
    }
    EXPECT_TRUE(doc1_node->IsChecked());
    const MenuHitResult hit_doc1 = bar->HitTest(doc1_node->bounds.x + 4, doc1_node->bounds.y + 4);
    EXPECT_TRUE(hit_doc1.hit);
    EXPECT_EQ(hit_doc1.hmenu, recent_h);
    EXPECT_EQ(hit_doc1.item_index, idx_doc1);
    EXPECT_TRUE(hit_doc1.is_selectable);

    // Escape closes submenu first, then closes top popup.
    nav = bar->HandleKeyDown(kVkEscape, 0u);
    EXPECT_TRUE(nav.handled);
    EXPECT_FALSE(nav.closed);
    EXPECT_EQ(bar->OpenDepth(), 1u);
    nav = bar->HandleKeyDown(kVkEscape, 0u);
    EXPECT_TRUE(nav.handled);
    EXPECT_TRUE(nav.closed);
    EXPECT_FALSE(bar->IsMenuOpen());

    // Alt+E opens Edit menu, mnemonic 'c' activates Copy.
    nav = bar->HandleKeyDown(static_cast<u16>('e'), kAccelAlt);
    EXPECT_TRUE(nav.handled);
    EXPECT_TRUE(bar->IsMenuOpen());
    EXPECT_EQ(bar->OpenMenuAtDepth(0u), edit_h);
    nav = bar->HandleKeyDown(static_cast<u16>('c'), 0u);
    EXPECT_TRUE(nav.handled);
    EXPECT_TRUE(nav.activated);
    EXPECT_EQ(nav.cmd_id, 201u);
    EXPECT_FALSE(bar->IsMenuOpen());

    // Right/Left across top-level menus when selected item is not a submenu.
    EXPECT_TRUE(bar->OpenMenuAt(idx_file));
    nav = bar->HandleKeyDown(kVkRight, 0u);
    EXPECT_EQ(bar->OpenMenuAtDepth(0u), edit_h);
    nav = bar->HandleKeyDown(kVkLeft, 0u);
    EXPECT_EQ(bar->OpenMenuAtDepth(0u), file_h);
    // Clicking outside closes all open menus.
    nav = bar->HandleClick(600, 400);
    EXPECT_TRUE(nav.handled);
    EXPECT_TRUE(nav.closed);
    EXPECT_FALSE(bar->IsMenuOpen());

    // Accelerator table tests: Ctrl+S blocked while Save is grayed, enabled after EnableItem(102, true).
    EXPECT_TRUE(bar->AddAccelerator(kAccelCtrl, static_cast<u16>('s'), 102u));
    EXPECT_FALSE(bar->AddAccelerator(kAccelCtrl, static_cast<u16>('S'), 999u)); // duplicate rejected
    EXPECT_TRUE(bar->AddAccelerator(kAccelCtrl | kAccelShift, static_cast<u16>('N'), 101u));
    EXPECT_TRUE(bar->AddAccelerator(kAccelAlt, 0x73u, 900u)); // Alt+F4 (command not on bar)

    u32 out_cmd = 0u;
    EXPECT_FALSE(bar->TranslateAccelerator(kAccelCtrl, static_cast<u16>('S'), &out_cmd));
    EXPECT_TRUE(bar->EnableItem(102u, true));
    EXPECT_TRUE(bar->TranslateAccelerator(kAccelCtrl, static_cast<u16>('S'), &out_cmd));
    EXPECT_EQ(out_cmd, 102u);

    EXPECT_TRUE(bar->TranslateAccelerator(kAccelCtrl | kAccelShift, static_cast<u16>('n'), &out_cmd));
    EXPECT_EQ(out_cmd, 101u);
    EXPECT_TRUE(bar->TranslateAccelerator(kAccelAlt, 0x73u, &out_cmd));
    EXPECT_EQ(out_cmd, 900u);

    EXPECT_TRUE(bar->CheckItem(104u, false));
    EXPECT_FALSE(bar->GetItem(idx_doc1)->IsChecked());
    EXPECT_TRUE(bar->RemoveAccelerator(kAccelAlt, 0x73u));
    EXPECT_FALSE(bar->TranslateAccelerator(kAccelAlt, 0x73u, &out_cmd));
}

void TestMenuCapacityLimits()
{
    auto bar = std::make_unique<WinMenuBar>();
    bar->Reset();

    const u32 root = bar->CreateMenuBar();
    EXPECT_NE(root, kHmenuInvalid);
    for (u32 i = 1u; i < kMaxMenus; ++i)
    {
        EXPECT_NE(bar->CreatePopupMenu(), kHmenuInvalid);
    }
    EXPECT_EQ(bar->CreatePopupMenu(), kHmenuInvalid);

    for (u32 i = 0u; i < kMaxMenuItems; ++i)
    {
        EXPECT_TRUE(bar->AppendItem(root, 500u + i, "Item"));
    }
    EXPECT_FALSE(bar->AppendItem(root, 999u, "Overflow"));
}

// ---------------------------------------------------------------------------
// 2. Modal Dialog Loop State Machine
// ---------------------------------------------------------------------------

void TestModalDialogLifecycleTabRadioAndDefId()
{
    auto dlg = std::make_unique<ModalDialogState>();
    dlg->Reset();

    const u32 ve = kCtrlVisible | kCtrlEnabled;
    EXPECT_TRUE(dlg->AddControl(10u, DialogControlKind::Label, "Profile:", Rect{10, 10, 60, 18}, ve));
    EXPECT_TRUE(dlg->AddControl(11u, DialogControlKind::Edit, "default", Rect{80, 10, 120, 20}, ve | kCtrlTabStop));
    // Radio Group 1: 20, 21, 22
    EXPECT_TRUE(dlg->AddControl(20u, DialogControlKind::RadioButton, "Fast", Rect{10, 40, 80, 18},
                                ve | kCtrlGroup | kCtrlTabStop));
    EXPECT_TRUE(dlg->AddControl(21u, DialogControlKind::RadioButton, "Balanced", Rect{10, 60, 80, 18}, ve));
    EXPECT_TRUE(dlg->AddControl(22u, DialogControlKind::RadioButton, "Quality", Rect{10, 80, 80, 18}, ve));
    // Radio Group 2: 30, 31
    EXPECT_TRUE(dlg->AddControl(30u, DialogControlKind::RadioButton, "Light", Rect{120, 40, 80, 18},
                                ve | kCtrlGroup | kCtrlTabStop));
    EXPECT_TRUE(dlg->AddControl(31u, DialogControlKind::RadioButton, "Dark", Rect{120, 60, 80, 18}, ve));
    // CheckBox + ListBox + OK/Cancel
    EXPECT_TRUE(dlg->AddControl(40u, DialogControlKind::CheckBox, "Auto-save", Rect{10, 110, 100, 18},
                                ve | kCtrlGroup | kCtrlTabStop));
    EXPECT_TRUE(dlg->AddControl(50u, DialogControlKind::ListBox, "Items", Rect{10, 136, 120, 60},
                                ve | kCtrlGroup | kCtrlTabStop));
    EXPECT_TRUE(dlg->AddControl(static_cast<u32>(kIdOk), DialogControlKind::Button, "OK", Rect{10, 210, 64, 24},
                                ve | kCtrlGroup | kCtrlTabStop | kCtrlDefaultButton));
    EXPECT_TRUE(dlg->AddControl(static_cast<u32>(kIdCancel), DialogControlKind::Button, "Cancel", Rect{84, 210, 64, 24},
                                ve | kCtrlTabStop));

    // Duplicate ID rejected.
    EXPECT_FALSE(dlg->AddControl(11u, DialogControlKind::Edit, "dup", Rect{0, 0, 10, 10}, ve));
    EXPECT_TRUE(dlg->SetListBoxConfig(50u, 3u, 0));

    // Select one radio in each group independently.
    EXPECT_TRUE(dlg->SelectRadio(21u));
    EXPECT_TRUE(dlg->SelectRadio(30u));
    EXPECT_TRUE(dlg->FindControl(21u)->checked);
    EXPECT_FALSE(dlg->FindControl(20u)->checked);
    EXPECT_TRUE(dlg->FindControl(30u)->checked);
    EXPECT_FALSE(dlg->FindControl(31u)->checked);

    EXPECT_TRUE(dlg->BeginModal(0x42u));
    EXPECT_TRUE(dlg->IsActive());
    EXPECT_EQ(dlg->OwnerHwnd(), 0x42u);
    EXPECT_EQ(dlg->GetDefId(), (kDcHasDefId << 16u) | static_cast<u32>(kIdOk));

    // Initial focus skips Label (10) -> lands on Edit (11).
    EXPECT_EQ(dlg->FocusedControlId(), 11u);

    // Tab cycles: 11 -> 21 (group 1) -> 30 (group 2) -> 40 -> 50 -> IDOK -> IDCANCEL -> 11.
    EXPECT_TRUE(dlg->HandleKeyDown(kVkTab, 0u).handled);
    EXPECT_EQ(dlg->FocusedControlId(), 21u);

    // Arrow Down inside Group 1 moves from 21 -> 22, unchecks 21, and leaves Group 2 (30) untouched!
    DialogEventResult ev = dlg->HandleKeyDown(kVkDown, 0u);
    EXPECT_TRUE(ev.handled);
    EXPECT_EQ(dlg->FocusedControlId(), 22u);
    EXPECT_TRUE(dlg->FindControl(22u)->checked);
    EXPECT_FALSE(dlg->FindControl(21u)->checked);
    EXPECT_TRUE(dlg->FindControl(30u)->checked);

    // Arrow Down wraps from 22 -> 20 within Group 1.
    ev = dlg->HandleKeyDown(kVkDown, 0u);
    EXPECT_EQ(dlg->FocusedControlId(), 20u);
    EXPECT_TRUE(dlg->FindControl(20u)->checked);
    EXPECT_FALSE(dlg->FindControl(22u)->checked);

    // Tab leaves Group 1 -> lands on Group 2 checked radio (30).
    EXPECT_TRUE(dlg->HandleKeyDown(kVkTab, 0u).handled);
    EXPECT_EQ(dlg->FocusedControlId(), 30u);

    // Tab -> CheckBox (40), Space toggles it twice.
    EXPECT_TRUE(dlg->HandleKeyDown(kVkTab, 0u).handled);
    EXPECT_EQ(dlg->FocusedControlId(), 40u);
    EXPECT_TRUE(dlg->HandleKeyDown(kVkSpace, 0u).handled);
    EXPECT_TRUE(dlg->FindControl(40u)->checked);
    EXPECT_TRUE(dlg->HandleKeyDown(kVkSpace, 0u).handled);
    EXPECT_FALSE(dlg->FindControl(40u)->checked);

    // Tab -> ListBox (50), Down/Down/Down clamps at index 2, Up moves to 1.
    EXPECT_TRUE(dlg->HandleKeyDown(kVkTab, 0u).handled);
    EXPECT_EQ(dlg->FocusedControlId(), 50u);
    EXPECT_TRUE(dlg->HandleKeyDown(kVkDown, 0u).handled);
    EXPECT_TRUE(dlg->HandleKeyDown(kVkDown, 0u).handled);
    EXPECT_TRUE(dlg->HandleKeyDown(kVkDown, 0u).handled);
    EXPECT_EQ(dlg->FindControl(50u)->list_selected, 2);
    EXPECT_TRUE(dlg->HandleKeyDown(kVkUp, 0u).handled);
    EXPECT_EQ(dlg->FindControl(50u)->list_selected, 1);

    // Shift+Tab cycles backward: 50 -> 40 -> 30 -> 20 -> 11 -> IDCANCEL -> IDOK.
    EXPECT_TRUE(dlg->HandleKeyDown(kVkTab, kAccelShift).handled);
    EXPECT_EQ(dlg->FocusedControlId(), 40u);
    EXPECT_TRUE(dlg->HandleKeyDown(kVkTab, kAccelShift).handled);
    EXPECT_EQ(dlg->FocusedControlId(), 30u);
    EXPECT_TRUE(dlg->HandleKeyDown(kVkTab, kAccelShift).handled);
    EXPECT_EQ(dlg->FocusedControlId(), 20u);
    EXPECT_TRUE(dlg->HandleKeyDown(kVkTab, kAccelShift).handled);
    EXPECT_EQ(dlg->FocusedControlId(), 11u);
    EXPECT_TRUE(dlg->HandleKeyDown(kVkTab, kAccelShift).handled);
    EXPECT_EQ(dlg->FocusedControlId(), static_cast<u32>(kIdCancel));

    // SetDefId changes default push-button.
    EXPECT_TRUE(dlg->SetDefId(static_cast<u32>(kIdCancel)));
    EXPECT_EQ(dlg->GetDefId(), (kDcHasDefId << 16u) | static_cast<u32>(kIdCancel));
    EXPECT_FALSE(dlg->SetDefId(11u)); // non-button rejected

    // Escape ends modal loop with IDCANCEL; double EndDialog rejected.
    ev = dlg->HandleKeyDown(kVkEscape, 0u);
    EXPECT_TRUE(ev.handled);
    EXPECT_TRUE(ev.ended);
    EXPECT_EQ(ev.end_result, kIdCancel);
    EXPECT_FALSE(dlg->IsActive());
    EXPECT_TRUE(dlg->HasEnded());
    EXPECT_EQ(dlg->EndResult(), kIdCancel);
    EXPECT_FALSE(dlg->EndDialog(kIdOk));

    // Re-enter modal loop & test click on Radio + custom EndDialog(42).
    EXPECT_TRUE(dlg->BeginModal(0x42u));
    ev = dlg->HandleClick(130, 65); // Dark radio (31)
    EXPECT_TRUE(ev.handled);
    EXPECT_TRUE(dlg->FindControl(31u)->checked);
    EXPECT_FALSE(dlg->FindControl(30u)->checked);
    EXPECT_TRUE(dlg->EndDialog(42));
    EXPECT_EQ(dlg->EndResult(), 42);
}

// ---------------------------------------------------------------------------
// 3. Scrollbar Geometry & Tracking Math
// ---------------------------------------------------------------------------

void TestScrollbarProportionalThumbAndEdgeCases()
{
    // Vertical scrollbar: range 0..99 (span=100), page=25, track=200px.
    ScrollBarInfo v{};
    v.min_pos = 0;
    v.max_pos = 99;
    v.page_size = 25u;
    v.pos = 0;
    v.line_step = 4;
    v.min_thumb_px = 16;
    v.orientation = ScrollOrientation::Vertical;
    v.track_bounds = Rect{10, 20, 16, 200};

    ScrollThumbGeometry g = ComputeScrollThumb(v);
    EXPECT_TRUE(g.enabled);
    EXPECT_EQ(g.thumb_size, 50);
    EXPECT_EQ(g.thumb_offset, 0);
    EXPECT_EQ(g.track_travel, 150);
    EXPECT_EQ(g.max_scroll_pos, 75);
    EXPECT_EQ(g.thumb_rect.x, 10);
    EXPECT_EQ(g.thumb_rect.y, 20);
    EXPECT_EQ(g.thumb_rect.w, 16);
    EXPECT_EQ(g.thumb_rect.h, 50);

    // Line-down, page-down, line-up, page-up, bottom, top.
    EXPECT_EQ(ApplyScrollCommand(v, kSbLineDown).new_pos, 4);
    EXPECT_EQ(ApplyScrollCommand(v, kSbPageDown).new_pos, 29);
    EXPECT_EQ(ApplyScrollCommand(v, kSbLineUp).new_pos, 25);
    g = ComputeScrollThumb(v);
    EXPECT_EQ(g.thumb_offset, 50);
    EXPECT_EQ(g.thumb_rect.y, 70);

    EXPECT_EQ(ApplyScrollCommand(v, kSbBottom).new_pos, 75);
    g = ComputeScrollThumb(v);
    EXPECT_EQ(g.thumb_offset, 150);
    EXPECT_EQ(g.thumb_offset + g.thumb_size, 200);
    EXPECT_EQ(ApplyScrollCommand(v, kSbPageUp).new_pos, 50);
    EXPECT_EQ(ApplyScrollCommand(v, kSbTop).new_pos, 0);

    // Pointer drag tracking + clamping on overshoot.
    ScrollDragSession drag{};
    EXPECT_TRUE(BeginScrollDrag(v, drag, 20));
    ScrollActionResult res = UpdateScrollDrag(v, drag, 95); // +75px of 150px travel -> pos 38 (37.5 rounds to 38)
    EXPECT_EQ(res.sb_code, kSbThumbTrack);
    EXPECT_EQ(res.new_pos, 38);
    res = UpdateScrollDrag(v, drag, -500); // negative overshoot clamps to min_pos=0
    EXPECT_EQ(res.sb_code, kSbThumbTrack);
    EXPECT_EQ(res.new_pos, 0);
    res = EndScrollDrag(v, drag, 9999); // positive overshoot clamps to max_scroll_pos=75
    EXPECT_EQ(res.sb_code, kSbThumbPosition);
    EXPECT_EQ(res.new_pos, 75);
    EXPECT_FALSE(drag.active);

    // Horizontal scrollbar with min-thumb clamping (tiny page vs huge range).
    ScrollBarInfo h{};
    h.min_pos = -500;
    h.max_pos = 10000;
    h.page_size = 10u;
    h.pos = 10000;
    h.min_thumb_px = 20;
    h.orientation = ScrollOrientation::Horizontal;
    h.track_bounds = Rect{0, 100, 300, 14};
    g = ComputeScrollThumb(h);
    EXPECT_TRUE(g.enabled);
    EXPECT_EQ(g.thumb_size, 20);
    EXPECT_EQ(g.thumb_offset, 280);
    EXPECT_EQ(g.thumb_rect.x, 280);
    EXPECT_EQ(g.thumb_rect.y, 100);
    EXPECT_EQ(g.thumb_rect.w, 20);
    EXPECT_EQ(g.thumb_rect.h, 14);

    // Degenerate zero-division resistance checks.
    ScrollBarInfo d_eq = v;
    d_eq.min_pos = 50;
    d_eq.max_pos = 50;
    g = ComputeScrollThumb(d_eq);
    EXPECT_FALSE(g.enabled);
    EXPECT_EQ(g.thumb_size, 200);
    EXPECT_EQ(g.thumb_offset, 0);

    ScrollBarInfo d_inv = v;
    d_inv.min_pos = 100;
    d_inv.max_pos = 10;
    g = ComputeScrollThumb(d_inv);
    EXPECT_FALSE(g.enabled);
    EXPECT_EQ(g.thumb_size, 200);
    EXPECT_EQ(g.thumb_offset, 0);

    ScrollBarInfo d_page_eq = v;
    d_page_eq.min_pos = 0;
    d_page_eq.max_pos = 99;
    d_page_eq.page_size = 100u;
    g = ComputeScrollThumb(d_page_eq);
    EXPECT_FALSE(g.enabled);
    EXPECT_EQ(g.thumb_size, 200);
    EXPECT_EQ(g.thumb_offset, 0);

    ScrollBarInfo d_page_gt = v;
    d_page_gt.page_size = 5000u;
    g = ComputeScrollThumb(d_page_gt);
    EXPECT_FALSE(g.enabled);
    EXPECT_EQ(g.thumb_size, 200);

    ScrollBarInfo d_zero_page = v;
    d_zero_page.page_size = 0u;
    d_zero_page.pos = 99;
    g = ComputeScrollThumb(d_zero_page);
    EXPECT_TRUE(g.enabled);
    EXPECT_EQ(g.max_scroll_pos, 99);
    EXPECT_EQ(g.thumb_size, 16);
    EXPECT_EQ(g.thumb_offset, 184);

    ScrollBarInfo d_empty_track = v;
    d_empty_track.track_bounds = Rect{0, 0, 16, 0};
    g = ComputeScrollThumb(d_empty_track);
    EXPECT_FALSE(g.enabled);
    EXPECT_EQ(g.thumb_size, 0);

    // Extreme i32 bounds must not trigger signed overflow under UBSan.
    ScrollBarInfo d_extreme{};
    d_extreme.min_pos = std::numeric_limits<i32>::min() / 2;
    d_extreme.max_pos = std::numeric_limits<i32>::max() / 2;
    d_extreme.page_size = 1000u;
    d_extreme.pos = 0;
    d_extreme.orientation = ScrollOrientation::Vertical;
    d_extreme.track_bounds = Rect{0, 0, 16, 400};
    g = ComputeScrollThumb(d_extreme);
    EXPECT_TRUE(g.enabled);
    EXPECT_TRUE(g.thumb_offset >= 190 && g.thumb_offset <= 194);

    ScrollDragSession extreme_drag{};
    EXPECT_TRUE(BeginScrollDrag(d_extreme, extreme_drag, 0));
    res = UpdateScrollDrag(d_extreme, extreme_drag, std::numeric_limits<i32>::max());
    EXPECT_EQ(res.new_pos, g.max_scroll_pos);
}

// ---------------------------------------------------------------------------
// 4. Multi-Thread Message Queue Routing
// ---------------------------------------------------------------------------

void TestThreadQueuePriorityFilteringAndAttach()
{
    auto router = std::make_unique<ThreadQueueRouter>();
    router->Reset();

    EXPECT_FALSE(router->RegisterThread(kTidInvalid));
    EXPECT_TRUE(router->RegisterThread(1u));
    EXPECT_FALSE(router->RegisterThread(1u)); // duplicate rejected
    EXPECT_TRUE(router->RegisterThread(2u));
    EXPECT_TRUE(router->RegisterThread(3u));
    EXPECT_TRUE(router->RegisterThread(4u));
    EXPECT_EQ(router->ThreadCount(), 4u);

    // Enqueue reverse priority: Timer, Paint, 2 Posted messages (different HWNDs), 2 Sent messages.
    EXPECT_TRUE(router->SignalTimer(1u, 0xA0u, 99u, 12345u));
    EXPECT_TRUE(router->SignalPaint(1u, 0xA0u));
    EXPECT_TRUE(router->PostThreadMessage(1u, 0xA0u, 0x0500u, 11u, 22u));
    EXPECT_TRUE(router->PostThreadMessage(1u, 0xB0u, 0x0501u, 33u, 44u));
    EXPECT_TRUE(router->SendThreadMessage(1u, 2u, 0xA0u, 0x0600u, 55u, 66u));
    EXPECT_TRUE(router->SendThreadMessage(1u, 3u, 0xA0u, 0x0601u, 77u, 88u));

    EXPECT_EQ(router->GetQueueStatus(1u), kQsAllEvents);
    EXPECT_EQ(router->SentCount(1u), 2u);
    EXPECT_EQ(router->PostedCount(1u), 2u);

    // Peek with PM_NOREMOVE does not consume.
    QueuedMsg msg{};
    EXPECT_TRUE(router->PeekMessage(1u, &msg, 0u, 0u, 0u, kPmNoRemove));
    EXPECT_EQ(msg.qs_kind, kQsSendMessage);
    EXPECT_EQ(msg.msg, 0x0600u);
    EXPECT_EQ(msg.sender_tid, 2u);
    EXPECT_EQ(router->SentCount(1u), 2u);

    // Filtered PeekMessage for hwnd=0xB0 pulls only the second posted message without disturbing others.
    EXPECT_TRUE(router->PeekMessage(1u, &msg, 0xB0u, 0u, 0u, kPmRemove));
    EXPECT_EQ(msg.qs_kind, kQsPostMessage);
    EXPECT_EQ(msg.msg, 0x0501u);
    EXPECT_EQ(router->PostedCount(1u), 1u);

    // Drain remaining messages: strict QS_SENDMESSAGE > QS_POSTMESSAGE > QS_PAINT > QS_TIMER order.
    EXPECT_EQ(router->GetMessage(1u, &msg), GetMessageResult::Message);
    EXPECT_EQ(msg.qs_kind, kQsSendMessage);
    EXPECT_EQ(msg.msg, 0x0600u);

    EXPECT_EQ(router->GetMessage(1u, &msg), GetMessageResult::Message);
    EXPECT_EQ(msg.qs_kind, kQsSendMessage);
    EXPECT_EQ(msg.msg, 0x0601u);
    EXPECT_EQ((router->GetQueueStatus(1u) & kQsSendMessage), 0u);

    EXPECT_EQ(router->GetMessage(1u, &msg), GetMessageResult::Message);
    EXPECT_EQ(msg.qs_kind, kQsPostMessage);
    EXPECT_EQ(msg.msg, 0x0500u);
    EXPECT_EQ((router->GetQueueStatus(1u) & kQsPostMessage), 0u);

    EXPECT_EQ(router->GetMessage(1u, &msg), GetMessageResult::Message);
    EXPECT_EQ(msg.qs_kind, kQsPaint);
    EXPECT_EQ(msg.msg, kWmPaint);
    EXPECT_EQ(msg.hwnd, 0xA0u);
    EXPECT_EQ((router->GetQueueStatus(1u) & kQsPaint), 0u);

    EXPECT_EQ(router->GetMessage(1u, &msg), GetMessageResult::Message);
    EXPECT_EQ(msg.qs_kind, kQsTimer);
    EXPECT_EQ(msg.msg, kWmTimer);
    EXPECT_EQ(msg.wparam, 99u);
    EXPECT_EQ(msg.lparam, 12345u);
    EXPECT_EQ(router->GetQueueStatus(1u), 0u);

    EXPECT_EQ(router->GetMessage(1u, &msg), GetMessageResult::Empty);
    EXPECT_EQ(router->GetMessage(999u, &msg), GetMessageResult::Error);

    // WM_QUIT returns GetMessageResult::Quit.
    EXPECT_TRUE(router->PostThreadMessage(1u, 0u, kWmQuit, 7u, 0u));
    EXPECT_EQ(router->GetMessage(1u, &msg), GetMessageResult::Quit);
    EXPECT_EQ(msg.wparam, 7u);

    // Queue capacity enforcement.
    for (u32 i = 0u; i < kMaxQueueMsgs; ++i)
    {
        EXPECT_TRUE(router->PostThreadMessage(2u, 0x200u, 0x1000u + i, i, 0u));
    }
    EXPECT_FALSE(router->PostThreadMessage(2u, 0x200u, 0x2000u, 0u, 0u));

    // AttachThreadInput: shared foreground/focus/capture & strict cycle prevention.
    EXPECT_FALSE(router->AttachThreadInput(1u, 1u, true)); // self-attach rejected
    EXPECT_TRUE(router->AttachThreadInput(1u, 2u, true));  // 1 -> 2
    EXPECT_FALSE(router->AttachThreadInput(2u, 1u, true)); // 2-cycle rejected
    EXPECT_TRUE(router->AttachThreadInput(2u, 3u, true));  // 1 -> 2 -> 3
    EXPECT_FALSE(router->AttachThreadInput(3u, 1u, true)); // 3-cycle rejected
    EXPECT_TRUE(router->AttachThreadInput(4u, 2u, true));  // 4 -> 2 -> 3

    EXPECT_TRUE(router->AreThreadsAttached(1u, 3u));
    EXPECT_TRUE(router->AreThreadsAttached(1u, 4u));
    EXPECT_EQ(router->InputGroupRoot(1u), 3u);
    EXPECT_EQ(router->InputGroupRoot(4u), 3u);

    EXPECT_TRUE(router->SetForegroundWindow(1u, 0xF001u));
    EXPECT_TRUE(router->SetFocusWindow(4u, 0xF002u));
    EXPECT_TRUE(router->SetCaptureWindow(2u, 0xF003u));
    EXPECT_EQ(router->GetForegroundWindow(3u), 0xF001u);
    EXPECT_EQ(router->GetFocusWindow(1u), 0xF002u);
    EXPECT_EQ(router->GetCaptureWindow(4u), 0xF003u);

    // Detach thread 1: thread 1 gets isolated state, {2, 3, 4} remain attached.
    EXPECT_TRUE(router->AttachThreadInput(1u, 2u, false));
    EXPECT_FALSE(router->AttachThreadInput(1u, 2u, false)); // already detached
    EXPECT_FALSE(router->AreThreadsAttached(1u, 2u));
    EXPECT_TRUE(router->AreThreadsAttached(2u, 4u));
    EXPECT_EQ(router->GetFocusWindow(1u), kHwndInvalid);
    EXPECT_EQ(router->GetFocusWindow(4u), 0xF002u);
    EXPECT_TRUE(router->ReleaseCapture(3u));
    EXPECT_EQ(router->GetCaptureWindow(2u), kHwndInvalid);

    // Unregistering intermediate thread 2 reparents 4 to 3; unregistering root 3 promotes 4 keeping state.
    EXPECT_TRUE(router->UnregisterThread(2u));
    EXPECT_TRUE(router->AreThreadsAttached(4u, 3u));
    EXPECT_EQ(router->GetFocusWindow(4u), 0xF002u);
    EXPECT_TRUE(router->UnregisterThread(3u));
    EXPECT_EQ(router->InputGroupRoot(4u), 4u);
    EXPECT_EQ(router->GetFocusWindow(4u), 0xF002u);
}

// ---------------------------------------------------------------------------
// 5. Boot-Time Self-Test Verification
// ---------------------------------------------------------------------------

void TestSelfTestSerialOutput()
{
    g_crypto_serial.clear();
    Win32ControlsSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[win32-controls-selftest] PASS (menubar-accel)\n") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[win32-controls-selftest] PASS (modal-dialog)\n") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[win32-controls-selftest] PASS (scrollbar-math)\n") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[win32-controls-selftest] PASS (thread-queue-router)\n") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[win32-controls-selftest] PASS (all)\n") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
}

} // namespace

int main()
{
    TestMnemonicExtraction();
    TestMenuBarLayoutNavigationAndAccelerators();
    TestMenuCapacityLimits();
    TestModalDialogLifecycleTabRadioAndDefId();
    TestScrollbarProportionalThumbAndEdgeCases();
    TestThreadQueuePriorityFilteringAndAttach();
    TestSelfTestSerialOutput();
    return ::duetos_host_test::finish_main("win32_controls_wave20");
}
