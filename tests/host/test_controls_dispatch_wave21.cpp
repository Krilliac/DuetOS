// tests/host/test_controls_dispatch_wave21.cpp
//
// Wave 21 Track 7 hosted regression tests for kernel/subsystems/win32/controls_dispatch.{h,cpp}:
//   1. Per-PID menubar creation, popup submenus, attach/detach, DrawMenuBar layout,
//      EnableMenuItem/CheckMenuItem, TrackPopupMenu (click/keys/cmd/cancel/TPM_NONOTIFY)
//      with WM_COMMAND emission via ThreadQueueRouter, and mouse/keyboard/accelerator routing.
//   2. Modal dialog dispatch lifecycle: BeginModalDialog + WM_INITDIALOG emission,
//      DM_GETDEFID/DM_SETDEFID, CheckBox toggle, RadioButton mutual exclusion,
//      Tab/Shift+Tab/Space/Click/Enter/Esc input dispatch, WM_COMMAND emission,
//      clean auto-close on IDOK/IDCANCEL, and explicit EndDialogForCaller.
//   3. Per-window scrollbar dispatch (SB_VERT, SB_HORZ, SB_CTL): SetScrollInfo /
//      GetScrollInfo, line/page/thumb actions emitting WM_VSCROLL / WM_HSCROLL with
//      packed `(pos << 16) | sb_code`, and Begin/Update/End pointer drag tracking.
//   4. Cross-PID tamper rejection on EVERY menu, dialog, scrollbar, and thread-queue API,
//      plus PID 0 rejection and stale-handle rejection after slot reuse.
//   5. ControlsCleanupProcess leak-free teardown (selective per-PID reap + multi-cycle
//      capacity recycling exceeding kMaxAttachedMenuBars / kMaxModalDialogs).
//   6. ControlsDispatchSelfTest() emitting a single-line PASS verdict in g_crypto_serial.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "subsystems/win32/controls_dispatch.h"

#include <memory>
#include <string>

namespace
{

using duetos::i16;
using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::subsystems::win32::controls;

// ---------------------------------------------------------------------------
// 1. Menubar Attach / Enable / Check / TrackPopup / WM_COMMAND / Input
// ---------------------------------------------------------------------------

void TestMenuBarAttachEnableCheckTrackAndInput()
{
    ControlsDispatchReset();

    constexpr u64 kPid = 101u;
    constexpr u32 kTid = 1101u;
    constexpr u64 kHwnd = 0x1001u;

    EXPECT_TRUE(RegisterGuiThreadForCaller(kPid, kTid));

    const u64 root = CreateMenuForCaller(kPid);
    const u64 file_sub = CreatePopupMenuForCaller(kPid, root);
    const u64 edit_sub = CreatePopupMenuForCaller(kPid); // standalone popup migrated on attach
    EXPECT_NE(root, kInvalidControlHandle);
    EXPECT_NE(file_sub, kInvalidControlHandle);
    EXPECT_NE(edit_sub, kInvalidControlHandle);

    u32 bar_file_idx = kMenuItemInvalid;
    u32 bar_edit_idx = kMenuItemInvalid;
    u32 item_new_idx = kMenuItemInvalid;
    u32 item_save_idx = kMenuItemInvalid;

    EXPECT_TRUE(AppendMenuItemForCaller(kPid, root, file_sub, "&File", kMfPopup, &bar_file_idx));
    EXPECT_TRUE(AppendMenuItemForCaller(kPid, file_sub, 1001u, "&New", kMfEnabled, &item_new_idx));
    EXPECT_TRUE(AppendMenuItemForCaller(kPid, file_sub, 0u, nullptr, kMfSeparator, nullptr));
    EXPECT_TRUE(AppendMenuItemForCaller(kPid, file_sub, 1002u, "&Save", kMfGrayed, &item_save_idx));
    EXPECT_TRUE(AppendMenuItemForCaller(kPid, file_sub, 1003u, "E&xit", kMfEnabled, nullptr));

    // Populate standalone edit_sub then migrate into root via kMfPopup.
    EXPECT_TRUE(AppendMenuItemForCaller(kPid, edit_sub, 2001u, "Cu&t", kMfEnabled, nullptr));
    EXPECT_TRUE(AppendMenuItemForCaller(kPid, edit_sub, 2002u, "&Copy", kMfChecked, nullptr));
    EXPECT_TRUE(AppendMenuItemForCaller(kPid, root, edit_sub, "&Edit", kMfPopup, &bar_edit_idx));
    EXPECT_NE(bar_edit_idx, kMenuItemInvalid);
    EXPECT_NE(item_new_idx, kMenuItemInvalid);
    // Standalone slot was released on migration -> only 1 menu slot remains active.
    EXPECT_EQ(ControlsDispatchStats().active_menus, 1u);

    // Attach to window and lay out via DrawMenuBarForHwnd.
    EXPECT_TRUE(SetMenuForHwnd(kPid, kHwnd, root, kTid));
    MenuMetrics custom_metrics{};
    custom_metrics.bar_w = 800;
    MenuBarLayoutSnapshot layout_snap{};
    EXPECT_TRUE(DrawMenuBarForHwnd(kPid, kHwnd, &custom_metrics, &layout_snap));
    EXPECT_EQ(layout_snap.draw_generation, 1u);
    EXPECT_EQ(layout_snap.bar_rect.w, 800);
    EXPECT_EQ(layout_snap.item_count, 8u);
    EXPECT_FALSE(layout_snap.open);

    // Enable & check Save (cmd 1002), then verify via QueryMenuItemForCaller.
    MenuItemSnapshot item_snap{};
    EXPECT_TRUE(QueryMenuItemForCaller(kPid, root, 1002u, &item_snap));
    EXPECT_TRUE(item_snap.disabled);
    EXPECT_FALSE(item_snap.checked);

    EXPECT_TRUE(EnableMenuItemForCaller(kPid, root, 1002u, true));
    EXPECT_TRUE(CheckMenuItemForCaller(kPid, root, 1002u, true));
    EXPECT_TRUE(QueryMenuItemForCaller(kPid, root, 1002u, &item_snap));
    EXPECT_FALSE(item_snap.disabled);
    EXPECT_TRUE(item_snap.checked);
    EXPECT_STREQ(item_snap.display_label, "Save");
    EXPECT_EQ(item_snap.mnemonic, 'S');

    // Verify migrated Edit->Copy kept its checked flag and mnemonic.
    EXPECT_TRUE(QueryMenuItemForCaller(kPid, root, 2002u, &item_snap));
    EXPECT_TRUE(item_snap.checked);
    EXPECT_EQ(item_snap.mnemonic, 'C');

    // Standalone context menu + TrackPopupMenuForCaller across all modes.
    const u64 ctx_popup = CreatePopupMenuForCaller(kPid);
    EXPECT_NE(ctx_popup, kInvalidControlHandle);
    EXPECT_TRUE(AppendMenuItemForCaller(kPid, ctx_popup, 3001u, "&Inspect", kMfEnabled, nullptr));
    EXPECT_TRUE(AppendMenuItemForCaller(kPid, ctx_popup, 3002u, "&Locked", kMfGrayed, nullptr));
    EXPECT_TRUE(AppendMenuItemForCaller(kPid, ctx_popup, 3003u, "&Delete", kMfEnabled, nullptr));

    // Mode 1: ClickPoint on first item inside popup (anchor_x=100, anchor_y=200, border=2, row_h=22).
    TrackPopupParams tp{};
    tp.hwnd = kHwnd;
    tp.target_tid = kTid;
    tp.anchor_x = 100;
    tp.anchor_y = 200;
    tp.mode = PopupSelectionMode::ClickPoint;
    tp.click_x = 110;
    tp.click_y = 210;
    EXPECT_EQ(TrackPopupMenuForCaller(kPid, ctx_popup, tp), 3001u);

    QueuedMsg msg{};
    EXPECT_TRUE(PeekThreadMessageForCaller(kPid, kTid, &msg, kHwnd, kWmCommand, kWmCommand, kPmRemove));
    EXPECT_EQ(msg.msg, kWmCommand);
    EXPECT_EQ(msg.hwnd, kHwnd);
    EXPECT_EQ(msg.wparam, 3001u);

    // ClickPoint on grayed item 3002 (y = 202 + 22 + 10 = 234) -> 0, no WM_COMMAND.
    tp.click_y = 234;
    EXPECT_EQ(TrackPopupMenuForCaller(kPid, ctx_popup, tp), 0u);
    EXPECT_FALSE(PeekThreadMessageForCaller(kPid, kTid, &msg, 0u, 0u, 0u, kPmNoRemove));

    // Mode 2: KeySequence (Down skips grayed 3002 -> lands on 3003, Return activates 3003).
    tp.mode = PopupSelectionMode::KeySequence;
    tp.keys[0] = PopupKeyStep{kVkDown, 0u};
    tp.keys[1] = PopupKeyStep{kVkReturn, 0u};
    tp.key_count = 2u;
    EXPECT_EQ(TrackPopupMenuForCaller(kPid, ctx_popup, tp), 3003u);
    EXPECT_TRUE(PeekThreadMessageForCaller(kPid, kTid, &msg, kHwnd, kWmCommand, kWmCommand, kPmRemove));
    EXPECT_EQ(msg.wparam, 3003u);

    // Mode 3: CommandId with TPM_NONOTIFY returns cmd without posting WM_COMMAND.
    tp.mode = PopupSelectionMode::CommandId;
    tp.flags = kTpmReturnCmd | kTpmNonotify;
    tp.select_cmd_id = 3001u;
    EXPECT_EQ(TrackPopupMenuForCaller(kPid, ctx_popup, tp), 3001u);
    EXPECT_FALSE(PeekThreadMessageForCaller(kPid, kTid, &msg, 0u, 0u, 0u, kPmNoRemove));

    // Mode 3 on disabled item must return 0.
    tp.select_cmd_id = 3002u;
    EXPECT_EQ(TrackPopupMenuForCaller(kPid, ctx_popup, tp), 0u);

    // Mode 4: Cancel returns 0 and posts no WM_COMMAND.
    tp.flags = kTpmLeftAlign;
    tp.mode = PopupSelectionMode::Cancel;
    EXPECT_EQ(TrackPopupMenuForCaller(kPid, ctx_popup, tp), 0u);
    EXPECT_FALSE(PeekThreadMessageForCaller(kPid, kTid, &msg, 0u, 0u, 0u, kPmNoRemove));

    // Extreme anchor_y near INT32_MIN / INT32_MAX must not trigger signed overflow.
    TrackPopupParams edge_tp{};
    edge_tp.hwnd = kHwnd;
    edge_tp.target_tid = kTid;
    edge_tp.flags = kTpmReturnCmd | kTpmNonotify;
    edge_tp.anchor_x = 0;
    edge_tp.anchor_y = static_cast<i32>(-2147483647 - 1);
    edge_tp.mode = PopupSelectionMode::CommandId;
    edge_tp.select_cmd_id = 3001u;
    EXPECT_EQ(TrackPopupMenuForCaller(kPid, ctx_popup, edge_tp), 3001u);
    edge_tp.anchor_y = 2147483647;
    EXPECT_EQ(TrackPopupMenuForCaller(kPid, ctx_popup, edge_tp), 3001u);

    // Mouse click on attached menubar ("File") opens dropdown, then click on Save activates 1002.
    MenuItemSnapshot bar_file_snap{};
    EXPECT_TRUE(QueryMenuItemByIndexForCaller(kPid, root, bar_file_idx, &bar_file_snap));
    MenuNavResult nav = MenuMouseClickForHwnd(kPid, kHwnd, bar_file_snap.bounds.x + 4, bar_file_snap.bounds.y + 4);
    EXPECT_TRUE(nav.handled);
    EXPECT_FALSE(nav.activated);

    MenuItemSnapshot save_bounds_snap{};
    EXPECT_TRUE(QueryMenuItemByIndexForCaller(kPid, root, item_save_idx, &save_bounds_snap));
    nav = MenuMouseClickForHwnd(kPid, kHwnd, save_bounds_snap.bounds.x + 4, save_bounds_snap.bounds.y + 4);
    EXPECT_TRUE(nav.handled);
    EXPECT_TRUE(nav.activated);
    EXPECT_EQ(nav.cmd_id, 1002u);
    EXPECT_TRUE(PeekThreadMessageForCaller(kPid, kTid, &msg, kHwnd, kWmCommand, kWmCommand, kPmRemove));
    EXPECT_EQ(msg.wparam, 1002u);

    // Accelerator Ctrl+S via MenuKeyDownForHwnd emits WM_COMMAND with HIWORD==1.
    EXPECT_TRUE(AddMenuAcceleratorForCaller(kPid, root, kAccelCtrl, static_cast<u16>('S'), 1002u));
    nav = MenuKeyDownForHwnd(kPid, kHwnd, static_cast<u16>('S'), kAccelCtrl);
    EXPECT_TRUE(nav.handled);
    EXPECT_TRUE(nav.activated);
    EXPECT_EQ(nav.cmd_id, 1002u);
    EXPECT_TRUE(PeekThreadMessageForCaller(kPid, kTid, &msg, kHwnd, kWmCommand, kWmCommand, kPmRemove));
    EXPECT_EQ(msg.wparam, (1ULL << 16u) | 1002u);

    // Alt+F opens File dropdown; mnemonic 'X' activates Exit (1003) and emits WM_COMMAND.
    nav = MenuKeyDownForHwnd(kPid, kHwnd, static_cast<u16>('F'), kAccelAlt);
    EXPECT_TRUE(nav.handled);
    EXPECT_FALSE(nav.activated);
    nav = MenuKeyDownForHwnd(kPid, kHwnd, static_cast<u16>('X'), 0u);
    EXPECT_TRUE(nav.handled);
    EXPECT_TRUE(nav.activated);
    EXPECT_EQ(nav.cmd_id, 1003u);
    EXPECT_TRUE(PeekThreadMessageForCaller(kPid, kTid, &msg, kHwnd, kWmCommand, kWmCommand, kPmRemove));
    EXPECT_EQ(msg.wparam, 1003u);

    // Capacity bound check: fill up to kMaxAttachedMenuBars (already have 2 slots used).
    for (u32 i = 2u; i < kMaxAttachedMenuBars; ++i)
    {
        EXPECT_NE(CreateMenuForCaller(kPid), kInvalidControlHandle);
    }
    EXPECT_EQ(CreateMenuForCaller(kPid), kInvalidControlHandle);
    EXPECT_EQ(CreatePopupMenuForCaller(kPid), kInvalidControlHandle);
}

// ---------------------------------------------------------------------------
// 2. Modal Dialog Open / Tab / Radio / Input / EndDialog Lifecycle
// ---------------------------------------------------------------------------

void TestModalDialogLifecycle()
{
    ControlsDispatchReset();

    constexpr u64 kPid = 102u;
    constexpr u32 kTid = 1201u;
    constexpr u64 kOwnerHwnd = 0x2001u;
    constexpr u64 kDlgHwnd = 0x2100u;

    EXPECT_TRUE(RegisterGuiThreadForCaller(kPid, kTid));

    const DialogControlDesc ctrls[8] = {
        {100u, DialogControlKind::Label, "Settings:", Rect{10, 10, 120, 18}, kCtrlVisible | kCtrlEnabled, 0u, -1},
        {101u, DialogControlKind::Edit, "Name", Rect{10, 32, 160, 22}, kCtrlVisible | kCtrlEnabled | kCtrlTabStop, 0u,
         -1},
        {102u, DialogControlKind::CheckBox, "Auto-save", Rect{10, 60, 120, 20},
         kCtrlVisible | kCtrlEnabled | kCtrlTabStop, 0u, -1},
        {103u, DialogControlKind::RadioButton, "Fast", Rect{10, 88, 90, 20},
         kCtrlVisible | kCtrlEnabled | kCtrlTabStop | kCtrlGroup, 0u, -1},
        {104u, DialogControlKind::RadioButton, "Safe", Rect{110, 88, 90, 20}, kCtrlVisible | kCtrlEnabled, 0u, -1},
        {205u, DialogControlKind::Button, "Apply", Rect{10, 120, 60, 24}, kCtrlVisible | kCtrlEnabled | kCtrlTabStop,
         0u, -1},
        {static_cast<u32>(kIdOk), DialogControlKind::Button, "OK", Rect{80, 120, 60, 24},
         kCtrlVisible | kCtrlEnabled | kCtrlTabStop | kCtrlDefaultButton, 0u, -1},
        {static_cast<u32>(kIdCancel), DialogControlKind::Button, "Cancel", Rect{150, 120, 60, 24},
         kCtrlVisible | kCtrlEnabled | kCtrlTabStop, 0u, -1},
    };

    BeginDialogParams bp{};
    bp.owner_hwnd = kOwnerHwnd;
    bp.dialog_hwnd = kDlgHwnd;
    bp.target_tid = kTid;
    bp.controls = ctrls;
    bp.control_count = 8u;
    bp.init_lparam = 0x12345678u;

    const u64 dlg = BeginModalDialogForCaller(kPid, bp);
    EXPECT_NE(dlg, kInvalidControlHandle);

    // Double-modal on same owner_hwnd must fail.
    EXPECT_EQ(BeginModalDialogForCaller(kPid, bp), kInvalidControlHandle);

    // WM_INITDIALOG dispatched with initial focus (101 = Edit, skipping Label 100).
    QueuedMsg qm{};
    EXPECT_TRUE(PeekThreadMessageForCaller(kPid, kTid, &qm, kDlgHwnd, kWmInitDialog, kWmInitDialog, kPmRemove));
    EXPECT_EQ(qm.msg, kWmInitDialog);
    EXPECT_EQ(qm.wparam, 101u);
    EXPECT_EQ(qm.lparam, 0x12345678u);

    DialogStateSnapshot dstate{};
    EXPECT_TRUE(QueryDialogStateForCaller(kPid, dlg, &dstate));
    EXPECT_TRUE(dstate.active);
    EXPECT_TRUE(dstate.init_dispatched);
    EXPECT_EQ(dstate.focused_ctrl_id, 101u);
    EXPECT_EQ(dstate.default_ctrl_id, static_cast<u32>(kIdOk));

    // DM_GETDEFID & DM_SETDEFID (switch default button to Apply=205, then back to OK).
    u64 msg_res = 0u;
    EXPECT_TRUE(DialogSendControlMsg(kPid, dlg, kDmGetDefId, 0u, 0u, &msg_res));
    EXPECT_EQ(msg_res, (static_cast<u64>(kDcHasDefId) << 16u) | static_cast<u64>(kIdOk));
    EXPECT_TRUE(DialogSendControlMsg(kPid, dlg, kDmSetDefId, 205u, 0u, &msg_res));
    EXPECT_EQ(msg_res, 1u);
    EXPECT_TRUE(DialogSendControlMsg(kPid, dlg, kDmGetDefId, 0u, 0u, &msg_res));
    EXPECT_EQ(msg_res, (static_cast<u64>(kDcHasDefId) << 16u) | 205u);
    EXPECT_FALSE(DialogSendControlMsg(kPid, dlg, 0x9999u, 0u, 0u, &msg_res));
    EXPECT_TRUE(DialogSendControlMsg(kPid, dlg, kDmSetDefId, static_cast<u64>(kIdOk), 0u, &msg_res));

    // Tab advances focus Edit(101) -> CheckBox(102) -> Radio(103); Shift+Tab back to CheckBox(102).
    DialogInputEvent tab_ev{DialogInputKind::KeyDown, kVkTab, 0u, 0, 0};
    DialogEventResult ev_res = DialogDispatchInput(kPid, dlg, tab_ev);
    EXPECT_TRUE(ev_res.handled);
    EXPECT_FALSE(ev_res.ended);
    EXPECT_EQ(ev_res.focused_ctrl_id, 102u);

    ev_res = DialogDispatchInput(kPid, dlg, tab_ev);
    EXPECT_EQ(ev_res.focused_ctrl_id, 103u);

    DialogInputEvent shift_tab_ev{DialogInputKind::KeyDown, kVkTab, kAccelShift, 0, 0};
    ev_res = DialogDispatchInput(kPid, dlg, shift_tab_ev);
    EXPECT_EQ(ev_res.focused_ctrl_id, 102u);
    EXPECT_FALSE(PeekThreadMessageForCaller(kPid, kTid, &qm, 0u, 0u, 0u, kPmNoRemove));

    // Space toggles CheckBox(102) and queues WM_COMMAND(102).
    DialogInputEvent space_ev{DialogInputKind::KeyDown, kVkSpace, 0u, 0, 0};
    ev_res = DialogDispatchInput(kPid, dlg, space_ev);
    EXPECT_TRUE(ev_res.handled);
    EXPECT_EQ(ev_res.command_ctrl_id, 102u);
    DialogControlSnapshot csnap{};
    EXPECT_TRUE(QueryDialogControlForCaller(kPid, dlg, 102u, &csnap));
    EXPECT_TRUE(csnap.checked);
    EXPECT_TRUE(PeekThreadMessageForCaller(kPid, kTid, &qm, kDlgHwnd, kWmCommand, kWmCommand, kPmRemove));
    EXPECT_EQ(qm.wparam, 102u);

    // Direct checkbox toggle flips back to false; radio selection enforces mutual exclusion.
    bool cb_state = true;
    EXPECT_TRUE(DialogToggleCheckBox(kPid, dlg, 102u, &cb_state));
    EXPECT_FALSE(cb_state);

    EXPECT_TRUE(DialogSelectRadio(kPid, dlg, 103u));
    EXPECT_TRUE(QueryDialogControlForCaller(kPid, dlg, 103u, &csnap));
    EXPECT_TRUE(csnap.checked);
    EXPECT_TRUE(DialogSelectRadio(kPid, dlg, 104u));
    EXPECT_TRUE(QueryDialogControlForCaller(kPid, dlg, 103u, &csnap));
    EXPECT_FALSE(csnap.checked);
    EXPECT_TRUE(QueryDialogControlForCaller(kPid, dlg, 104u, &csnap));
    EXPECT_TRUE(csnap.checked);

    // Click Apply button (205) queues WM_COMMAND(205) without closing dialog.
    DialogInputEvent click_apply{DialogInputKind::Click, 0u, 0u, 25, 130};
    ev_res = DialogDispatchInput(kPid, dlg, click_apply);
    EXPECT_TRUE(ev_res.handled);
    EXPECT_FALSE(ev_res.ended);
    EXPECT_EQ(ev_res.command_ctrl_id, 205u);
    EXPECT_TRUE(PeekThreadMessageForCaller(kPid, kTid, &qm, kDlgHwnd, kWmCommand, kWmCommand, kPmRemove));
    EXPECT_EQ(qm.wparam, 205u);

    // Click OK button closes cleanly on IDOK and emits WM_COMMAND(IDOK).
    DialogInputEvent click_ok{DialogInputKind::Click, 0u, 0u, 100, 130};
    ev_res = DialogDispatchInput(kPid, dlg, click_ok);
    EXPECT_TRUE(ev_res.handled);
    EXPECT_TRUE(ev_res.ended);
    EXPECT_EQ(ev_res.end_result, kIdOk);
    EXPECT_EQ(ControlsDispatchStats().active_dialogs, 0u);
    EXPECT_TRUE(PeekThreadMessageForCaller(kPid, kTid, &qm, kDlgHwnd, kWmCommand, kWmCommand, kPmRemove));
    EXPECT_EQ(qm.wparam, static_cast<u64>(kIdOk));

    // Stale handle is now rejected.
    EXPECT_FALSE(EndDialogForCaller(kPid, dlg, kIdCancel, nullptr));

    // Second dialog on same owner_hwnd closes via Escape (IDCANCEL).
    const u64 dlg2 = BeginModalDialogForCaller(kPid, bp);
    EXPECT_NE(dlg2, kInvalidControlHandle);
    EXPECT_TRUE(PeekThreadMessageForCaller(kPid, kTid, &qm, kDlgHwnd, kWmInitDialog, kWmInitDialog, kPmRemove));
    DialogInputEvent esc_ev{DialogInputKind::KeyDown, kVkEscape, 0u, 0, 0};
    ev_res = DialogDispatchInput(kPid, dlg2, esc_ev);
    EXPECT_TRUE(ev_res.ended);
    EXPECT_EQ(ev_res.end_result, kIdCancel);
    EXPECT_TRUE(PeekThreadMessageForCaller(kPid, kTid, &qm, kDlgHwnd, kWmCommand, kWmCommand, kPmRemove));
    EXPECT_EQ(qm.wparam, static_cast<u64>(kIdCancel));

    // Third dialog closed explicitly via EndDialogForCaller with custom code 77.
    const u64 dlg3 = BeginModalDialogForCaller(kPid, bp);
    EXPECT_NE(dlg3, kInvalidControlHandle);
    i32 end_code = 0;
    EXPECT_TRUE(EndDialogForCaller(kPid, dlg3, 77, &end_code));
    EXPECT_EQ(end_code, 77);
    EXPECT_EQ(ControlsDispatchStats().active_dialogs, 0u);

    // Capacity bound: kMaxModalDialogs (8) concurrent dialogs across distinct owner HWNDs.
    for (u32 i = 0u; i < kMaxModalDialogs; ++i)
    {
        BeginDialogParams p = bp;
        p.owner_hwnd = 0x2500u + static_cast<u64>(i);
        p.dialog_hwnd = 0x2600u + static_cast<u64>(i);
        EXPECT_NE(BeginModalDialogForCaller(kPid, p), kInvalidControlHandle);
    }
    BeginDialogParams overflow_p = bp;
    overflow_p.owner_hwnd = 0x25FFu;
    EXPECT_EQ(BeginModalDialogForCaller(kPid, overflow_p), kInvalidControlHandle);
}

// ---------------------------------------------------------------------------
// 3. Vertical + Horizontal + Control Scrollbars & Drag Tracking
// ---------------------------------------------------------------------------

void TestScrollBarVertHorzCtlAndDrag()
{
    ControlsDispatchReset();

    constexpr u64 kPid = 103u;
    constexpr u32 kTid = 1301u;
    constexpr u64 kHwnd = 0x3001u;

    EXPECT_TRUE(RegisterGuiThreadForCaller(kPid, kTid));

    // Vertical scrollbar: range [0..99], page 25 -> max_scroll = 75, thumb = 50px, travel = 150px.
    ScrollBarInfo vinfo{};
    vinfo.min_pos = 0;
    vinfo.max_pos = 99;
    vinfo.page_size = 25u;
    vinfo.pos = 0;
    vinfo.line_step = 5;
    vinfo.track_bounds = Rect{0, 0, 16, 200};
    ScrollThumbGeometry vgeom{};
    EXPECT_TRUE(SetScrollInfoForHwnd(kPid, kHwnd, kSbVert, vinfo, kTid, &vgeom));
    EXPECT_TRUE(vgeom.enabled);
    EXPECT_EQ(vgeom.thumb_size, 50);
    EXPECT_EQ(vgeom.max_scroll_pos, 75);

    // Horizontal scrollbar: range [0..199], page 50 -> max_scroll = 150.
    ScrollBarInfo hinfo{};
    hinfo.min_pos = 0;
    hinfo.max_pos = 199;
    hinfo.page_size = 50u;
    hinfo.pos = 10;
    hinfo.line_step = 10;
    hinfo.track_bounds = Rect{0, 200, 300, 16};
    ScrollThumbGeometry hgeom{};
    EXPECT_TRUE(SetScrollInfoForHwnd(kPid, kHwnd, kSbHorz, hinfo, kTid, &hgeom));
    EXPECT_TRUE(hgeom.enabled);
    EXPECT_EQ(hgeom.max_scroll_pos, 150);

    // SB_CTL standalone horizontal scrollbar control.
    ScrollBarInfo cinfo = hinfo;
    cinfo.orientation = ScrollOrientation::Horizontal;
    cinfo.pos = 0;
    EXPECT_TRUE(SetScrollInfoForHwnd(kPid, kHwnd, kSbCtl, cinfo, kTid, nullptr));

    // Invalid bar_kind rejected.
    EXPECT_FALSE(SetScrollInfoForHwnd(kPid, kHwnd, 99u, vinfo, kTid, nullptr));

    // Verify GetScrollInfoForHwnd round-trips both vertical & horizontal states.
    ScrollBarInfo readback{};
    EXPECT_TRUE(GetScrollInfoForHwnd(kPid, kHwnd, kSbVert, &readback, nullptr));
    EXPECT_EQ(readback.orientation, ScrollOrientation::Vertical);
    EXPECT_EQ(readback.pos, 0);
    EXPECT_TRUE(GetScrollInfoForHwnd(kPid, kHwnd, kSbHorz, &readback, nullptr));
    EXPECT_EQ(readback.orientation, ScrollOrientation::Horizontal);
    EXPECT_EQ(readback.pos, 10);

    // Vertical PageDown -> pos 25 + WM_VSCROLL with packed (25 << 16) | SB_PAGEDOWN.
    ScrollActionResult act{};
    EXPECT_TRUE(DispatchScrollActionForHwnd(kPid, kHwnd, kSbVert, kSbPageDown, 0, &act));
    EXPECT_TRUE(act.changed);
    EXPECT_EQ(act.new_pos, 25);

    QueuedMsg qm{};
    EXPECT_EQ(GetThreadMessageForCaller(kPid, kTid, &qm, kHwnd, kWmVScroll, kWmVScroll), GetMessageResult::Message);
    EXPECT_EQ(qm.msg, kWmVScroll);
    EXPECT_EQ(qm.wparam, PackScrollWParam(kSbPageDown, 25));
    EXPECT_EQ(UnpackScrollCode(qm.wparam), kSbPageDown);
    EXPECT_EQ(UnpackScrollPos(qm.wparam), static_cast<i16>(25));
    EXPECT_EQ(qm.lparam, 0u);

    // Horizontal LineDown -> pos 20 + WM_HSCROLL.
    EXPECT_TRUE(DispatchScrollActionForHwnd(kPid, kHwnd, kSbHorz, kSbLineDown, 0, &act));
    EXPECT_TRUE(act.changed);
    EXPECT_EQ(act.new_pos, 20);
    EXPECT_EQ(GetThreadMessageForCaller(kPid, kTid, &qm, kHwnd, kWmHScroll, kWmHScroll), GetMessageResult::Message);
    EXPECT_EQ(qm.msg, kWmHScroll);
    EXPECT_EQ(qm.wparam, PackScrollWParam(kSbLineDown, 20));
    EXPECT_EQ(qm.lparam, 0u);

    // SB_CTL Bottom -> emits WM_HSCROLL with lParam == hwnd.
    EXPECT_TRUE(DispatchScrollActionForHwnd(kPid, kHwnd, kSbCtl, kSbBottom, 0, &act));
    EXPECT_EQ(act.new_pos, 150);
    EXPECT_EQ(GetThreadMessageForCaller(kPid, kTid, &qm, kHwnd, kWmHScroll, kWmHScroll), GetMessageResult::Message);
    EXPECT_EQ(qm.wparam, PackScrollWParam(kSbBottom, 150));
    EXPECT_EQ(qm.lparam, kHwnd);

    // Vertical drag: anchor_px=50 (pos=25) -> update at 100 (+50px = +25pos -> 50) -> end at 150 (pos=75).
    EXPECT_FALSE(UpdateScrollDragForHwnd(kPid, kHwnd, kSbVert, 100, &act)); // not started yet
    EXPECT_TRUE(BeginScrollDragForHwnd(kPid, kHwnd, kSbVert, 50));
    EXPECT_TRUE(UpdateScrollDragForHwnd(kPid, kHwnd, kSbVert, 100, &act));
    EXPECT_EQ(act.sb_code, kSbThumbTrack);
    EXPECT_EQ(act.new_pos, 50);
    EXPECT_EQ(GetThreadMessageForCaller(kPid, kTid, &qm, kHwnd, kWmVScroll, kWmVScroll), GetMessageResult::Message);
    EXPECT_EQ(qm.wparam, PackScrollWParam(kSbThumbTrack, 50));

    EXPECT_TRUE(EndScrollDragForHwnd(kPid, kHwnd, kSbVert, 150, &act));
    EXPECT_EQ(act.sb_code, kSbThumbPosition);
    EXPECT_EQ(act.new_pos, 75);
    EXPECT_EQ(GetThreadMessageForCaller(kPid, kTid, &qm, kHwnd, kWmVScroll, kWmVScroll), GetMessageResult::Message);
    EXPECT_EQ(qm.wparam, PackScrollWParam(kSbThumbPosition, 75));

    // Drag session closed -> follow-up update/end rejected.
    EXPECT_FALSE(UpdateScrollDragForHwnd(kPid, kHwnd, kSbVert, 160, &act));
    EXPECT_FALSE(EndScrollDragForHwnd(kPid, kHwnd, kSbVert, 160, &act));

    EXPECT_TRUE(GetScrollInfoForHwnd(kPid, kHwnd, kSbVert, &readback, nullptr));
    EXPECT_EQ(readback.pos, 75);
}

// ---------------------------------------------------------------------------
// 4. Cross-PID Tamper Rejection on Every API + PID 0 Rejection
// ---------------------------------------------------------------------------

void TestCrossPidTamperRejectionEveryApi()
{
    ControlsDispatchReset();

    constexpr u64 kVictimPid = 500u;
    constexpr u64 kAttackerPid = 600u;
    constexpr u32 kVictimTid1 = 5001u;
    constexpr u32 kVictimTid2 = 5002u;
    constexpr u32 kAttackerTid = 6001u;
    constexpr u64 kVictimHwnd = 0x5001u;
    constexpr u64 kAttackerHwnd = 0x6001u;

    // PID 0 rejected across creation/registration entry points.
    EXPECT_EQ(CreateMenuForCaller(kInvalidPid), kInvalidControlHandle);
    EXPECT_EQ(CreatePopupMenuForCaller(kInvalidPid), kInvalidControlHandle);
    EXPECT_FALSE(RegisterGuiThreadForCaller(kInvalidPid, 9999u));

    EXPECT_TRUE(RegisterGuiThreadForCaller(kVictimPid, kVictimTid1));
    EXPECT_TRUE(RegisterGuiThreadForCaller(kVictimPid, kVictimTid2));
    EXPECT_TRUE(RegisterGuiThreadForCaller(kAttackerPid, kAttackerTid));

    // Victim sets up menu, popup, dialog, scrollbar, and thread input attachment.
    const u64 victim_menu = CreateMenuForCaller(kVictimPid);
    const u64 victim_sub = CreatePopupMenuForCaller(kVictimPid, victim_menu);
    const u64 victim_popup = CreatePopupMenuForCaller(kVictimPid);
    EXPECT_NE(victim_menu, kInvalidControlHandle);
    EXPECT_NE(victim_sub, kInvalidControlHandle);
    EXPECT_NE(victim_popup, kInvalidControlHandle);
    EXPECT_TRUE(AppendMenuItemForCaller(kVictimPid, victim_menu, victim_sub, "&File", kMfPopup, nullptr));
    EXPECT_TRUE(AppendMenuItemForCaller(kVictimPid, victim_sub, 401u, "&Open", kMfEnabled, nullptr));
    EXPECT_TRUE(AppendMenuItemForCaller(kVictimPid, victim_popup, 402u, "&Run", kMfEnabled, nullptr));
    EXPECT_TRUE(SetMenuForHwnd(kVictimPid, kVictimHwnd, victim_menu, kVictimTid1));

    const u64 attacker_menu = CreateMenuForCaller(kAttackerPid);
    const u64 attacker_popup = CreatePopupMenuForCaller(kAttackerPid);
    EXPECT_NE(attacker_menu, kInvalidControlHandle);
    EXPECT_NE(attacker_popup, kInvalidControlHandle);
    EXPECT_TRUE(AppendMenuItemForCaller(kAttackerPid, attacker_popup, 901u, "Trap", kMfEnabled, nullptr));

    const DialogControlDesc vctrls[3] = {
        {10u, DialogControlKind::CheckBox, "CB", Rect{0, 0, 50, 20}, kCtrlVisible | kCtrlEnabled | kCtrlTabStop, 0u,
         -1},
        {11u, DialogControlKind::RadioButton, "RB", Rect{0, 25, 50, 20},
         kCtrlVisible | kCtrlEnabled | kCtrlTabStop | kCtrlGroup, 0u, -1},
        {static_cast<u32>(kIdOk), DialogControlKind::Button, "OK", Rect{0, 50, 50, 20},
         kCtrlVisible | kCtrlEnabled | kCtrlTabStop | kCtrlDefaultButton, 0u, -1},
    };
    BeginDialogParams vbp{};
    vbp.owner_hwnd = kVictimHwnd;
    vbp.dialog_hwnd = 0x5100u;
    vbp.target_tid = kVictimTid1;
    vbp.controls = vctrls;
    vbp.control_count = 3u;
    const u64 victim_dlg = BeginModalDialogForCaller(kVictimPid, vbp);
    EXPECT_NE(victim_dlg, kInvalidControlHandle);

    ScrollBarInfo vsb{};
    vsb.min_pos = 0;
    vsb.max_pos = 100;
    vsb.page_size = 20u;
    vsb.pos = 10;
    vsb.track_bounds = Rect{0, 0, 16, 200};
    EXPECT_TRUE(SetScrollInfoForHwnd(kVictimPid, kVictimHwnd, kSbVert, vsb, kVictimTid1, nullptr));
    EXPECT_TRUE(BeginScrollDragForHwnd(kVictimPid, kVictimHwnd, kSbVert, 20));

    EXPECT_TRUE(AttachThreadInputForCaller(kVictimPid, kVictimTid1, kVictimTid2, true));
    EXPECT_TRUE(SetFocusWindowForCaller(kVictimPid, kVictimTid1, kVictimHwnd));

    // --- Cross-PID Menubar Tamper Checks ---
    EXPECT_EQ(CreatePopupMenuForCaller(kAttackerPid, victim_menu), kInvalidControlHandle);
    EXPECT_FALSE(AppendMenuItemForCaller(kAttackerPid, victim_menu, 999u, "Evil", kMfEnabled, nullptr));
    EXPECT_FALSE(AppendMenuItemForCaller(kAttackerPid, attacker_menu, victim_popup, "Steal", kMfPopup, nullptr));
    EXPECT_FALSE(SetMenuForHwnd(kAttackerPid, kVictimHwnd, attacker_menu, kAttackerTid));
    EXPECT_FALSE(SetMenuForHwnd(kAttackerPid, kAttackerHwnd, victim_menu, kAttackerTid));
    EXPECT_FALSE(SetMenuForHwnd(kAttackerPid, kAttackerHwnd, attacker_menu, kVictimTid1));
    EXPECT_FALSE(SetMenuForHwnd(kAttackerPid, kVictimHwnd, kInvalidControlHandle, kTidInvalid));
    EXPECT_FALSE(DrawMenuBarForHwnd(kAttackerPid, kVictimHwnd, nullptr, nullptr));
    EXPECT_FALSE(EnableMenuItemForCaller(kAttackerPid, victim_menu, 401u, false));
    EXPECT_FALSE(CheckMenuItemForCaller(kAttackerPid, victim_menu, 401u, true));
    EXPECT_FALSE(AddMenuAcceleratorForCaller(kAttackerPid, victim_menu, kAccelCtrl, static_cast<u16>('O'), 401u));

    TrackPopupParams tamper_tp{};
    tamper_tp.hwnd = kVictimHwnd;
    tamper_tp.target_tid = kAttackerTid;
    tamper_tp.mode = PopupSelectionMode::CommandId;
    tamper_tp.select_cmd_id = 402u;
    EXPECT_EQ(TrackPopupMenuForCaller(kAttackerPid, victim_popup, tamper_tp), 0u);
    tamper_tp.target_tid = kVictimTid1;
    tamper_tp.select_cmd_id = 901u;
    EXPECT_EQ(TrackPopupMenuForCaller(kAttackerPid, attacker_popup, tamper_tp), 0u);

    EXPECT_FALSE(MenuMouseClickForHwnd(kAttackerPid, kVictimHwnd, 5, 5).handled);
    EXPECT_FALSE(MenuKeyDownForHwnd(kAttackerPid, kVictimHwnd, static_cast<u16>('F'), kAccelAlt).handled);

    MenuItemSnapshot mis{};
    EXPECT_FALSE(QueryMenuItemForCaller(kAttackerPid, victim_menu, 401u, &mis));
    EXPECT_FALSE(QueryMenuItemByIndexForCaller(kAttackerPid, victim_menu, 0u, &mis));

    // --- Cross-PID Modal Dialog Tamper Checks ---
    BeginDialogParams abp = vbp;
    abp.target_tid = kAttackerTid;
    EXPECT_EQ(BeginModalDialogForCaller(kAttackerPid, abp), kInvalidControlHandle); // victim owner_hwnd
    abp.owner_hwnd = kAttackerHwnd;
    abp.target_tid = kVictimTid1;
    EXPECT_EQ(BeginModalDialogForCaller(kAttackerPid, abp), kInvalidControlHandle); // victim target_tid

    u64 dres = 0u;
    EXPECT_FALSE(DialogSendControlMsg(kAttackerPid, victim_dlg, kDmGetDefId, 0u, 0u, &dres));
    EXPECT_FALSE(DialogSendControlMsg(kAttackerPid, victim_dlg, kDmSetDefId, 1u, 0u, &dres));
    EXPECT_FALSE(DialogToggleCheckBox(kAttackerPid, victim_dlg, 10u, nullptr));
    EXPECT_FALSE(DialogSelectRadio(kAttackerPid, victim_dlg, 11u));
    DialogInputEvent esc_ev{DialogInputKind::KeyDown, kVkEscape, 0u, 0, 0};
    EXPECT_FALSE(DialogDispatchInput(kAttackerPid, victim_dlg, esc_ev).handled);
    EXPECT_FALSE(EndDialogForCaller(kAttackerPid, victim_dlg, kIdCancel, nullptr));
    DialogStateSnapshot dss{};
    EXPECT_FALSE(QueryDialogStateForCaller(kAttackerPid, victim_dlg, &dss));
    DialogControlSnapshot dcs{};
    EXPECT_FALSE(QueryDialogControlForCaller(kAttackerPid, victim_dlg, 10u, &dcs));

    // --- Cross-PID Scrollbar Tamper Checks ---
    EXPECT_FALSE(SetScrollInfoForHwnd(kAttackerPid, kVictimHwnd, kSbVert, vsb, kAttackerTid, nullptr));
    EXPECT_FALSE(SetScrollInfoForHwnd(kAttackerPid, kVictimHwnd, kSbHorz, vsb, kAttackerTid, nullptr));
    EXPECT_FALSE(SetScrollInfoForHwnd(kAttackerPid, kAttackerHwnd, kSbVert, vsb, kVictimTid1, nullptr));
    ScrollBarInfo sbi{};
    EXPECT_FALSE(GetScrollInfoForHwnd(kAttackerPid, kVictimHwnd, kSbVert, &sbi, nullptr));
    EXPECT_FALSE(DispatchScrollActionForHwnd(kAttackerPid, kVictimHwnd, kSbVert, kSbPageDown, 0, nullptr));
    EXPECT_FALSE(BeginScrollDragForHwnd(kAttackerPid, kVictimHwnd, kSbVert, 10));
    EXPECT_FALSE(UpdateScrollDragForHwnd(kAttackerPid, kVictimHwnd, kSbVert, 50, nullptr));
    EXPECT_FALSE(EndScrollDragForHwnd(kAttackerPid, kVictimHwnd, kSbVert, 50, nullptr));

    // --- Cross-PID ThreadQueueRouter Tamper Checks ---
    EXPECT_FALSE(RegisterGuiThreadForCaller(kAttackerPid, kVictimTid1));
    EXPECT_FALSE(UnregisterGuiThreadForCaller(kAttackerPid, kVictimTid1));
    EXPECT_FALSE(PostThreadMessageForCaller(kAttackerPid, kVictimTid1, kVictimHwnd, kWmCommand, 999u, 0u));
    QueuedMsg qm{};
    EXPECT_FALSE(PeekThreadMessageForCaller(kAttackerPid, kVictimTid1, &qm, 0u, 0u, 0u, kPmRemove));
    EXPECT_EQ(GetThreadMessageForCaller(kAttackerPid, kVictimTid1, &qm, 0u, 0u, 0u), GetMessageResult::Error);
    EXPECT_FALSE(AttachThreadInputForCaller(kAttackerPid, kAttackerTid, kVictimTid1, true));
    EXPECT_FALSE(AttachThreadInputForCaller(kAttackerPid, kVictimTid1, kVictimTid2, false));
    EXPECT_FALSE(AreThreadsAttachedForCaller(kAttackerPid, kVictimTid1, kVictimTid2));
    EXPECT_FALSE(SetFocusWindowForCaller(kAttackerPid, kVictimTid1, kAttackerHwnd));
    EXPECT_EQ(GetFocusWindowForCaller(kAttackerPid, kVictimTid1), kHwndInvalid);

    // Verify victim state remained 100% untouched after all tamper attempts.
    EXPECT_TRUE(QueryMenuItemForCaller(kVictimPid, victim_menu, 401u, &mis));
    EXPECT_FALSE(mis.disabled);
    EXPECT_FALSE(mis.checked);
    EXPECT_TRUE(QueryDialogStateForCaller(kVictimPid, victim_dlg, &dss));
    EXPECT_TRUE(dss.active);
    EXPECT_TRUE(GetScrollInfoForHwnd(kVictimPid, kVictimHwnd, kSbVert, &sbi, nullptr));
    EXPECT_EQ(sbi.pos, 10);
    EXPECT_TRUE(AreThreadsAttachedForCaller(kVictimPid, kVictimTid1, kVictimTid2));
    EXPECT_EQ(GetFocusWindowForCaller(kVictimPid, kVictimTid2), kVictimHwnd);
}

// ---------------------------------------------------------------------------
// 5. ControlsCleanupProcess Leak-Free Teardown & Slot Recycling
// ---------------------------------------------------------------------------

void TestCleanupProcessLeakFreeTeardown()
{
    auto reg = std::make_unique<ControlsDispatchRegistry>();
    reg->Reset();

    constexpr u64 kPid1 = 701u;
    constexpr u64 kPid2 = 702u;

    EXPECT_TRUE(reg->RegisterGuiThreadForCaller(kPid1, 7101u));
    EXPECT_TRUE(reg->RegisterGuiThreadForCaller(kPid1, 7102u));
    EXPECT_TRUE(reg->RegisterGuiThreadForCaller(kPid2, 7201u));

    const u64 m1 = reg->CreateMenuForCaller(kPid1);
    const u64 p1 = reg->CreatePopupMenuForCaller(kPid1);
    const u64 m2 = reg->CreateMenuForCaller(kPid2);
    EXPECT_NE(m1, kInvalidControlHandle);
    EXPECT_NE(p1, kInvalidControlHandle);
    EXPECT_NE(m2, kInvalidControlHandle);
    EXPECT_TRUE(reg->SetMenuForHwnd(kPid1, 0x7001u, m1, 7101u));
    EXPECT_TRUE(reg->SetMenuForHwnd(kPid2, 0x7002u, m2, 7201u));

    const DialogControlDesc dc[1] = {
        {static_cast<u32>(kIdOk), DialogControlKind::Button, "OK", Rect{0, 0, 50, 20},
         kCtrlVisible | kCtrlEnabled | kCtrlTabStop | kCtrlDefaultButton, 0u, -1},
    };
    BeginDialogParams d1p{0x7001u, 0x7101u, 7101u, dc, 1u, 0u, 0u};
    BeginDialogParams d2p{0x7002u, 0x7201u, 7201u, dc, 1u, 0u, 0u};
    const u64 d1 = reg->BeginModalDialogForCaller(kPid1, d1p);
    const u64 d2 = reg->BeginModalDialogForCaller(kPid2, d2p);
    EXPECT_NE(d1, kInvalidControlHandle);
    EXPECT_NE(d2, kInvalidControlHandle);

    ScrollBarInfo sb{};
    sb.min_pos = 0;
    sb.max_pos = 100;
    sb.page_size = 10u;
    sb.track_bounds = Rect{0, 0, 16, 100};
    EXPECT_TRUE(reg->SetScrollInfoForHwnd(kPid1, 0x7001u, kSbVert, sb, 7101u, nullptr));
    EXPECT_TRUE(reg->SetScrollInfoForHwnd(kPid1, 0x7001u, kSbHorz, sb, 7101u, nullptr));
    EXPECT_TRUE(reg->SetScrollInfoForHwnd(kPid2, 0x7002u, kSbVert, sb, 7201u, nullptr));

    // PID 0 cleanup is a safe no-op.
    ControlsCleanupSummary sum0{};
    EXPECT_EQ(reg->CleanupProcess(kInvalidPid, &sum0), 0u);
    EXPECT_EQ(sum0.Total(), 0u);

    // Reap PID 1: must remove 2 menus, 1 dialog, 2 scrollbars, 2 threads; leave PID 2 untouched.
    ControlsCleanupSummary sum1{};
    EXPECT_EQ(reg->CleanupProcess(kPid1, &sum1), 7u);
    EXPECT_EQ(sum1.menus_reaped, 2u);
    EXPECT_EQ(sum1.dialogs_reaped, 1u);
    EXPECT_EQ(sum1.scrollbars_reaped, 2u);
    EXPECT_EQ(sum1.threads_reaped, 2u);

    ControlsRegistryStats st = reg->Stats();
    EXPECT_EQ(st.active_menus, 1u);
    EXPECT_EQ(st.active_dialogs, 1u);
    EXPECT_EQ(st.active_scrollbars, 1u);
    EXPECT_EQ(st.active_threads, 1u);

    // PID 2's resources still work normally.
    EXPECT_TRUE(reg->DrawMenuBarForHwnd(kPid2, 0x7002u, nullptr, nullptr));
    DialogStateSnapshot d2s{};
    EXPECT_TRUE(reg->QueryDialogStateForCaller(kPid2, d2, &d2s));
    EXPECT_TRUE(d2s.active);

    // Reallocate into freed slots and verify stale PID 1 handles stay rejected (generation guard).
    const u64 m1_reused = reg->CreateMenuForCaller(kPid1);
    const u64 d1_reused =
        reg->BeginModalDialogForCaller(kPid1, BeginDialogParams{0x7001u, 0x7101u, kTidInvalid, dc, 1u, 0u, 0u});
    EXPECT_NE(m1_reused, kInvalidControlHandle);
    EXPECT_NE(m1_reused, m1);
    EXPECT_NE(d1_reused, kInvalidControlHandle);
    EXPECT_NE(d1_reused, d1);
    EXPECT_FALSE(reg->EnableMenuItemForCaller(kPid1, m1, 1u, true));
    EXPECT_FALSE(reg->EndDialogForCaller(kPid1, d1, kIdOk, nullptr));

    // Clean up both PIDs -> zero residue.
    (void)reg->CleanupProcess(kPid1, nullptr);
    (void)reg->CleanupProcess(kPid2, nullptr);
    st = reg->Stats();
    EXPECT_EQ(st.active_menus, 0u);
    EXPECT_EQ(st.active_dialogs, 0u);
    EXPECT_EQ(st.active_scrollbars, 0u);
    EXPECT_EQ(st.active_threads, 0u);

    // Global ControlsCleanupProcess multi-cycle recycling stress (24 cycles > all slot limits).
    ControlsDispatchReset();
    for (u32 iter = 0u; iter < 24u; ++iter)
    {
        const u64 pid = 900u + static_cast<u64>(iter);
        const u32 tid = 9000u + iter;
        const u64 hwnd = 0x9000u + static_cast<u64>(iter);
        EXPECT_TRUE(RegisterGuiThreadForCaller(pid, tid));
        const u64 mh = CreateMenuForCaller(pid);
        EXPECT_NE(mh, kInvalidControlHandle);
        EXPECT_TRUE(SetMenuForHwnd(pid, hwnd, mh, tid));
        BeginDialogParams dp{hwnd, hwnd + 0x100u, tid, dc, 1u, 0u, 0u};
        EXPECT_NE(BeginModalDialogForCaller(pid, dp), kInvalidControlHandle);
        EXPECT_TRUE(SetScrollInfoForHwnd(pid, hwnd, kSbVert, sb, tid, nullptr));

        ControlsCleanupSummary cycle_sum{};
        EXPECT_EQ(ControlsCleanupProcess(pid, &cycle_sum), 4u);
        EXPECT_EQ(cycle_sum.menus_reaped, 1u);
        EXPECT_EQ(cycle_sum.dialogs_reaped, 1u);
        EXPECT_EQ(cycle_sum.scrollbars_reaped, 1u);
        EXPECT_EQ(cycle_sum.threads_reaped, 1u);
    }
    const ControlsRegistryStats final_st = ControlsDispatchStats();
    EXPECT_EQ(final_st.active_menus, 0u);
    EXPECT_EQ(final_st.active_dialogs, 0u);
    EXPECT_EQ(final_st.active_scrollbars, 0u);
    EXPECT_EQ(final_st.active_threads, 0u);
}

// ---------------------------------------------------------------------------
// 6. Boot-Time ControlsDispatchSelfTest() Verdict Check
// ---------------------------------------------------------------------------

void TestControlsDispatchSelfTest()
{
    g_crypto_serial.clear();
    ControlsDispatchSelfTest();

    EXPECT_TRUE(g_crypto_serial.find("[controls-dispatch-selftest] PASS (") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);

    // Single-line output check.
    u32 newline_count = 0u;
    for (const char ch : g_crypto_serial)
    {
        if (ch == '\n')
        {
            ++newline_count;
        }
    }
    EXPECT_EQ(newline_count, 1u);
}

} // namespace

int main()
{
    TestMenuBarAttachEnableCheckTrackAndInput();
    TestModalDialogLifecycle();
    TestScrollBarVertHorzCtlAndDrag();
    TestCrossPidTamperRejectionEveryApi();
    TestCleanupProcessLeakFreeTeardown();
    TestControlsDispatchSelfTest();
    return ::duetos_host_test::finish_main("controls_dispatch_wave21");
}
