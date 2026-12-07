#pragma once

#include "util/types.h"

/*
 * DuetOS — Win32 UI control models & multi-thread message queue helpers (Wave 20 Track 7).
 *
 * Pure freestanding C++23 kernel-side state machines (zero heap allocation,
 * zero external runtime dependencies beyond `util/types.h`) covering:
 *   1. `WinMenuBar` + `AcceleratorEntry`: hierarchical Menu / Submenu / Item /
 *      Separator tree (`HMENU` handles), `&Mnemonic` extraction, layout &
 *      z-ordered hit-testing, keyboard arrow/mnemonic navigation, and
 *      `AcceleratorEntry` translation.
 *   2. `ModalDialogState`: modal dialog control registry (`Button`, `CheckBox`,
 *      `RadioButton`, `Edit`, `Label`, `ListBox`), `WS_TABSTOP`/`WS_GROUP`
 *      navigation, `DM_GETDEFID`/`DM_SETDEFID` default push-button, radio-group
 *      mutual exclusion, and `IDOK`/`IDCANCEL`/`EndDialog(result)` lifecycle.
 *   3. `ScrollBarInfo` + `ComputeScrollThumb`: proportional scrollbar thumb
 *      geometry with zero-division-resistant degenerate handling, line/page
 *      stepping, and pointer drag tracking (`SB_THUMBTRACK`/`SB_THUMBPOSITION`).
 *   4. `ThreadQueueRouter`: per-thread message queues (`PostThreadMessage` /
 *      `PeekMessage` / `GetMessage`), strict priority delivery
 *      (`QS_SENDMESSAGE` > `QS_POSTMESSAGE` > `QS_PAINT` > `QS_TIMER`), and
 *      cycle-free `AttachThreadInput` foreground/focus/capture sharing.
 *   5. `Win32ControlsSelfTest()`: boot-time self-test entry point.
 *
 * Stack discipline: `WinMenuBar`, `ModalDialogState`, and `ThreadQueueRouter`
 * hold bounded fixed tables (several KiB each). Do NOT place them as kernel
 * stack locals; store them in static/BSS or heap-allocated subsystem structs.
 */

namespace duetos::subsystems::win32::controls
{

// ---------------------------------------------------------------------------
// Shared geometry & Win32 virtual-key / modifier constants
// ---------------------------------------------------------------------------

inline constexpr u16 kVkTab = 0x09u;
inline constexpr u16 kVkReturn = 0x0Du;
inline constexpr u16 kVkEscape = 0x1Bu;
inline constexpr u16 kVkSpace = 0x20u;
inline constexpr u16 kVkLeft = 0x25u;
inline constexpr u16 kVkUp = 0x26u;
inline constexpr u16 kVkRight = 0x27u;
inline constexpr u16 kVkDown = 0x28u;

// Win32-compatible accelerator modifier bits (FSHIFT / FCONTROL / FALT).
inline constexpr u8 kAccelShift = 0x04u;
inline constexpr u8 kAccelCtrl = 0x08u;
inline constexpr u8 kAccelAlt = 0x10u;

struct Rect
{
    i32 x = 0;
    i32 y = 0;
    i32 w = 0;
    i32 h = 0;

    [[nodiscard]] constexpr bool IsEmpty() const noexcept { return w <= 0 || h <= 0; }

    [[nodiscard]] constexpr bool Contains(i32 px, i32 py) const noexcept
    {
        if (w <= 0 || h <= 0)
        {
            return false;
        }
        const i64 x1 = static_cast<i64>(x) + static_cast<i64>(w);
        const i64 y1 = static_cast<i64>(y) + static_cast<i64>(h);
        return static_cast<i64>(px) >= static_cast<i64>(x) && static_cast<i64>(px) < x1 &&
               static_cast<i64>(py) >= static_cast<i64>(y) && static_cast<i64>(py) < y1;
    }
};

// ---------------------------------------------------------------------------
// 1. Win32 Menubar & Accelerator Tree
// ---------------------------------------------------------------------------

inline constexpr u32 kMaxMenus = 16u;
inline constexpr u32 kMaxMenuItems = 64u;
inline constexpr u32 kMaxMenuLabelLen = 48u;
inline constexpr u32 kMaxMenuDepth = 4u;
inline constexpr u32 kMaxAccelerators = 64u;

inline constexpr u32 kHmenuInvalid = 0u;
inline constexpr u32 kMenuItemInvalid = 0xFFFFFFFFu;
inline constexpr u8 kMnemonicPosNone = 0xFFu;

// Win32 MF_* menu item flags.
inline constexpr u32 kMfEnabled = 0x0000u;
inline constexpr u32 kMfGrayed = 0x0001u;
inline constexpr u32 kMfDisabled = 0x0002u;
inline constexpr u32 kMfChecked = 0x0008u;
inline constexpr u32 kMfPopup = 0x0010u;
inline constexpr u32 kMfSeparator = 0x0800u;

enum class MenuNodeKind : u8
{
    Menu = 0,
    Submenu = 1,
    Item = 2,
    Separator = 3,
};

struct MenuMetrics
{
    i32 bar_x = 0;
    i32 bar_y = 0;
    i32 bar_w = 640;
    i32 bar_h = 24;
    i32 char_w = 8;
    i32 bar_item_pad_x = 12;
    i32 popup_item_h = 22;
    i32 popup_sep_h = 8;
    i32 popup_min_w = 140;
    i32 popup_pad_x = 24;
    i32 popup_border = 2;
};

struct MenuContainer
{
    u32 hmenu = kHmenuInvalid;
    MenuNodeKind kind = MenuNodeKind::Menu;
    u32 parent_hmenu = kHmenuInvalid;
    u32 parent_item_index = kMenuItemInvalid;
    Rect popup_rect{};
    bool in_use = false;
};

struct MenuItemNode
{
    u32 owner_hmenu = kHmenuInvalid;
    MenuNodeKind kind = MenuNodeKind::Item;
    u32 cmd_id = 0u;
    u32 submenu_hmenu = kHmenuInvalid;
    u32 flags = kMfEnabled;
    char display_label[kMaxMenuLabelLen] = {};
    char mnemonic = '\0';
    u8 mnemonic_pos = kMnemonicPosNone;
    bool in_use = false;
    Rect bounds{};

    [[nodiscard]] constexpr bool IsDisabled() const noexcept { return (flags & (kMfGrayed | kMfDisabled)) != 0u; }

    [[nodiscard]] constexpr bool IsChecked() const noexcept { return (flags & kMfChecked) != 0u; }

    [[nodiscard]] constexpr bool IsSelectable() const noexcept
    {
        return in_use && kind != MenuNodeKind::Separator && !IsDisabled();
    }
};

struct MenuHitResult
{
    bool hit = false;
    u32 hmenu = kHmenuInvalid;
    u32 item_index = kMenuItemInvalid;
    u32 cmd_id = 0u;
    MenuNodeKind kind = MenuNodeKind::Item;
    bool is_selectable = false;
    bool in_menubar = false;
};

struct MenuNavResult
{
    bool handled = false;
    bool activated = false;
    u32 cmd_id = 0u;
    bool closed = false;
};

struct AcceleratorEntry
{
    u8 modifiers = 0u;
    u16 vkey = 0u;
    u32 cmd_id = 0u;
};

/// Parse an ASCII/UTF-8 Win32 menu label, stripping single `&` mnemonic markers
/// and unescaping `&&` into a literal `&`. Extracts the first mnemonic as an
/// uppercase ASCII character (or `'\0'` if none) and its display byte offset.
void ExtractMnemonic(const char* raw_label, char* out_display, u32 out_cap, char* out_mnemonic,
                     u8* out_mnemonic_pos) noexcept;

class WinMenuBar
{
  public:
    void Reset() noexcept;

    u32 CreateMenuBar() noexcept;
    u32 CreatePopupMenu() noexcept;

    bool AppendItem(u32 owner_hmenu, u32 cmd_id, const char* label, u32 flags = kMfEnabled,
                    u32* out_index = nullptr) noexcept;
    bool AppendSubmenu(u32 owner_hmenu, u32 submenu_hmenu, const char* label, u32 flags = kMfEnabled,
                       u32* out_index = nullptr) noexcept;
    bool AppendSeparator(u32 owner_hmenu, u32* out_index = nullptr) noexcept;

    bool SetItemFlags(u32 item_index, u32 flags) noexcept;
    bool EnableItem(u32 cmd_id, bool enabled) noexcept;
    bool CheckItem(u32 cmd_id, bool checked) noexcept;

    void SetMetrics(const MenuMetrics& metrics) noexcept;
    void Layout() noexcept;

    bool OpenMenuAt(u32 bar_item_index) noexcept;
    bool OpenSubmenuAt(u32 item_index) noexcept;
    void CloseAll() noexcept;

    [[nodiscard]] MenuHitResult HitTest(i32 px, i32 py) const noexcept;
    MenuNavResult HandleClick(i32 px, i32 py) noexcept;
    MenuNavResult HandleKeyDown(u16 vkey, u8 modifiers) noexcept;

    [[nodiscard]] bool FindByMnemonic(u32 owner_hmenu, char key, u32* out_item_index) const noexcept;

    // Accelerator table bound to this menubar.
    bool AddAccelerator(u8 modifiers, u16 vkey, u32 cmd_id) noexcept;
    bool RemoveAccelerator(u8 modifiers, u16 vkey) noexcept;
    [[nodiscard]] bool TranslateAccelerator(u8 modifiers, u16 vkey, u32* out_cmd_id) const noexcept;
    [[nodiscard]] u32 AcceleratorCount() const noexcept { return accel_count_; }

    [[nodiscard]] u32 RootHmenu() const noexcept { return root_hmenu_; }
    [[nodiscard]] u32 MenuCount() const noexcept { return menu_count_; }
    [[nodiscard]] u32 ItemCount() const noexcept { return item_count_; }
    [[nodiscard]] bool IsMenuOpen() const noexcept { return open_depth_ > 0u; }
    [[nodiscard]] u32 OpenDepth() const noexcept { return open_depth_; }
    [[nodiscard]] u32 OpenMenuAtDepth(u32 depth) const noexcept;
    [[nodiscard]] u32 SelectedItem() const noexcept;
    [[nodiscard]] u32 ActiveBarItem() const noexcept { return active_bar_item_; }
    [[nodiscard]] const MenuContainer* FindMenu(u32 hmenu) const noexcept;
    [[nodiscard]] const MenuItemNode* GetItem(u32 item_index) const noexcept;
    [[nodiscard]] const MenuItemNode* FindItemByCommand(u32 cmd_id) const noexcept;

  private:
    [[nodiscard]] MenuContainer* FindMenuMut(u32 hmenu) noexcept;
    [[nodiscard]] bool WouldCreateMenuCycle(u32 owner_hmenu, u32 submenu_hmenu) const noexcept;
    [[nodiscard]] u32 FirstSelectableItem(u32 owner_hmenu) const noexcept;
    [[nodiscard]] u32 StepSelectableItem(u32 owner_hmenu, u32 current_item, bool forward) const noexcept;
    [[nodiscard]] u32 StepTopBarItem(u32 current_bar_item, bool forward) const noexcept;
    void LayoutPopupMenu(u32 hmenu, i32 anchor_x, i32 anchor_y) noexcept;

    MenuMetrics metrics_{};
    MenuContainer menus_[kMaxMenus]{};
    MenuItemNode items_[kMaxMenuItems]{};
    AcceleratorEntry accels_[kMaxAccelerators]{};

    u32 next_hmenu_ = 1u;
    u32 root_hmenu_ = kHmenuInvalid;
    u32 menu_count_ = 0u;
    u32 item_count_ = 0u;
    u32 accel_count_ = 0u;

    u32 active_bar_item_ = kMenuItemInvalid;
    u32 open_depth_ = 0u;
    u32 open_stack_[kMaxMenuDepth]{};
    u32 open_selected_[kMaxMenuDepth]{};
};

// ---------------------------------------------------------------------------
// 2. Modal Dialog Loop State Machine
// ---------------------------------------------------------------------------

inline constexpr u32 kMaxDialogControls = 32u;
inline constexpr u32 kMaxDialogTextLen = 48u;
inline constexpr u32 kDialogCtrlInvalid = 0xFFFFFFFFu;

// Standard Win32 dialog result / button IDs.
inline constexpr i32 kIdOk = 1;
inline constexpr i32 kIdCancel = 2;
inline constexpr i32 kIdAbort = 3;
inline constexpr i32 kIdRetry = 4;
inline constexpr i32 kIdIgnore = 5;
inline constexpr i32 kIdYes = 6;
inline constexpr i32 kIdNo = 7;

// Dialog control style flags.
inline constexpr u32 kCtrlVisible = 0x0001u;
inline constexpr u32 kCtrlEnabled = 0x0002u;
inline constexpr u32 kCtrlTabStop = 0x0004u;
inline constexpr u32 kCtrlGroup = 0x0008u;
inline constexpr u32 kCtrlDefaultButton = 0x0010u;

// Win32 DM_GETDEFID / DM_SETDEFID constants.
inline constexpr u32 kDmGetDefId = 0x0400u;
inline constexpr u32 kDmSetDefId = 0x0401u;
inline constexpr u32 kDcHasDefId = 0x534Bu;

enum class DialogControlKind : u8
{
    Button = 0,
    CheckBox = 1,
    RadioButton = 2,
    Edit = 3,
    Label = 4,
    ListBox = 5,
};

struct DialogControl
{
    u32 ctrl_id = 0u;
    DialogControlKind kind = DialogControlKind::Label;
    u32 flags = kCtrlVisible | kCtrlEnabled;
    Rect bounds{};
    bool checked = false;
    i32 list_selected = -1;
    u32 list_count = 0u;
    char text[kMaxDialogTextLen] = {};
    bool in_use = false;

    [[nodiscard]] constexpr bool IsInteractive() const noexcept
    {
        return in_use && (flags & kCtrlVisible) != 0u && (flags & kCtrlEnabled) != 0u &&
               kind != DialogControlKind::Label;
    }

    [[nodiscard]] constexpr bool IsTabStop() const noexcept { return IsInteractive() && (flags & kCtrlTabStop) != 0u; }
};

struct DialogEventResult
{
    bool handled = false;
    bool ended = false;
    i32 end_result = 0;
    u32 command_ctrl_id = 0u;
    u32 focused_ctrl_id = 0u;
};

class ModalDialogState
{
  public:
    void Reset() noexcept;

    bool AddControl(u32 ctrl_id, DialogControlKind kind, const char* text, Rect bounds, u32 flags,
                    u32* out_index = nullptr) noexcept;
    bool SetControlEnabled(u32 ctrl_id, bool enabled) noexcept;
    bool SetListBoxConfig(u32 ctrl_id, u32 item_count, i32 selected_index) noexcept;

    bool BeginModal(u32 owner_hwnd = 0u) noexcept;
    bool EndDialog(i32 result) noexcept;

    [[nodiscard]] u32 GetDefId() const noexcept;
    [[nodiscard]] u32 DefaultControlId() const noexcept { return default_ctrl_id_; }
    bool SetDefId(u32 ctrl_id) noexcept;

    [[nodiscard]] u32 FocusedControlId() const noexcept;
    [[nodiscard]] u32 FocusedIndex() const noexcept { return focus_index_; }
    bool SetFocusById(u32 ctrl_id) noexcept;
    bool AdvanceFocus(bool reverse) noexcept;

    bool SelectRadio(u32 ctrl_id) noexcept;
    bool ToggleCheckBox(u32 ctrl_id) noexcept;

    DialogEventResult HandleKeyDown(u16 vkey, u8 modifiers) noexcept;
    DialogEventResult HandleClick(i32 px, i32 py) noexcept;

    [[nodiscard]] bool IsActive() const noexcept { return active_; }
    [[nodiscard]] bool HasEnded() const noexcept { return ended_; }
    [[nodiscard]] i32 EndResult() const noexcept { return end_result_; }
    [[nodiscard]] u32 OwnerHwnd() const noexcept { return owner_hwnd_; }
    [[nodiscard]] u32 ControlCount() const noexcept { return control_count_; }
    [[nodiscard]] const DialogControl* FindControl(u32 ctrl_id) const noexcept;
    [[nodiscard]] DialogControl* FindControlMut(u32 ctrl_id) noexcept;
    [[nodiscard]] const DialogControl* GetControl(u32 index) const noexcept;

  private:
    void FindGroupBounds(u32 index, u32* out_start, u32* out_end) const noexcept;
    [[nodiscard]] u32 FindIndexById(u32 ctrl_id) const noexcept;
    [[nodiscard]] u32 FirstFocusableIndex() const noexcept;
    bool CycleGroupArrow(bool next) noexcept;
    DialogEventResult ActivateButton(u32 index) noexcept;

    DialogControl controls_[kMaxDialogControls]{};
    u32 control_count_ = 0u;
    u32 focus_index_ = kDialogCtrlInvalid;
    u32 default_ctrl_id_ = 0u;
    u32 owner_hwnd_ = 0u;
    bool active_ = false;
    bool ended_ = false;
    i32 end_result_ = 0;
};

// ---------------------------------------------------------------------------
// 3. Scrollbar Geometry & Tracking Math
// ---------------------------------------------------------------------------

inline constexpr u32 kSbLineUp = 0u;
inline constexpr u32 kSbLineDown = 1u;
inline constexpr u32 kSbPageUp = 2u;
inline constexpr u32 kSbPageDown = 3u;
inline constexpr u32 kSbThumbPosition = 4u;
inline constexpr u32 kSbThumbTrack = 5u;
inline constexpr u32 kSbTop = 6u;
inline constexpr u32 kSbBottom = 7u;
inline constexpr u32 kSbEndScroll = 8u;

inline constexpr i32 kDefaultMinThumbPx = 16;

enum class ScrollOrientation : u8
{
    Vertical = 0,
    Horizontal = 1,
};

struct ScrollBarInfo
{
    i32 min_pos = 0;
    i32 max_pos = 100;
    u32 page_size = 10u;
    i32 pos = 0;
    i32 line_step = 1;
    i32 min_thumb_px = kDefaultMinThumbPx;
    ScrollOrientation orientation = ScrollOrientation::Vertical;
    Rect track_bounds{};
};

struct ScrollThumbGeometry
{
    Rect thumb_rect{};
    i32 thumb_offset = 0;
    i32 thumb_size = 0;
    i32 track_travel = 0;
    i32 min_scroll_pos = 0;
    i32 max_scroll_pos = 0;
    i32 clamped_pos = 0;
    bool enabled = false;
};

struct ScrollDragSession
{
    bool active = false;
    i32 anchor_px = 0;
    i32 anchor_pos = 0;
    i32 track_pos = 0;
};

struct ScrollActionResult
{
    u32 sb_code = kSbEndScroll;
    i32 new_pos = 0;
    bool changed = false;
};

[[nodiscard]] ScrollThumbGeometry ComputeScrollThumb(const ScrollBarInfo& info) noexcept;
ScrollActionResult ApplyScrollCommand(ScrollBarInfo& info, u32 sb_code, i32 thumb_arg = 0) noexcept;
bool BeginScrollDrag(const ScrollBarInfo& info, ScrollDragSession& session, i32 pointer_axis_px) noexcept;
ScrollActionResult UpdateScrollDrag(ScrollBarInfo& info, ScrollDragSession& session, i32 pointer_axis_px) noexcept;
ScrollActionResult EndScrollDrag(ScrollBarInfo& info, ScrollDragSession& session, i32 pointer_axis_px) noexcept;

// ---------------------------------------------------------------------------
// 4. Multi-Thread Message Queue Routing
// ---------------------------------------------------------------------------

inline constexpr u32 kMaxThreads = 16u;
inline constexpr u32 kMaxQueueMsgs = 64u;
inline constexpr u32 kMaxSendMsgs = 16u;

inline constexpr u32 kTidInvalid = 0u;
inline constexpr u64 kHwndInvalid = 0u;
inline constexpr u32 kThreadSlotInvalid = 0xFFFFFFFFu;

// Win32 QS_* queue status masks.
inline constexpr u32 kQsPostMessage = 0x0008u;
inline constexpr u32 kQsTimer = 0x0010u;
inline constexpr u32 kQsPaint = 0x0020u;
inline constexpr u32 kQsSendMessage = 0x0040u;
inline constexpr u32 kQsAllEvents = kQsSendMessage | kQsPostMessage | kQsPaint | kQsTimer;

// Win32 PM_* PeekMessage flags.
inline constexpr u32 kPmNoRemove = 0x0000u;
inline constexpr u32 kPmRemove = 0x0001u;

// Standard Win32 message IDs synthesized or handled specially by queue routing.
inline constexpr u32 kWmPaint = 0x000Fu;
inline constexpr u32 kWmQuit = 0x0012u;
inline constexpr u32 kWmTimer = 0x0113u;

enum class GetMessageResult : i32
{
    Error = -1,
    Empty = 0,
    Message = 1,
    Quit = 2,
};

struct QueuedMsg
{
    u64 hwnd = kHwndInvalid;
    u32 msg = 0u;
    u64 wparam = 0u;
    u64 lparam = 0u;
    u32 sender_tid = kTidInvalid;
    u32 qs_kind = kQsPostMessage;
};

struct ThreadInputState
{
    u64 foreground_hwnd = kHwndInvalid;
    u64 focus_hwnd = kHwndInvalid;
    u64 capture_hwnd = kHwndInvalid;
};

class ThreadQueueRouter
{
  public:
    void Reset() noexcept;

    bool RegisterThread(u32 tid) noexcept;
    bool UnregisterThread(u32 tid) noexcept;
    [[nodiscard]] bool HasThread(u32 tid) const noexcept;
    [[nodiscard]] u32 ThreadCount() const noexcept { return thread_count_; }

    // Priority delivery queues: QS_SENDMESSAGE > QS_POSTMESSAGE > QS_PAINT > QS_TIMER.
    bool SendThreadMessage(u32 target_tid, u32 sender_tid, u64 hwnd, u32 msg, u64 wparam, u64 lparam) noexcept;
    bool PostThreadMessage(u32 target_tid, u64 hwnd, u32 msg, u64 wparam, u64 lparam) noexcept;
    bool SignalPaint(u32 target_tid, u64 hwnd) noexcept;
    bool SignalTimer(u32 target_tid, u64 hwnd, u64 timer_id, u64 tick = 0u) noexcept;

    bool PeekMessage(u32 tid, QueuedMsg* out_msg, u64 hwnd_filter = 0u, u32 msg_min = 0u, u32 msg_max = 0u,
                     u32 remove_flags = kPmNoRemove) noexcept;
    GetMessageResult GetMessage(u32 tid, QueuedMsg* out_msg, u64 hwnd_filter = 0u, u32 msg_min = 0u,
                                u32 msg_max = 0u) noexcept;

    [[nodiscard]] u32 GetQueueStatus(u32 tid) const noexcept;
    [[nodiscard]] u32 SentCount(u32 tid) const noexcept;
    [[nodiscard]] u32 PostedCount(u32 tid) const noexcept;

    // Cycle-free AttachThreadInput shared foreground/focus/capture routing.
    bool AttachThreadInput(u32 tid_from, u32 tid_to, bool attach) noexcept;
    [[nodiscard]] bool AreThreadsAttached(u32 tid_a, u32 tid_b) const noexcept;
    [[nodiscard]] u32 InputGroupRoot(u32 tid) const noexcept;

    bool SetForegroundWindow(u32 tid, u64 hwnd) noexcept;
    [[nodiscard]] u64 GetForegroundWindow(u32 tid) const noexcept;
    bool SetFocusWindow(u32 tid, u64 hwnd) noexcept;
    [[nodiscard]] u64 GetFocusWindow(u32 tid) const noexcept;
    bool SetCaptureWindow(u32 tid, u64 hwnd) noexcept;
    [[nodiscard]] u64 GetCaptureWindow(u32 tid) const noexcept;
    bool ReleaseCapture(u32 tid) noexcept;

  private:
    struct ThreadSlot
    {
        u32 tid = kTidInvalid;
        bool in_use = false;
        u32 attach_parent = kThreadSlotInvalid;
        ThreadInputState input_state{};

        QueuedMsg send_ring[kMaxSendMsgs]{};
        u32 send_head = 0u;
        u32 send_count = 0u;

        QueuedMsg post_ring[kMaxQueueMsgs]{};
        u32 post_head = 0u;
        u32 post_count = 0u;

        bool paint_pending = false;
        u64 paint_hwnd = kHwndInvalid;

        bool timer_pending = false;
        u64 timer_hwnd = kHwndInvalid;
        u64 timer_id = 0u;
        u64 timer_tick = 0u;
    };

    [[nodiscard]] u32 FindSlot(u32 tid) const noexcept;
    [[nodiscard]] u32 ResolveRootSlot(u32 slot) const noexcept;
    [[nodiscard]] bool IsReachable(u32 start_slot, u32 target_slot) const noexcept;

    ThreadSlot slots_[kMaxThreads]{};
    u32 thread_count_ = 0u;
};

// ---------------------------------------------------------------------------
// 5. Boot-Time Self-Test Entry Point
// ---------------------------------------------------------------------------

void Win32ControlsSelfTest();

} // namespace duetos::subsystems::win32::controls
