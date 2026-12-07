#pragma once

#include "subsystems/win32/win32_controls.h"
#include "util/types.h"

/*
 * DuetOS — Win32 user32 Controls Kernel Dispatch Layer (Wave 21 Track 7).
 *
 * Bounded, PID-owned kernel registry layered over `duetos::subsystems::win32::controls`:
 *   1. Menubar & popup binding per `(owner_pid, hwnd)` (`kMaxAttachedMenuBars = 16`):
 *      CreateMenu, CreatePopupMenu, AppendMenuItem (item/submenu/separator),
 *      SetMenu, DrawMenuBar, EnableMenuItem, CheckMenuItem, TrackPopupMenu
 *      (emitting `WM_COMMAND` via `ThreadQueueRouter`), plus mouse/key dispatch.
 *   2. Modal dialog dispatch per `(owner_pid, owner_hwnd)` (`kMaxModalDialogs = 8`):
 *      BeginModalDialog (control setup, initial focus, `WM_INITDIALOG` delivery),
 *      `DM_GETDEFID`/`DM_SETDEFID`, checkbox/radio helpers, input routing
 *      (Tab/Shift+Tab/Enter/Esc/Space/arrows/click, `WM_COMMAND` queuing, clean
 *      close on `IDOK`/`IDCANCEL`), and explicit `EndDialog`.
 *   3. Per-window scrollbar dispatch (`SB_HORZ`, `SB_VERT`, `SB_CTL`):
 *      SetScrollInfo/GetScrollInfo, line/page/thumb actions emitting
 *      `WM_VSCROLL`/`WM_HSCROLL` with packed `(pos << 16) | sb_code`, and
 *      pointer drag tracking (`SB_THUMBTRACK`/`SB_THUMBPOSITION`).
 *   4. Per-PID `ThreadQueueRouter` security wrappers (`RegisterGuiThread`,
 *      `PostThreadMessage`, `PeekThreadMessage`, `GetThreadMessage`,
 *      `AttachThreadInput`) enforcing strict same-PID isolation.
 *   5. `ControlsCleanupProcess(pid)` reaping all menus, dialogs, scrollbars,
 *      and GUI threads owned by an exiting process.
 *
 * Stack & concurrency discipline:
 *   - `ControlsDispatchRegistry` holds bounded fixed tables (~185 KiB). NEVER
 *     place it on a kernel stack; store it in static BSS or caller heap storage.
 *   - All global `*ForCaller` / `*ForHwnd` / `ControlsCleanupProcess` wrappers
 *     guard the global static BSS registry with a spinlock and NEVER log,
 *     write serial, or fire probes while holding the lock.
 */

namespace duetos::subsystems::win32::controls
{

// ---------------------------------------------------------------------------
// Bounded Registry Capacities & Sentinel Values
// ---------------------------------------------------------------------------

inline constexpr u32 kMaxAttachedMenuBars = 16u;
inline constexpr u32 kMaxModalDialogs = 8u;
inline constexpr u32 kMaxScrollBars = 32u;
inline constexpr u32 kMaxGuiThreads = kMaxThreads;
inline constexpr u32 kMaxPopupKeySteps = 8u;

inline constexpr u64 kInvalidPid = 0u;
inline constexpr u64 kInvalidControlHandle = 0u;

// Win32 message IDs emitted by kernel controls dispatch.
inline constexpr u32 kWmInitDialog = 0x0110u;
inline constexpr u32 kWmCommand = 0x0111u;
inline constexpr u32 kWmHScroll = 0x0114u;
inline constexpr u32 kWmVScroll = 0x0115u;

// Win32 scrollbar target selectors (SB_*).
inline constexpr u32 kSbHorz = 0u;
inline constexpr u32 kSbVert = 1u;
inline constexpr u32 kSbCtl = 2u;

// Win32 TrackPopupMenu flags (TPM_*).
inline constexpr u32 kTpmLeftAlign = 0x0000u;
inline constexpr u32 kTpmNonotify = 0x0080u;
inline constexpr u32 kTpmReturnCmd = 0x0100u;

// Win32 WM_VSCROLL / WM_HSCROLL wParam packing helpers: (pos << 16) | sb_code.
[[nodiscard]] constexpr u64 PackScrollWParam(u32 sb_code, i32 pos) noexcept
{
    const u64 pos16 = static_cast<u64>(static_cast<u16>(pos));
    const u64 code16 = static_cast<u64>(sb_code & 0xFFFFu);
    return (pos16 << 16u) | code16;
}

[[nodiscard]] constexpr u32 UnpackScrollCode(u64 wparam) noexcept
{
    return static_cast<u32>(wparam & 0xFFFFu);
}

[[nodiscard]] constexpr i16 UnpackScrollPos(u64 wparam) noexcept
{
    return static_cast<i16>(static_cast<u16>((wparam >> 16u) & 0xFFFFu));
}

// ---------------------------------------------------------------------------
// Dispatch Parameter & Snapshot Structs (small PODs safe on kernel stack)
// ---------------------------------------------------------------------------

struct MenuBarLayoutSnapshot
{
    Rect bar_rect{};
    u32 root_hmenu = kHmenuInvalid;
    u32 menu_count = 0u;
    u32 item_count = 0u;
    u32 open_depth = 0u;
    u32 draw_generation = 0u;
    bool open = false;
};

struct MenuItemSnapshot
{
    bool found = false;
    u32 cmd_id = 0u;
    u32 flags = 0u;
    MenuNodeKind kind = MenuNodeKind::Item;
    Rect bounds{};
    bool disabled = false;
    bool checked = false;
    bool selectable = false;
    char display_label[kMaxMenuLabelLen] = {};
    char mnemonic = '\0';
};

enum class PopupSelectionMode : u8
{
    Cancel = 0,
    ClickPoint = 1,
    KeySequence = 2,
    CommandId = 3,
};

struct PopupKeyStep
{
    u16 vkey = 0u;
    u8 modifiers = 0u;
};

struct TrackPopupParams
{
    u64 hwnd = kHwndInvalid;
    u32 target_tid = kTidInvalid;
    u32 flags = kTpmLeftAlign;
    i32 anchor_x = 0;
    i32 anchor_y = 0;
    PopupSelectionMode mode = PopupSelectionMode::Cancel;
    i32 click_x = 0;
    i32 click_y = 0;
    u32 select_cmd_id = 0u;
    PopupKeyStep keys[kMaxPopupKeySteps]{};
    u32 key_count = 0u;
};

struct DialogControlDesc
{
    u32 ctrl_id = 0u;
    DialogControlKind kind = DialogControlKind::Label;
    const char* text = nullptr;
    Rect bounds{};
    u32 flags = kCtrlVisible | kCtrlEnabled;
    u32 list_item_count = 0u;
    i32 list_selected = -1;
};

struct BeginDialogParams
{
    u64 owner_hwnd = kHwndInvalid;
    u64 dialog_hwnd = kHwndInvalid;
    u32 target_tid = kTidInvalid;
    const DialogControlDesc* controls = nullptr;
    u32 control_count = 0u;
    u32 default_ctrl_id = 0u;
    u64 init_lparam = 0u;
    bool pid_scoped_hwnd = false;
    u32 max_dialogs_for_pid = 0u;
};

enum class DialogInputKind : u8
{
    KeyDown = 0,
    Click = 1,
};

struct DialogInputEvent
{
    DialogInputKind kind = DialogInputKind::KeyDown;
    u16 vkey = 0u;
    u8 modifiers = 0u;
    i32 click_x = 0;
    i32 click_y = 0;
};

struct DialogStateSnapshot
{
    bool active = false;
    bool init_dispatched = false;
    u64 owner_hwnd = kHwndInvalid;
    u64 dialog_hwnd = kHwndInvalid;
    u32 control_count = 0u;
    u32 focused_ctrl_id = 0u;
    u32 default_ctrl_id = 0u;
    u32 def_id_word = 0u;
};

struct DialogControlSnapshot
{
    bool found = false;
    u32 ctrl_id = 0u;
    DialogControlKind kind = DialogControlKind::Label;
    u32 flags = 0u;
    bool checked = false;
    i32 list_selected = -1;
    u32 list_count = 0u;
};

struct ControlsCleanupSummary
{
    u32 menus_reaped = 0u;
    u32 dialogs_reaped = 0u;
    u32 scrollbars_reaped = 0u;
    u32 threads_reaped = 0u;

    [[nodiscard]] constexpr u32 Total() const noexcept
    {
        return menus_reaped + dialogs_reaped + scrollbars_reaped + threads_reaped;
    }
};

struct ControlsRegistryStats
{
    u32 active_menus = 0u;
    u32 active_dialogs = 0u;
    u32 active_scrollbars = 0u;
    u32 active_threads = 0u;
};

// ---------------------------------------------------------------------------
// Bounded PID-Owned Controls Dispatch Registry (BSS / caller storage ONLY)
// ---------------------------------------------------------------------------

class ControlsDispatchRegistry
{
  public:
    void Reset() noexcept;

    // 1. Menubar & Popup Dispatch
    u64 CreateMenuForCaller(u64 owner_pid, u32 max_menus_for_pid = 0u) noexcept;
    u64 CreatePopupMenuForCaller(u64 owner_pid, u64 parent_menu = kInvalidControlHandle,
                                 u32 max_menus_for_pid = 0u) noexcept;
    bool DestroyMenuForCaller(u64 owner_pid, u64 menu_handle) noexcept;
    bool AppendMenuItemForCaller(u64 owner_pid, u64 menu_handle, u64 cmd_or_submenu, const char* label,
                                 u32 flags = kMfEnabled, u32* out_item_index = nullptr,
                                 u64* out_submenu_handle = nullptr) noexcept;
    bool SetMenuForHwnd(u64 owner_pid, u64 hwnd, u64 menu_handle, u32 target_tid = kTidInvalid,
                        bool pid_scoped_hwnd = false) noexcept;
    bool DrawMenuBarForHwnd(u64 owner_pid, u64 hwnd, const MenuMetrics* metrics_opt = nullptr,
                            MenuBarLayoutSnapshot* out_snapshot = nullptr) noexcept;
    bool EnableMenuItemForCaller(u64 owner_pid, u64 menu_handle, u32 cmd_id, bool enabled) noexcept;
    bool CheckMenuItemForCaller(u64 owner_pid, u64 menu_handle, u32 cmd_id, bool checked) noexcept;
    bool AddMenuAcceleratorForCaller(u64 owner_pid, u64 menu_handle, u8 modifiers, u16 vkey, u32 cmd_id) noexcept;
    [[nodiscard]] bool ValidatePopupMenuForCaller(u64 owner_pid, u64 popup_menu,
                                                  u32 target_tid = kTidInvalid) const noexcept;
    u32 TrackPopupMenuForCaller(u64 owner_pid, u64 popup_menu, const TrackPopupParams& params) noexcept;
    MenuNavResult MenuMouseClickForHwnd(u64 owner_pid, u64 hwnd, i32 px, i32 py) noexcept;
    MenuNavResult MenuKeyDownForHwnd(u64 owner_pid, u64 hwnd, u16 vkey, u8 modifiers) noexcept;
    [[nodiscard]] bool QueryMenuItemForCaller(u64 owner_pid, u64 menu_handle, u32 cmd_id,
                                              MenuItemSnapshot* out_item) const noexcept;
    [[nodiscard]] bool QueryMenuItemByIndexForCaller(u64 owner_pid, u64 menu_handle, u32 item_index,
                                                     MenuItemSnapshot* out_item) const noexcept;

    // 2. Modal Dialog Dispatch
    u64 BeginModalDialogForCaller(u64 owner_pid, const BeginDialogParams& params) noexcept;
    bool DialogSendControlMsg(u64 owner_pid, u64 dialog_handle, u32 msg, u64 wparam, u64 lparam,
                              u64* out_result = nullptr) noexcept;
    bool DialogToggleCheckBox(u64 owner_pid, u64 dialog_handle, u32 ctrl_id, bool* out_checked = nullptr) noexcept;
    bool DialogSelectRadio(u64 owner_pid, u64 dialog_handle, u32 ctrl_id) noexcept;
    bool DialogSetCheckStateForCaller(u64 owner_pid, u64 dialog_handle, u32 ctrl_id, bool want_checked,
                                      bool* out_checked = nullptr) noexcept;
    bool DialogClickButtonForCaller(u64 owner_pid, u64 dialog_handle, u32 ctrl_id,
                                    bool* out_checked = nullptr) noexcept;
    DialogEventResult DialogDispatchInput(u64 owner_pid, u64 dialog_handle, const DialogInputEvent& ev) noexcept;
    bool EndDialogForCaller(u64 owner_pid, u64 dialog_handle, i32 result, i32* out_result = nullptr) noexcept;
    [[nodiscard]] bool QueryDialogStateForCaller(u64 owner_pid, u64 dialog_handle,
                                                 DialogStateSnapshot* out_state) const noexcept;
    [[nodiscard]] bool QueryDialogControlForCaller(u64 owner_pid, u64 dialog_handle, u32 ctrl_id,
                                                   DialogControlSnapshot* out_ctrl) const noexcept;

    // 3. Per-Window Scrollbar Dispatch (SB_HORZ / SB_VERT / SB_CTL)
    bool SetScrollInfoForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, const ScrollBarInfo& info,
                              u32 target_tid = kTidInvalid, ScrollThumbGeometry* out_geom = nullptr,
                              bool pid_scoped_hwnd = false, u32 max_scrollbars_for_pid = 0u) noexcept;
    [[nodiscard]] bool GetScrollInfoForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, ScrollBarInfo* out_info,
                                            ScrollThumbGeometry* out_geom = nullptr) const noexcept;
    bool DispatchScrollActionForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, u32 sb_code, i32 thumb_arg = 0,
                                     ScrollActionResult* out_result = nullptr) noexcept;
    bool BeginScrollDragForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, i32 pointer_axis_px) noexcept;
    bool UpdateScrollDragForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, i32 pointer_axis_px,
                                 ScrollActionResult* out_result = nullptr) noexcept;
    bool EndScrollDragForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, i32 pointer_axis_px,
                              ScrollActionResult* out_result = nullptr) noexcept;

    // 4. ThreadQueueRouter per-PID Wrappers
    bool RegisterGuiThreadForCaller(u64 owner_pid, u32 tid, u32 max_threads_for_pid = 0u) noexcept;
    bool UnregisterGuiThreadForCaller(u64 owner_pid, u32 tid) noexcept;
    bool PostThreadMessageForCaller(u64 owner_pid, u32 target_tid, u64 hwnd, u32 msg, u64 wparam, u64 lparam) noexcept;
    bool PeekThreadMessageForCaller(u64 owner_pid, u32 tid, QueuedMsg* out_msg, u64 hwnd_filter = 0u, u32 msg_min = 0u,
                                    u32 msg_max = 0u, u32 remove_flags = kPmNoRemove) noexcept;
    GetMessageResult GetThreadMessageForCaller(u64 owner_pid, u32 tid, QueuedMsg* out_msg, u64 hwnd_filter = 0u,
                                               u32 msg_min = 0u, u32 msg_max = 0u) noexcept;
    bool AttachThreadInputForCaller(u64 owner_pid, u32 tid_from, u32 tid_to, bool attach) noexcept;
    [[nodiscard]] bool AreThreadsAttachedForCaller(u64 owner_pid, u32 tid_a, u32 tid_b) const noexcept;
    bool SetFocusWindowForCaller(u64 owner_pid, u32 tid, u64 hwnd) noexcept;
    [[nodiscard]] u64 GetFocusWindowForCaller(u64 owner_pid, u32 tid) const noexcept;

    // 5. Process Exit Teardown & Telemetry
    u32 CleanupProcess(u64 pid, ControlsCleanupSummary* out_summary = nullptr) noexcept;
    [[nodiscard]] ControlsRegistryStats Stats() const noexcept;
    [[nodiscard]] ControlsRegistryStats StatsForPid(u64 owner_pid) const noexcept;

  private:
    struct MenuBarSlot
    {
        bool in_use = false;
        bool is_standalone_popup = false;
        u32 generation = 0u;
        u64 owner_pid = kInvalidPid;
        u64 bound_hwnd = kHwndInvalid;
        u32 target_tid = kTidInvalid;
        u32 anchor_bar_item = kMenuItemInvalid;
        u32 draw_generation = 0u;
        MenuMetrics metrics{};
        WinMenuBar bar{};
    };

    struct ModalDialogSlot
    {
        bool in_use = false;
        bool init_dispatched = false;
        u32 generation = 0u;
        u64 owner_pid = kInvalidPid;
        u64 owner_hwnd = kHwndInvalid;
        u64 dialog_hwnd = kHwndInvalid;
        u32 target_tid = kTidInvalid;
        ModalDialogState state{};
    };

    struct ScrollBarSlot
    {
        bool in_use = false;
        u64 owner_pid = kInvalidPid;
        u64 hwnd = kHwndInvalid;
        u32 bar_kind = kSbVert;
        u32 target_tid = kTidInvalid;
        ScrollBarInfo info{};
        ScrollDragSession drag{};
    };

    struct GuiThreadOwnerEntry
    {
        bool in_use = false;
        u64 owner_pid = kInvalidPid;
        u32 tid = kTidInvalid;
    };

    [[nodiscard]] u32 NextGeneration() noexcept;
    [[nodiscard]] bool IsThreadOwnedBy(u64 owner_pid, u32 tid) const noexcept;
    [[nodiscard]] bool IsThreadRegistered(u32 tid) const noexcept;

    [[nodiscard]] MenuBarSlot* ResolveMenuSlotMut(u64 owner_pid, u64 menu_handle, u32* out_local_hmenu) noexcept;
    [[nodiscard]] const MenuBarSlot* ResolveMenuSlot(u64 owner_pid, u64 menu_handle,
                                                     u32* out_local_hmenu) const noexcept;
    [[nodiscard]] MenuBarSlot* FindMenuSlotByHwndMut(u64 owner_pid, u64 hwnd) noexcept;
    [[nodiscard]] bool IsHwndMenuOwnedByOtherPid(u64 owner_pid, u64 hwnd) const noexcept;
    void ReleaseMenuSlot(MenuBarSlot& slot) noexcept;

    [[nodiscard]] ModalDialogSlot* ResolveDialogSlotMut(u64 owner_pid, u64 dialog_handle) noexcept;
    [[nodiscard]] const ModalDialogSlot* ResolveDialogSlot(u64 owner_pid, u64 dialog_handle) const noexcept;
    [[nodiscard]] bool HasDialogForOwnerHwnd(u64 owner_hwnd) const noexcept;
    [[nodiscard]] bool HasDialogForPidOwnerHwnd(u64 owner_pid, u64 owner_hwnd) const noexcept;
    void ReleaseDialogSlot(ModalDialogSlot& slot) noexcept;

    [[nodiscard]] ScrollBarSlot* FindScrollBarSlotMut(u64 owner_pid, u64 hwnd, u32 bar_kind) noexcept;
    [[nodiscard]] const ScrollBarSlot* FindScrollBarSlot(u64 owner_pid, u64 hwnd, u32 bar_kind) const noexcept;
    [[nodiscard]] bool IsHwndScrollOwnedByOtherPid(u64 owner_pid, u64 hwnd) const noexcept;
    void EmitScrollMessage(const ScrollBarSlot& slot, u32 sb_code, i32 new_pos) noexcept;

    MenuBarSlot menu_bars_[kMaxAttachedMenuBars]{};
    ModalDialogSlot dialogs_[kMaxModalDialogs]{};
    ScrollBarSlot scrollbars_[kMaxScrollBars]{};
    GuiThreadOwnerEntry thread_owners_[kMaxGuiThreads]{};
    ThreadQueueRouter thread_router_{};
    u32 next_generation_ = 1u;
};

// ---------------------------------------------------------------------------
// Global Spinlock-Guarded Kernel Dispatch Entry Points
// ---------------------------------------------------------------------------

u64 CreateMenuForCaller(u64 owner_pid, u32 max_menus_for_pid = 0u) noexcept;
u64 CreatePopupMenuForCaller(u64 owner_pid, u64 parent_menu = kInvalidControlHandle,
                             u32 max_menus_for_pid = 0u) noexcept;
bool DestroyMenuForCaller(u64 owner_pid, u64 menu_handle) noexcept;
bool AppendMenuItemForCaller(u64 owner_pid, u64 menu_handle, u64 cmd_or_submenu, const char* label,
                             u32 flags = kMfEnabled, u32* out_item_index = nullptr,
                             u64* out_submenu_handle = nullptr) noexcept;
bool SetMenuForHwnd(u64 owner_pid, u64 hwnd, u64 menu_handle, u32 target_tid = kTidInvalid,
                    bool pid_scoped_hwnd = false) noexcept;
bool DrawMenuBarForHwnd(u64 owner_pid, u64 hwnd, const MenuMetrics* metrics_opt = nullptr,
                        MenuBarLayoutSnapshot* out_snapshot = nullptr) noexcept;
bool EnableMenuItemForCaller(u64 owner_pid, u64 menu_handle, u32 cmd_id, bool enabled) noexcept;
bool CheckMenuItemForCaller(u64 owner_pid, u64 menu_handle, u32 cmd_id, bool checked) noexcept;
bool AddMenuAcceleratorForCaller(u64 owner_pid, u64 menu_handle, u8 modifiers, u16 vkey, u32 cmd_id) noexcept;
[[nodiscard]] bool ValidatePopupMenuForCaller(u64 owner_pid, u64 popup_menu, u32 target_tid = kTidInvalid) noexcept;
u32 TrackPopupMenuForCaller(u64 owner_pid, u64 popup_menu, const TrackPopupParams& params) noexcept;
MenuNavResult MenuMouseClickForHwnd(u64 owner_pid, u64 hwnd, i32 px, i32 py) noexcept;
MenuNavResult MenuKeyDownForHwnd(u64 owner_pid, u64 hwnd, u16 vkey, u8 modifiers) noexcept;
[[nodiscard]] bool QueryMenuItemForCaller(u64 owner_pid, u64 menu_handle, u32 cmd_id,
                                          MenuItemSnapshot* out_item) noexcept;
[[nodiscard]] bool QueryMenuItemByIndexForCaller(u64 owner_pid, u64 menu_handle, u32 item_index,
                                                 MenuItemSnapshot* out_item) noexcept;

u64 BeginModalDialogForCaller(u64 owner_pid, const BeginDialogParams& params) noexcept;
bool DialogSendControlMsg(u64 owner_pid, u64 dialog_handle, u32 msg, u64 wparam, u64 lparam,
                          u64* out_result = nullptr) noexcept;
bool DialogToggleCheckBox(u64 owner_pid, u64 dialog_handle, u32 ctrl_id, bool* out_checked = nullptr) noexcept;
bool DialogSelectRadio(u64 owner_pid, u64 dialog_handle, u32 ctrl_id) noexcept;
bool DialogSetCheckStateForCaller(u64 owner_pid, u64 dialog_handle, u32 ctrl_id, bool want_checked,
                                  bool* out_checked = nullptr) noexcept;
bool DialogClickButtonForCaller(u64 owner_pid, u64 dialog_handle, u32 ctrl_id, bool* out_checked = nullptr) noexcept;
DialogEventResult DialogDispatchInput(u64 owner_pid, u64 dialog_handle, const DialogInputEvent& ev) noexcept;
bool EndDialogForCaller(u64 owner_pid, u64 dialog_handle, i32 result, i32* out_result = nullptr) noexcept;
[[nodiscard]] bool QueryDialogStateForCaller(u64 owner_pid, u64 dialog_handle, DialogStateSnapshot* out_state) noexcept;
[[nodiscard]] bool QueryDialogControlForCaller(u64 owner_pid, u64 dialog_handle, u32 ctrl_id,
                                               DialogControlSnapshot* out_ctrl) noexcept;

bool SetScrollInfoForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, const ScrollBarInfo& info,
                          u32 target_tid = kTidInvalid, ScrollThumbGeometry* out_geom = nullptr,
                          bool pid_scoped_hwnd = false, u32 max_scrollbars_for_pid = 0u) noexcept;
[[nodiscard]] bool GetScrollInfoForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, ScrollBarInfo* out_info,
                                        ScrollThumbGeometry* out_geom = nullptr) noexcept;
bool DispatchScrollActionForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, u32 sb_code, i32 thumb_arg = 0,
                                 ScrollActionResult* out_result = nullptr) noexcept;
bool BeginScrollDragForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, i32 pointer_axis_px) noexcept;
bool UpdateScrollDragForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, i32 pointer_axis_px,
                             ScrollActionResult* out_result = nullptr) noexcept;
bool EndScrollDragForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, i32 pointer_axis_px,
                          ScrollActionResult* out_result = nullptr) noexcept;

bool RegisterGuiThreadForCaller(u64 owner_pid, u32 tid, u32 max_threads_for_pid = 0u) noexcept;
bool UnregisterGuiThreadForCaller(u64 owner_pid, u32 tid) noexcept;
bool PostThreadMessageForCaller(u64 owner_pid, u32 target_tid, u64 hwnd, u32 msg, u64 wparam, u64 lparam) noexcept;
bool PeekThreadMessageForCaller(u64 owner_pid, u32 tid, QueuedMsg* out_msg, u64 hwnd_filter = 0u, u32 msg_min = 0u,
                                u32 msg_max = 0u, u32 remove_flags = kPmNoRemove) noexcept;
GetMessageResult GetThreadMessageForCaller(u64 owner_pid, u32 tid, QueuedMsg* out_msg, u64 hwnd_filter = 0u,
                                           u32 msg_min = 0u, u32 msg_max = 0u) noexcept;
bool AttachThreadInputForCaller(u64 owner_pid, u32 tid_from, u32 tid_to, bool attach) noexcept;
[[nodiscard]] bool AreThreadsAttachedForCaller(u64 owner_pid, u32 tid_a, u32 tid_b) noexcept;
bool SetFocusWindowForCaller(u64 owner_pid, u32 tid, u64 hwnd) noexcept;
[[nodiscard]] u64 GetFocusWindowForCaller(u64 owner_pid, u32 tid) noexcept;

u32 ControlsCleanupProcess(u64 pid, ControlsCleanupSummary* out_summary = nullptr) noexcept;
void ControlsDispatchReset() noexcept;
[[nodiscard]] ControlsRegistryStats ControlsDispatchStats() noexcept;
[[nodiscard]] ControlsRegistryStats ControlsDispatchStatsForPid(u64 owner_pid) noexcept;

// Boot-time self-test entry point.
void ControlsDispatchSelfTest();

} // namespace duetos::subsystems::win32::controls
