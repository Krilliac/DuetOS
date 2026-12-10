#pragma once

#include "subsystems/win32/controls_dispatch.h"
#include "util/types.h"

#if defined(DUETOS_HOST_TEST)
#include <cstddef>
#endif

/*
 * DuetOS — Win32 Controls Syscall Boundary (Wave 22, SYS_WIN_CONTROLS_DISPATCH = 236).
 *
 * Exposes `duetos::subsystems::win32::controls::ControlsDispatchRegistry` to
 * ring-3 `user32.dll` and `comctl32.dll` via a single multiplexed syscall:
 *
 *   SYS_WIN_CONTROLS_DISPATCH (236):
 *     - rdi = WinControlsOp opcode (1..22)
 *     - rsi = user pointer to fixed-layout POD `WinControlsRequest` (256 bytes)
 *     - rdx = sizeof(WinControlsRequest) (strictly validated against exact ABI size)
 *     - rax = 0 (`kWinControlsOk`) on success, negative errno on failure
 *
 * Security invariants:
 *   1. `owner_pid` is derived strictly from `core::CurrentProcess()->pid` —
 *      `WinControlsRequest` has NO caller-supplied PID field.
 *   2. User buffers are staged via `mm::CopyFromUser` / `mm::CopyToUser` with
 *      exact size validation and zero partial writes on failure.
 *   3. Input-routing / global-query opcodes (`TrackPopupMenu`, `DialogInput`,
 *      `ScrollAction`, `AttachThreadInput`, `QueryStats`) are gated on
 *      `core::kCapInput` via `core::ProcessHasCap` (recording sandbox denials).
 *   4. `TrackPopupMenu` enforces `TPM_LEFTBUTTON` (0x0000) vs `TPM_RIGHTBUTTON`
 *      (0x0002) mouse-button activation filtering before invoking menu click
 *      activation.
 */

namespace duetos::arch
{
struct TrapFrame;
}

namespace duetos::subsystems::win32::controls
{

inline constexpr u64 kSysWinControlsDispatchNumber = 236u;
inline constexpr u32 kWinControlsAbiVersion = 1u;
inline constexpr u32 kWinControlsMaxWireDialogControls = 16u;

// Per-PID resource quotas enforced across SYS_WIN_CONTROLS_DISPATCH so no
// single ring-3 process can exhaust global static-BSS registry tables.
inline constexpr u32 kWinControlsMaxMenusPerPid = 8u;
inline constexpr u32 kWinControlsMaxDialogsPerPid = 4u;
inline constexpr u32 kWinControlsMaxScrollBarsPerPid = 8u;
inline constexpr u32 kWinControlsMaxGuiThreadsPerPid = 4u;

// Syscall return codes (0 = success, negative = standard errno).
inline constexpr i64 kWinControlsOk = 0;
inline constexpr i64 kWinControlsErrPerm = -1;
inline constexpr i64 kWinControlsErrNoEnt = -2;
inline constexpr i64 kWinControlsErrAgain = -11;
inline constexpr i64 kWinControlsErrNoMem = -12;
inline constexpr i64 kWinControlsErrAcces = -13;
inline constexpr i64 kWinControlsErrFault = -14;
inline constexpr i64 kWinControlsErrInval = -22;
inline constexpr i64 kWinControlsErrNoSys = -38;

// Additional Win32 flags honoured by the controls syscall layer.
inline constexpr u32 kTpmLeftButton = 0x0000u;
inline constexpr u32 kTpmRightButton = 0x0002u;
inline constexpr u32 kTpmCenterAlign = 0x0004u;
inline constexpr u32 kTpmRightAlign = 0x0008u;
inline constexpr u32 kTpmTopAlign = 0x0000u;
inline constexpr u32 kTpmVCenterAlign = 0x0010u;
inline constexpr u32 kTpmBottomAlign = 0x0020u;

inline constexpr u32 kMfByPosition = 0x0400u;

// Allowed flag masks per opcode (unknown bits are rejected with -EINVAL).
inline constexpr u32 kWinControlsAllowedAppendMfMask = kMfGrayed | kMfDisabled | kMfChecked | kMfPopup | kMfSeparator;
inline constexpr u32 kWinControlsAllowedEnableMfMask = kMfGrayed | kMfDisabled | kMfByPosition;
inline constexpr u32 kWinControlsAllowedCheckMfMask = kMfChecked | kMfByPosition;
inline constexpr u32 kWinControlsAllowedTpmMask = 0x01FFu;

// Win32 dialog/button control messages routed through DialogSendMsg.
inline constexpr u32 kBmGetCheck = 0x00F0u;
inline constexpr u32 kBmSetCheck = 0x00F1u;
inline constexpr u32 kBmClick = 0x00F5u;

// Request/response helper flags.
inline constexpr u32 kWinControlsDrawUseMetrics = 1u << 0u;
inline constexpr u32 kWinControlsScrollHorizontal = 1u << 0u;
inline constexpr u32 kWinControlsAttachBit = 1u << 0u;
inline constexpr u32 kWinControlsAttachQuery = 1u << 1u;
inline constexpr u32 kWinControlsTrackFlagButtonFiltered = 1u << 0u;

// Sub-operation selectors.
inline constexpr u32 kWinControlsScrollSubCommand = 0u;
inline constexpr u32 kWinControlsScrollSubBeginDrag = 1u;
inline constexpr u32 kWinControlsScrollSubUpdateDrag = 2u;
inline constexpr u32 kWinControlsScrollSubEndDrag = 3u;

inline constexpr u32 kWinControlsThreadSubRegister = 0u;
inline constexpr u32 kWinControlsThreadSubUnregister = 1u;

// Stable opcode numbers for SYS_WIN_CONTROLS_DISPATCH (rdi).
enum class WinControlsOp : u32
{
    CreateMenu = 1u,
    CreatePopupMenu = 2u,
    AppendMenuItem = 3u,
    SetMenu = 4u,
    DrawMenuBar = 5u,
    EnableMenuItem = 6u,
    CheckMenuItem = 7u,
    TrackPopupMenu = 8u,
    QueryMenuItem = 9u,
    BeginModalDialog = 10u,
    DialogSendMsg = 11u,
    DialogInput = 12u,
    EndDialog = 13u,
    QueryDialog = 14u,
    SetScrollInfo = 15u,
    GetScrollInfo = 16u,
    ScrollAction = 17u,
    RegisterGuiThread = 18u,
    PostThreadMsg = 19u,
    PeekThreadMsg = 20u,
    AttachThreadInput = 21u,
    QueryStats = 22u,
    DestroyMenu = 23u,
};

// Mouse button that triggered a popup click activation (for TPM_LEFTBUTTON /
// TPM_RIGHTBUTTON filtering validation).
enum class PopupMouseButton : u8
{
    DefaultLeft = 0u,
    Left = 1u,
    Right = 2u,
    Middle = 3u,
};

// Fixed-layout wire control descriptor for BeginModalDialog (64 bytes).
struct WinControlsDialogControlWire
{
    u32 ctrl_id;
    u8 kind; // DialogControlKind (0..5)
    u8 _pad0[3];
    i32 x;
    i32 y;
    i32 w;
    i32 h;
    u32 flags;
    u32 list_item_count;
    i32 list_selected;
    u32 _pad1;
    char text[24];
};
static_assert(sizeof(WinControlsDialogControlWire) == 64u, "WinControlsDialogControlWire ABI must be 64 bytes");

// Fixed-layout POD request/response envelope for SYS_WIN_CONTROLS_DISPATCH.
// Must remain <= 512 bytes for safe kernel-stack staging and match user32.c /
// comctl32.c byte-for-byte.
struct WinControlsRequest
{
    u32 abi_version;                   // +0   (0 or kWinControlsAbiVersion)
    u32 flags;                         // +4   (MF_*, TPM_*, PM_*, draw/attach/scroll flags)
    u64 handle;                        // +8   (menu/dialog/popup handle, or dialog_hwnd for BeginModalDialog)
    u64 hwnd;                          // +16  (hwnd / owner_hwnd / hwnd_filter)
    u64 aux_handle;                    // +24  (cmd_or_submenu / controls_ptr / wparam)
    u64 lparam;                        // +32  (init_lparam / lparam)
    u32 tid;                           // +40  (target_tid / tid / tid_from)
    u32 tid2;                          // +44  (tid_to)
    u32 item_id;                       // +48  (cmd_id / item_index / ctrl_id / default_ctrl_id / select_cmd_id / bar)
    u32 msg;                           // +52  (msg / sb_code / msg_min)
    u32 msg_max;                       // +56  (msg_max / control_count / key_count)
    u32 sub_op;                        // +60  (PopupSelectionMode / DialogInputKind / scroll or thread sub-op)
    u8 mouse_button;                   // +64  (PopupMouseButton)
    u8 modifiers;                      // +65  (kAccelShift / kAccelCtrl / kAccelAlt)
    u16 vkey;                          // +66  (VK_* for DialogInput)
    i32 x;                             // +68  (anchor_x / click_x / scroll.min_pos / bar_x / end_result / drag_px)
    i32 y;                             // +72  (anchor_y / click_y / scroll.max_pos / bar_y)
    i32 w;                             // +76  (popup click_x / scroll.page_size / bar_w)
    i32 h;                             // +80  (popup click_y / scroll.pos / bar_h)
    i32 param_a;                       // +84  (scroll.line_step / track_x)
    i32 param_b;                       // +88  (scroll.min_thumb_px / track_y)
    i32 param_c;                       // +92  (scroll track_w)
    i32 param_d;                       // +96  (scroll track_h)
    u32 _pad0;                         // +100
    char label[kMaxMenuLabelLen];      // +104 (48 bytes)
    u16 popup_keys[kMaxPopupKeySteps]; // +152 (16 bytes)
    u8 popup_mods[kMaxPopupKeySteps];  // +168 (8 bytes)

    // Outputs written back by the kernel on success.
    u64 out_handle;    // +176
    u64 out_wparam;    // +184
    u64 out_lparam;    // +192
    u32 out_u32_0;     // +200
    u32 out_u32_1;     // +204
    u32 out_u32_2;     // +208
    u32 out_u32_3;     // +212
    i32 out_rect_x;    // +216
    i32 out_rect_y;    // +220
    i32 out_rect_w;    // +224
    i32 out_rect_h;    // +228
    i32 out_i32_0;     // +232
    i32 out_i32_1;     // +236
    i32 out_i32_2;     // +240
    i32 out_i32_3;     // +244
    u64 _reserved_out; // +248
};
static_assert(sizeof(WinControlsRequest) == 256u, "WinControlsRequest ABI must be exactly 256 bytes");
static_assert(sizeof(WinControlsRequest) <= 512u, "WinControlsRequest must fit comfortably on kernel stack");
#if defined(DUETOS_HOST_TEST)
static_assert(offsetof(WinControlsRequest, label) == 104u, "WinControlsRequest::label offset");
static_assert(offsetof(WinControlsRequest, out_handle) == 176u, "WinControlsRequest::out_handle offset");
#else
static_assert(__builtin_offsetof(WinControlsRequest, label) == 104u, "WinControlsRequest::label offset");
static_assert(__builtin_offsetof(WinControlsRequest, out_handle) == 176u, "WinControlsRequest::out_handle offset");
#endif

using WinControlsCopyFromUserFn = bool (*)(void* kernel_dst, u64 user_src, u64 bytes) noexcept;
using WinControlsValidateTidFn = bool (*)(u64 owner_pid, u32 tid, void* ctx) noexcept;
using WinControlsValidateHwndFn = bool (*)(u64 owner_pid, u64 hwnd, void* ctx) noexcept;

struct WinControlsAuthHooks
{
    WinControlsCopyFromUserFn copy_from_user = nullptr;
    WinControlsValidateTidFn validate_tid = nullptr;
    WinControlsValidateHwndFn validate_hwnd = nullptr;
    void* ctx = nullptr;
};

/// Validate whether a popup menu click from `button` is permitted to activate
/// an item under `tpm_flags`:
///   - `TPM_LEFTBUTTON` (0x0000): only left-button clicks activate items.
///   - `TPM_RIGHTBUTTON` (0x0002): both left and right clicks activate items.
///   - Middle or unknown mouse buttons never activate items.
[[nodiscard]] constexpr bool IsPopupButtonActivationAllowed(u32 tpm_flags, PopupMouseButton button) noexcept
{
    switch (button)
    {
    case PopupMouseButton::DefaultLeft:
    case PopupMouseButton::Left:
        return true;
    case PopupMouseButton::Right:
        return (tpm_flags & kTpmRightButton) != 0u;
    case PopupMouseButton::Middle:
    default:
        return false;
    }
}

/// True for opcodes that perform synthetic input-injection, cross-thread input
/// attachment, or global registry inspection (gated on `kCapInput`).
/// Owner-scoped `TrackPopupMenu` does not require `kCapInput` (matching
/// `SYS_WIN_TRACK_POPUP`), while still strictly enforcing PID/HWND/TID ownership.
[[nodiscard]] constexpr bool OpRequiresInputCap(WinControlsOp op) noexcept
{
    switch (op)
    {
    case WinControlsOp::DialogInput:
    case WinControlsOp::ScrollAction:
    case WinControlsOp::AttachThreadInput:
    case WinControlsOp::QueryStats:
        return true;
    default:
        return false;
    }
}

/// Validate raw syscall register arguments (`rdi`, `rsi`, `rdx`) before copying.
[[nodiscard]] constexpr i64 ValidateWinControlsSyscallArgs(u64 op_raw, u64 user_ptr, u64 user_size) noexcept
{
    if (user_ptr == 0u)
    {
        return kWinControlsErrFault;
    }
    if (user_size != sizeof(WinControlsRequest))
    {
        return kWinControlsErrInval;
    }
    if (op_raw < static_cast<u64>(WinControlsOp::CreateMenu) || op_raw > static_cast<u64>(WinControlsOp::DestroyMenu))
    {
        return kWinControlsErrNoSys;
    }
    return kWinControlsOk;
}

/// Core PID-authenticated opcode dispatcher shared by `DoWinControlsDispatch`,
/// `ControlsSyscallSelfTest`, and hosted unit tests.
[[nodiscard]] i64 DispatchWinControlsOp(u64 owner_pid, u32 caller_tid, u64 op_raw, WinControlsRequest* req,
                                        bool caller_has_input_cap, WinControlsCopyFromUserFn copy_from_user = nullptr,
                                        const WinControlsAuthHooks* hooks = nullptr) noexcept;

#if !defined(DUETOS_HOST_TEST)
/// Kernel TrapFrame entry point for `SYS_WIN_CONTROLS_DISPATCH` (236).
void DoWinControlsDispatch(arch::TrapFrame* frame);
#endif

/// Boot-time self-test entry point.
void ControlsSyscallSelfTest();

} // namespace duetos::subsystems::win32::controls
