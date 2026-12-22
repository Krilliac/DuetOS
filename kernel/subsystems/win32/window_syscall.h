#pragma once

#include "util/types.h"

/*
 * Win32 windowing-syscall handlers.
 *
 *   SYS_WIN_CREATE    (58) — rdi=x, rsi=y, rdx=w, r10=h, r8=title ptr
 *   SYS_WIN_DESTROY   (59) — rdi=HWND
 *   SYS_WIN_SHOW      (60) — rdi=HWND, rsi=cmd
 *   SYS_WIN_MSGBOX    (61) — rdi=text ptr, rsi=caption ptr
 *   SYS_WIN_PEEK_MSG  (62) — rdi=out ptr, rsi=hwnd filter, rdx=remove
 *   SYS_WIN_GET_MSG   (63) — rdi=out ptr, rsi=hwnd filter
 *   SYS_WIN_POST_MSG  (64) — rdi=hwnd or tagged tid, rsi=msg, rdx=wparam, r10=lparam
 *   SYS_GDI_FILL_RECT (65) — rdi=hwnd, rsi=x, rdx=y, r10=w, r8=h, r9=rgb
 *   SYS_GDI_TEXT_OUT  (66) — rdi=hwnd, rsi=x, rdx=y, r10=text, r8=len, r9=rgb
 *   SYS_GDI_RECTANGLE (67) — same shape as FILL_RECT
 *   SYS_GDI_CLEAR     (68) — rdi=hwnd
 *
 * Bridges user32.dll + gdi32.dll into the kernel-mode compositor
 * and per-task message queues in kernel/drivers/video. Each window carries an
 * immutable creating {pid,tid} so task/process exit reapers can close every
 * window and drain every queue without retaining a raw scheduler Task pointer.
 */

namespace duetos::arch
{
struct TrapFrame;
}

namespace duetos::subsystems::win32
{

/// Resolve a ring-3-supplied generation-tagged Win32 HWND to a compositor
/// handle, asserting ownership belongs to the caller. Returns
/// `duetos::drivers::video::kWindowInvalid` on bad handle, dead
/// window, or cross-process attempt. Exposed for other subsystem
/// modules (GDI object handlers) that also need to translate HWNDs.
u32 HwndToCompositorHandleForCaller(u64 hwnd, u64 pid);

void DoWinCreate(arch::TrapFrame* frame);
void DoWinDestroy(arch::TrapFrame* frame);
void DoWinShow(arch::TrapFrame* frame);
void DoWinMsgBox(arch::TrapFrame* frame);

void DoWinPeekMsg(arch::TrapFrame* frame);
void DoWinGetMsg(arch::TrapFrame* frame);
void DoWinPostMsg(arch::TrapFrame* frame);
void DoWinSendMsg(arch::TrapFrame* frame);

void DoGdiFillRect(arch::TrapFrame* frame);
void DoGdiTextOut(arch::TrapFrame* frame);
void DoGdiRectangle(arch::TrapFrame* frame);
void DoGdiClear(arch::TrapFrame* frame);

void DoWinMove(arch::TrapFrame* frame);
void DoWinGetRect(arch::TrapFrame* frame);
void DoWinSetText(arch::TrapFrame* frame);

void DoWinTimerSet(arch::TrapFrame* frame);
void DoWinTimerKill(arch::TrapFrame* frame);

void DoGdiLine(arch::TrapFrame* frame);
void DoGdiEllipse(arch::TrapFrame* frame);
void DoGdiSetPixel(arch::TrapFrame* frame);
void DoGdiBitBlt(arch::TrapFrame* frame);
void DoGdiFillRectUser(arch::TrapFrame* frame);
void DoGdiDrawText(arch::TrapFrame* frame);
void DoGdiTextOutW(arch::TrapFrame* frame);
void DoGdiDrawTextW(arch::TrapFrame* frame);
/// SYS_GDI_EXT: extended window-DC drawing (wire format: gdi_ext_abi.h).
void DoGdiExt(arch::TrapFrame* frame);
void DoWinBeginPaint(arch::TrapFrame* frame);
void DoWinEndPaint(arch::TrapFrame* frame);

void DoWinGetKeyState(arch::TrapFrame* frame);
void DoWinGetCursor(arch::TrapFrame* frame);
void DoWinSetCursor(arch::TrapFrame* frame);

/// Accumulate raw mouse-motion deltas + wheel ticks since the last
/// drain. Called by the mouse reader thread for every PS/2 / xHCI
/// HID packet so DirectInput's `GetDeviceState` mouse path can
/// observe true motion (not poll-to-poll cursor diff that gets
/// corrupted by programmatic SetCursor warps).
void MouseInputAccumulate(i32 dx, i32 dy, i32 dz, u8 buttons);

/// Read + zero the accumulator. `out` is `{i32 dx, i32 dy, i32 dz,
/// u8 buttons[4]}` (16 bytes — DIMOUSESTATE-shaped). Buttons are a
/// snapshot, not accumulated.
void DoWinGetMouseDelta(arch::TrapFrame* frame);

void DoWinSetCapture(arch::TrapFrame* frame);
void DoWinReleaseCapture(arch::TrapFrame* frame);
void DoWinGetCapture(arch::TrapFrame* frame);

void DoWinClipSetText(arch::TrapFrame* frame);
void DoWinClipGetText(arch::TrapFrame* frame);

void DoWinGetLong(arch::TrapFrame* frame);
void DoWinSetLong(arch::TrapFrame* frame);
void DoWinInvalidate(arch::TrapFrame* frame);
void DoWinValidate(arch::TrapFrame* frame);
void DoWinGetActive(arch::TrapFrame* frame);
void DoWinSetActive(arch::TrapFrame* frame);
void DoWinGetMetric(arch::TrapFrame* frame);
void DoWinEnum(arch::TrapFrame* frame);
void DoWinFind(arch::TrapFrame* frame);

void DoWinSetParent(arch::TrapFrame* frame);
void DoWinGetParent(arch::TrapFrame* frame);
void DoWinGetRelated(arch::TrapFrame* frame);
void DoWinSetFocus(arch::TrapFrame* frame);
void DoWinGetFocus(arch::TrapFrame* frame);
void DoWinCaret(arch::TrapFrame* frame);
void DoWinBeep(arch::TrapFrame* frame);

/// Display a modal popup menu (USER32 TrackPopupMenu). Blocks the
/// calling task until the user picks an item or dismisses, then
/// returns the chosen action_id in rax (0 = cancelled). See
/// SYS_WIN_TRACK_POPUP in syscall.h for the full ABI.
void DoWinTrackPopup(arch::TrapFrame* frame);

/// Called by the mouse-reader / kbd-reader when a menu fires
/// while a TrackPopupMenu is in flight (menu was opened with
/// context = kTrackPopupSentinelCtx). Records the result and
/// wakes the blocked syscall caller. `action_id == 0` is the
/// cancel path. No-op if there is no in-flight popup.
void TrackPopupCompleteFromKernel(u32 action_id);

/// The cancel callback DoWinTrackPopup gives its menu
/// (`MenuSetCancelNotify`): the popup's menu was closed and nothing was
/// picked, so the waiting call returns 0. Called by the menu, under the
/// closer's CompositorLock, for every close that is not a pick.
void TrackPopupMenuCancelled(u32 context);

/// Sentinel context value the mouse reader compares against to
/// recognise that the open menu is owned by a PE TrackPopupMenu
/// syscall (rather than the native desktop / window menus).
inline constexpr u32 kTrackPopupSentinelCtx = 0xFFFFFFFFu;

/// Wake any in-flight TrackPopupMenu owned by `pid` with a
/// cancel result (action_id = 0). Called from WindowReapByOwner
/// so a process that exits while its menu is open doesn't leave
/// the popup waiter blocked forever.
void TrackPopupCancelByOwner(u64 pid);

} // namespace duetos::subsystems::win32
