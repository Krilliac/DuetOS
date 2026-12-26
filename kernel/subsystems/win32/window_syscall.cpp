/*
 * DuetOS — Win32 windowing syscalls: implementation.
 *
 * Companion to window_syscall.h — see there for the public
 * SYS_WIN_* contract (CreateWindow, DestroyWindow, ShowWindow,
 * the message-pump bridge, GDI primitive surface).
 *
 * WHAT
 *   Backs every user32!*Window* import the Win32 thunks page
 *   routes into the kernel. Owns the in-kernel window table,
 *   the per-task message queue, the WndProc dispatch state,
 *   timer table, and the paint-lifecycle (BeginPaint /
 *   EndPaint / InvalidateRect / UpdateWindow) state.
 *
 * HOW
 *   Public HWNDs are positive, PE32-safe slot+generation identities backed by
 *   fixed compositor slots. The compositor (subsystems/graphics/graphics.cpp)
 *   walks the pool every frame and renders visible windows
 *   into the framebuffer.
 *
 *   Message dispatch: WM_TIMER / WM_PAINT / input events get
 *   posted into the creating task's queue; the user-space Win32
 *   message loop drains the queue via SYS_WIN_GET_MSG.
 *
 *   The kernel does NOT run the WndProc. It stores the
 *   user-supplied pointer in the window's GWLP_WNDPROC long
 *   slot (SYS_WIN_SET_LONG, slot 0) and hands it back on
 *   request; user32's DispatchMessage reads it out and makes a
 *   plain in-process indirect call, in ring 3, on the caller's
 *   own stack. There is no synthetic frame and no ring
 *   transition — see userland/libs/user32/user32.c
 *   (user32_dispatch_core) and its i386 twin in
 *   userland/libs/user32_32/user32_32.c.
 *
 * WHY THIS FILE IS LARGE
 *   ~30 user32 entry points + the paint lifecycle + the GDI
 *   primitive routing live here. Each is short but they
 *   accumulate.
 */

#include "subsystems/win32/window_syscall.h"

#include "subsystems/win32/custom.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "diag/kdbg.h"
#include "proc/process.h"
#include "syscall/syscall.h"
#include "drivers/audio/pcspk.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/video/aero_start_menu.h"
#include "drivers/video/clipboard_utf8.h"
#include "drivers/video/duet_start_menu.h"
#include "drivers/video/font8x8.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/gui_send_service.h"
#include "drivers/video/menu.h"
#include "drivers/video/menu_layout.h"
#include "drivers/video/netpanel.h"
#include "drivers/video/overlay_order.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "mm/address_space.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "sched/sched.h"
#include "security/login.h"
#include "security/secure_attention.h"
#include "subsystems/graphics/font.h"
#include "subsystems/win32/gdi_ext_abi.h"
#include "subsystems/win32/foreground_policy.h"
#include "subsystems/win32/gdi_objects.h"
#include "subsystems/win32/gui_send_abi.h"
#include "sync/spinlock.h"
#include "time/tick.h"

namespace duetos::subsystems::win32
{

// Internal GDI pinning & locked-snapshot helpers owned by gdi_objects.cpp.
bool GdiPinMemDcBitmap(u64 hdc, MemDC* out_dc, Bitmap* out_bmp, u32* out_slot);
void GdiUnpinBitmap(u32 slot);
bool GdiLookupWindowDcTextColor(u32 public_hwnd, u32* out_rgb);
u64 GdiLookupDcFontHandle(u64 hdc);

namespace
{

struct WinGdiBitmapPinGuard
{
    u32 slot = kMaxBitmaps;
    bool pinned = false;
    WinGdiBitmapPinGuard() = default;
    ~WinGdiBitmapPinGuard()
    {
        if (pinned)
            GdiUnpinBitmap(slot);
    }
    WinGdiBitmapPinGuard(const WinGdiBitmapPinGuard&) = delete;
    WinGdiBitmapPinGuard& operator=(const WinGdiBitmapPinGuard&) = delete;
};

i32 ClampI64ToI32(i64 v)
{
    constexpr i64 kMinI32 = -2147483647LL - 1LL;
    constexpr i64 kMaxI32 = 2147483647LL;
    if (v < kMinI32)
        return static_cast<i32>(kMinI32);
    if (v > kMaxI32)
        return static_cast<i32>(kMaxI32);
    return static_cast<i32>(v);
}

constinit duetos::sched::Mutex g_win_beep_lock{};
constinit u64 g_win_beep_last_tick = 0;
constinit bool g_win_beep_ever_called = false;
constexpr u32 kWinBeepMinFreqHz = 37;
constexpr u32 kWinBeepMaxFreqHz = 32767;
constexpr u32 kWinBeepMaxDurationMs = 2000;
constexpr u64 kWinBeepMinIntervalTicks = 5; // 50 ms at 100 Hz tick rate

// SYS_WIN_POST_MSG reserves bit 31 as an internal task-target tag. Public HWND
// values always keep bits 24..31 clear, so the two forms cannot alias.
constexpr u32 kThreadMessageTag = 0x80000000u;
constexpr u32 kThreadMessageTidMask = 0x7FFFFFFFu;

// Foreground-lock decision for a ring-3 caller. Caller holds CompositorLock.
// `has_input` (kCapInput) is sampled BEFORE taking the compositor lock so the
// capability lock is never nested inside it. The one-shot grant is spent only
// when neither of the other rights applies.
// `active` is the window that holds the foreground for this decision: normally
// WindowActive(), but DoWinCreate passes the one that was active before
// WindowRegister made the new window active, so the grant is spent only after
// registration has succeeded.
bool CallerMayActivateLocked(duetos::core::Process* proc, bool has_input, duetos::drivers::video::WindowHandle active)
{
    using namespace duetos::drivers::video;
    const bool owns = active != kWindowInvalid && WindowOwnedByProcess(active, proc->pid);
    if (owns || has_input)
        return ForegroundActivationAllowed(owns, has_input, false);
    return ForegroundActivationAllowed(false, false, duetos::core::ProcessConsumeForegroundGrant(proc));
}

bool CallerMayActivateLocked(duetos::core::Process* proc, bool has_input)
{
    return CallerMayActivateLocked(proc, has_input, duetos::drivers::video::WindowActive());
}

// May this process read the key state (`keys`) or use the clipboard now?
// Caller holds CompositorLock, under which the active window changes, so the
// answer cannot go stale before the data is read. `has_input` is sampled
// before the lock, as above.
bool CallerMayUseInputLocked(u64 pid, bool has_input, bool keys)
{
    using namespace duetos::drivers::video;
    const WindowHandle active = WindowActive();
    const bool owns = active != kWindowInvalid && WindowOwnedByProcess(active, pid);
    return ForegroundInputAllowed(owns, has_input, keys && OverlayKeyboardOwner() != OverlaySurface::Desktop,
                                  duetos::core::LoginIsActive() || duetos::security::SecureAttentionScreenActive());
}

u32 HwndToCompositorHandle(u64 hwnd_win32)
{
    return duetos::drivers::video::WindowResolvePublicHandle(hwnd_win32);
}

// Bounded copy from user space into the caller-supplied kernel
// buffer. Returns true only when a NUL terminator is present within
// `cap` bytes. `kdst` is always NUL-terminated on return; short
// strings at the end of a user page do not require the next page to
// be mapped because mm::CopyUserCString probes byte-by-byte.
bool CopyUserString(char* kdst, u64 cap, u64 user_ptr)
{
    return duetos::mm::CopyUserCString(kdst, cap, reinterpret_cast<const void*>(user_ptr)).ok();
}

} // namespace

void DoWinCreate(arch::TrapFrame* frame)
{
    KDBG_4V(Win32Wm, "win32/wm", "DoWinCreate", "x", frame->rdi, "y", frame->rsi, "w", frame->rdx, "h", frame->r10);
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        duetos::arch::SerialWrite("[sys] DoWinCreate proc=null\n");
        frame->rax = 0;
        return;
    }

    const u32 x = static_cast<u32>(frame->rdi);
    const u32 y = static_cast<u32>(frame->rsi);
    const u32 w = static_cast<u32>(frame->rdx);
    const u32 h = static_cast<u32>(frame->r10);
    const u64 title_user = frame->r8;
    char title[duetos::core::kWinTitleMax + 1]{};
    if (!CopyUserString(title, sizeof(title), title_user))
    {
        const char fallback[] = "WINDOW";
        for (u32 i = 0; i < sizeof(fallback); ++i)
        {
            title[i] = fallback[i];
        }
    }

    // Clamp degenerate geometry up to something paintable. Win32
    // callers sometimes pass CW_USEDEFAULT (0x80000000) which
    // wraps to a giant u32 — clamp against the framebuffer so a
    // garbage arg doesn't starve the registry slot. If the
    // framebuffer is absent (serial-only boot), fall back to a
    // notional 1024x768 canvas so the registry still records
    // something sensible — the window has no visible paint but
    // the syscall round-trip is testable from the serial log.
    const FramebufferInfo fb = FramebufferGet();
    const u32 fb_w = fb.width ? fb.width : 1024;
    const u32 fb_h = fb.height ? fb.height : 768;
    u32 cw = (w == 0 || w > fb_w) ? (fb_w / 3) : w;
    u32 ch = (h == 0 || h > fb_h) ? (fb_h / 3) : h;
    u32 cx = (x >= fb_w) ? 64 : x;
    u32 cy = (y >= fb_h) ? 64 : y;
    if (cx >= fb_w)
    {
        cx = 0;
    }
    if (cy >= fb_h)
    {
        cy = 0;
    }
    if (cw == 0 || cx + cw > fb_w)
    {
        cw = (fb_w > cx) ? (fb_w - cx) : 64;
    }
    if (ch == 0 || cy + ch > fb_h)
    {
        ch = (fb_h > cy) ? (fb_h - cy) : 64;
    }

    // User memory was copied before taking the compositor lock. Registration
    // copies the local title into its generation-owned slot.
    const bool has_input = duetos::core::ProcessHasCap(proc, duetos::core::kCapInput);
    CompositorLock();

    // WindowRegister makes every new window active. Remember the user's active
    // window BEFORE registering; the creator's right to the foreground is
    // decided against it after registration succeeds (so a failed create never
    // spends the one-shot grant), and a refused activation is undone below.
    const WindowHandle prev_active = WindowActive();

    const Theme& theme = ThemeCurrent();
    WindowChrome chrome = {};
    chrome.x = cx;
    chrome.y = cy;
    chrome.w = cw;
    chrome.h = ch;
    chrome.colour_border = theme.window_border;
    // No ThemeRole for PE-created windows — use a neutral accent
    // colour consistent with the rest of the palette (re-use the
    // taskbar accent so it reads as "a system window" at a glance).
    chrome.colour_title = theme.taskbar_accent;
    chrome.colour_client = theme.console_bg;
    chrome.colour_close_btn = theme.window_close;
    chrome.title_height = 22;

    const WindowHandle h_comp = WindowRegister(chrome, title);
    if (h_comp == kWindowInvalid)
    {
        CompositorUnlock();
        duetos::arch::SerialWrite("[sys] win_create: registry full\n");
        frame->rax = 0;
        return;
    }

    // Bind the window to the immutable creating task identity. The GUI queue
    // stores only {pid, tid}; it never retains a scheduler Task pointer.
    const u64 owner_tid = duetos::sched::CurrentTaskId();
    if (!WindowSetOwner(h_comp, proc->pid, owner_tid))
    {
        WindowClose(h_comp);
        CompositorUnlock();
        duetos::arch::SerialWrite("[sys] win_create: task queue unavailable\n");
        frame->rax = 0;
        return;
    }
    const bool may_activate = CallerMayActivateLocked(proc, has_input, prev_active);
    if (!may_activate)
    {
        // Background creator: keep the user's window active and bury the new
        // one at the bottom of z-order, excluded from the kernel focus
        // fallbacks, so it can neither cover the user's window nor inherit the
        // keyboard when the active window is closed, minimized or hidden.
        WindowRestoreActive(prev_active);
        WindowDemoteBelowActive(h_comp);
    }

    // Lifecycle messages. WM_NCCREATE / WM_CREATE run synchronously inside
    // user32's CreateWindowEx with CREATESTRUCT* before returning the HWND;
    // WM_SIZE + WM_SHOWWINDOW + WM_ACTIVATE + WM_SETFOCUS land in the queue
    // so a pump sees the standard startup sequence.
    constexpr u32 kWmSize = 0x0005;
    constexpr u32 kWmActivate = 0x0006;
    constexpr u32 kWmSetFocus = 0x0007;
    constexpr u32 kWmShowWindow = 0x0018;
    const u64 size_lp = (static_cast<u64>(cw) & 0xFFFF) | ((static_cast<u64>(ch) & 0xFFFF) << 16);
    WindowPostMessage(h_comp, kWmSize, 0 /* SIZE_RESTORED */, size_lp);
    WindowPostMessage(h_comp, kWmShowWindow, 1, 0);
    if (may_activate)
    {
        WindowPostMessage(h_comp, kWmActivate, 1 /* WA_ACTIVE */, 0);
        WindowPostMessage(h_comp, kWmSetFocus, 0, 0);
    }
    // A new window is visible and wholly unpainted: it owes its program a
    // first WM_PAINT without an InvalidateRect call.
    WindowInvalidate(h_comp);
    (void)WindowDrainPaints();

    // Force a full repaint so the window appears in the same
    // call — without this the user sees a window "exist" (their
    // HWND is valid) but nothing on screen until the next
    // unrelated compose pass.
    DesktopCompose(theme.desktop_bg, nullptr);

    // Capture the generation-tagged public handle BEFORE unlocking the
    // compositor so a racing destroy/recycle on another CPU cannot alias it.
    const u64 hwnd = WindowPublicHandle(h_comp);
    CompositorUnlock();

    // [win] create sentinel is emitted by WindowRegister (widget.cpp)
    // for all window creates — no duplicate needed here.
    custom::OnHandleAlloc(proc, hwnd, static_cast<u32>(duetos::core::SYS_WIN_CREATE), frame->rip);
    frame->rax = hwnd;
}

void DoWinDestroy(arch::TrapFrame* frame)
{
    KDBG_V(Win32Wm, "win32/wm", "DoWinDestroy hwnd", frame->rdi);
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        duetos::arch::SerialWrite("[sys] DoWinDestroy proc=null\n");
        frame->rax = 0;
        return;
    }

    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    if (h_comp == kWindowInvalid)
    {
        CompositorUnlock();
        frame->rax = 0;
        return;
    }
    WindowClose(h_comp);
    const Theme& theme = ThemeCurrent();
    DesktopCompose(theme.desktop_bg, nullptr);
    CompositorUnlock();

    // [win] destroy sentinel is emitted by WindowClose (widget.cpp)
    // for all window destroys — no duplicate needed here.
    custom::OnHandleClose(proc, frame->rdi);
    frame->rax = 1;
}

void DoWinShow(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u64 cmd = frame->rsi;

    const bool has_input = duetos::core::ProcessHasCap(proc, duetos::core::kCapInput);
    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    if (h_comp == kWindowInvalid)
    {
        CompositorUnlock();
        frame->rax = 0;
        return;
    }
    // v1: previous visibility state reported back as the Win32
    // ShowWindow BOOL return value. FALSE if the window wasn't
    // visible before this call.
    const bool was_visible = WindowIsVisible(h_comp);
    constexpr u32 kWmShowWindow = 0x0018;
    constexpr u32 kWmActivate = 0x0006;
    constexpr u32 kWmKillFocus = 0x0008;
    constexpr u32 kWmSetFocus = 0x0007;
    if (cmd == 0)
    {
        // SW_HIDE: clear the visible bit. Window stays alive in
        // the registry; hit-test + draw both skip it. Can be
        // re-shown with SW_SHOW / SW_SHOWNORMAL.
        if (WindowIsAlive(h_comp))
        {
            WindowSetVisible(h_comp, false);
            WindowPostMessage(h_comp, kWmShowWindow, 0, 0);
            WindowPostMessage(h_comp, kWmActivate, 0 /* WA_INACTIVE */, 0);
            WindowPostMessage(h_comp, kWmKillFocus, 0, 0);
        }
    }
    else
    {
        // SW_SHOW / SW_SHOWNORMAL / SW_MAXIMIZE / … — set
        // visible + raise to topmost / activate.
        if (WindowIsAlive(h_comp))
        {
            WindowSetVisible(h_comp, true);
            WindowPostMessage(h_comp, kWmShowWindow, 1, 0);
            if (CallerMayActivateLocked(proc, has_input))
            {
                WindowRaise(h_comp);
                WindowPostMessage(h_comp, kWmActivate, 1 /* WA_ACTIVE */, 0);
                WindowPostMessage(h_comp, kWmSetFocus, 0, 0);
            }
            else
            {
                // A show never fails because the foreground is refused: the
                // window is shown, just not activated (Windows does the same).
                WindowShowNoActivateLocked(h_comp);
            }
            if (!was_visible)
            {
                // Becoming visible invalidates the whole client area.
                WindowInvalidate(h_comp);
                (void)WindowDrainPaints();
            }
        }
    }
    const Theme& theme = ThemeCurrent();
    DesktopCompose(theme.desktop_bg, nullptr);
    CompositorUnlock();

    frame->rax = was_visible ? 1 : 0;
}

void DoWinMsgBox(arch::TrapFrame* frame)
{
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    const u64 pid = (proc != nullptr) ? proc->pid : 0;

    // IDOK per Win32 convention: every MessageBox caller that
    // branches on the return code takes the "OK" path.
    frame->rax = 1;

    // The record is a trace, not the box itself (user32 draws that), so a
    // program that may not write to the console only loses the record. Not a
    // sandbox denial: a hundred ordinary message boxes would end the process.
    if (!duetos::core::ProcessHasCap(proc, duetos::core::kCapSerialConsole))
        return;

    char text[duetos::core::kWinMsgBoxTextMax + 1];
    char caption[duetos::core::kWinTitleMax + 1];
    const bool have_text = CopyUserString(text, sizeof(text), frame->rdi);
    const bool have_cap = CopyUserString(caption, sizeof(caption), frame->rsi);

    const duetos::arch::SerialLineGuard line;
    duetos::arch::SerialWrite("[msgbox] pid=");
    duetos::arch::SerialWriteHex(pid);
    duetos::arch::SerialWrite(" caption=\"");
    duetos::arch::SerialWriteUntrusted(have_cap ? caption : "MessageBox");
    duetos::arch::SerialWrite("\" text=\"");
    duetos::arch::SerialWriteUntrusted(have_text ? text : "");
    duetos::arch::SerialWrite("\"\n");
}

namespace
{

// Layout of the MSG slice we copy to user for PeekMessage /
// GetMessage. Matches the first 32 bytes of the Win32 MSG struct:
// { HWND hwnd; UINT message; UINT _pad; WPARAM wParam; LPARAM
// lParam; }. Time / pt / lPrivate are left for the user stub to
// zero (or ignore).
struct UserMsg
{
    u64 hwnd;
    u32 message;
    u32 _pad;
    u64 wparam;
    u64 lparam;
};

// Win32 COLORREF is 0x00BBGGRR; the framebuffer uses 0x00RRGGBB.
// Convert at the syscall boundary so ring-3 callers don't need to
// know about our internal layout.
u32 ColorRefToRgb(u64 colorref)
{
    const u32 c = static_cast<u32>(colorref);
    const u32 r = (c >> 0) & 0xFF;
    const u32 g = (c >> 8) & 0xFF;
    const u32 b = (c >> 16) & 0xFF;
    return (r << 16) | (g << 8) | b;
}

bool CopyMsgToUser(const duetos::drivers::video::WindowMsg& m, u64 user_ptr)
{
    if (user_ptr == 0)
    {
        return false;
    }
    UserMsg out{};
    out.hwnd = static_cast<u64>(m.hwnd);
    out.message = m.message;
    out.wparam = m.wparam;
    out.lparam = m.lparam;
    return duetos::mm::CopyToUser(reinterpret_cast<void*>(user_ptr), &out, sizeof(out));
}

} // namespace

// Resolve a user-supplied opaque HWND to a compositor handle AND
// verify it belongs to the calling process. Prevents a ring-3
// PE from reading/writing another process's message queue. For
// v0 this also refuses pid == 0 (kernel-owned boot windows) so
// a PE can't PostMessage to the Calculator. Declared in
// window_syscall.h so other subsystem modules (GDI object
// handlers in gdi_objects.cpp) can share it.
u32 HwndToCompositorHandleForCaller(u64 hwnd, u64 pid)
{
    using namespace duetos::drivers::video;
    const u32 h_comp = HwndToCompositorHandle(hwnd);
    if (h_comp == kWindowInvalid)
    {
        return kWindowInvalid;
    }
    if (!WindowOwnedByProcess(h_comp, pid))
    {
        return kWindowInvalid;
    }
    return h_comp;
}

namespace
{

u32 HwndToCompositorHandleForTask(u64 hwnd, u64 pid, u64 tid)
{
    using namespace duetos::drivers::video;
    const u32 h_comp = HwndToCompositorHandleForCaller(hwnd, pid);
    if (h_comp == kWindowInvalid || WindowOwnerTid(h_comp) != tid)
    {
        return kWindowInvalid;
    }
    return h_comp;
}

} // namespace

void DoWinPeekMsg(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr || frame->rdi == 0)
    {
        frame->rax = 0;
        return;
    }

    const u64 filter_hwnd = frame->rsi;
    const bool remove = (frame->rdx != 0);
    const u64 tid = duetos::sched::CurrentTaskId();
    if (!GuiMessageEnsureQueue(proc->pid, tid))
    {
        frame->rax = 0;
        return;
    }

    u32 filter = 0;
    if (filter_hwnd != 0)
    {
        CompositorLock();
        const u32 h_comp = HwndToCompositorHandleForTask(filter_hwnd, proc->pid, tid);
        if (h_comp != kWindowInvalid)
        {
            filter = WindowPublicHandle(h_comp);
        }
        CompositorUnlock();
        if (filter == 0)
        {
            frame->rax = 0;
            return;
        }
    }

    for (;;)
    {
        GuiMessageClaim claim{};
        if (!GuiMessageSnapshot(proc->pid, tid, filter, &claim))
        {
            frame->rax = 0;
            return;
        }
        // No queue or compositor lock is held across a faultable user copy.
        // Failure abandons the claim, leaving the message untouched.
        if (!CopyMsgToUser(claim.message, frame->rdi))
        {
            frame->rax = 0;
            return;
        }
        if (GuiMessageCommit(claim, remove))
        {
            frame->rax = 1;
            return;
        }
        // A peer consumer or teardown invalidated this snapshot. Re-snapshot
        // and overwrite lpMsg with the exact message we actually commit.
    }
}

void DoWinGetMsg(arch::TrapFrame* frame)
{
    KDBG_V(Win32Wm, "win32/wm", "DoWinGetMsg msg_user", frame->rdi);
    using namespace duetos::drivers::video;
    // WM_QUIT per Win32. Breaks the user's message loop.
    constexpr u32 kWmQuit = 0x0012;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr || frame->rdi == 0)
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }

    const u64 filter_hwnd = frame->rsi;
    const u64 tid = duetos::sched::CurrentTaskId();
    if (!GuiMessageEnsureQueue(proc->pid, tid))
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }

    u32 filter = 0;
    if (filter_hwnd != 0)
    {
        CompositorLock();
        const u32 h_comp = HwndToCompositorHandleForTask(filter_hwnd, proc->pid, tid);
        if (h_comp != kWindowInvalid)
        {
            filter = WindowPublicHandle(h_comp);
        }
        CompositorUnlock();
        if (filter == 0)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
    }

    for (;;)
    {
        // Snapshot before probing. A producer that mutates any task queue or
        // invalidates a filtered HWND after this load publishes a new sequence
        // before waking; the scheduler then either observes the mismatch or
        // finds us fully enqueued under its own lock.
        const u64 observed_message_sequence = WindowMsgSequenceSnapshot();
        if (GuiSendBrokerGlobal().HasInboundPending(proc->pid, tid))
        {
            // Cross-thread sent messages take priority over queued posted
            // messages (standard Win32 semantics) and never drop a posted
            // message because we have not claimed from the posted queue.
            frame->rax = kWinGetMsgInboundSend;
            return;
        }
        GuiMessageClaim claim{};
        GuiMessageProbeToken ignored_probe_token{};
        const GuiMessageProbeResult probe = GuiMessageProbeQueue(proc->pid, tid, filter, &claim, &ignored_probe_token);
        if (probe == GuiMessageProbeResult::Message)
        {
            if (!CopyMsgToUser(claim.message, frame->rdi))
            {
                frame->rax = static_cast<u64>(-1);
                return;
            }
            if (GuiMessageCommit(claim, true))
            {
                // WM_QUIT breaks the caller's message loop. Standard Win32
                // behaviour: GetMessage returns FALSE after dequeuing it.
                frame->rax = (claim.message.message == kWmQuit) ? 0 : 1;
                return;
            }
            continue;
        }
        if (probe == GuiMessageProbeResult::Gone)
        {
            // Task teardown is terminal. Do not recreate the queue or spin on
            // an Empty/Gone ambiguity after the owning identity was reaped.
            frame->rax = static_cast<u64>(-1);
            return;
        }

        if (filter != 0)
        {
            CompositorLock();
            const bool filter_alive = HwndToCompositorHandleForTask(filter, proc->pid, tid) != kWindowInvalid;
            CompositorUnlock();
            if (!filter_alive)
            {
                frame->rax = static_cast<u64>(-1);
                return;
            }
        }

        // Nothing pending. The scheduler compares the pre-probe sequence and
        // enqueues under one g_sched_lock hold, closing the final SMP lost-wake
        // window without a 100 Hz polling timeout. Broadcasts are deliberately
        // global, so Woken and SequenceChanged both loop and re-probe this
        // task-owned queue. Cancellation unwinds to the outer syscall guard;
        // the wait primitive itself never finalizes a live C++ frame.
        const WindowMsgWaitResult wait_result = WindowMsgWaitIfSequenceUnchangedCancellable(observed_message_sequence);
        if (wait_result == WindowMsgWaitResult::Cancelled)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
    }
}

void DoWinPostMsg(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    bool ok = false;
    if ((frame->rdi >> 32) == 0 && (static_cast<u32>(frame->rdi) & kThreadMessageTag) != 0)
    {
        const u64 target_tid = static_cast<u32>(frame->rdi) & kThreadMessageTidMask;
        if (target_tid != 0 && duetos::sched::SchedTaskBelongsToProcessByTid(target_tid, proc))
        {
            ok = WindowPostThreadMessage(proc->pid, target_tid, static_cast<u32>(frame->rsi), frame->rdx, frame->r10);
        }
    }
    else
    {
        // HWND posting is same-process only until a credential-aware GUI
        // broker can filter cross-process messages. Resolve generation and
        // ownership under the compositor lock so the check and enqueue are
        // one transaction; foreign and stale HWNDs fail closed.
        CompositorLock();
        const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
        if (h_comp != kWindowInvalid)
        {
            ok = WindowPostMessage(h_comp, static_cast<u32>(frame->rsi), frame->rdx, frame->r10);
        }
        CompositorUnlock();
    }
    frame->rax = ok ? 1 : 0;
}

namespace
{

u32 MapGuiSendBeginResultToStatus(duetos::drivers::video::GuiSendServiceBeginResult r)
{
    using duetos::drivers::video::GuiSendServiceBeginResult;
    switch (r)
    {
    case GuiSendServiceBeginResult::SameTaskDirectRequired:
        return kGuiSendStatusSameTaskDirect;
    case GuiSendServiceBeginResult::Created:
        return kGuiSendStatusQueued;
    case GuiSendServiceBeginResult::Cycle:
        return kGuiSendStatusCycle;
    case GuiSendServiceBeginResult::TableFull:
    case GuiSendServiceBeginResult::CallerQuotaExceeded:
    case GuiSendServiceBeginResult::DepthLimit:
    case GuiSendServiceBeginResult::GenerationExhausted:
    case GuiSendServiceBeginResult::SequenceExhausted:
        return kGuiSendStatusBusy;
    case GuiSendServiceBeginResult::CrossProcessDenied:
    case GuiSendServiceBeginResult::InvalidTargetWindow:
    case GuiSendServiceBeginResult::InvalidMessage:
    case GuiSendServiceBeginResult::Rejected:
    case GuiSendServiceBeginResult::CallerEndpointStale:
    case GuiSendServiceBeginResult::TargetEndpointStale:
        return kGuiSendStatusDenied;
    case GuiSendServiceBeginResult::DeadlineElapsed:
    case GuiSendServiceBeginResult::ParentUnavailable:
    case GuiSendServiceBeginResult::ParentRequired:
    case GuiSendServiceBeginResult::InvariantViolation:
    default:
        return kGuiSendStatusFailed;
    }
}

u32 MapGuiSendReplyResultToStatus(duetos::drivers::video::GuiSendServiceReplyResult r)
{
    using duetos::drivers::video::GuiSendServiceReplyResult;
    switch (r)
    {
    case GuiSendServiceReplyResult::Committed:
        return kGuiSendStatusOk;
    case GuiSendServiceReplyResult::ActiveChild:
        return kGuiSendStatusActiveChild;
    case GuiSendServiceReplyResult::WrongDispatcher:
    case GuiSendServiceReplyResult::WrongClaim:
    case GuiSendServiceReplyResult::Rejected:
        return kGuiSendStatusDenied;
    case GuiSendServiceReplyResult::DeadlineExpired:
    case GuiSendServiceReplyResult::Terminal:
    case GuiSendServiceReplyResult::Stale:
    case GuiSendServiceReplyResult::EndpointStale:
    case GuiSendServiceReplyResult::InvariantViolation:
    default:
        return kGuiSendStatusFailed;
    }
}

u64 ComputeGuiSendDeadlineTicks(u64 now_ticks, u32 timeout_ms)
{
    u32 clamped_ms = (timeout_ms == 0u) ? kGuiSendDefaultTimeoutMs : timeout_ms;
    if (clamped_ms > kGuiSendMaxTimeoutMs)
        clamped_ms = kGuiSendMaxTimeoutMs;
    // Derive ticks from duetos::time::TickHz(); enforce >= 2 ticks so deadline > now.
    u64 delta_ticks = (static_cast<u64>(clamped_ms) * duetos::time::TickHz() + 999ULL) / 1000ULL;
    if (delta_ticks < 2u)
        delta_ticks = 2u;
    if (now_ticks > (~0ULL - delta_ticks))
        return ~0ULL;
    return now_ticks + delta_ticks;
}

struct ScopedGuiSendWriteLease
{
    duetos::mm::AddressSpaceWriteLease* lease = nullptr;
    ~ScopedGuiSendWriteLease()
    {
        if (lease != nullptr && lease->IsValid())
            (void)duetos::mm::AddressSpaceReleaseWriteLease(lease);
    }
};

} // namespace

void DoWinSendMsg(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    constexpr u64 kErrInval = static_cast<u64>(-22);
    constexpr u64 kErrFault = static_cast<u64>(-14);
    constexpr u64 kErrIntr = static_cast<u64>(-4);

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    const u64 tid = duetos::sched::CurrentTaskId();
    const u32 op = static_cast<u32>(frame->rdi);
    const u64 user_ptr = frame->rsi;
    const u64 user_len = frame->rdx;

    if (proc == nullptr || tid == 0 || user_ptr == 0 || user_len != sizeof(GuiSendPacketWire))
    {
        frame->rax = kErrInval;
        return;
    }

    GuiSendPacketWire pkt{};
    if (!duetos::mm::CopyFromUser(&pkt, reinterpret_cast<const void*>(user_ptr), sizeof(pkt)))
    {
        frame->rax = kErrFault;
        return;
    }
    if (pkt.reserved != 0 || pkt.reserved2 != 0)
    {
        frame->rax = kErrInval;
        return;
    }

    switch (op)
    {
    case kGuiSendOpBegin:
    {
        // Pin and validate the caller's writable output packet BEFORE acquiring
        // CompositorLock or queuing/waking the receiver so a read-only or
        // unmapped user_ptr fails with -EFAULT without ever dispatching WndProc.
        duetos::mm::AddressSpaceWriteLease write_lease{};
        if (proc->as == nullptr ||
            duetos::mm::AddressSpaceAcquireWriteLease(proc->as, user_ptr, sizeof(GuiSendPacketWire), &write_lease) !=
                duetos::mm::AddressSpaceWriteLeaseStatus::Ok)
        {
            frame->rax = kErrFault;
            return;
        }
        ScopedGuiSendWriteLease lease_guard{&write_lease};

        u32 public_hwnd = 0;
        u64 target_tid = 0;
        bool valid_hwnd = false;
        u64 call_cookie = 0;
        GuiSendServiceWakeAction wake{};
        GuiSendServiceBeginResult begin_r = GuiSendServiceBeginResult::InvalidTargetWindow;

        CompositorLock();
        const u32 h_comp = HwndToCompositorHandleForCaller(pkt.hwnd, proc->pid);
        if (h_comp != kWindowInvalid)
        {
            valid_hwnd = true;
            public_hwnd = WindowPublicHandle(h_comp);
            target_tid = WindowOwnerTid(h_comp);
            if (target_tid == tid)
            {
                begin_r = GuiSendServiceBeginResult::SameTaskDirectRequired;
            }
            else if (target_tid != 0)
            {
                const u64 now = duetos::time::TickCount();
                const u64 deadline = ComputeGuiSendDeadlineTicks(now, pkt.timeout_ms);
                begin_r =
                    GuiSendBrokerGlobal().BeginCrossTask(proc->pid, tid, target_tid, public_hwnd, pkt.message,
                                                         pkt.wparam, pkt.lparam, now, deadline, &call_cookie, &wake);
            }
        }
        CompositorUnlock();

        GuiSendPacketWire resp{};
        resp.hwnd = public_hwnd;
        resp.wparam = pkt.wparam;
        resp.lparam = pkt.lparam;
        resp.message = pkt.message;
        resp.cookie = (begin_r == GuiSendServiceBeginResult::Created) ? call_cookie : 0;
        resp.status = valid_hwnd ? MapGuiSendBeginResultToStatus(begin_r) : kGuiSendStatusDenied;
        const bool copied = duetos::mm::AddressSpaceCopyToWriteLease(write_lease, 0, &resp, sizeof(resp));
        (void)duetos::mm::AddressSpaceReleaseWriteLease(&write_lease);
        if (!copied)
        {
            if (begin_r == GuiSendServiceBeginResult::Created)
            {
                GuiSendServiceWakeAction cancel_wake{};
                (void)GuiSendBrokerGlobal().CancelCallCookie(proc->pid, tid, call_cookie, &cancel_wake);
                if (cancel_wake.wake_all != 0)
                    WindowMsgWakeAll();
            }
            frame->rax = kErrFault;
            return;
        }
        if (wake.wake_all != 0)
            WindowMsgWakeAll();
        frame->rax = resp.status;
        return;
    }

    case kGuiSendOpWaitOrPump:
    {
        const u64 wait_cookie = pkt.cookie;
        if (wait_cookie == 0)
        {
            GuiSendPacketWire resp{};
            resp.status = kGuiSendStatusDenied;
            if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(user_ptr), &resp, sizeof(resp)))
            {
                frame->rax = kErrFault;
                return;
            }
            frame->rax = resp.status;
            return;
        }

        for (;;)
        {
            const u64 observed_seq = WindowMsgSequenceSnapshot();
            const u64 now = duetos::time::TickCount();
            GuiSendBrokerDispatchOut disp{};
            u64 reply_value = 0;
            GuiSendServiceCompletionReason reason = GuiSendServiceCompletionReason::Invalid;
            GuiSendServiceWakeAction wake{};
            const GuiSendBrokerWaitOutcome outcome = GuiSendBrokerGlobal().PumpWaitingCall(
                proc->pid, tid, wait_cookie, now, &disp, &reply_value, &reason, &wake);
            if (wake.wake_all != 0)
                WindowMsgWakeAll();

            if (outcome == GuiSendBrokerWaitOutcome::Dispatch)
            {
                GuiSendPacketWire resp{};
                resp.hwnd = disp.hwnd;
                resp.wparam = disp.wparam;
                resp.lparam = disp.lparam;
                resp.cookie = disp.reply_cookie;
                resp.message = disp.message;
                resp.status = kGuiSendStatusDispatch;
                if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(user_ptr), &resp, sizeof(resp)))
                {
                    GuiSendServiceWakeAction abort_wake{};
                    GuiSendBrokerGlobal().AbortDispatchCookie(proc->pid, tid, disp.reply_cookie,
                                                              duetos::time::TickCount(), &abort_wake);
                    GuiSendServiceWakeAction cancel_wake{};
                    (void)GuiSendBrokerGlobal().CancelCallCookie(proc->pid, tid, wait_cookie, &cancel_wake);
                    if (abort_wake.wake_all != 0 || cancel_wake.wake_all != 0)
                        WindowMsgWakeAll();
                    frame->rax = kErrFault;
                    return;
                }
                frame->rax = kGuiSendStatusDispatch;
                return;
            }

            if (outcome == GuiSendBrokerWaitOutcome::Completed || outcome == GuiSendBrokerWaitOutcome::Failed ||
                outcome == GuiSendBrokerWaitOutcome::InvalidCookie)
            {
                GuiSendPacketWire resp{};
                resp.reply_value = (outcome == GuiSendBrokerWaitOutcome::Completed) ? reply_value : 0;
                if (outcome == GuiSendBrokerWaitOutcome::Completed)
                    resp.status = kGuiSendStatusCompleted;
                else if (outcome == GuiSendBrokerWaitOutcome::InvalidCookie)
                    resp.status = kGuiSendStatusDenied;
                else
                    resp.status = kGuiSendStatusFailed;
                if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(user_ptr), &resp, sizeof(resp)))
                {
                    frame->rax = kErrFault;
                    return;
                }
                frame->rax = resp.status;
                return;
            }

            u64 deadline = 0;
            if (!GuiSendBrokerGlobal().LookupCallDeadline(proc->pid, tid, wait_cookie, &deadline))
                continue;
            const u64 rem = (deadline > now) ? (deadline - now) : 1u;
            const WindowMsgWaitResult wr = WindowMsgWaitIfSequenceUnchangedTimeoutCancellable(observed_seq, rem);
            if (wr == WindowMsgWaitResult::Cancelled)
            {
                GuiSendServiceWakeAction cancel_wake{};
                (void)GuiSendBrokerGlobal().CancelCallCookie(proc->pid, tid, wait_cookie, &cancel_wake);
                if (cancel_wake.wake_all != 0)
                    WindowMsgWakeAll();
                frame->rax = kErrIntr;
                return;
            }
        }
    }

    case kGuiSendOpReply:
    {
        GuiSendServiceWakeAction wake{};
        const GuiSendServiceReplyResult rr = GuiSendBrokerGlobal().CommitReplyCookie(
            proc->pid, tid, pkt.cookie, duetos::time::TickCount(), pkt.reply_value, &wake);
        if (wake.wake_all != 0)
            WindowMsgWakeAll();

        GuiSendPacketWire resp{};
        resp.status = MapGuiSendReplyResultToStatus(rr);
        resp.cookie = (rr == GuiSendServiceReplyResult::ActiveChild) ? pkt.cookie : 0;
        if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(user_ptr), &resp, sizeof(resp)))
        {
            frame->rax = kErrFault;
            return;
        }
        frame->rax = resp.status;
        return;
    }

    case kGuiSendOpCancel:
    {
        GuiSendServiceWakeAction wake{};
        const bool ok = GuiSendBrokerGlobal().CancelCallCookie(proc->pid, tid, pkt.cookie, &wake);
        if (wake.wake_all != 0)
            WindowMsgWakeAll();

        GuiSendPacketWire resp{};
        resp.status = ok ? kGuiSendStatusOk : kGuiSendStatusDenied;
        if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(user_ptr), &resp, sizeof(resp)))
        {
            frame->rax = kErrFault;
            return;
        }
        frame->rax = resp.status;
        return;
    }

    case kGuiSendOpPumpInbound:
    {
        GuiSendBrokerDispatchOut disp{};
        GuiSendServiceWakeAction wake{};
        const bool got = GuiSendBrokerGlobal().PumpInbound(proc->pid, tid, duetos::time::TickCount(), &disp, &wake);
        if (wake.wake_all != 0)
            WindowMsgWakeAll();

        GuiSendPacketWire resp{};
        if (got)
        {
            resp.hwnd = disp.hwnd;
            resp.wparam = disp.wparam;
            resp.lparam = disp.lparam;
            resp.cookie = disp.reply_cookie;
            resp.message = disp.message;
            resp.status = kGuiSendStatusDispatch;
            if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(user_ptr), &resp, sizeof(resp)))
            {
                GuiSendServiceWakeAction abort_wake{};
                GuiSendBrokerGlobal().AbortDispatchCookie(proc->pid, tid, disp.reply_cookie, duetos::time::TickCount(),
                                                          &abort_wake);
                if (abort_wake.wake_all != 0)
                    WindowMsgWakeAll();
                frame->rax = kErrFault;
                return;
            }
            frame->rax = kGuiSendStatusDispatch;
            return;
        }

        resp.status = kGuiSendStatusIdle;
        if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(user_ptr), &resp, sizeof(resp)))
        {
            frame->rax = kErrFault;
            return;
        }
        frame->rax = kGuiSendStatusIdle;
        return;
    }

    default:
        frame->rax = kErrInval;
        return;
    }
}

void DoGdiFillRect(arch::TrapFrame* frame)
{
    KDBG(Gdi, "win32/gdi", "DoGdiFillRect");
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    bool ok = false;
    if (h_comp != kWindowInvalid)
    {
        const i32 x = static_cast<i32>(frame->rsi);
        const i32 y = static_cast<i32>(frame->rdx);
        const i32 w = static_cast<i32>(frame->r10);
        const i32 h = static_cast<i32>(frame->r8);
        WindowClientFillRect(h_comp, x, y, w, h, ColorRefToRgb(frame->r9));
        const Theme& theme = ThemeCurrent();
        DesktopCompose(theme.desktop_bg, nullptr);
        ok = true;
    }
    CompositorUnlock();
    frame->rax = ok ? 1 : 0;
}

void DoGdiRectangle(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    bool ok = false;
    if (h_comp != kWindowInvalid)
    {
        const i32 x = static_cast<i32>(frame->rsi);
        const i32 y = static_cast<i32>(frame->rdx);
        const i32 w = static_cast<i32>(frame->r10);
        const i32 h = static_cast<i32>(frame->r8);
        WindowClientRectangle(h_comp, x, y, w, h, ColorRefToRgb(frame->r9));
        const Theme& theme = ThemeCurrent();
        DesktopCompose(theme.desktop_bg, nullptr);
        ok = true;
    }
    CompositorUnlock();
    frame->rax = ok ? 1 : 0;
}

namespace
{

/// Bytes one SYS_GDI_TEXT_OUT / SYS_GDI_TEXT_OUT_W call keeps.
inline constexpr u32 kGdiTextOutSyscallMax = 255;

/// Record a NUL-terminated run on a window: inline in the primitive
/// when it fits kWinTextOutMax, otherwise as a pool-backed TextEx run
/// with the same 8x8 transparent rendering.
void GdiRecordWindowText(u32 h_comp, i32 x, i32 y, const char* text, u32 rgb)
{
    using namespace duetos::drivers::video;
    u32 len = 0;
    while (len < kGdiTextOutSyscallMax && text[len] != '\0')
        ++len;
    if (len <= kWinTextOutMax)
    {
        WindowClientTextOut(h_comp, x, y, text, rgb);
        return;
    }
    WinGdiTextDesc d{};
    d.x = x;
    d.y = y;
    d.text = text;
    d.len = len;
    d.glyph = &Font8x8Lookup;
    d.glyph_h = 8;
    d.cell_w = 8;
    d.cell_h = 8;
    d.fg = rgb;
    d.rop2 = gdiraster::kRop2Copy;
    (void)WindowClientTextEx(h_comp, d);
}

} // namespace

void DoGdiTextOut(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    char text[kGdiTextOutSyscallMax + 1];
    for (u32 i = 0; i < sizeof(text); ++i)
        text[i] = '\0';
    const u64 user_text = frame->r10;
    const u64 user_len = frame->r8;
    if (user_text != 0 && user_len > 0)
    {
        const u64 copy_len = (user_len > kGdiTextOutSyscallMax) ? kGdiTextOutSyscallMax : user_len;
        if (!duetos::mm::CopyFromUser(text, reinterpret_cast<const void*>(user_text), copy_len))
        {
            frame->rax = 0;
            return;
        }
        text[copy_len] = '\0';
    }
    // Dispatch by HDC handle tag — memDC target paints the glyphs
    // into the selected bitmap (8x8 font), otherwise treat the HDC
    // as an HWND and record a TextOut display-list primitive.
    const i32 x = static_cast<i32>(frame->rsi);
    const i32 y = static_cast<i32>(frame->rdx);
    const u32 rgb = ColorRefToRgb(frame->r9);
    const u64 hdc = frame->rdi;
    const u64 tag = hdc & kGdiTagMask;
    bool ok = false;
    if (tag == kGdiTagMemDC)
    {
        WinGdiBitmapPinGuard pin;
        MemDC dc{};
        Bitmap bmp{};
        if (GdiPinMemDcBitmap(hdc, &dc, &bmp, &pin.slot))
        {
            pin.pinned = true;
            // For memDC targets the syscall's r9 carries the
            // TextOutA fallback colour (white from the IAT stub)
            // which we ignore in favour of the DC's SetTextColor
            // state. bk_mode=OPAQUE fills the glyph cell
            // background with bk_color; TRANSPARENT leaves it
            // unchanged.
            const bool opaque = (dc.bk_mode == kBkModeOpaque);
            GdiPaintTextOnBitmapWithFont(&bmp, x, y, text, dc.text_color, dc.bk_color, opaque, dc.selected_font);
            ok = true;
        }
    }
    else
    {
        // Window HDC — consult per-window DC state for text colour
        // if the app called SetTextColor; otherwise fall back to
        // the syscall's colour arg (which came from the IAT stub's
        // default-white for TextOutA, or the caller's explicit
        // COLORREF for the native SYS_GDI_TEXT_OUT path).
        u32 paint_rgb = rgb;
        u32 dc_text_rgb = 0;
        if (GdiLookupWindowDcTextColor(static_cast<u32>(hdc), &dc_text_rgb))
            paint_rgb = dc_text_rgb;
        CompositorLock();
        const u32 h_comp = HwndToCompositorHandleForCaller(hdc, proc->pid);
        if (h_comp != kWindowInvalid)
        {
            GdiRecordWindowText(h_comp, x, y, text, paint_rgb);
            const Theme& theme = ThemeCurrent();
            DesktopCompose(theme.desktop_bg, nullptr);
            ok = true;
        }
        CompositorUnlock();
    }
    frame->rax = ok ? 1 : 0;
}

void DoGdiTextOutW(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    // UTF-16 copy-in + high-byte strip. Each wchar_t (u16) becomes
    // one char. Non-ASCII (> 0x7F) falls back to '?' so the glyph
    // lookup gets a valid placeholder.
    char text[kGdiTextOutSyscallMax + 1];
    for (u32 i = 0; i < sizeof(text); ++i)
        text[i] = '\0';
    const u64 user_text = frame->r10;
    const u64 user_len_wchars = frame->r8;
    if (user_text != 0 && user_len_wchars > 0)
    {
        const u64 clamp = (user_len_wchars > kGdiTextOutSyscallMax) ? kGdiTextOutSyscallMax : user_len_wchars;
        // Copy the UTF-16 source into a small on-stack buffer, then
        // walk it byte-by-byte to produce ASCII. Stack-bounce is
        // kGdiTextOutSyscallMax * 2 = 510 bytes.
        u16 wbuf[kGdiTextOutSyscallMax];
        if (!duetos::mm::CopyFromUser(wbuf, reinterpret_cast<const void*>(user_text), clamp * 2))
        {
            frame->rax = 0;
            return;
        }
        for (u64 i = 0; i < clamp; ++i)
        {
            const u16 wc = wbuf[i];
            text[i] = (wc < 0x80) ? static_cast<char>(wc) : '?';
        }
        text[clamp] = '\0';
    }
    // Dispatch — identical to DoGdiTextOut from here on.
    const i32 x = static_cast<i32>(frame->rsi);
    const i32 y = static_cast<i32>(frame->rdx);
    const u32 rgb = ColorRefToRgb(frame->r9);
    const u64 hdc = frame->rdi;
    const u64 tag = hdc & kGdiTagMask;
    bool ok = false;
    if (tag == kGdiTagMemDC)
    {
        WinGdiBitmapPinGuard pin;
        MemDC dc{};
        Bitmap bmp{};
        if (GdiPinMemDcBitmap(hdc, &dc, &bmp, &pin.slot))
        {
            pin.pinned = true;
            const bool opaque = (dc.bk_mode == kBkModeOpaque);
            GdiPaintTextOnBitmapWithFont(&bmp, x, y, text, dc.text_color, dc.bk_color, opaque, dc.selected_font);
            ok = true;
        }
    }
    else
    {
        u32 paint_rgb = rgb;
        u32 dc_text_rgb = 0;
        if (GdiLookupWindowDcTextColor(static_cast<u32>(hdc), &dc_text_rgb))
            paint_rgb = dc_text_rgb;
        CompositorLock();
        const u32 h_comp = HwndToCompositorHandleForCaller(hdc, proc->pid);
        if (h_comp != kWindowInvalid)
        {
            GdiRecordWindowText(h_comp, x, y, text, paint_rgb);
            const Theme& theme = ThemeCurrent();
            DesktopCompose(theme.desktop_bg, nullptr);
            ok = true;
        }
        CompositorUnlock();
    }
    frame->rax = ok ? 1 : 0;
}

void DoGdiClear(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    bool ok = false;
    if (h_comp != kWindowInvalid)
    {
        WindowClearDisplayList(h_comp);
        const Theme& theme = ThemeCurrent();
        DesktopCompose(theme.desktop_bg, nullptr);
        ok = true;
    }
    CompositorUnlock();
    frame->rax = ok ? 1 : 0;
}

void DoWinMove(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u32 x = static_cast<u32>(frame->rsi);
    const u32 y = static_cast<u32>(frame->rdx);
    const u32 w = static_cast<u32>(frame->r10);
    const u32 h = static_cast<u32>(frame->r8);
    const u64 flags = frame->r9;
    constexpr u64 kNoMove = 1;
    constexpr u64 kNoSize = 2;

    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    bool ok = false;
    bool did_move = false;
    bool did_size = false;
    if (h_comp != kWindowInvalid)
    {
        if ((flags & kNoMove) == 0)
        {
            WindowMoveTo(h_comp, x, y);
            did_move = true;
        }
        if ((flags & kNoSize) == 0)
        {
            WindowResizeTo(h_comp, w, h);
            did_size = true;
        }
        // Post WM_MOVE / WM_SIZE to the window. lParam packs
        // x/y or w/h per Win32 (LOWORD = x/w, HIWORD = y/h).
        constexpr u32 kWmMove = 0x0003;
        constexpr u32 kWmSize = 0x0005;
        u32 wx = 0, wy = 0, ww = 0, wh = 0;
        (void)WindowGetBounds(h_comp, &wx, &wy, &ww, &wh);
        if (did_move)
        {
            const u64 lp = (static_cast<u64>(wx) & 0xFFFF) | ((static_cast<u64>(wy) & 0xFFFF) << 16);
            WindowPostMessage(h_comp, kWmMove, 0, lp);
        }
        if (did_size)
        {
            const u64 lp = (static_cast<u64>(ww) & 0xFFFF) | ((static_cast<u64>(wh) & 0xFFFF) << 16);
            WindowPostMessage(h_comp, kWmSize, 0 /* SIZE_RESTORED */, lp);
        }
        const Theme& theme = ThemeCurrent();
        DesktopCompose(theme.desktop_bg, nullptr);
        ok = true;
    }
    CompositorUnlock();
    frame->rax = ok ? 1 : 0;
}

void DoWinGetRect(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u64 selector = frame->rsi;
    const u64 user_ptr = frame->rdx;
    if (user_ptr == 0)
    {
        frame->rax = 0;
        return;
    }

    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    i32 rect[4] = {0, 0, 0, 0};
    bool ok = false;
    if (h_comp != kWindowInvalid)
    {
        u32 wx = 0, wy = 0, ww = 0, wh = 0;
        if (WindowGetBounds(h_comp, &wx, &wy, &ww, &wh))
        {
            if (selector == 1)
            {
                // Client rect: local coords, 0..width/height.
                // Title bar trimmed off the top (22 px default,
                // or chrome.title_height if non-zero), 2-px
                // border on every other edge.
                const u32 tbh = 22; // match widget chrome default
                rect[0] = 0;
                rect[1] = 0;
                rect[2] = static_cast<i32>((ww > 4) ? ww - 4 : 0);
                rect[3] = static_cast<i32>((wh > tbh + 4) ? wh - tbh - 4 : 0);
            }
            else
            {
                rect[0] = static_cast<i32>(wx);
                rect[1] = static_cast<i32>(wy);
                rect[2] = static_cast<i32>(wx + ww);
                rect[3] = static_cast<i32>(wy + wh);
            }
            ok = true;
        }
    }
    CompositorUnlock();

    if (!ok)
    {
        frame->rax = 0;
        return;
    }
    if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(user_ptr), rect, sizeof(rect)))
    {
        frame->rax = 0;
        return;
    }
    frame->rax = 1;
}

// --- Timer syscalls -----------------------------------------------

void DoWinTimerSet(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u32 timer_id = static_cast<u32>(frame->rsi);
    const u32 interval_ms = static_cast<u32>(frame->rdx);
    if (interval_ms == 0)
    {
        frame->rax = 0;
        return;
    }
    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    bool ok = false;
    if (h_comp != kWindowInvalid)
    {
        ok = WindowTimerSet(proc->pid, h_comp, timer_id, interval_ms);
    }
    CompositorUnlock();
    frame->rax = ok ? static_cast<u64>(timer_id) : 0;
}

void DoWinTimerKill(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u32 timer_id = static_cast<u32>(frame->rsi);
    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    bool ok = false;
    if (h_comp != kWindowInvalid)
    {
        ok = WindowTimerKill(proc->pid, h_comp, timer_id);
    }
    CompositorUnlock();
    frame->rax = ok ? 1 : 0;
}

// --- GDI extra primitives -----------------------------------------

void DoGdiLine(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    bool ok = false;
    if (h_comp != kWindowInvalid)
    {
        const i32 x0 = static_cast<i32>(frame->rsi);
        const i32 y0 = static_cast<i32>(frame->rdx);
        const i32 x1 = static_cast<i32>(frame->r10);
        const i32 y1 = static_cast<i32>(frame->r8);
        WindowClientLine(h_comp, x0, y0, x1, y1, ColorRefToRgb(frame->r9));
        const Theme& theme = ThemeCurrent();
        DesktopCompose(theme.desktop_bg, nullptr);
        ok = true;
    }
    CompositorUnlock();
    frame->rax = ok ? 1 : 0;
}

void DoGdiEllipse(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    bool ok = false;
    if (h_comp != kWindowInvalid)
    {
        const i32 x = static_cast<i32>(frame->rsi);
        const i32 y = static_cast<i32>(frame->rdx);
        const i32 w = static_cast<i32>(frame->r10);
        const i32 h = static_cast<i32>(frame->r8);
        WindowClientEllipse(h_comp, x, y, w, h, ColorRefToRgb(frame->r9));
        const Theme& theme = ThemeCurrent();
        DesktopCompose(theme.desktop_bg, nullptr);
        ok = true;
    }
    CompositorUnlock();
    frame->rax = ok ? 1 : 0;
}

void DoGdiSetPixel(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    bool ok = false;
    if (h_comp != kWindowInvalid)
    {
        const i32 x = static_cast<i32>(frame->rsi);
        const i32 y = static_cast<i32>(frame->rdx);
        WindowClientPixel(h_comp, x, y, ColorRefToRgb(frame->r10));
        const Theme& theme = ThemeCurrent();
        DesktopCompose(theme.desktop_bg, nullptr);
        ok = true;
    }
    CompositorUnlock();
    frame->rax = ok ? 1 : 0;
}

void DoGdiBitBlt(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const i32 dst_x = static_cast<i32>(frame->rsi);
    const i32 dst_y = static_cast<i32>(frame->rdx);
    const u32 src_w = static_cast<u32>(frame->r10);
    const u32 src_h = static_cast<u32>(frame->r8);
    const u64 user_src = frame->r9;

    // Reject empty / absurd sizes up front; cap against the pool
    // so a malicious caller can't burn kheap on a huge allocation.
    if (src_w == 0 || src_h == 0 || user_src == 0)
    {
        frame->rax = 0;
        return;
    }
    constexpr u64 kMaxPresentPixels = kWinMaxPresentBytes / 4u;
    if (static_cast<u64>(src_w) > kMaxPresentPixels / static_cast<u64>(src_h))
    {
        frame->rax = 0;
        return;
    }
    const u64 bytes64 = static_cast<u64>(src_w) * static_cast<u64>(src_h) * 4u;
    if (bytes64 > kWinMaxPresentBytes)
    {
        frame->rax = 0;
        return;
    }
    const u32 bytes = static_cast<u32>(bytes64);

    // Stage pixels in a kheap bounce buffer before taking CompositorLock.
    u32* staging = static_cast<u32*>(duetos::mm::KMalloc(bytes));
    if (staging == nullptr)
    {
        frame->rax = 0;
        return;
    }
    if (!duetos::mm::CopyFromUser(staging, reinterpret_cast<const void*>(user_src), bytes))
    {
        duetos::mm::KFree(staging);
        frame->rax = 0;
        return;
    }

    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    bool ok = false;
    u32* to_free = staging;
    if (h_comp != kWindowInvalid)
    {
        if (bytes64 > kWinBlitPoolBytes)
        {
            to_free = WindowSwapPresentBuffer(h_comp, staging, src_w, src_h);
        }
        else
        {
            WindowClientBitBlt(h_comp, dst_x, dst_y, staging, src_w, src_h);
        }
        const Theme& theme = ThemeCurrent();
        DesktopCompose(theme.desktop_bg, nullptr);
        ok = true;
    }
    CompositorUnlock();

    if (to_free != nullptr)
        duetos::mm::KFree(to_free);
    frame->rax = ok ? 1 : 0;
}

// --- Async input state + cursor + capture -------------------------
//
// SYS_WIN_GET_CURSOR / SYS_WIN_SET_CURSOR are gated on kCapInput by
// `SyscallGate` (cap_table.def): a process missing the cap never reaches
// the handler. Key state and the clipboard are not in that table; they are
// open to the foreground program, decided by CallerMayUseInputLocked.

void DoWinGetKeyState(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    frame->rax = 0;
    const u16 code = static_cast<u16>(frame->rdi & 0xFFFF);
    const duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
        return;
    const bool has_input = duetos::core::ProcessHasCap(proc, duetos::core::kCapInput);
    CompositorLock();
    // Sample first, decide second: a login gate or secure screen that comes up
    // in between then hides the sample instead of leaking it.
    // A key pressed into an overlay stays the overlay's until it is released.
    const bool down = WindowKeyIsDown(code) && (has_input || !WindowKeyIsOverlays(code));
    const bool allowed = CallerMayUseInputLocked(proc->pid, has_input, /*keys=*/true);
    CompositorUnlock();
    // Win32 layout: bit 15 = currently down, bit 0 = toggled.
    // GAP: the toggle bit is always 0 - revisit when the keyboard layer
    // publishes the CapsLock / NumLock state.
    // Not being in front reads as "no key down", as the caller's own UI
    // expects; it is not a sandbox denial and must not count towards a kill.
    frame->rax = (allowed && down) ? 0x8000u : 0;
}

void DoWinGetCursor(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    const u64 user_ptr = frame->rdi;
    if (user_ptr == 0)
    {
        frame->rax = 0;
        return;
    }
    u32 x = 0, y = 0;
    CompositorLock();
    WindowGetCursor(&x, &y);
    CompositorUnlock();
    i32 pt[2] = {static_cast<i32>(x), static_cast<i32>(y)};
    if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(user_ptr), pt, sizeof(pt)))
    {
        frame->rax = 0;
        return;
    }
    frame->rax = 1;
}

void DoWinSetCursor(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr || !duetos::core::ProcessHasCap(proc, duetos::core::kCapInput))
    {
        duetos::core::RecordSandboxDenial(duetos::core::kCapInput);
        frame->rax = 0;
        return;
    }
    // Interpret signed screen coordinates and clamp to framebuffer extents so
    // extreme values (e.g. INT32_MIN / 0x80000000) cannot overflow i32 deltas.
    const i32 raw_x = static_cast<i32>(static_cast<u32>(frame->rdi));
    const i32 raw_y = static_cast<i32>(static_cast<u32>(frame->rsi));
    const FramebufferInfo fb = FramebufferGet();
    const u32 max_x = (fb.width > 0) ? (fb.width - 1u) : 1023u;
    const u32 max_y = (fb.height > 0) ? (fb.height - 1u) : 767u;
    const u32 x = (raw_x <= 0) ? 0u : ((static_cast<u32>(raw_x) > max_x) ? max_x : static_cast<u32>(raw_x));
    const u32 y = (raw_y <= 0) ? 0u : ((static_cast<u32>(raw_y) > max_y) ? max_y : static_cast<u32>(raw_y));
    CompositorLock();
    WindowSetCursor(x, y);
    CompositorUnlock();
    frame->rax = 1;
}

// Mouse motion + wheel accumulator — drained by SYS_WIN_GET_MOUSE_DELTA
// (DirectInput's `IDirectInputDevice8::GetDeviceState` for mouse
// devices). Each input source (PS/2, xHCI HID) calls
// `MouseInputAccumulate` for every packet; readers drain the totals.
//
// Why a separate path from the cursor: the cursor position can be
// programmatically warped (SetCursor / WindowSetCursor for capture
// confinement). DirectInput consumers want raw motion regardless of
// any warps, so we accumulate the per-packet `dx/dy` here, untouched
// by the warp logic in the compositor.
namespace
{
struct MouseAccum
{
    sync::SpinLock lock;
    i32 dx;
    i32 dy;
    i32 dz;     // wheel (z axis); positive = away from user (Win32 convention)
    u8 buttons; // last-seen button mask (snapshot, not accumulated)
};
MouseAccum g_mouse_accum{};
} // namespace

void MouseInputAccumulate(i32 dx, i32 dy, i32 dz, u8 buttons)
{
    sync::SpinLockGuard g(g_mouse_accum.lock);
    // Saturate at i32 limits — a stuck IRQ source must not overflow
    // and wrap into the opposite sign.
    auto add_sat = [](i32 cur, i32 add) -> i32
    {
        const i64 sum = static_cast<i64>(cur) + static_cast<i64>(add);
        if (sum > 0x7FFFFFFFll)
            return 0x7FFFFFFF;
        if (sum < -0x80000000ll)
            return static_cast<i32>(-0x80000000ll);
        return static_cast<i32>(sum);
    };
    g_mouse_accum.dx = add_sat(g_mouse_accum.dx, dx);
    g_mouse_accum.dy = add_sat(g_mouse_accum.dy, dy);
    g_mouse_accum.dz = add_sat(g_mouse_accum.dz, dz);
    g_mouse_accum.buttons = buttons;
}

void DoWinGetMouseDelta(arch::TrapFrame* frame)
{
    const u64 user_ptr = frame->rdi;
    if (user_ptr == 0)
    {
        frame->rax = 0;
        return;
    }

    // Snapshot + zero under the lock so two concurrent readers (e.g.
    // a Win32 PE polling DI mouse and a kernel diagnostic shell
    // command) see disjoint deltas — the bytes a reader sees are the
    // bytes the next reader doesn't.
    i32 dx, dy, dz;
    u8 buttons;
    {
        sync::SpinLockGuard g(g_mouse_accum.lock);
        dx = g_mouse_accum.dx;
        dy = g_mouse_accum.dy;
        dz = g_mouse_accum.dz;
        buttons = g_mouse_accum.buttons;
        g_mouse_accum.dx = 0;
        g_mouse_accum.dy = 0;
        g_mouse_accum.dz = 0;
    }

    // DIMOUSESTATE-shaped output: lX, lY, lZ as i32; rgbButtons[4]
    // each high-bit-set when down. Match the layout dinput8 expected
    // from the previous keystate-poll path so the DLL doesn't need a
    // second packing.
    u8 out[16] = {};
    out[0] = static_cast<u8>(dx & 0xFF);
    out[1] = static_cast<u8>((dx >> 8) & 0xFF);
    out[2] = static_cast<u8>((dx >> 16) & 0xFF);
    out[3] = static_cast<u8>((dx >> 24) & 0xFF);
    out[4] = static_cast<u8>(dy & 0xFF);
    out[5] = static_cast<u8>((dy >> 8) & 0xFF);
    out[6] = static_cast<u8>((dy >> 16) & 0xFF);
    out[7] = static_cast<u8>((dy >> 24) & 0xFF);
    out[8] = static_cast<u8>(dz & 0xFF);
    out[9] = static_cast<u8>((dz >> 8) & 0xFF);
    out[10] = static_cast<u8>((dz >> 16) & 0xFF);
    out[11] = static_cast<u8>((dz >> 24) & 0xFF);
    out[12] = (buttons & duetos::drivers::input::kMouseButtonLeft) ? 0x80 : 0;
    out[13] = (buttons & duetos::drivers::input::kMouseButtonRight) ? 0x80 : 0;
    out[14] = (buttons & duetos::drivers::input::kMouseButtonMiddle) ? 0x80 : 0;
    out[15] = 0; // X1 — not reported by PS/2; xHCI HID can fill once wired

    if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(user_ptr), out, sizeof(out)))
    {
        frame->rax = 0;
        return;
    }
    frame->rax = 1;
}

void DoWinSetCapture(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    CompositorLock();
    const WindowHandle cur = WindowGetCapture();
    const bool foreign_capture = (cur != kWindowInvalid && !WindowOwnedByProcess(cur, proc->pid));
    if (frame->rdi == 0)
    {
        // Releasing capture via SetCapture(NULL) must never clear another process's capture.
        if (foreign_capture)
        {
            CompositorUnlock();
            frame->rax = 0;
            return;
        }
        const WindowHandle prev = WindowSetCapture(kWindowInvalid);
        const u64 prev_hwnd =
            (prev != kWindowInvalid && WindowOwnedByProcess(prev, proc->pid)) ? WindowPublicHandle(prev) : 0;
        CompositorUnlock();
        frame->rax = prev_hwnd;
        return;
    }
    const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    if (h_comp == kWindowInvalid)
    {
        // Fail closed on foreign or stale HWND instead of clearing active capture.
        CompositorUnlock();
        frame->rax = 0;
        return;
    }
    // Only the process owning the active foreground window may acquire mouse
    // capture (prevents a background process from hijacking global capture
    // even when no capture is currently held).
    const WindowHandle active = WindowActive();
    if (active == kWindowInvalid || !WindowOwnedByProcess(active, proc->pid))
    {
        CompositorUnlock();
        frame->rax = 0;
        return;
    }
    const WindowHandle prev = WindowSetCapture(h_comp);
    const u64 prev_hwnd =
        (prev != kWindowInvalid && WindowOwnedByProcess(prev, proc->pid)) ? WindowPublicHandle(prev) : 0;
    CompositorUnlock();
    frame->rax = prev_hwnd;
}

void DoWinReleaseCapture(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    bool ok = true;
    CompositorLock();
    const WindowHandle cur = WindowGetCapture();
    if (cur != kWindowInvalid)
    {
        if (WindowOwnedByProcess(cur, proc->pid))
            WindowReleaseCapture();
        else
            ok = false;
    }
    CompositorUnlock();
    frame->rax = ok ? 1 : 0;
}

void DoWinGetCapture(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    CompositorLock();
    const WindowHandle h = WindowGetCapture();
    const u64 hwnd = (h != kWindowInvalid && WindowOwnedByProcess(h, proc->pid)) ? WindowPublicHandle(h) : 0;
    CompositorUnlock();
    frame->rax = hwnd;
}

// --- Clipboard ---------------------------------------------------

void DoWinClipSetText(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    const duetos::core::Process* proc = duetos::core::CurrentProcess();
    const u64 user_text = frame->rdi;
    frame->rax = 0;
    if (proc == nullptr)
        return;
    // User memory is staged before the compositor lock is taken.
    char* utf8 = static_cast<char*>(duetos::mm::KMalloc(kClipboardUtf8Max));
    if (utf8 == nullptr)
        return;
    utf8[0] = '\0'; // a null pointer clears the clipboard
    if (user_text != 0 && !CopyUserString(utf8, kClipboardUtf8Max, user_text))
    {
        // Bad pointer or longer than the clipboard: refuse, keep the old text.
        // What fitted was copied before the call failed.
        ClipboardScrub(utf8, kClipboardUtf8Max);
        duetos::mm::KFree(utf8);
        return;
    }
    u32 len = 0;
    while (utf8[len] != '\0')
        ++len;
    char text[kWindowClipboardMax];
    ClipboardAsciiFromUtf8(utf8, text, sizeof(text));
    const bool has_input = duetos::core::ProcessHasCap(proc, duetos::core::kCapInput);
    CompositorLock();
    const bool allowed = CallerMayUseInputLocked(proc->pid, has_input, /*keys=*/false);
    if (allowed)
    {
        // A ring-3 process is not the local console typing: its text is never
        // pasted into the kernel shell with Local authority (widget.h). This
        // call also drops the previous UTF-8 copy.
        WindowClipboardSetTextUntrusted(text);
        g_clipboard_utf8.Set(utf8, len);
    }
    CompositorUnlock();
    ClipboardScrub(text, sizeof(text));
    ClipboardScrub(utf8, len);
    duetos::mm::KFree(utf8);
    frame->rax = allowed ? 1 : 0;
}

void DoWinClipGetText(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    const duetos::core::Process* proc = duetos::core::CurrentProcess();
    const u64 user_ptr = frame->rdi;
    const u64 cap = frame->rsi;
    frame->rax = 0;
    if (proc == nullptr || (user_ptr != 0 && cap == 0))
        return;
    const bool has_input = duetos::core::ProcessHasCap(proc, duetos::core::kCapInput);
    if (user_ptr == 0)
    {
        // Length only. Programs ask on every idle pass to update a Paste
        // button, so nothing is allocated or copied.
        CompositorLock();
        if (CallerMayUseInputLocked(proc->pid, has_input, /*keys=*/false))
            frame->rax = g_clipboard_utf8.Present() ? g_clipboard_utf8.Length() : WindowClipboardLength();
        CompositorUnlock();
        return;
    }
    const u32 bounded_cap = cap > kClipboardUtf8Max ? kClipboardUtf8Max : static_cast<u32>(cap);
    char* kbuf = static_cast<char*>(duetos::mm::KMalloc(bounded_cap));
    if (kbuf == nullptr)
        return;
    CompositorLock();
    const bool allowed = CallerMayUseInputLocked(proc->pid, has_input, /*keys=*/false);
    u32 n = 0;
    if (allowed)
    {
        n = g_clipboard_utf8.Present() ? g_clipboard_utf8.Get(kbuf, bounded_cap)
                                       : WindowClipboardGetText(kbuf, bounded_cap);
    }
    CompositorUnlock();
    if (allowed && duetos::mm::CopyToUser(reinterpret_cast<void*>(user_ptr), kbuf, static_cast<u64>(n) + 1))
    {
        frame->rax = n;
    }
    ClipboardScrub(kbuf, n);
    duetos::mm::KFree(kbuf);
}

// --- Window longs + dirty / paint / active / metrics / enum ------

void DoWinGetLong(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    CompositorLock();
    const u32 slot = static_cast<u32>(frame->rsi);
    const u32 h_comp = (slot == 0)
                           ? HwndToCompositorHandleForTask(frame->rdi, proc->pid, duetos::sched::CurrentTaskId())
                           : HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    u64 val = 0;
    if (h_comp != kWindowInvalid)
    {
        val = WindowGetLong(h_comp, slot);
    }
    CompositorUnlock();
    frame->rax = val;
}

void DoWinSetLong(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    CompositorLock();
    const u32 slot = static_cast<u32>(frame->rsi);
    const u32 h_comp = (slot == 0)
                           ? HwndToCompositorHandleForTask(frame->rdi, proc->pid, duetos::sched::CurrentTaskId())
                           : HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    u64 prev = 0;
    if (h_comp != kWindowInvalid)
    {
        prev = WindowSetLong(h_comp, slot, frame->rdx);
    }
    CompositorUnlock();
    frame->rax = prev;
}

void DoWinInvalidate(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    bool ok = false;
    if (h_comp != kWindowInvalid)
    {
        WindowInvalidate(h_comp);
        ok = true;
    }
    CompositorUnlock();
    // Fire the paint drain immediately so the PE's pump sees
    // WM_PAINT on its next GetMessage without waiting for a
    // ticker. Doesn't actually paint — just posts.
    if (ok)
    {
        CompositorLock();
        (void)WindowDrainPaints();
        CompositorUnlock();
    }
    frame->rax = ok ? 1 : 0;
}

// Win32 PAINTSTRUCT layout. Lays out 72 B which matches the Win32
// SDK across 64-bit builds (hdc=8, fErase=4, rcPaint=16, fRestore=4,
// fIncUpdate=4, rgbReserved=32 + 4 trailing = padded to 72 due to
// 8-byte alignment on the leading pointer). Written whole-struct
// via CopyToUser so stale user-side bytes don't leak into later
// reads. No memcpy is emitted: struct is built on the kernel stack
// and filled field by field.
struct Win32PaintStruct
{
    u64 hdc;
    u32 fErase;
    i32 rcPaint_left;
    i32 rcPaint_top;
    i32 rcPaint_right;
    i32 rcPaint_bottom;
    u32 fRestore;
    u32 fIncUpdate;
    u8 rgbReserved[32];
};
static_assert(sizeof(Win32PaintStruct) == 72, "PAINTSTRUCT size must be 72 B for Win32 ABI");

void DoWinBeginPaint(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u64 hwnd_biased = frame->rdi;
    const u64 user_ps_ptr = frame->rsi;
    if (user_ps_ptr == 0)
    {
        frame->rax = 0;
        return;
    }

    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(hwnd_biased, proc->pid);
    bool ok = false;
    Win32PaintStruct ps{};
    ps.hdc = hwnd_biased; // HDC == HWND in v0 (no separate DC handle table)
    if (h_comp != kWindowInvalid)
    {
        u32 wx = 0, wy = 0, ww = 0, wh = 0;
        if (WindowGetBounds(h_comp, &wx, &wy, &ww, &wh))
        {
            const u32 tbh = 22; // matches widget chrome default
            ps.rcPaint_left = 0;
            ps.rcPaint_top = 0;
            ps.rcPaint_right = static_cast<i32>((ww > 4) ? ww - 4 : 0);
            ps.rcPaint_bottom = static_cast<i32>((wh > tbh + 4) ? wh - tbh - 4 : 0);
            ps.fErase = WindowIsDirty(h_comp) ? 1u : 0u;
            ps.fRestore = 0;
            ps.fIncUpdate = 0;
            for (u32 i = 0; i < sizeof(ps.rgbReserved); ++i)
                ps.rgbReserved[i] = 0;
            // Win32: BeginPaint implicitly validates the dirty
            // region. Our WindowValidate clears the whole-window
            // dirty bit — matches v1 behaviour (no partial-region
            // tracking).
            WindowValidate(h_comp);
            // Win32 hands the app a clean device context for the
            // (whole-client) update region each paint cycle: the app
            // is expected to repaint everything between BeginPaint
            // and EndPaint. Reset the per-window GDI display list
            // here so the new frame starts from a clean slate. Without
            // this, primitives recorded by earlier paints accumulate
            // in the fixed-depth ring — frame N ghosts under frame
            // N+1 and the ring silently evicts its oldest entries once
            // saturated. The app's GDI calls issued after BeginPaint
            // returns refill the list for this frame. (Apps that draw
            // outside a BeginPaint/EndPaint pair via GetDC never reach
            // this path, so their persistent drawing is unaffected.)
            WindowClearDisplayList(h_comp);
            ok = true;
        }
    }
    CompositorUnlock();

    if (!ok)
    {
        frame->rax = 0;
        return;
    }
    if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(user_ps_ptr), &ps, sizeof(ps)))
    {
        frame->rax = 0;
        return;
    }
    frame->rax = hwnd_biased; // HDC == HWND
}

void DoWinEndPaint(arch::TrapFrame* frame)
{
    // BeginPaint already validated the window; EndPaint is a no-op
    // modulo returning TRUE, matching Win32 semantics for our v1
    // whole-client repaint model.
    (void)frame->rdi;
    (void)frame->rsi;
    frame->rax = 1;
}

void DoGdiFillRectUser(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u64 user_rect = frame->rsi;
    if (user_rect == 0)
    {
        frame->rax = 0;
        return;
    }
    i32 rect[4] = {0, 0, 0, 0};
    if (!duetos::mm::CopyFromUser(rect, reinterpret_cast<const void*>(user_rect), sizeof(rect)))
    {
        frame->rax = 0;
        return;
    }
    // Win32 RECT: (left, top, right, bottom). Convert to (x, y, w, h).
    const i32 x = rect[0];
    const i32 y = rect[1];
    const i32 r = rect[2];
    const i32 b = rect[3];
    if (r <= x || b <= y)
    {
        frame->rax = 1; // empty rect is a valid no-op
        return;
    }
    const i32 w = ClampI64ToI32(static_cast<i64>(r) - static_cast<i64>(x));
    const i32 h = ClampI64ToI32(static_cast<i64>(b) - static_cast<i64>(y));
    const u32 rgb = ColorRefToRgb(frame->rdx);

    // Dispatch by handle tag: memDC targets paint directly into
    // the selected bitmap; window targets record a FillRect prim
    // that the compositor replays.
    const u64 hdc = frame->rdi;
    const u64 tag = hdc & kGdiTagMask;
    bool ok = false;
    if (tag == kGdiTagMemDC)
    {
        WinGdiBitmapPinGuard pin;
        MemDC dc{};
        Bitmap bmp{};
        if (GdiPinMemDcBitmap(hdc, &dc, &bmp, &pin.slot))
        {
            pin.pinned = true;
            GdiPaintRectOnBitmap(&bmp, x, y, w, h, rgb);
            ok = true;
        }
    }
    else
    {
        CompositorLock();
        const u32 h_comp = HwndToCompositorHandleForCaller(hdc, proc->pid);
        if (h_comp != kWindowInvalid)
        {
            WindowClientFillRect(h_comp, x, y, w, h, rgb);
            const Theme& theme = ThemeCurrent();
            DesktopCompose(theme.desktop_bg, nullptr);
            ok = true;
        }
        CompositorUnlock();
    }
    frame->rax = ok ? 1 : 0;
}

// DrawTextA format flags (Win32 subset).
namespace
{
constexpr u32 kDtLeft = 0x00000000;
[[maybe_unused]] constexpr u32 kDtTop = 0x00000000;
constexpr u32 kDtCenter = 0x00000001;
constexpr u32 kDtRight = 0x00000002;
constexpr u32 kDtVCenter = 0x00000004;
[[maybe_unused]] constexpr u32 kDtBottom = 0x00000008;
constexpr u32 kDtSingleLine = 0x00000020;
} // namespace

// Shared core for DrawTextA / DrawTextW after the source text has
// been copied in + decoded to ASCII. `copy_len` is the ASCII
// length (not counting NUL). Returns the painted text height
// (in px) on success, 0 on failure — same contract as Win32
// DrawText's return value.
static u64 DrawTextAsciiOnDc(u64 hdc, const char* text, u64 copy_len, u64 user_rect, u32 format,
                             duetos::core::Process* proc)
{
    using namespace duetos::drivers::video;

    i32 rect[4] = {0, 0, 0, 0};
    if (!duetos::mm::CopyFromUser(rect, reinterpret_cast<const void*>(user_rect), sizeof(rect)))
        return 0;
    const i32 rx = rect[0];
    const i32 ry = rect[1];
    const i32 rr = rect[2];
    const i32 rb = rect[3];
    if (rr <= rx || rb <= ry)
        return 0;
    const i64 rw = static_cast<i64>(rr) - static_cast<i64>(rx);
    const i64 rh = static_cast<i64>(rb) - static_cast<i64>(ry);

    // Resolve the DC's font under g_gdi_lock to compute text dimensions.
    const u64 font_handle = GdiLookupDcFontHandle(hdc);
    const graphics::FontEntry* font = GdiResolveDcFont(font_handle);
    const i64 glyph_w = font ? static_cast<i64>(font->glyph_width) : 8;
    const i64 glyph_h = font ? static_cast<i64>(font->glyph_height) : 8;
    const i64 text_w = static_cast<i64>(copy_len) * glyph_w;
    const i64 text_h = glyph_h;
    (void)kDtSingleLine;

    i64 px64 = rx;
    i64 py64 = ry;
    if (format & kDtCenter)
        px64 = static_cast<i64>(rx) + (rw - text_w) / 2;
    else if (format & kDtRight)
        px64 = static_cast<i64>(rr) - text_w;
    else
        (void)kDtLeft;

    if (format & kDtVCenter)
        py64 = static_cast<i64>(ry) + (rh - text_h) / 2;

    const i32 px = ClampI64ToI32(px64);
    const i32 py = ClampI64ToI32(py64);

    const u64 tag = hdc & kGdiTagMask;
    bool ok = false;
    if (tag == kGdiTagMemDC)
    {
        WinGdiBitmapPinGuard pin;
        MemDC dc{};
        Bitmap bmp{};
        if (GdiPinMemDcBitmap(hdc, &dc, &bmp, &pin.slot))
        {
            pin.pinned = true;
            const bool opaque = (dc.bk_mode == kBkModeOpaque);
            GdiPaintTextOnBitmapWithFont(&bmp, px, py, text, dc.text_color, dc.bk_color, opaque, dc.selected_font);
            ok = true;
        }
    }
    else if (tag == 0)
    {
        u32 fg = 0x00FFFFFF;
        u32 dc_text_rgb = 0;
        if (GdiLookupWindowDcTextColor(static_cast<u32>(hdc), &dc_text_rgb))
            fg = dc_text_rgb;
        CompositorLock();
        const u32 h_comp = HwndToCompositorHandleForCaller(hdc, proc->pid);
        if (h_comp != kWindowInvalid)
        {
            WindowClientTextOut(h_comp, px, py, text, fg);
            const Theme& theme = ThemeCurrent();
            DesktopCompose(theme.desktop_bg, nullptr);
            ok = true;
        }
        CompositorUnlock();
    }
    return ok ? static_cast<u64>(text_h) : 0;
}

void DoGdiDrawText(arch::TrapFrame* frame)
{
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u64 hdc = frame->rdi;
    const u64 user_text = frame->rsi;
    const i64 len_in = static_cast<i64>(frame->rdx);
    const u64 user_rect = frame->r10;
    const u32 format = static_cast<u32>(frame->r8);
    if (user_text == 0 || user_rect == 0)
    {
        frame->rax = 0;
        return;
    }

    constexpr u64 kDrawTextMax = 127;
    char text[kDrawTextMax + 1];
    for (u32 i = 0; i < sizeof(text); ++i)
        text[i] = '\0';
    u64 copy_len = (len_in < 0) ? kDrawTextMax : static_cast<u64>(len_in);
    if (copy_len > kDrawTextMax)
        copy_len = kDrawTextMax;
    if (!duetos::mm::CopyFromUser(text, reinterpret_cast<const void*>(user_text), copy_len))
    {
        frame->rax = 0;
        return;
    }
    text[copy_len] = '\0';
    if (len_in < 0)
    {
        for (u64 i = 0; i < copy_len; ++i)
        {
            if (text[i] == '\0')
            {
                copy_len = i;
                break;
            }
        }
    }
    frame->rax = DrawTextAsciiOnDc(hdc, text, copy_len, user_rect, format, proc);
}

void DoGdiDrawTextW(arch::TrapFrame* frame)
{
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u64 hdc = frame->rdi;
    const u64 user_text = frame->rsi;
    const i64 len_in = static_cast<i64>(frame->rdx);
    const u64 user_rect = frame->r10;
    const u32 format = static_cast<u32>(frame->r8);
    if (user_text == 0 || user_rect == 0)
    {
        frame->rax = 0;
        return;
    }

    constexpr u64 kDrawTextMax = 127;
    char text[kDrawTextMax + 1];
    for (u32 i = 0; i < sizeof(text); ++i)
        text[i] = '\0';
    // UTF-16 copy-in + strip to ASCII. Negative `len_in` (-1) means
    // NUL-terminated — walk the u16 stream until we hit a 0.
    u64 copy_len = 0;
    {
        u16 wbuf[kDrawTextMax];
        const u64 cap = (len_in < 0) ? kDrawTextMax : static_cast<u64>(len_in);
        const u64 clamp = (cap > kDrawTextMax) ? kDrawTextMax : cap;
        if (clamp > 0 && !duetos::mm::CopyFromUser(wbuf, reinterpret_cast<const void*>(user_text), clamp * 2))
        {
            frame->rax = 0;
            return;
        }
        for (u64 i = 0; i < clamp; ++i)
        {
            const u16 wc = wbuf[i];
            if (len_in < 0 && wc == 0)
                break;
            text[copy_len++] = (wc < 0x80) ? static_cast<char>(wc) : '?';
        }
        text[copy_len] = '\0';
    }
    frame->rax = DrawTextAsciiOnDc(hdc, text, copy_len, user_rect, format, proc);
}

void DoWinValidate(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    bool ok = false;
    if (h_comp != kWindowInvalid)
    {
        WindowValidate(h_comp);
        ok = true;
    }
    CompositorUnlock();
    frame->rax = ok ? 1 : 0;
}

void DoWinGetActive(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    CompositorLock();
    const WindowHandle h = WindowActive();
    const u64 hwnd = (h != kWindowInvalid && WindowOwnedByProcess(h, proc->pid)) ? WindowPublicHandle(h) : 0;
    CompositorUnlock();
    frame->rax = hwnd;
}

void DoWinSetActive(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const bool has_input = duetos::core::ProcessHasCap(proc, duetos::core::kCapInput);
    CompositorLock();
    const WindowHandle prev = WindowActive();
    const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    u64 prev_hwnd = 0;
    // A refused SetActiveWindow from a background process is a normal Win32
    // result (returns NULL, changes nothing), so it is not a sandbox denial.
    if (h_comp != kWindowInvalid && CallerMayActivateLocked(proc, has_input))
    {
        WindowRaise(h_comp); // raise also marks active
        const Theme& theme = ThemeCurrent();
        DesktopCompose(theme.desktop_bg, nullptr);
        prev_hwnd = (prev != kWindowInvalid && WindowOwnedByProcess(prev, proc->pid)) ? WindowPublicHandle(prev) : 0;
    }
    CompositorUnlock();
    frame->rax = prev_hwnd;
}

void DoWinGetMetric(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    // Common Win32 SM_* selectors. Values from Win32 headers;
    // 0 for unknown indices per Win32 convention.
    enum : u64
    {
        kSmCxScreen = 0,
        kSmCyScreen = 1,
        kSmCxFrame = 32,
        kSmCyFrame = 33,
        kSmCxCaption = 4,
        kSmCyCaption = 4, // same alias in some docs
        kSmMouseButtons = 43,
        kSmCMonitors = 80,
        kSmCxMinTrack = 28,
        kSmCyMinTrack = 29,
    };
    const u64 idx = frame->rdi;
    const FramebufferInfo fb = FramebufferGet();
    const u32 fb_w = fb.width ? fb.width : 1024;
    const u32 fb_h = fb.height ? fb.height : 768;
    u64 rv = 0;
    switch (idx)
    {
    case kSmCxScreen:
        rv = fb_w;
        break;
    case kSmCyScreen:
        rv = fb_h;
        break;
    case kSmCxFrame:
        rv = 2;
        break;
    case 33 /* SM_CYFRAME */:
        rv = 2;
        break;
    case 4 /* SM_CYCAPTION */:
        rv = 22;
        break;
    case 43 /* SM_CMOUSEBUTTONS */:
        rv = 3;
        break;
    case 80 /* SM_CMONITORS */:
        rv = 1;
        break;
    case 28 /* SM_CXMINTRACK */:
        rv = 100;
        break;
    case 29 /* SM_CYMINTRACK */:
        rv = 50;
        break;
    case 0xD0E0 /* private: work area, left | top << 16 */:
    case 0xD0E1 /* private: work area, right | bottom << 16 */:
    {
        // user32's GetMonitorInfo and SPI_GETWORKAREA (user32_spi_core.h).
        u32 left = 0;
        u32 top = 0;
        u32 right = 0;
        u32 bottom = 0;
        CompositorLock();
        WindowWorkArea(&left, &top, &right, &bottom);
        CompositorUnlock();
        rv = (idx == 0xD0E0) ? (left | (top << 16)) : (right | (bottom << 16));
        break;
    }
    default:
        rv = 0;
        break;
    }
    frame->rax = rv;
}

void DoWinEnum(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    const u64 user_ptr = frame->rdi;
    const u64 cap = frame->rsi;
    if (proc == nullptr || user_ptr == 0 || cap == 0)
    {
        frame->rax = 0;
        return;
    }
    u64 buf[kMaxWindows];
    u32 n = 0;
    CompositorLock();
    const u32 total = WindowRegistryCount();
    for (u32 i = 0; i < total && n < cap && n < kMaxWindows; ++i)
    {
        if (WindowIsAlive(i) && WindowIsVisible(i) && WindowOwnedByProcess(i, proc->pid))
        {
            buf[n++] = WindowPublicHandle(i);
        }
    }
    CompositorUnlock();
    if (n > 0 && !duetos::mm::CopyToUser(reinterpret_cast<void*>(user_ptr), buf, sizeof(u64) * n))
    {
        frame->rax = 0;
        return;
    }
    frame->rax = n;
}

namespace
{

// Case-insensitive ASCII equality over two NUL-terminated
// strings. Max scan length `cap`.
bool AsciiEqualIcase(const char* a, const char* b, u64 cap)
{
    for (u64 i = 0; i < cap; ++i)
    {
        char ca = a[i];
        char cb = b[i];
        if (ca >= 'A' && ca <= 'Z')
            ca = static_cast<char>(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z')
            cb = static_cast<char>(cb + ('a' - 'A'));
        if (ca != cb)
            return false;
        if (ca == '\0')
            return true;
    }
    return true;
}

} // namespace

void DoWinFind(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    char target[duetos::core::kWinTitleMax + 1];
    if (!CopyUserString(target, sizeof(target), frame->rdi))
    {
        frame->rax = 0;
        return;
    }
    u64 result = 0;
    CompositorLock();
    const u32 total = WindowRegistryCount();
    for (u32 i = 0; i < total; ++i)
    {
        if (!WindowIsAlive(i) || !WindowOwnedByProcess(i, proc->pid))
            continue;
        const char* title = WindowTitle(i);
        if (title != nullptr && AsciiEqualIcase(title, target, duetos::core::kWinTitleMax))
        {
            result = WindowPublicHandle(i);
            break;
        }
    }
    CompositorUnlock();
    frame->rax = result;
}

// --- Parent / child / focus / caret / beep ------------------------

void DoWinSetParent(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    CompositorLock();
    const u32 child = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    const u32 parent = (frame->rsi == 0) ? kWindowInvalid : HwndToCompositorHandleForCaller(frame->rsi, proc->pid);
    if (child == kWindowInvalid || (frame->rsi != 0 && parent == kWindowInvalid))
    {
        CompositorUnlock();
        frame->rax = 0;
        return;
    }
    const WindowHandle prev = WindowGetParent(child);
    WindowSetParent(child, parent);
    const u64 prev_hwnd =
        (prev != kWindowInvalid && WindowOwnedByProcess(prev, proc->pid)) ? WindowPublicHandle(prev) : 0;
    CompositorUnlock();
    frame->rax = prev_hwnd;
}

void DoWinGetParent(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    CompositorLock();
    const u32 h = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    const WindowHandle p = (h != kWindowInvalid) ? WindowGetParent(h) : kWindowInvalid;
    const u64 parent_hwnd = (p != kWindowInvalid && WindowOwnedByProcess(p, proc->pid)) ? WindowPublicHandle(p) : 0;
    CompositorUnlock();
    frame->rax = parent_hwnd;
}

void DoWinGetRelated(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    CompositorLock();
    const u32 h = (frame->rdi == 0) ? kWindowInvalid : HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    WindowHandle r = kWindowInvalid;
    const bool rejected_foreign_input = (frame->rdi != 0 && h == kWindowInvalid);
    if (!rejected_foreign_input && frame->rsi <= 5 && (h != kWindowInvalid || frame->rsi == 2 || frame->rsi == 3))
    {
        const auto rel = static_cast<WindowRel>(frame->rsi);
        WindowHandle cur = WindowGetRelated(h, rel);
        if (rel == WindowRel::First || rel == WindowRel::Next || rel == WindowRel::Last || rel == WindowRel::Prev)
        {
            const WindowRel step =
                (rel == WindowRel::First || rel == WindowRel::Next) ? WindowRel::Next : WindowRel::Prev;
            for (u32 hops = 0; hops < kMaxWindows && cur != kWindowInvalid; ++hops)
            {
                if (WindowOwnedByProcess(cur, proc->pid))
                {
                    r = cur;
                    break;
                }
                cur = WindowGetRelated(cur, step);
            }
        }
        else if (cur != kWindowInvalid && WindowOwnedByProcess(cur, proc->pid))
        {
            r = cur;
        }
    }
    const u64 related_hwnd = WindowPublicHandle(r);
    CompositorUnlock();
    frame->rax = related_hwnd;
}

void DoWinSetFocus(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    // kCapInput is sampled BEFORE the compositor lock (never nest the cap lock inside it).
    const bool has_input = duetos::core::ProcessHasCap(proc, duetos::core::kCapInput);
    CompositorLock();
    const u32 h = (frame->rdi == 0) ? kWindowInvalid : HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    if (frame->rdi != 0 && h == kWindowInvalid)
    {
        CompositorUnlock();
        frame->rax = 0;
        return;
    }
    // Foreground lock (fail-closed): moving keyboard focus onto a window is
    // the same right as activating it. A background process that is neither
    // the active window's owner nor kCapInput-holding must not focus its own
    // (buried) window, or it could then pass DoWinTrackPopup's focus check.
    // Non-consuming: the one-shot grant is only spent by activation paths.
    if (h != kWindowInvalid)
    {
        const WindowHandle cur_active = WindowActive();
        const bool owns_active = cur_active != kWindowInvalid && WindowOwnedByProcess(cur_active, proc->pid);
        if (!ForegroundActivationAllowed(owns_active, has_input, false))
        {
            CompositorUnlock();
            frame->rax = 0;
            return;
        }
    }
    const WindowHandle prev = WindowGetFocus();
    if (frame->rdi == 0 && prev != kWindowInvalid && !WindowOwnedByProcess(prev, proc->pid))
    {
        CompositorUnlock();
        frame->rax = 0;
        return;
    }
    WindowSetFocus(h);
    const u64 prev_hwnd =
        (prev != kWindowInvalid && WindowOwnedByProcess(prev, proc->pid)) ? WindowPublicHandle(prev) : 0;
    CompositorUnlock();
    frame->rax = prev_hwnd;
}

void DoWinGetFocus(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    CompositorLock();
    const WindowHandle h = WindowGetFocus();
    const u64 hwnd = (h != kWindowInvalid && WindowOwnedByProcess(h, proc->pid)) ? WindowPublicHandle(h) : 0;
    CompositorUnlock();
    frame->rax = hwnd;
}

void DoWinCaret(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u64 op = frame->rdi;
    if (op == 6)
    {
        // SetCaretBlinkTime mutates the global desktop caret cadence; gate on
        // kCapInput before taking CompositorLock (matching DoWinBeep).
        if (!duetos::core::ProcessHasCap(proc, duetos::core::kCapInput))
        {
            duetos::core::RecordSandboxDenial(duetos::core::kCapInput);
            frame->rax = 0;
            return;
        }
    }
    bool ok = true;
    CompositorLock();
    const Caret& cur = WindowCaretGet();
    const bool caller_owns_caret = (cur.owner != kWindowInvalid && WindowOwnedByProcess(cur.owner, proc->pid));
    const bool foreign_caret_live =
        (cur.visible && cur.owner != kWindowInvalid && !WindowOwnedByProcess(cur.owner, proc->pid));
    switch (op)
    {
    case 0: // Create(w, h, owner)
    {
        const WindowHandle owner = HwndToCompositorHandleForCaller(frame->r10, proc->pid);
        if (owner == kWindowInvalid || (foreign_caret_live && WindowGetFocus() != owner))
        {
            ok = false;
            break;
        }
        // Bound caret dimensions so a malicious caller cannot black out the
        // desktop or overflow FramebufferFillRect's x+w / y+h bounds.
        constexpr u32 kCaretMaxW = 64;
        constexpr u32 kCaretMaxH = 256;
        u32 cw = static_cast<u32>(frame->rsi);
        u32 ch = static_cast<u32>(frame->rdx);
        if (cw == 0)
            cw = 1;
        else if (cw > kCaretMaxW)
            cw = kCaretMaxW;
        if (ch == 0)
            ch = 1;
        else if (ch > kCaretMaxH)
            ch = kCaretMaxH;
        u32 rx = 0, ry = 0, rw = 0, rh = 0;
        if (WindowGetClientRect(owner, &rx, &ry, &rw, &rh))
        {
            if (rw > 0 && cw > rw)
                cw = rw;
            if (rh > 0 && ch > rh)
                ch = rh;
        }
        WindowCaretCreate(owner, cw, ch);
        break;
    }
    case 1: // Destroy
        if (!caller_owns_caret)
        {
            ok = false;
            break;
        }
        WindowCaretDestroy();
        break;
    case 2: // SetPos(x, y)
    {
        if (!caller_owns_caret)
        {
            ok = false;
            break;
        }
        u32 px = static_cast<u32>(frame->rsi);
        u32 py = static_cast<u32>(frame->rdx);
        u32 rx = 0, ry = 0, rw = 0, rh = 0;
        if (WindowGetClientRect(cur.owner, &rx, &ry, &rw, &rh) && rw > 0 && rh > 0)
        {
            const u32 max_x = rx + ((rw > cur.w) ? (rw - cur.w) : 0u);
            const u32 max_y = ry + ((rh > cur.h) ? (rh - cur.h) : 0u);
            if (px < rx)
                px = rx;
            else if (px > max_x)
                px = max_x;
            if (py < ry)
                py = ry;
            else if (py > max_y)
                py = max_y;
        }
        else
        {
            const FramebufferInfo fb = FramebufferGet();
            const u32 max_x = (fb.width > 0) ? (fb.width - 1u) : 1023u;
            const u32 max_y = (fb.height > 0) ? (fb.height - 1u) : 767u;
            if (px > max_x)
                px = max_x;
            if (py > max_y)
                py = max_y;
        }
        WindowCaretSetPos(px, py);
        break;
    }
    case 3: // Show
        if (!caller_owns_caret)
        {
            ok = false;
            break;
        }
        WindowCaretShow(true);
        break;
    case 4: // Hide
        if (!caller_owns_caret)
        {
            ok = false;
            break;
        }
        WindowCaretShow(false);
        break;
    case 5: // GetBlinkTime
    {
        const u32 blink_ms = WindowCaretGetBlinkTime();
        CompositorUnlock();
        frame->rax = blink_ms;
        return;
    }
    case 6: // SetBlinkTime(msec)
    {
        if ((frame->rsi >> 32) != 0u)
        {
            ok = false;
            break;
        }
        ok = WindowCaretSetBlinkTime(static_cast<u32>(frame->rsi));
        break;
    }
    default:
        ok = false;
        break;
    }
    CompositorUnlock();
    frame->rax = ok ? 1 : 0;
}

void DoWinBeep(arch::TrapFrame* frame)
{
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr || !duetos::core::ProcessHasCap(proc, duetos::core::kCapInput))
    {
        duetos::core::RecordSandboxDenial(duetos::core::kCapInput);
        frame->rax = 0;
        return;
    }
    if (frame->rsi > kWinBeepMaxDurationMs)
    {
        frame->rax = 0;
        return;
    }
    u32 freq = (frame->rdi == 0) ? 800u : static_cast<u32>(frame->rdi);
    if (freq < kWinBeepMinFreqHz)
        freq = kWinBeepMinFreqHz;
    else if (freq > kWinBeepMaxFreqHz)
        freq = kWinBeepMaxFreqHz;
    const u32 dur = (frame->rsi == 0) ? 100u : static_cast<u32>(frame->rsi);

    duetos::sched::MutexLock(&g_win_beep_lock);
    const u64 now = duetos::time::TickCount();
    if (g_win_beep_ever_called && now >= g_win_beep_last_tick &&
        (now - g_win_beep_last_tick) < kWinBeepMinIntervalTicks)
    {
        duetos::sched::MutexUnlock(&g_win_beep_lock);
        frame->rax = 0;
        return;
    }
    g_win_beep_last_tick = now;
    g_win_beep_ever_called = true;
    const bool ok = duetos::drivers::audio::PcSpeakerBeep(freq, dur);
    duetos::sched::MutexUnlock(&g_win_beep_lock);
    frame->rax = ok ? 1 : 0;
}

void DoWinSetText(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    char text[duetos::core::kWinTitleMax + 1];
    if (!CopyUserString(text, sizeof(text), frame->rsi))
    {
        // Treat a null / faulting pointer as "clear the title" —
        // Win32 SetWindowTextA with a null pointer is documented
        // as setting an empty string, not an error.
        text[0] = '\0';
    }
    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
    bool ok = false;
    if (h_comp != kWindowInvalid)
    {
        ok = WindowSetTitle(h_comp, text);
        if (ok)
        {
            const Theme& theme = ThemeCurrent();
            DesktopCompose(theme.desktop_bg, nullptr);
        }
    }
    CompositorUnlock();
    frame->rax = ok ? 1 : 0;
}

// =====================================================================
// SYS_WIN_TRACK_POPUP — modal popup-menu syscall (USER32 TrackPopupMenu).
// =====================================================================

namespace
{

// Flat-array popup-menu wire format holds the root menu followed by every
// submenu's children, all in one fixed-size array. A v0 PE pop-up rarely
// exceeds a couple of submenus of a few items each, so 32 slots covers
// the realistic worst case (e.g. a 6-row root with three 6-row
// submenus = 24 items) while keeping the static label arena cheap.
// Bumped from 12 → 32 when submenu marshaling landed (see
// `wiki/subsystems/Compositor.md` §Popup Menus).
constexpr u32 kTpMaxItems = 32;
constexpr u32 kTpLabelMax = 32;
constexpr u32 kTpFlagReturnCmd = 0x0100; // matches Win32 TPM_RETURNCMD
constexpr u32 kTpFlagNoNotify = 0x0080;  // matches Win32 TPM_NONOTIFY
// Horizontal alignment bits — TPM_LEFTALIGN is the default (0).
constexpr u32 kTpFlagCenterAlign = 0x0004; // matches Win32 TPM_CENTERALIGN
constexpr u32 kTpFlagRightAlign = 0x0008;  // matches Win32 TPM_RIGHTALIGN
// Vertical alignment bits — TPM_TOPALIGN is the default (0).
constexpr u32 kTpFlagVCenterAlign = 0x0010; // matches Win32 TPM_VCENTERALIGN
constexpr u32 kTpFlagBottomAlign = 0x0020;  // matches Win32 TPM_BOTTOMALIGN

// The menu primitive only takes a top-left anchor, so aligning the popup
// against (x, y) needs its size before it opens. That size comes from
// `kernel/drivers/video/menu_layout.h` (kMenuPanelWidth, MenuPanelHeightFor),
// the same helpers the menu paints and hit-tests with: a private copy of the
// row height here went stale when the rows grew.

// Wire format the userland TrackPopupMenu thunk packs onto the
// caller's stack and passes via rdi. Fixed-size to keep the
// kernel-side copy a single CopyFromUser. Layout is part of the
// SYS_WIN_TRACK_POPUP ABI.
//
// Submenu marshaling: items are laid out as a single flat array.
// `root_count` items at the start form the root menu; subsequent
// items are the flattened children of submenu-flagged rows. An item
// with `flags & kMenuItemFlagSubmenu` sets `child_index` to the
// index of the first child in the same flat array and `child_count`
// to the number of children at that index. `child_index == -1`
// means "no children" (flat item, ignored even if the submenu bit
// is incidentally set). The kernel rejects:
//   - child_index < 0 with child_count > 0
//   - child_index + child_count > count
//   - child_index <= self_index (forward-only — also kills cycles)
//   - effective panel depth > kMenuMaxStack
struct TpItemWire
{
    u32 action_id;
    u32 flags;       // mirrors kMenuItemFlag* (low 4 bits)
    i32 child_index; // -1 = no children; otherwise index into the same flat array
    u32 child_count; // number of children at child_index (0 if no children)
    char label[kTpLabelMax];
};

struct TpReqWire
{
    u32 count;      // total items in the flat array (root + every submenu's children)
    u32 root_count; // first `root_count` items form the root menu; bounded by kTpMaxItems
    u32 flags;
    i32 screen_x;
    i32 screen_y;
    u64 hwnd_biased;
    TpItemWire items[kTpMaxItems];
};

// Single-instance state. The kernel menu primitive itself is a
// single global, so a popup syscall owns it for the open lifetime.
// A second concurrent caller is rejected (returns 0) — documented
// limitation.
constinit duetos::sched::Mutex g_tp_lock{};
constinit duetos::sched::Condvar g_tp_done{};
constinit bool g_tp_in_flight = false;
constinit bool g_tp_completed = false;
constinit u64 g_tp_owner_pid = 0;
constinit u32 g_tp_result = 0;
constinit u32 g_tp_caller_flags = 0;
constinit u64 g_tp_hwnd_biased = 0;

// Persistent label storage so the kernel menu primitive's
// borrowed string pointers remain valid for the menu's open
// lifetime. Sized to the worst case (one label per slot), which
// is small enough to keep static.
constinit char g_tp_labels[kTpMaxItems][kTpLabelMax + 1] = {};
// MenuItem array the menu primitive sees. Same lifetime as the
// label storage. We rebuild this on every open.
constinit duetos::drivers::video::MenuItem g_tp_items[kTpMaxItems] = {};

} // namespace

// The popup's menu was closed and nothing was picked: the waiting
// TrackPopupMenu returns 0. The menu calls this itself (MenuSetCancelNotify)
// whoever closed it, because the wait below has no timeout and a closer that
// forgot the popup left the program hung and every later popup refused.
// Under the closer's CompositorLock; takes g_tp_lock, which no holder keeps
// while it waits for the compositor.
void TrackPopupMenuCancelled(u32 context)
{
    if (context == kTrackPopupSentinelCtx)
    {
        TrackPopupCompleteFromKernel(0);
    }
}

void DoWinTrackPopup(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    using duetos::arch::SerialWrite;
    using duetos::arch::SerialWriteHex;
    KDBG_V(Win32Wm, "win32/menu", "DoWinTrackPopup req", frame->rdi);

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }

    const u32 max_count = static_cast<u32>(frame->rsi);
    if (max_count == 0 || max_count > kTpMaxItems)
    {
        // Caller's own sanity cap. A 0 or oversized value is a
        // bug on the userland side; refuse rather than guess.
        frame->rax = 0;
        return;
    }

    TpReqWire req{};
    if (frame->rdi == 0 ||
        !duetos::mm::CopyFromUser(&req, reinterpret_cast<const void*>(frame->rdi), sizeof(TpReqWire)))
    {
        frame->rax = 0;
        return;
    }
    // `count` is the TOTAL flat-array population (root + every nested
    // submenu's children); `root_count` is what gets passed to MenuOpen.
    // Root must fit the kernel menu primitive's per-panel cap (also
    // bounded by kTpMaxItems for the same reason).
    if (req.count == 0 || req.count > max_count || req.count > kTpMaxItems)
    {
        frame->rax = 0;
        return;
    }
    if (req.root_count == 0 || req.root_count > req.count ||
        req.root_count > duetos::drivers::video::kMenuMaxItemsPerPanel)
    {
        // Per-panel cap mirrors the menu primitive — anything longer
        // would get silently truncated inside MenuOpen, which is a
        // worse failure mode than a refused syscall.
        frame->rax = 0;
        return;
    }

    // Pin the request to an exact live, visible, active/focused generation at
    // admission so a background/hidden window cannot spoof a popup menu over
    // foreground UI or monopolize the single global popup slot.
    CompositorLock();
    const u32 owner_window = HwndToCompositorHandleForCaller(req.hwnd_biased, proc->pid);
    const bool owner_eligible = (owner_window != kWindowInvalid) && WindowIsAlive(owner_window) &&
                                WindowIsVisible(owner_window) && (WindowActive() == owner_window);
    const u64 owner_hwnd = owner_eligible ? WindowPublicHandle(owner_window) : 0;
    CompositorUnlock();
    if (owner_hwnd == 0 || owner_hwnd != req.hwnd_biased)
    {
        frame->rax = 0;
        return;
    }

    // Pass 1: validate every item's child range before we touch the
    // shared kernel state. Reject malformed layouts (negative index
    // with non-zero count, out-of-bounds child range, non-forward /
    // self-overlapping reference) and any item whose label exceeds
    // the wire cap. Also compute effective panel depth via a simple
    // BFS from the root range and reject deeper than kMenuMaxStack
    // (matches the menu primitive's own cap).
    for (u32 i = 0; i < req.count; ++i)
    {
        const TpItemWire& w = req.items[i];
        const bool wants_submenu = (w.flags & kMenuItemFlagSubmenu) != 0;
        if (w.child_index < 0)
        {
            if (w.child_count != 0)
            {
                frame->rax = 0;
                return;
            }
            // Submenu bit without children: tolerated as a flat item
            // (we strip the bit below) — matches Win32 USER which
            // ignores MF_POPUP if the item has no submenu attached.
            (void)wants_submenu;
        }
        else
        {
            const u32 idx = static_cast<u32>(w.child_index);
            // Forward-only reference catches self-loops and any
            // cycle in one check: a child range that starts at or
            // before its parent's own slot would let a cycle close.
            if (idx <= i)
            {
                frame->rax = 0;
                return;
            }
            if (w.child_count == 0)
            {
                frame->rax = 0;
                return;
            }
            if (idx >= req.count || w.child_count > req.count || idx + w.child_count > req.count)
            {
                frame->rax = 0;
                return;
            }
            // Per-panel cap: each submenu also has to fit the menu
            // primitive's per-panel slot count, otherwise children
            // would silently vanish inside MenuOpenSubmenu.
            if (w.child_count > duetos::drivers::video::kMenuMaxItemsPerPanel)
            {
                frame->rax = 0;
                return;
            }
        }
    }

    // BFS the panel tree starting at the root range. Each item with a
    // valid child range bumps the depth of its children by 1. We track
    // the deepest level reached and reject if it exceeds kMenuMaxStack.
    // Cycles are already impossible (forward-only check above), so a
    // single linear scan with per-item depth memo terminates.
    {
        u32 depth[kTpMaxItems] = {};
        for (u32 i = 0; i < req.root_count; ++i)
            depth[i] = 1; // root panel is depth 1
        u32 max_depth_reached = req.root_count > 0 ? 1u : 0u;
        for (u32 i = 0; i < req.count; ++i)
        {
            if (depth[i] == 0)
                continue; // unreachable from root; will get rejected as orphan below
            const TpItemWire& w = req.items[i];
            if (w.child_index < 0 || (w.flags & kMenuItemFlagSubmenu) == 0)
                continue;
            const u32 child_depth = depth[i] + 1;
            if (child_depth > duetos::drivers::video::kMenuMaxStack)
            {
                frame->rax = 0;
                return;
            }
            const u32 base = static_cast<u32>(w.child_index);
            for (u32 c = 0; c < w.child_count; ++c)
            {
                if (child_depth > depth[base + c])
                    depth[base + c] = child_depth;
            }
            if (child_depth > max_depth_reached)
                max_depth_reached = child_depth;
        }
        // Every item must be reachable — otherwise the caller wired
        // extra slots that nothing references, which is either a bug
        // or a leak vector (e.g. probing the kernel's static label
        // arena). Refuse rather than silently waste a slot.
        for (u32 i = 0; i < req.count; ++i)
        {
            if (depth[i] == 0)
            {
                frame->rax = 0;
                return;
            }
        }
        (void)max_depth_reached;
    }

    // Acquire the popup lock. Single-instance: a second caller
    // collides here and gets 0. We could block, but blocking on
    // a UI primitive while the user is interacting with the
    // first popup risks indefinite latency on the second app —
    // the documented v0 limit is "second caller cancels."
    duetos::sched::MutexLock(&g_tp_lock);
    if (g_tp_in_flight)
    {
        duetos::sched::MutexUnlock(&g_tp_lock);
        SerialWrite("[win32/menu] track_popup busy; second caller cancelled\n");
        frame->rax = 0;
        return;
    }
    g_tp_in_flight = true;
    g_tp_completed = false;
    g_tp_owner_pid = proc->pid;
    g_tp_result = 0;
    g_tp_caller_flags = req.flags;
    g_tp_hwnd_biased = req.hwnd_biased;

    // Pass 2: build the label arena + MenuItem table while holding
    // the popup lock — the mouse-reader's MenuFeedKey path won't
    // fire until MenuOpen runs below, so g_tp_items can't be
    // observed mid-write. We populate every slot first (so submenu
    // back-pointers land in fully-initialised MenuItems), then walk
    // the array a third time to patch parent → child pointers.
    for (u32 i = 0; i < req.count; ++i)
    {
        const TpItemWire& w = req.items[i];
        for (u32 c = 0, tabs = 0; c < kTpLabelMax; ++c)
        {
            char ch = w.label[c];
            // Sanitise: replace non-printable / non-ASCII with
            // '?' so the menu renderer doesn't trip on stray
            // bytes. Spaces and printable ASCII pass through, and so
            // does the first TAB: it splits "Label\tShortcut"
            // (menu_layout.h draws the shortcut right-aligned).
            if (ch == '\0')
            {
                g_tp_labels[i][c] = '\0';
                break;
            }
            if (ch == '\t' && tabs == 0)
                ++tabs;
            else if (ch < 0x20 || static_cast<unsigned char>(ch) > 0x7E)
                ch = '?';
            g_tp_labels[i][c] = ch;
        }
        g_tp_labels[i][kTpLabelMax] = '\0';
        g_tp_items[i].label = g_tp_labels[i];
        g_tp_items[i].action_id = w.action_id;
        // Translate caller flags. Submenu bit is preserved only
        // when this item actually points at a non-empty child
        // range (validated above); otherwise it's stripped so the
        // kernel never tries to follow a null pointer.
        u32 base_flags = w.flags & (kMenuItemFlagDisabled | kMenuItemFlagChecked | kMenuItemFlagSeparator);
        const bool has_children = (w.flags & kMenuItemFlagSubmenu) != 0 && w.child_index >= 0 && w.child_count > 0;
        if (has_children)
            base_flags |= kMenuItemFlagSubmenu;
        g_tp_items[i].flags = base_flags;
        g_tp_items[i].submenu = nullptr;
        g_tp_items[i].submenu_count = 0;
    }
    // Pass 3: patch parent → child pointers. Safe to take the
    // address of `g_tp_items[child_index]` now that every slot is
    // populated and the array's storage is stable.
    for (u32 i = 0; i < req.count; ++i)
    {
        const TpItemWire& w = req.items[i];
        if ((g_tp_items[i].flags & kMenuItemFlagSubmenu) == 0)
            continue;
        // Validated above: child_index >= 0, child_count > 0,
        // child_index + child_count <= req.count.
        g_tp_items[i].submenu = &g_tp_items[static_cast<u32>(w.child_index)];
        g_tp_items[i].submenu_count = w.child_count;
    }
    duetos::sched::MutexUnlock(&g_tp_lock);

    // Open the menu under the compositor lock so the mouse-reader
    // sees a consistent state.
    CompositorLock();

    // Apply TPM_*ALIGN flags. Default is TPM_LEFTALIGN | TPM_TOPALIGN
    // (both bits zero), which matches the historical behaviour of
    // treating (screen_x, screen_y) as the top-left anchor.
    //   TPM_CENTERALIGN  → menu centred on screen_x (shift left by w/2)
    //   TPM_RIGHTALIGN   → menu right edge at screen_x (shift left by w)
    //   TPM_VCENTERALIGN → menu centred on screen_y (shift up by h/2)
    //   TPM_BOTTOMALIGN  → menu bottom edge at screen_y (shift up by h)
    // Anchor math uses the root panel's height — submenus open
    // adjacent to their parent rows and don't grow the root.
    const u32 menu_h = MenuPanelHeightFor(g_tp_items, req.root_count);
    i64 ax = static_cast<i64>(req.screen_x);
    i64 ay = static_cast<i64>(req.screen_y);
    if ((req.flags & kTpFlagCenterAlign) != 0)
        ax -= static_cast<i64>(kMenuPanelWidth / 2);
    else if ((req.flags & kTpFlagRightAlign) != 0)
        ax -= static_cast<i64>(kMenuPanelWidth);
    if ((req.flags & kTpFlagVCenterAlign) != 0)
        ay -= static_cast<i64>(menu_h / 2);
    else if ((req.flags & kTpFlagBottomAlign) != 0)
        ay -= static_cast<i64>(menu_h);
    // Clamp the anchor into the framebuffer to keep the panel on
    // screen even when the caller passes a negative or off-screen
    // origin (or alignment math pushed it off-screen).
    const FramebufferInfo fb = FramebufferGet();
    const i64 max_ax = (fb.width > 0) ? static_cast<i64>(fb.width - 1u) : 1023LL;
    const i64 max_ay = (fb.height > 0) ? static_cast<i64>(fb.height - 1u) : 767LL;
    if (ax < 0)
        ax = 0;
    else if (ax > max_ax)
        ax = max_ax;
    if (ay < 0)
        ay = 0;
    else if (ay > max_ay)
        ay = max_ay;
    if (!OverlayAllowsProgramPopup(OverlayKeyboardOwner()))
    {
        // The user has something of the shell's open: the console (it has the
        // keys, a password prompt's included), a start menu, the launcher, a
        // flyout, a dialog. Admission above only asks for the active window,
        // which opening those does not change, so a program must not be able
        // to take one down, or to put a popup under it, and collect what the
        // user types next. The popup is refused: the call returns 0, as for
        // an owner that is not eligible. (A context menu that the user's own
        // right press opens does close a flyout: boot_tasks.cpp.)
        TrackPopupCompleteFromKernel(0);
    }
    else
    {
        // Not a panel the user opened, only the pointer resting on the dock.
        if (NetPanelCurrentMode() == NetPanelMode::Preview)
            NetPanelClose();
        MenuOpen(g_tp_items, req.root_count, static_cast<u32>(ax), static_cast<u32>(ay), kTrackPopupSentinelCtx);
        MenuSetCancelNotify(&TrackPopupMenuCancelled);
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
    }
    CompositorUnlock();

    SerialWrite("[win32/menu] track_popup hwnd=");
    SerialWriteHex(req.hwnd_biased);
    SerialWrite(" count=");
    SerialWriteHex(req.count);
    SerialWrite(" root=");
    SerialWriteHex(req.root_count);
    SerialWrite(" flags=");
    SerialWriteHex(req.flags);
    SerialWrite("\n");

    // Wait for the dispatcher (mouse-reader / kbd-reader) or owner-exit
    // cancellation to signal completion. Keep g_tp_in_flight = true across
    // the defensive MenuClose below so no second caller can overwrite static
    // g_tp_items[] / g_tp_labels[] while g_panels[0] still references them
    // (closes the cancel-before-MenuOpen SMP race).
    //
    // The wait can be cancelled: a kill does not wake a plain CondvarWait, and
    // the cancel at owner exit (TrackPopupCancelByOwner) only runs after the
    // last thread has gone, which would be this one. So a killed thread leaves
    // here itself, as if nothing was picked, and the code below closes the
    // menu and frees the slot. A pick that got in first stands.
    duetos::sched::MutexLock(&g_tp_lock);
    while (!g_tp_completed)
    {
        if (duetos::sched::CondvarWaitCancellable(&g_tp_done, &g_tp_lock) ==
            duetos::sched::WaitQueueBlockResult::Cancelled)
        {
            break;
        }
    }
    if (!g_tp_completed)
    {
        g_tp_result = 0;
        g_tp_completed = true;
    }
    const u32 action = g_tp_result;
    const u32 caller_flags = g_tp_caller_flags;
    const u64 hwnd_biased = g_tp_hwnd_biased;
    duetos::sched::MutexUnlock(&g_tp_lock);

    CompositorLock();
    if (MenuIsOpen() && MenuContext() == kTrackPopupSentinelCtx)
    {
        MenuClose();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
    }
    CompositorUnlock();

    duetos::sched::MutexLock(&g_tp_lock);
    g_tp_in_flight = false;
    g_tp_owner_pid = 0;
    duetos::sched::MutexUnlock(&g_tp_lock);

    SerialWrite("[win32/menu] track_popup result action=");
    SerialWriteHex(action);
    SerialWrite("\n");

    // If TPM_RETURNCMD is NOT set, also post WM_COMMAND to the
    // owner so a Win32 app that wires its menu through WndProc
    // sees the click without inspecting the syscall return.
    // TPM_NONOTIFY suppresses the WM_COMMAND notification
    // regardless of RETURNCMD — used by callers that read the
    // syscall result directly but don't want a WndProc roundtrip.
    if (action != 0 && (caller_flags & kTpFlagReturnCmd) == 0 && (caller_flags & kTpFlagNoNotify) == 0)
    {
        constexpr u32 kWmCommand = 0x0111;
        CompositorLock();
        const u32 h_comp = HwndToCompositorHandleForCaller(hwnd_biased, proc->pid);
        if (h_comp != kWindowInvalid && WindowIsAlive(h_comp))
        {
            WindowPostMessage(h_comp, kWmCommand, action, 0);
        }
        CompositorUnlock();
    }

    frame->rax = action;
}

void TrackPopupCompleteFromKernel(u32 action_id)
{
    duetos::sched::MutexLock(&g_tp_lock);
    if (g_tp_in_flight && !g_tp_completed)
    {
        g_tp_result = action_id;
        g_tp_completed = true;
        duetos::sched::CondvarSignal(&g_tp_done);
    }
    duetos::sched::MutexUnlock(&g_tp_lock);
}

void TrackPopupCancelByOwner(u64 pid)
{
    using namespace duetos::drivers::video;
    bool need_close_menu = false;
    duetos::sched::MutexLock(&g_tp_lock);
    if (g_tp_in_flight && g_tp_owner_pid == pid && !g_tp_completed)
    {
        g_tp_result = 0;
        g_tp_completed = true;
        need_close_menu = true;
        duetos::sched::CondvarSignal(&g_tp_done);
    }
    duetos::sched::MutexUnlock(&g_tp_lock);
    if (need_close_menu)
    {
        // Close the kernel menu since its owner is gone. Done
        // outside g_tp_lock: the order is CompositorLock, then
        // g_tp_lock (TrackPopupMenuCancelled takes it under the
        // compositor lock), never the other way round.
        CompositorLock();
        if (MenuIsOpen() && MenuContext() == kTrackPopupSentinelCtx)
        {
            MenuClose();
        }
        CompositorUnlock();
    }
}

// --- SYS_GDI_EXT ---------------------------------------------------
//
// Extended window-DC drawing: clip region upload, brush fills of
// rects / ellipses / polygons, pen strokes, ROP3 blits, long / scaled
// / rotated text, and the composed-client-pixel readback. Wire format
// in gdi_ext_abi.h. Every variable-size input is bounded, copied into
// a kheap staging buffer before CompositorLock (CopyFromUser may
// fault), and validated again by the WindowClient* recorder.
//
// The handle must be a window owned by the caller; memory DCs are not
// accepted here (their draws stay on the SYS_GDI_* bitmap paths).

namespace
{

constinit u32 g_gdi_ext_font16_index = 0xFFFFFFFFu;
constinit const u8 kGdiExtBlankGlyph[16] = {};

/// 8x16 glyph rows for `ch` from the first registry font with 16-row
/// cells; a blank cell if none is registered.
const u8* GdiExtGlyph16(char ch)
{
    u32 idx = g_gdi_ext_font16_index;
    if (idx == 0xFFFFFFFFu)
    {
        for (u32 i = 0; i < graphics::kFontRegistryCapacity; ++i)
        {
            const graphics::FontEntry* fe = graphics::FontRegistryGet(i);
            if (fe != nullptr && fe->glyph_height == 16)
            {
                idx = i;
                g_gdi_ext_font16_index = i;
                break;
            }
        }
    }
    const graphics::FontEntry* fe = (idx != 0xFFFFFFFFu) ? graphics::FontRegistryGet(idx) : nullptr;
    const u8* g = (fe != nullptr && fe->glyph_height == 16) ? fe->LookupGlyph(ch) : nullptr;
    return (g != nullptr) ? g : kGdiExtBlankGlyph;
}

/// kheap copy of `count` user elements of `elem` bytes; nullptr on a
/// null pointer, allocation failure or a faulting copy.
void* GdiExtCopyIn(u64 user, u64 count, u64 elem)
{
    if (user == 0 || count == 0)
        return nullptr;
    const u64 bytes = count * elem;
    void* p = duetos::mm::KMalloc(bytes);
    if (p == nullptr)
        return nullptr;
    if (!duetos::mm::CopyFromUser(p, reinterpret_cast<const void*>(user), bytes))
    {
        duetos::mm::KFree(p);
        return nullptr;
    }
    return p;
}

/// Stage a brush. On success *out_pat owns the tile (nullptr = solid).
bool GdiExtBrushIn(u64 user_pat, u32 colorref, u32 pat_w, u32 pat_h, i32 org_x, i32 org_y,
                   duetos::drivers::video::gdiraster::GdiBrush* out, u32** out_pat)
{
    using namespace duetos::drivers::video;
    *out_pat = nullptr;
    out->rgb = ColorRefToRgb(colorref);
    out->pat = nullptr;
    out->pat_w = 0;
    out->pat_h = 0;
    out->org_x = org_x;
    out->org_y = org_y;
    if (user_pat == 0)
        return true;
    if (pat_w == 0 || pat_h == 0 || pat_w > kWinGdiMaxPatternSide || pat_h > kWinGdiMaxPatternSide)
        return false;
    u32* pat = static_cast<u32*>(GdiExtCopyIn(user_pat, static_cast<u64>(pat_w) * pat_h, sizeof(u32)));
    if (pat == nullptr)
        return false;
    *out_pat = pat;
    out->pat = pat;
    out->pat_w = pat_w;
    out->pat_h = pat_h;
    return true;
}

u8 GdiExtRop2(u32 rop2)
{
    return (rop2 >= 1 && rop2 <= 16) ? static_cast<u8>(rop2) : duetos::drivers::video::gdiraster::kRop2Copy;
}

template <class Args> bool GdiExtArgsIn(const arch::TrapFrame* frame, Args* out)
{
    if (frame->rdx == 0 || frame->r10 != sizeof(Args))
        return false;
    return duetos::mm::CopyFromUser(out, reinterpret_cast<const void*>(frame->rdx), sizeof(Args));
}

/// Run `record(h_comp)` under the compositor lock against the caller's
/// window, recomposing when it recorded something.
template <class Fn> bool GdiExtWithWindow(u64 hwnd, u64 pid, bool recompose, Fn record)
{
    using namespace duetos::drivers::video;
    bool ok = false;
    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(hwnd, pid);
    if (h_comp != kWindowInvalid)
    {
        ok = record(h_comp);
        if (ok && recompose)
        {
            const Theme& theme = ThemeCurrent();
            DesktopCompose(theme.desktop_bg, nullptr);
        }
    }
    CompositorUnlock();
    return ok;
}

u64 GdiExtSetClipOp(arch::TrapFrame* frame, u64 pid)
{
    using namespace duetos::drivers::video;
    GdiExtSetClip a{};
    if (!GdiExtArgsIn(frame, &a) || a.count > kWinClipMaxRects)
        return 0;
    gdiraster::GdiClipRect* rects = nullptr;
    if (a.enabled != 0 && a.count != 0)
    {
        rects = static_cast<gdiraster::GdiClipRect*>(GdiExtCopyIn(a.rects, a.count, sizeof(gdiraster::GdiClipRect)));
        if (rects == nullptr)
            return 0;
    }
    const bool ok = GdiExtWithWindow(frame->rsi, pid, false, [&](u32 h_comp)
                                     { return WindowClientSetClip(h_comp, rects, a.count, a.enabled != 0); });
    if (rects != nullptr)
        duetos::mm::KFree(rects);
    return ok ? 1 : 0;
}

u64 GdiExtFillShapeOp(arch::TrapFrame* frame, u64 pid)
{
    using namespace duetos::drivers::video;
    GdiExtFillShape a{};
    if (!GdiExtArgsIn(frame, &a) || a.shape > kGdiExtShapePolygon)
        return 0;
    WinGdiFillDesc d{};
    d.shape = static_cast<u8>(a.shape);
    d.rop2 = GdiExtRop2(a.rop2);
    d.winding = a.fill_mode == kGdiExtFillWinding;
    d.x = a.x;
    d.y = a.y;
    d.w = a.w;
    d.h = a.h;
    gdiraster::GdiPoint* pts = nullptr;
    u32* counts = nullptr;
    u32* pat = nullptr;
    bool ok = true;
    if (a.shape == kGdiExtShapePolygon)
    {
        ok = a.npts != 0 && a.npts <= kWinGdiMaxPoints && a.ncontours != 0 && a.ncontours <= kWinGdiMaxContours;
        if (ok)
        {
            pts = static_cast<gdiraster::GdiPoint*>(GdiExtCopyIn(a.pts, a.npts, sizeof(gdiraster::GdiPoint)));
            counts = static_cast<u32*>(GdiExtCopyIn(a.counts, a.ncontours, sizeof(u32)));
            ok = pts != nullptr && counts != nullptr;
        }
        d.pts = pts;
        d.counts = counts;
        d.npts = a.npts;
        d.ncontours = a.ncontours;
    }
    ok = ok && GdiExtBrushIn(a.pattern, a.colorref, a.pat_w, a.pat_h, a.org_x, a.org_y, &d.brush, &pat);
    if (ok)
        ok = GdiExtWithWindow(frame->rsi, pid, true, [&](u32 h_comp) { return WindowClientFillShape(h_comp, d); });
    if (pts != nullptr)
        duetos::mm::KFree(pts);
    if (counts != nullptr)
        duetos::mm::KFree(counts);
    if (pat != nullptr)
        duetos::mm::KFree(pat);
    return ok ? 1 : 0;
}

u64 GdiExtStrokeOp(arch::TrapFrame* frame, u64 pid)
{
    using namespace duetos::drivers::video;
    GdiExtStroke a{};
    if (!GdiExtArgsIn(frame, &a) || a.shape > kGdiExtStrokeEllipse || a.dash_count > kGdiExtMaxDashRuns ||
        a.cap > kGdiExtCapFlat || a.join > kGdiExtJoinMiter || a.width > 1024)
        return 0;
    WinGdiStrokeDesc d{};
    d.shape = static_cast<u8>(a.shape);
    d.rop2 = GdiExtRop2(a.rop2);
    d.inside = a.inside != 0;
    d.x = a.x;
    d.y = a.y;
    d.w = a.w;
    d.h = a.h;
    d.pen.rgb = ColorRefToRgb(a.colorref);
    d.pen.width = a.width;
    d.pen.dash_count = a.dash_count;
    for (u32 i = 0; i < kGdiExtMaxDashRuns; ++i)
        d.pen.dash[i] = (i < a.dash_count) ? a.dash[i] : 0;
    d.pen.phase = a.phase;
    d.pen.gap_rgb = ColorRefToRgb(a.gap_colorref);
    d.pen.gap_opaque = a.gap_opaque != 0;
    d.pen.cap = static_cast<u8>(a.cap);
    d.pen.join = static_cast<u8>(a.join);
    gdiraster::GdiPoint* pts = nullptr;
    bool ok = gdiraster::DashValid(d.pen);
    if (ok && a.shape != kGdiExtStrokeEllipse)
    {
        ok = a.npts != 0 && a.npts <= kWinGdiMaxPoints;
        if (ok)
        {
            pts = static_cast<gdiraster::GdiPoint*>(GdiExtCopyIn(a.pts, a.npts, sizeof(gdiraster::GdiPoint)));
            ok = pts != nullptr;
        }
        d.pts = pts;
        d.npts = a.npts;
    }
    if (ok)
        ok = GdiExtWithWindow(frame->rsi, pid, true, [&](u32 h_comp) { return WindowClientStroke(h_comp, d); });
    if (pts != nullptr)
        duetos::mm::KFree(pts);
    return ok ? 1 : 0;
}

u64 GdiExtBlitRopOp(arch::TrapFrame* frame, u64 pid)
{
    using namespace duetos::drivers::video;
    GdiExtBlitRop a{};
    if (!GdiExtArgsIn(frame, &a) || a.w == 0 || a.h == 0 || a.w > 0x7FFFFFFFu || a.h > 0x7FFFFFFFu)
        return 0;
    u32* pixels = nullptr;
    u32* pat = nullptr;
    gdiraster::GdiBrush brush{};
    bool ok = true;
    if (gdiraster::Rop3UsesSrc(a.rop3))
    {
        const u64 px = static_cast<u64>(a.w) * a.h;
        ok = px <= kWinBlitMaxPx;
        if (ok)
        {
            pixels = static_cast<u32*>(GdiExtCopyIn(a.pixels, px, sizeof(u32)));
            ok = pixels != nullptr;
        }
    }
    ok = ok && GdiExtBrushIn(a.pattern, a.colorref, a.pat_w, a.pat_h, a.org_x, a.org_y, &brush, &pat);
    if (ok)
        ok = GdiExtWithWindow(frame->rsi, pid, true, [&](u32 h_comp)
                              { return WindowClientBitBltRop(h_comp, a.x, a.y, pixels, a.w, a.h, a.rop3, brush); });
    if (pixels != nullptr)
        duetos::mm::KFree(pixels);
    if (pat != nullptr)
        duetos::mm::KFree(pat);
    return ok ? 1 : 0;
}

u64 GdiExtTextOp(arch::TrapFrame* frame, u64 pid)
{
    using namespace duetos::drivers::video;
    GdiExtText a{};
    if (!GdiExtArgsIn(frame, &a) || a.len == 0 || a.len > kGdiExtTextMaxLen || a.cell_w > 256 || a.cell_h > 256)
        return 0;
    char* text = static_cast<char*>(GdiExtCopyIn(a.text, a.len, 1));
    if (text == nullptr)
        return 0;
    const u64 font_handle = (a.hfont != 0) ? a.hfont : GdiLookupDcFontHandle(frame->rsi);
    const graphics::FontEntry* font = GdiResolveDcFont(font_handle);
    const bool tall = font != nullptr && font->glyph_height == 16;
    WinGdiTextDesc d{};
    d.x = a.x;
    d.y = a.y;
    d.text = text;
    d.len = a.len;
    d.glyph = tall ? &GdiExtGlyph16 : &Font8x8Lookup;
    d.glyph_h = tall ? 16u : 8u;
    d.cell_w = (a.cell_w != 0) ? a.cell_w : 8u;
    d.cell_h = (a.cell_h != 0) ? a.cell_h : d.glyph_h;
    d.escapement = a.escapement;
    d.fg = ColorRefToRgb(a.colorref);
    d.bg = ColorRefToRgb(a.bk_colorref);
    d.rop2 = GdiExtRop2(a.rop2);
    d.opaque = (a.flags & kGdiExtTextOpaque) != 0;
    d.underline = (a.flags & kGdiExtTextUnderline) != 0;
    d.strikeout = (a.flags & kGdiExtTextStrikeout) != 0;
    const bool ok = GdiExtWithWindow(frame->rsi, pid, true, [&](u32 h_comp) { return WindowClientTextEx(h_comp, d); });
    duetos::mm::KFree(text);
    return ok ? 1 : 0;
}

u64 GdiExtGetPixelOp(arch::TrapFrame* frame, u64 pid)
{
    using namespace duetos::drivers::video;
    GdiExtGetPixel a{};
    if (!GdiExtArgsIn(frame, &a))
        return 0xFFFFFFFFu;
    u32 rgb = 0;
    const bool ok = GdiExtWithWindow(frame->rsi, pid, false,
                                     [&](u32 h_comp) { return WindowClientReadPixel(h_comp, a.x, a.y, &rgb); });
    if (!ok)
        return 0xFFFFFFFFu;
    // 0x00RRGGBB -> COLORREF 0x00BBGGRR.
    return ((rgb & 0xFFu) << 16) | (rgb & 0xFF00u) | ((rgb >> 16) & 0xFFu);
}

} // namespace

void DoGdiExt(arch::TrapFrame* frame)
{
    const duetos::core::Process* proc = duetos::core::CurrentProcess();
    const u64 op = frame->rdi;
    if (proc == nullptr || (frame->rsi & kGdiTagMask) != 0)
    {
        frame->rax = (op == kGdiExtOpGetPixel) ? 0xFFFFFFFFu : 0;
        return;
    }
    switch (op)
    {
    case kGdiExtOpSetClip:
        frame->rax = GdiExtSetClipOp(frame, proc->pid);
        break;
    case kGdiExtOpFillShape:
        frame->rax = GdiExtFillShapeOp(frame, proc->pid);
        break;
    case kGdiExtOpStroke:
        frame->rax = GdiExtStrokeOp(frame, proc->pid);
        break;
    case kGdiExtOpBlitRop:
        frame->rax = GdiExtBlitRopOp(frame, proc->pid);
        break;
    case kGdiExtOpText:
        frame->rax = GdiExtTextOp(frame, proc->pid);
        break;
    case kGdiExtOpGetPixel:
        frame->rax = GdiExtGetPixelOp(frame, proc->pid);
        break;
    default:
        frame->rax = 0;
        break;
    }
}


} // namespace duetos::subsystems::win32
