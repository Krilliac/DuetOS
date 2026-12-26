/*
 * DuetOS — elevation broker, v0.
 *
 * See broker.h for the public contract and design rationale.
 *
 * AuthVerify owns password-KDF selection. Win32 token enablement
 * reaches this broker only through the kernel token syscall.
 */

#include "security/broker.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "crypto/wipe.h"
#include "debug/probes.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/console.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "security/broker_cooldown.h"
#include "security/event_ring.h"
#include "security/grace.h"
#include "security/guard.h"
#include "security/login.h"
#include "security/rbac.h"
#include "security/secure_attention.h"
#include "security/secure_attention_policy.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#include "time/timekeeper.h"
#include "util/random.h"
#include "util/types.h"

namespace duetos::security
{

using duetos::core::AuthIsAuthenticated;
using duetos::core::AuthVerify;
using duetos::core::Cap;
using duetos::core::CapName;
using duetos::core::CapSet;
using duetos::core::kCapCount;
using duetos::core::kCapNone;
using duetos::core::Panic;
using duetos::core::Process;
using duetos::core::ProcessCapCeilingSnapshot;
using duetos::core::ProcessCapsDisableMask;
using duetos::core::ProcessCapsDropMask;
using duetos::core::ProcessHasCap;

namespace
{

BrokerPromptHook g_prompt_hook = nullptr;

// Set by the interactive prompts when any key event they consume carries the remote source tag.
// BrokerConfirmLocalAdminPassword clears it before a prompt and reads it after. Prompts are
// single-flight (kbd-reader thread / one deferred slot), so one flag suffices.
constinit bool g_prompt_saw_remote = false;

constexpr u32 kPwBufSize = 64;

// Forward declarations — the deferred-prompt state is defined below
// the inline prompt functions, but RunPrompt selects between the two
// paths.
extern u64 g_kbd_reader_tid;
enum class PromptResult : u8
{
    Answered,
    Cancelled,
    Busy,   // another request holds the one deferred slot; no prompt was shown
    GateUp, // the login gate owns the keyboard; no prompt was shown, no key read
};
PromptResult RunPromptDeferred(const char* reason, const char* origin, char* out_pw, u32 buf_size);
bool DeferredRequestLive(u64 request_id);

// What became of the request an open prompt is for.
enum class PromptRequest : u8
{
    Live,
    Ended, // withdrawn while the user was typing: keep the keyboard, use nothing
    Close, // withdrawn: end the prompt now
};

// A withdrawn request (its program was killed, or nobody answered in time)
// closes the prompt at once, unless the user typed a moment ago or the prompt
// has only just appeared and they are about to. Closing under their hands
// would send the password, or the rest of it, to the window with the focus,
// and a program can time that by ending its own request. The prompt then stays
// until Enter or Esc, or until there was no key for this long.
constexpr u64 kPromptOrphanQuietNs = 10ull * 1000ull * 1000ull * 1000ull; // 10 s

// `ev` is the event the prompt just read. A local key never closes the prompt:
// it would be lost, and the ones after it would go to the focused window.
// While the prompt outlives its request it therefore asks for a wake at the
// end of the quiet time. Any event that is not a local key closes it too: the
// prompt drops those, and the wake waits for an empty input ring, which a
// remote client that keeps sending keys can prevent.
// `request_id` 0: the prompt runs inline for the keyboard reader itself and
// has no request to lose. `last_key_ns`: MonotonicNs of the last local key
// press; the prompt's opening counts as one.
PromptRequest PromptRequestState(const duetos::drivers::input::KeyEvent& ev, u64 request_id, u64 last_key_ns)
{
    if (request_id == 0 || DeferredRequestLive(request_id))
        return PromptRequest::Live;
    const u64 now = duetos::time::MonotonicNs();
    const u64 idle = now > last_key_ns ? now - last_key_ns : 0;
    const bool quiet = idle >= kPromptOrphanQuietNs;
    if (quiet && ev.source != duetos::drivers::input::kKeySourceLocal)
        return PromptRequest::Close;
    const u64 wait_ns = quiet ? 0 : kPromptOrphanQuietNs - idle;
    duetos::drivers::input::KeyboardWakeReaderAfter(wait_ns / duetos::time::TickPeriodNs() + 1);
    return PromptRequest::Ended;
}

// While the login gate is up every key is input to the gate, never to a
// password prompt: the unlock password must not answer a program's request,
// nor its user name count as a wrong password. True when an open prompt has
// to end for that reason: what was typed so far is wiped, and the event it just
// read is handed back so the gate gets it, ahead of the keys behind it. Not
// handed back: Ctrl+Alt+Del (the prompt repaints the gate itself) and the
// internal wake events, which are not keys.
bool PromptYieldsToGate(const duetos::drivers::input::KeyEvent& ev, char* out_pw, u32 out_pw_cap)
{
    if (!duetos::core::LoginIsActive())
        return false;
    duetos::crypto::VolatileZero(out_pw, out_pw_cap);
    if (ev.code != duetos::drivers::input::kKeySecureAttention &&
        ev.source != duetos::drivers::input::kKeySourceInternal)
        duetos::drivers::input::KeyboardUnreadEvent(ev);
    duetos::arch::SerialWrite("[broker] prompt cancelled: the sign-in gate is up\n");
    return true;
}

bool DefaultPromptCli(const char* reason, const char* origin, char* out_pw, u32 out_pw_cap, u64 request_id = 0)
{
    using namespace duetos::drivers::video;
    if (origin != nullptr && origin[0] != '\0')
    {
        ConsoleWriteScreen("[elevate] requested from ");
        ConsoleWriteScreen(origin);
        ConsoleWriteScreen("\n");
    }
    ConsoleWriteScreen("[elevate] password required for ");
    ConsoleWriteScreen(reason != nullptr ? reason : "(unknown)");
    ConsoleWriteScreen(" (esc to cancel): ");

    u32 pos = 0;
    u64 last_key_ns = duetos::time::MonotonicNs();
    bool told_ended = false;
    for (;;)
    {
        // Before every key: the question, then what the last key did to it.
        TextConsolePaint();
        const auto ev = duetos::drivers::input::Ps2KeyboardReadEvent();
        if (PromptYieldsToGate(ev, out_pw, out_pw_cap))
        {
            ConsoleWriteScreen("\n[elevate] cancelled: the screen was locked\n");
            return false;
        }
        // Checked on every event: a withdrawal is announced by an internal
        // wake, which the source filter below drops.
        const PromptRequest request = PromptRequestState(ev, request_id, last_key_ns);
        if (request == PromptRequest::Close)
        {
            ConsoleWriteScreen("\n[elevate] the request has ended\n");
            return false;
        }
        if (request == PromptRequest::Ended && !told_ended)
        {
            told_ended = true;
            ConsoleWriteScreen("\n[elevate] the request has ended; press esc\n");
        }
        // Record a remote-tagged key first (owner-authority prompts refuse a
        // password any remote key touched), then drop it: the prompt belongs
        // to the local console, so a key the drsh desktop channel (or the
        // virtio-console RX worker) injected must not type into or cancel it.
        if (ev.source == duetos::drivers::input::kKeySourceRemote)
            __atomic_store_n(&g_prompt_saw_remote, true, __ATOMIC_RELEASE);
        if (ev.source != duetos::drivers::input::InputSource::Local)
            continue;
        if (ev.is_release)
            continue;
        last_key_ns = duetos::time::MonotonicNs();
        if (ev.code == duetos::drivers::input::kKeySecureAttention)
        {
            // Ctrl+Alt+Del: the console is the kernel's own surface, so there
            // is no screen to take over. Confirm that, and start the entry
            // again so nothing typed before the check is used.
            duetos::crypto::VolatileZero(out_pw, out_pw_cap);
            pos = 0;
            ConsoleWriteScreen("\n[sak] secure attention: this prompt is drawn by the kernel. entry restarted.\n");
            ConsoleWriteScreen("[elevate] password required for ");
            ConsoleWriteScreen(reason != nullptr ? reason : "(unknown)");
            ConsoleWriteScreen(" (esc to cancel): ");
            duetos::arch::SerialWrite("[sak] elevation prompt verified (tty)\n");
            continue;
        }
        if (ev.code == duetos::drivers::input::kKeyEsc)
        {
            ConsoleWriteScreen("\n[elevate] cancelled\n");
            return false;
        }
        if (ev.code == duetos::drivers::input::kKeyEnter)
        {
            ConsoleWriteScreen("\n");
            if (pos < out_pw_cap)
                out_pw[pos] = '\0';
            else
                out_pw[out_pw_cap - 1] = '\0';
            return true;
        }
        if (ev.code == duetos::drivers::input::kKeyBackspace)
        {
            if (pos > 0)
            {
                --pos;
                ConsoleWriteScreen("\b");
            }
            continue;
        }
        if (ev.code >= 0x20 && ev.code <= 0x7E && pos + 1 < out_pw_cap)
        {
            out_pw[pos++] = static_cast<char>(ev.code);
            // Echo a single mask char so the user sees they typed.
            ConsoleWriteScreen("*");
        }
    }
}

// What the GUI prompt shows. Lives on the prompting task's stack; while the
// prompt owns the secure screen other tasks paint from it (through
// DesktopCompose), so it is changed only with the compositor lock held.
struct GuiPromptView
{
    const char* reason = nullptr;
    const char* origin = nullptr;
    char mask[kPwBufSize] = {};
    // Full-screen secure mode: the user pressed Ctrl+Alt+Del during this
    // prompt, or chose it from the secure screen's menu.
    bool secure = false;
};

// Paint the prompt. Compositor lock held. Never called directly: every
// paint goes through SecureScreenPaintComposed (secure_attention.h), so the
// panel and the secure screen are composed frames the next DesktopCompose
// can take off the display again.
//  - normal: a centred modal panel over the desktop (v0). DesktopCompose
//    paints it again instead of the desktop while it is up (BrokerPromptActive),
//    but a window could have drawn the same panel.
//  - secure: the kernel's full-screen secure screen with the same panel on
//    it. DesktopCompose repaints it instead of composing windows, so nothing
//    can cover it (security/secure_attention.h).
void PaintGuiPrompt(const GuiPromptView& v)
{
    using namespace duetos::drivers::video;

    const auto fb = FramebufferGet();
    const u32 panel_w = 380;
    const u32 panel_h = 146;
    const u32 px = (fb.width > panel_w) ? (fb.width - panel_w) / 2 : 0;
    u32 py = (fb.height > panel_h) ? (fb.height - panel_h) / 2 : 0;

    constexpr u32 kPanelBg = 0x00181820;
    constexpr u32 kPanelBorder = 0x00808090;
    constexpr u32 kTitleBg = 0x00282838;
    constexpr u32 kFieldBg = 0x00101018;
    constexpr u32 kText = 0x00E0E0E8;
    constexpr u32 kAccent = 0x0070C0FF;

    if (v.secure)
    {
        const u32 content_top = SecureScreenPaintFrame();
        if (py < content_top)
            py = content_top;
    }

    FramebufferFillRect(px, py, panel_w, panel_h, kPanelBg);
    FramebufferFillRect(px, py, panel_w, 1, kPanelBorder);
    FramebufferFillRect(px, py + panel_h - 1, panel_w, 1, kPanelBorder);
    FramebufferFillRect(px, py, 1, panel_h, kPanelBorder);
    FramebufferFillRect(px + panel_w - 1, py, 1, panel_h, kPanelBorder);
    FramebufferFillRect(px + 1, py + 1, panel_w - 2, 18, kTitleBg);
    FramebufferDrawString(px + 8, py + 4, "ELEVATE PRIVILEGES", kAccent, kTitleBg);
    FramebufferDrawString(px + 12, py + 32, "PASSWORD FOR:", kText, kPanelBg);
    FramebufferDrawString(px + 12, py + 44, v.reason != nullptr ? v.reason : "(unknown)", kAccent, kPanelBg);
    // Which console asked: the answer typed here grants that console.
    if (v.origin != nullptr && v.origin[0] != '\0')
    {
        FramebufferDrawString(px + 12, py + 56, "FROM:", kText, kPanelBg);
        FramebufferDrawString(px + 60, py + 56, v.origin, kAccent, kPanelBg);
    }
    FramebufferFillRect(px + 12, py + 70, panel_w - 24, 20, kFieldBg);
    FramebufferDrawString(px + 16, py + 75, v.mask, kText, kFieldBg);
    FramebufferDrawString(px + 12, py + 100, "[ENTER] OK    [ESC] CANCEL", kText, kPanelBg);
    FramebufferDrawString(px + 12, py + 122,
                          v.secure ? "SECURE SCREEN: DRAWN BY THE KERNEL" : "CTRL+ALT+DEL: VERIFY THIS PROMPT",
                          v.secure ? kAccent : kText, kPanelBg);
}

void PaintGuiPromptThunk(void* ctx)
{
    PaintGuiPrompt(*static_cast<const GuiPromptView*>(ctx));
}

// The panel DesktopCompose repaints (BrokerPromptRepaint): a mode change or a
// driver restart moves the screen to a surface that has no frame. Set only
// while DefaultPromptGui runs, with the compositor lock held; it points into
// that function's stack frame.
constinit GuiPromptView* g_gui_prompt_view = nullptr;

bool DefaultPromptGui(const char* reason, const char* origin, char* out_pw, u32 out_pw_cap, u64 request_id = 0)
{
    using namespace duetos::drivers::video;

    // Centered modal panel — same draw discipline as the boot login.
    // Every paint and every change of `view` happens under the
    // compositor lock (re-taken per keypress).
    GuiPromptView view{};
    view.reason = reason;
    view.origin = origin;

    // While this prompt owns the secure screen, `prev` is the owner it
    // replaced: none (the desktop) when the user pressed Ctrl+Alt+Del here,
    // the secure screen's menu when the prompt was started from it.
    duetos::security::SecureScreenPainter prev{};
    bool owns_secure_screen = false;

    CompositorLock();
    if (SecureAttentionScreenActive())
    {
        view.secure = true;
        prev = SecureScreenSwapPainter(SecureScreenPainter{&PaintGuiPromptThunk, &view});
        owns_secure_screen = true;
    }
    g_gui_prompt_view = &view;
    CursorHide();
    SecureScreenPaintComposed(&PaintGuiPromptThunk, &view);
    CursorShow();
    CompositorUnlock();

    u32 pos = 0;
    bool ok = false;
    // Set when the prompt ends without a key of its own: no input routing
    // follows that would recompose the desktop over the panel.
    bool repaint = false;
    u64 last_key_ns = duetos::time::MonotonicNs();
    bool told_ended = false;
    for (;;)
    {
        const auto ev = duetos::drivers::input::Ps2KeyboardReadEvent();
        if (PromptYieldsToGate(ev, out_pw, out_pw_cap))
        {
            repaint = true;
            break;
        }
        // Checked on every event: a withdrawal is announced by an internal
        // wake, which the source filter below drops.
        const PromptRequest request = PromptRequestState(ev, request_id, last_key_ns);
        if (request == PromptRequest::Close)
        {
            repaint = true;
            break;
        }
        if (request == PromptRequest::Ended && !told_ended)
        {
            told_ended = true;
            CompositorLock();
            view.reason = "NOTHING (REQUEST ENDED, PRESS ESC)";
            SecureScreenPaintComposed(&PaintGuiPromptThunk, &view);
            CompositorUnlock();
        }
        // Record a remote-tagged key first (owner-authority prompts refuse a
        // password any remote key touched), then drop it: the prompt belongs
        // to the local console, so a key the drsh desktop channel (or the
        // virtio-console RX worker) injected must not type into or cancel it.
        if (ev.source == duetos::drivers::input::kKeySourceRemote)
            __atomic_store_n(&g_prompt_saw_remote, true, __ATOMIC_RELEASE);
        if (ev.source != duetos::drivers::input::InputSource::Local)
            continue;
        if (ev.is_release)
            continue;
        // On the secure screen only local keyboard keys act. A remote
        // injector (drsh desktop channel, virtio-console) or the on-screen
        // keyboard must not cancel, submit or edit the prompt: a remote Esc
        // would take the secure screen down right after the user raised it.
        // `view.secure` is written by this task only.
        if (!SecurePromptActsOnKey(view.secure, ev.source))
            continue;
        last_key_ns = duetos::time::MonotonicNs();
        if (ev.code == duetos::drivers::input::kKeySecureAttention)
        {
            // Ctrl+Alt+Del (local keyboards only; no user-mode code can
            // produce or swallow it): move this prompt onto the kernel's
            // full-screen secure screen and start the entry again, so
            // nothing typed before the check is used. From here on no
            // window can cover or imitate it, and only local keyboard keys
            // can cancel, submit or edit it (see the check above).
            CompositorLock();
            duetos::crypto::VolatileZero(out_pw, out_pw_cap);
            duetos::crypto::VolatileZero(view.mask, sizeof(view.mask));
            pos = 0;
            view.secure = true;
            if (!owns_secure_screen)
            {
                prev = SecureScreenSwapPainter(SecureScreenPainter{&PaintGuiPromptThunk, &view});
                owns_secure_screen = true;
            }
            CursorHide();
            SecureScreenPaintComposed(&PaintGuiPromptThunk, &view);
            CursorShow();
            CompositorUnlock();
            duetos::arch::SerialWrite("[sak] elevation prompt on the secure screen\n");
            continue;
        }
        if (ev.code == duetos::drivers::input::kKeyEsc)
        {
            break; // RunPrompt gives the screen back
        }
        if (ev.code == duetos::drivers::input::kKeyEnter)
        {
            if (pos < out_pw_cap)
                out_pw[pos] = '\0';
            else
                out_pw[out_pw_cap - 1] = '\0';
            ok = true;
            break;
        }
        if (ev.code == duetos::drivers::input::kKeyBackspace)
        {
            if (pos > 0)
            {
                CompositorLock();
                --pos;
                view.mask[pos] = '\0';
                SecureScreenPaintComposed(&PaintGuiPromptThunk, &view);
                CompositorUnlock();
            }
            continue;
        }
        if (ev.code >= 0x20 && ev.code <= 0x7E && pos + 1 < out_pw_cap)
        {
            CompositorLock();
            out_pw[pos++] = static_cast<char>(ev.code);
            if (pos < kPwBufSize)
            {
                view.mask[pos - 1] = '*';
                view.mask[pos] = '\0';
            }
            SecureScreenPaintComposed(&PaintGuiPromptThunk, &view);
            CompositorUnlock();
        }
    }

    // RunPrompt gives the screen to its next owner. That one repaints every
    // pixel: none of this prompt's secure screen may stay on the display.
    CompositorLock();
    g_gui_prompt_view = nullptr;
    if (owns_secure_screen)
        (void)SecureScreenSwapPainter(prev);
    if (owns_secure_screen || repaint)
        SecureScreenForceFullRepaint();
    CompositorUnlock();
    return ok;
}

// See BrokerPromptActive (broker.h).
constinit bool g_gui_prompt_active = false;

// `request_id`: the deferred request the keyboard reader is answering, 0 for a
// caller that wants a prompt of its own.
PromptResult RunPrompt(const char* reason, const char* origin, char* out_pw, u32 cap, u64 request_id = 0)
{
    if (g_prompt_hook != nullptr)
        return g_prompt_hook(reason, out_pw, cap) ? PromptResult::Answered : PromptResult::Cancelled;
    // No prompt over the login gate or the lock screen (PromptYieldsToGate).
    if (duetos::core::LoginIsActive())
    {
        KLOG_DEBUG("broker", "prompt refused: the login gate is up");
        return PromptResult::GateUp;
    }
    // Path selection — see deferred-prompt state below.
    //   * On the kbd-reader thread: Ps2KeyboardReadEvent is safe;
    //     run the prompt UI inline (TTY or GUI based on display mode).
    //   * Anywhere else: post to the deferred slot and block.
    const u64 kbd_tid = g_kbd_reader_tid;
    if (kbd_tid != 0 && duetos::sched::CurrentTaskId() != kbd_tid)
        return RunPromptDeferred(reason, origin, out_pw, cap);
    // One kernel prompt at a time: while the image guard's prompt is up it holds
    // the screen, and this panel would wait there unseen. From here to the end
    // of this prompt the guard opens no other, so the wait is for one prompt
    // (10 s at most), however many images a program gates meanwhile.
    GuardPromptHoldOffRaise();
    while (GuardPromptActive())
        duetos::sched::SchedSleepTicks(5);
    using namespace duetos::drivers::video;
    // It could not take its panel off if another task had the compositor. That
    // panel is larger than this prompt's and names other keys: off with it
    // before this one is drawn.
    if (FramebufferScreenHeld())
    {
        CompositorLock();
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
        CompositorUnlock();
    }
    // The gate may have come up during that wait.
    if (duetos::core::LoginIsActive())
    {
        GuardPromptHoldOffEnd();
        KLOG_DEBUG("broker", "prompt refused: the login gate is up");
        return PromptResult::GateUp;
    }
    bool ok = false;
    if (GetDisplayMode() == DisplayMode::Tty)
    {
        ok = DefaultPromptCli(reason, origin, out_pw, cap, request_id);
        TextConsolePaint(); // how it ended
    }
    else
    {
        // While the panel is up the desktop is not composed over it
        // (DesktopCompose asks BrokerPromptActive) and the pointer has nothing
        // under it.
        __atomic_store_n(&g_gui_prompt_active, true, __ATOMIC_RELEASE);
        ok = DefaultPromptGui(reason, origin, out_pw, cap, request_id);
        __atomic_store_n(&g_gui_prompt_active, false, __ATOMIC_RELEASE);
        // Give the screen back: to the desktop, with whatever was held back
        // meanwhile, to the secure screen's menu if the prompt came from it,
        // or to the login gate when it came up under the prompt.
        CompositorLock();
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
        CompositorUnlock();
    }
    // The prompt read the keys itself: a key held when it came up was released
    // out of the keyboard loop's sight and must not read as held afterwards.
    WindowInputReleaseAllKeys();
    GuardPromptHoldOffEnd();
    return ok ? PromptResult::Answered : PromptResult::Cancelled;
}

// The gate may have come up between Enter and this point: the text is then
// neither counted against the account nor used. The self-tests' hook is not
// behind the gate (RunPrompt): without autologin the gate is up when they run.
bool PromptAnswerCounts(PromptResult got)
{
    return got == PromptResult::Answered && (g_prompt_hook != nullptr || !duetos::core::LoginIsActive());
}

void StrCopyBounded(char* dst, const char* src, u32 cap)
{
    if (cap == 0)
        return;
    u32 i = 0;
    for (; i + 1 < cap && src != nullptr && src[i] != '\0'; ++i)
        dst[i] = src[i];
    dst[i] = '\0';
}

// --------------------------------------------------------------------
// Deferred-prompt state. Single-slot. All access is guarded by
// g_deferred_lock. The task that filed the request owns the slot: it alone
// sets `busy` and clears it, on every way out of its wait (answered,
// cancelled, killed, timed out). The keyboard reader only fills in the
// answer, and only while the slot still holds the id it read.
// --------------------------------------------------------------------

constexpr u32 kDeferredReasonMax = 48;
constexpr u32 kDeferredOriginMax = kBrokerOriginMax;
constexpr u32 kDeferredPasswordMax = kPwBufSize;
// How long a request waits for an answer. Long enough to walk back to the
// keyboard; it bounds how long one program can hold the only slot.
constexpr u64 kDeferredWaitTicks = 2 * 60 * duetos::time::kTickHz;

struct DeferredSlot
{
    u64 id; // of the request in the slot; never reused, never 0
    bool busy;
    bool completed;
    bool result_ok;
    char reason[kDeferredReasonMax];
    char origin[kDeferredOriginMax]; // "" when the request named no origin
    char password[kDeferredPasswordMax];
};

constinit duetos::sync::SpinLock g_deferred_lock{};
constinit u64 g_deferred_seq = 0;
constinit u64 g_deferred_last_id = 0;
DeferredSlot g_deferred{};
duetos::sched::WaitQueue g_deferred_waiters{};
u64 g_kbd_reader_tid = 0;

bool DeferredRequestLive(u64 request_id)
{
    duetos::sync::SpinLockGuard guard(g_deferred_lock);
    return g_deferred.busy && g_deferred.id == request_id;
}

// Empty the slot. Caller holds g_deferred_lock and filed the request in it.
void ReleaseDeferredSlotLocked()
{
    duetos::crypto::VolatileZero(g_deferred.password, sizeof(g_deferred.password));
    g_deferred.busy = false;
    g_deferred.completed = false;
    g_deferred.result_ok = false;
    __atomic_store_n(&g_deferred_seq, g_deferred_seq + 1, __ATOMIC_RELEASE);
}

// Make the keyboard reader look at the slot: it may be blocked on the input
// ring, in its own loop or inside a prompt. kKeyNone is the modifier-only
// sentinel the reader already tolerates as a no-op, so injecting it costs
// nothing when there is nothing to do.
void WakeKbdReader()
{
    duetos::drivers::input::KeyEvent wake{};
    wake.code = duetos::drivers::input::kKeyNone;
    wake.is_release = false;
    // Not a key: any process can cause this event by filing a request, so it
    // must not feed the Secure Attention filter an "all modifiers up" edge
    // (that would re-arm a chord the user is still holding).
    wake.source = duetos::drivers::input::kKeySourceInternal;
    duetos::drivers::input::KeyboardInjectEvent(wake);
}

PromptResult RunPromptDeferred(const char* reason, const char* origin, char* out_pw, u32 buf_size)
{
    if (out_pw == nullptr || buf_size == 0)
        return PromptResult::Cancelled;

    // Single-flight: a second concurrent request fails fast.
    {
        duetos::sync::SpinLockGuard guard(g_deferred_lock);
        if (g_deferred.busy)
            return PromptResult::Busy;
        g_deferred.id = ++g_deferred_last_id;
        g_deferred.busy = true;
        g_deferred.completed = false;
        g_deferred.result_ok = false;
        StrCopyBounded(g_deferred.reason, reason, sizeof(g_deferred.reason));
        StrCopyBounded(g_deferred.origin, origin, sizeof(g_deferred.origin));
        duetos::crypto::VolatileZero(g_deferred.password, sizeof(g_deferred.password));
        __atomic_store_n(&g_deferred_seq, g_deferred_seq + 1, __ATOMIC_RELEASE);
    }

    WakeKbdReader();

    // Block on the wait queue using an atomic sequence handoff. The
    // kbd-reader pump fills in result_ok + password, sets completed =
    // true, advances g_deferred_seq under g_deferred_lock, and wakes
    // us after dropping the lock. The wait is cancellable, so killing the
    // program that asked takes its request back, and it has an end.
    const u64 start_ticks = duetos::sched::SchedNowTicks();
    while (true)
    {
        u64 observed_seq = 0;
        {
            duetos::sync::SpinLockGuard guard(g_deferred_lock);
            if (g_deferred.completed)
            {
                const bool ok = g_deferred.result_ok;
                if (ok)
                    StrCopyBounded(out_pw, g_deferred.password, buf_size);
                ReleaseDeferredSlotLocked();
                return ok ? PromptResult::Answered : PromptResult::Cancelled;
            }
            observed_seq = __atomic_load_n(&g_deferred_seq, __ATOMIC_ACQUIRE);
        }
        const u64 waited = duetos::sched::SchedNowTicks() - start_ticks;
        const u64 left = waited < kDeferredWaitTicks ? kDeferredWaitTicks - waited : 0;
        using duetos::sched::WaitQueueBlockResult;
        const WaitQueueBlockResult why = duetos::sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(
            &g_deferred_waiters, &g_deferred_seq, observed_seq, left);
        if (why != WaitQueueBlockResult::Cancelled && why != WaitQueueBlockResult::TimedOut)
            continue;
        {
            duetos::sync::SpinLockGuard guard(g_deferred_lock);
            // The answer may have come in with the timeout. A killed asker
            // gets none.
            const bool ok = why == WaitQueueBlockResult::TimedOut && g_deferred.completed && g_deferred.result_ok;
            if (ok)
                StrCopyBounded(out_pw, g_deferred.password, buf_size);
            ReleaseDeferredSlotLocked();
            if (ok)
                return PromptResult::Answered;
        }
        // Withdrawn: the prompt may still be on the screen.
        WakeKbdReader();
        KLOG_DEBUG_V("broker", "elevation request withdrawn (1 = timed out)", why == WaitQueueBlockResult::TimedOut);
        return PromptResult::Cancelled;
    }
}

// Per-pid prompt cooldown (security/broker_cooldown.h). Only requests with
// rate_limit set consult or arm it. LOCKING: g_cooldown_lock guards
// g_cooldown only; nothing logs or sleeps under it.
constinit duetos::sync::SpinLock g_cooldown_lock{};
constinit PromptCooldownTable g_cooldown{};

bool PromptCoolingDown(u64 pid, u64 now_ns)
{
    duetos::sync::SpinLockGuard guard(g_cooldown_lock);
    return g_cooldown.CoolingDown(pid, now_ns);
}

void ArmPromptCooldown(u64 pid, u64 now_ns)
{
    duetos::sync::SpinLockGuard guard(g_cooldown_lock);
    g_cooldown.Arm(pid, now_ns, kBrokerPromptCooldownNs);
}

} // namespace

void BrokerSetKbdReaderTid(u64 tid)
{
    __atomic_store_n(&g_kbd_reader_tid, tid, __ATOMIC_RELEASE);
}

bool BrokerPromptActive()
{
    return __atomic_load_n(&g_gui_prompt_active, __ATOMIC_ACQUIRE);
}

void BrokerPromptRepaint()
{
    if (g_gui_prompt_view != nullptr)
        SecureScreenPaintComposed(&PaintGuiPromptThunk, g_gui_prompt_view);
}

bool BrokerKbdReaderPumpDeferred()
{
    char reason_local[kDeferredReasonMax] = {};
    char origin_local[kDeferredOriginMax] = {};
    u64 request_id = 0;
    if (duetos::core::LoginIsActive())
    {
        // The gate came up after the request was posted. Cancel the request
        // and return false: the event the reader holds belongs to the gate.
        {
            duetos::sync::SpinLockGuard guard(g_deferred_lock);
            if (!g_deferred.busy || g_deferred.completed)
                return false;
            g_deferred.result_ok = false;
            g_deferred.completed = true;
            __atomic_store_n(&g_deferred_seq, g_deferred_seq + 1, __ATOMIC_RELEASE);
        }
        duetos::sched::WaitQueueWakeOne(&g_deferred_waiters);
        return false;
    }
    {
        duetos::sync::SpinLockGuard guard(g_deferred_lock);
        if (!g_deferred.busy || g_deferred.completed)
            return false;
        // Snapshot reason + origin so we can release g_deferred_lock across the prompt UI.
        StrCopyBounded(reason_local, g_deferred.reason, sizeof(reason_local));
        StrCopyBounded(origin_local, g_deferred.origin, sizeof(origin_local));
        request_id = g_deferred.id;
    }

    // Run the prompt — we're the legal Ps2KeyboardReadEvent consumer. Not
    // while the sign-in gate is up: the gate is on the screen, and what the
    // user types into it must not answer a request they cannot see. The
    // request ends as cancelled.
    char pw_local[kPwBufSize] = {};
    const PromptResult result = RunPrompt(reason_local, origin_local, pw_local, sizeof(pw_local), request_id);
    const bool ok = result == PromptResult::Answered;

    // Hand the result back to the waiter, but only to the one the prompt was
    // for: its request may have been withdrawn and another one filed since.
    bool another_waits = false;
    {
        duetos::sync::SpinLockGuard guard(g_deferred_lock);
        if (g_deferred.busy && g_deferred.id != request_id)
        {
            another_waits = true;
        }
        else if (g_deferred.busy && !g_deferred.completed)
        {
            if (ok)
                StrCopyBounded(g_deferred.password, pw_local, sizeof(g_deferred.password));
            g_deferred.result_ok = ok;
            g_deferred.completed = true;
            __atomic_store_n(&g_deferred_seq, g_deferred_seq + 1, __ATOMIC_RELEASE);
        }
    }
    duetos::crypto::VolatileZero(pw_local, sizeof(pw_local));
    if (another_waits)
        WakeKbdReader(); // the old prompt may have read the new request's wake
    else
        duetos::sched::WaitQueueWakeOne(&g_deferred_waiters);
    // The gate can come up after the check at the top. No prompt was shown
    // then, and the event the reader holds belongs to the gate.
    return result != PromptResult::GateUp;
}

bool BrokerPendingPromptInfo(char* reason, u32 reason_cap, char* origin, u32 origin_cap)
{
    duetos::sync::SpinLockGuard guard(g_deferred_lock);
    if (!g_deferred.busy || g_deferred.completed)
        return false;
    if (reason != nullptr && reason_cap != 0)
        StrCopyBounded(reason, g_deferred.reason, reason_cap);
    if (origin != nullptr && origin_cap != 0)
        StrCopyBounded(origin, g_deferred.origin, origin_cap);
    return true;
}

void BrokerSetPromptHook(BrokerPromptHook hook)
{
    g_prompt_hook = hook;
}

const char* BrokerOutcomeName(BrokerOutcome o)
{
    switch (o)
    {
    case BrokerOutcome::Granted:
        return "Granted";
    case BrokerOutcome::Denied:
        return "Denied";
    case BrokerOutcome::BadPassword:
        return "BadPassword";
    case BrokerOutcome::Cancelled:
        return "Cancelled";
    case BrokerOutcome::NotInteractive:
        return "NotInteractive";
    case BrokerOutcome::NoSession:
        return "NoSession";
    case BrokerOutcome::InvalidCap:
        return "InvalidCap";
    case BrokerOutcome::NoLease:
        return "NoLease";
    case BrokerOutcome::CeilingDenied:
        return "CeilingDenied";
    case BrokerOutcome::RateLimited:
        return "RateLimited";
    case BrokerOutcome::Busy:
        return "Busy";
    }
    return "?";
}

BrokerOutcome BrokerRequestElevation(const BrokerRequest& req)
{
    if (req.cap == kCapNone || req.cap >= kCapCount)
        return BrokerOutcome::InvalidCap;
    if (req.proc == nullptr)
        return BrokerOutcome::InvalidCap;
    const u64 bit = 1ULL << static_cast<u32>(req.cap);
    if ((ProcessCapCeilingSnapshot(req.proc).bits & bit) == 0)
        return BrokerOutcome::CeilingDenied;
    if (duetos::core::ProcessGetNoNewPrivs(req.proc))
    {
        duetos::core::AuthorizationContextSnapshot auth_snap{};
        if (!duetos::core::ProcessInspectAuthorization(req.proc, &auth_snap) || (auth_snap.durable_bits & bit) == 0)
            return BrokerOutcome::CeilingDenied;
    }

    // One session and one user for the whole request: the role gate, the
    // grace-row match, the password check and the lease all name it. The name
    // is copied under the same auth-lock hold as the generation.
    char user[duetos::core::kAuthNameMax] = {};
    const duetos::core::AuthSessionSnapshot session = duetos::core::AuthCurrentSessionUser(user, sizeof(user));
    if (!session.active || user[0] == '\0')
        return BrokerOutcome::NoSession;

    // Role gate before any fast path. The signed-in user's roles decide
    // whether this cap is reachable at all: neither a live lease nor a grace
    // row stands in for the current user's roles, and a typed password against
    // a role-less account does NOT grant.
    // Snapshot the revoke epoch before the gate: a role removed after this point
    // bumps it, and the lease install refuses to publish across the change.
    const u64 revoke_epoch = GraceCacheRevokeEpoch();
    RoleId role = kRbacRoleInvalid;
    u32 grace = kRbacDefaultGraceSeconds;
    if (!RbacResolveElevation(user, req.cap, &role, &grace))
    {
        KLOG_WARN("broker", "elevation denied: role gate refused");
        return BrokerOutcome::Denied;
    }

    // Fast path: authority is already effective, or this session's own grace
    // row can re-publish its original still-live Process lease.
    if (ProcessHasCap(req.proc, req.cap) || GraceCacheTryGrant(req.proc, req.cap, session.generation, user))
    {
        return BrokerOutcome::Granted;
    }

    // Wear-down guard: a guest process that just cancelled or failed a
    // prompt cannot raise another one until its cooldown expires. Expected
    // under abuse, so DEBUG (a WARN here would itself be a flood vector).
    if (req.rate_limit && PromptCoolingDown(req.proc->pid, duetos::time::MonotonicNs()))
    {
        KLOG_DEBUG_V("broker", "elevation prompt suppressed: pid in cooldown", req.proc->pid);
        return BrokerOutcome::RateLimited;
    }

    // Prompt — up to kBrokerMaxAttempts tries before giving up.
    if (grace == kRbacNoGrace)
    {
        KLOG_WARN("broker", "elevation denied: zero-grace policy cannot back an ambient capability");
        return BrokerOutcome::NoLease;
    }

    char pw[kPwBufSize] = {};
    for (u32 attempt = 0; attempt < kBrokerMaxAttempts; ++attempt)
    {
        duetos::crypto::VolatileZero(pw, sizeof(pw));
        const PromptResult got =
            RunPrompt(req.reason != nullptr ? req.reason : CapName(req.cap), req.origin, pw, sizeof(pw));
        if (got == PromptResult::Busy)
        {
            // Another request took the slot. No cooldown on the first try:
            // this caller has raised no prompt then.
            if (attempt != 0 && req.rate_limit)
                ArmPromptCooldown(req.proc->pid, duetos::time::MonotonicNs());
            return BrokerOutcome::Busy;
        }
        if (!PromptAnswerCounts(got))
        {
            duetos::crypto::VolatileZero(pw, sizeof(pw));
            if (req.rate_limit)
            {
                ArmPromptCooldown(req.proc->pid, duetos::time::MonotonicNs());
                KLOG_DEBUG_V("broker", "prompt cooldown armed (cancelled) for pid", req.proc->pid);
            }
            return BrokerOutcome::Cancelled;
        }
        // Checked before AuthVerify: when another console replaced the session
        // while the prompt was up, the typed text is not `user`'s password and
        // must neither count as a failed attempt against that account nor be
        // verified for it.
        if (duetos::core::AuthCurrentSession().generation != session.generation)
        {
            duetos::crypto::VolatileZero(pw, sizeof(pw));
            KLOG_WARN("broker", "elevation denied: session changed during the prompt");
            return BrokerOutcome::NoSession;
        }
        if (AuthVerify(user, pw))
        {
            duetos::crypto::VolatileZero(pw, sizeof(pw));
            // The prompt may have waited a long time: the password backs only
            // the session snapshotted above.
            if (duetos::core::AuthCurrentSession().generation != session.generation)
                return BrokerOutcome::NoSession;
            // The role may have been removed (or the RBAC table replaced) while
            // the prompt was open; that revoke ran before the lease exists, so
            // the gate is re-checked here, immediately before publishing.
            // The policy may have changed too (role swapped to a shorter or zero
            // grace), so the grant uses the re-resolved grace, not the old one.
            if (!RbacResolveElevation(user, req.cap, &role, &grace))
            {
                KLOG_WARN("broker", "elevation denied: role lost during prompt");
                return BrokerOutcome::Denied;
            }
            if (grace == kRbacNoGrace)
            {
                KLOG_WARN("broker", "elevation denied: zero-grace policy cannot back an ambient capability");
                return BrokerOutcome::NoLease;
            }
            // Publish a positive-duration Process lease bound to this session
            // and user, and retain only enough cache metadata to reuse its
            // original deadline for the same (process, session, user).
            if (!GraceCacheGrantLease(req.proc, req.cap, grace, session.generation, user, revoke_epoch))
            {
                if (duetos::core::AuthCurrentSession().generation != session.generation)
                    return BrokerOutcome::NoSession;
                return (ProcessCapCeilingSnapshot(req.proc).bits & bit) == 0 ? BrokerOutcome::CeilingDenied
                                                                             : BrokerOutcome::NoLease;
            }
            KLOG_WARN("broker", "elevation granted");
            return BrokerOutcome::Granted;
        }
        KLOG_WARN("broker", "elevation: bad password");
    }
    duetos::crypto::VolatileZero(pw, sizeof(pw));
    if (req.rate_limit)
    {
        ArmPromptCooldown(req.proc->pid, duetos::time::MonotonicNs());
        KLOG_DEBUG_V("broker", "prompt cooldown armed (bad password) for pid", req.proc->pid);
    }
    return BrokerOutcome::BadPassword;
}

LocalAdminResult BrokerConfirmLocalAdminPassword(const char* reason)
{
    char user[duetos::core::kAuthNameMax] = {};
    const duetos::core::AuthSessionSnapshot session = duetos::core::AuthCurrentSessionUser(user, sizeof(user));
    if (!session.active || user[0] == '\0')
        return LocalAdminResult::NoSession;
    char pw[kPwBufSize] = {};
    for (u32 attempt = 0; attempt < kBrokerMaxAttempts; ++attempt)
    {
        duetos::crypto::VolatileZero(pw, sizeof(pw));
        __atomic_store_n(&g_prompt_saw_remote, false, __ATOMIC_RELEASE);
        const PromptResult got =
            RunPrompt(reason != nullptr ? reason : "LOCAL ADMIN CONFIRM", "LOCAL CONSOLE", pw, sizeof(pw));
        const bool remote = __atomic_load_n(&g_prompt_saw_remote, __ATOMIC_ACQUIRE);
        if (remote)
        {
            duetos::crypto::VolatileZero(pw, sizeof(pw));
            KLOG_WARN("broker", "local admin confirmation refused: remote-injected key in the password prompt");
            return LocalAdminResult::RemoteKeystroke;
        }
        if (!PromptAnswerCounts(got))
        {
            duetos::crypto::VolatileZero(pw, sizeof(pw));
            return LocalAdminResult::Cancelled;
        }
        const bool ok = AuthVerify(user, pw);
        duetos::crypto::VolatileZero(pw, sizeof(pw));
        if (ok)
        {
            // The prompt may have waited a long time: the password backs only the session seen above.
            if (duetos::core::AuthCurrentSession().generation != session.generation)
                return LocalAdminResult::NoSession;
            return LocalAdminResult::Confirmed;
        }
        KLOG_WARN("broker", "local admin confirmation: bad password");
    }
    return LocalAdminResult::BadPassword;
}

namespace
{

// Self-test hook: a prompt hook that returns the admin password the
// self-tests may use right now (the boot self-test credential, see
// AuthSelfTestAdminPassword; there is no well-known default). Lets the
// self-test exercise the cache + role gate + verify glue without any
// actual keyboard input.
bool SelfTestPromptOk(const char* /*reason*/, char* out_pw, u32 cap)
{
    return duetos::core::AuthSelfTestAdminPassword(out_pw, cap);
}

u32 g_rl_prompt_calls = 0;

// Cancelling prompt (user pressed Esc) that counts how often it was raised.
bool SelfTestPromptCancelCounting(const char* /*reason*/, char* /*out_pw*/, u32 /*cap*/)
{
    ++g_rl_prompt_calls;
    return false;
}

bool SelfTestPromptBad(const char* /*reason*/, char* out_pw, u32 cap)
{
    const char* p = "wrongpw";
    u32 i = 0;
    for (; p[i] != '\0' && i + 1 < cap; ++i)
        out_pw[i] = p[i];
    out_pw[i] = '\0';
    return true;
}

} // namespace

void BrokerSelfTest()
{
    arch::SerialWrite("[broker] self-test: role gate + verify + cache glue\n");

    // The self-test logs admin in with the boot self-test credential. On a
    // boot that adopted a store holding an operator password (window
    // closed by AuthInit) no usable credential exists: skip, don't panic.
    if (!AuthIsAuthenticated())
    {
        char probe_pw[32] = {};
        const bool usable = duetos::core::AuthSelfTestAdminPassword(probe_pw, sizeof(probe_pw)) &&
                            !duetos::core::AuthPasswordChangeRequired("admin");
        for (u32 i = 0; i < sizeof(probe_pw); ++i)
            static_cast<volatile char*>(probe_pw)[i] = '\0';
        if (!usable)
        {
            arch::SerialWrite("[broker] self-test SKIP (no usable admin self-test credential)\n");
            return;
        }
    }

    // Construct a synthetic process with static storage so the full
    // Process authority state and lock are zero-initialized without
    // consuming the boot stack.
    static Process synth{};
    synth.pid = 0x4E1E4A7E;
    synth.security_state_lock = {};
    synth.no_new_privs = false;
    if (duetos::core::AuthorizationContextKeyIsValid(synth.authorization) &&
        !duetos::core::AuthorizationRelease(&synth.authorization))
        Panic("broker", "self-test: synthetic authorization reset failed");
    if (!duetos::core::AuthorizationCreateTrusted(duetos::core::CapSetEmpty(), duetos::core::CapSetTrusted(),
                                                  duetos::core::kTickBudgetTrusted, &synth.authorization))
        Panic("broker", "self-test: synthetic authorization create failed");

    // Self-test relies on the seeded admin account (auth.cpp init).
    // The broker runs inside the boot self-test window, before any
    // login surface, so no session is yet active: temporarily log admin
    // in for the duration of the test, then log out.
    const bool had_session = AuthIsAuthenticated();
    if (!had_session)
    {
        char admin_pw[32] = {};
        if (!duetos::core::AuthSelfTestAdminPassword(admin_pw, sizeof(admin_pw)) ||
            !duetos::core::AuthLogin("admin", admin_pw))
            Panic("broker", "self-test: admin self-test credential rejected");
        for (u32 i = 0; i < sizeof(admin_pw); ++i)
            static_cast<volatile char*>(admin_pw)[i] = '\0';
    }

    BrokerSetPromptHook(SelfTestPromptOk);
    BrokerRequest req{};
    req.proc = &synth;
    req.cap = duetos::core::kCapFsWrite;
    req.reason = "FILE WRITE (selftest)";
    const bool lease_clock_available = duetos::time::MonotonicNs() != 0;
    if (!lease_clock_available)
    {
        if (BrokerRequestElevation(req) != BrokerOutcome::NoLease || ProcessHasCap(&synth, duetos::core::kCapFsWrite))
            Panic("broker", "self-test: clockless elevation did not fail closed");
    }
    else
    {
        BrokerOutcome o1 = BrokerRequestElevation(req);
        if (o1 != BrokerOutcome::Granted)
            Panic("broker", "self-test: first request not granted");
        if (!ProcessHasCap(&synth, duetos::core::kCapFsWrite))
            Panic("broker", "self-test: granted but cap bit not set");

        // Second call should hit the cache (no prompt). Replace the
        // hook with the bad-password one — if the cache works the
        // prompt is never invoked, so the bad password doesn't matter.
        BrokerSetPromptHook(SelfTestPromptBad);
        BrokerOutcome o2 = BrokerRequestElevation(req);
        if (o2 != BrokerOutcome::Granted)
            Panic("broker", "self-test: cached request not granted");

        // Drop the cache entry; the next call should reprompt and fail.
        GraceCacheExpirePid(synth.pid);
        ProcessCapsDisableMask(&synth, 1ULL << static_cast<u32>(duetos::core::kCapFsWrite));
        BrokerOutcome o3 = BrokerRequestElevation(req);
        if (o3 != BrokerOutcome::BadPassword)
            Panic("broker", "self-test: bad-password did not BadPassword");
        if (ProcessHasCap(&synth, duetos::core::kCapFsWrite))
            Panic("broker", "self-test: bad password granted a cap");
    }

    BrokerSetPromptHook(SelfTestPromptOk);
    req.cap = duetos::core::kCapNetAdmin;
    req.reason = "NET ADMIN (sensitive-grace selftest)";
    const BrokerOutcome netadmin_outcome = BrokerRequestElevation(req);
    if (lease_clock_available)
    {
        if (netadmin_outcome != BrokerOutcome::Granted || !ProcessHasCap(&synth, duetos::core::kCapNetAdmin))
            Panic("broker", "self-test: sensitive capability lease not granted");
        GraceCacheExpire(synth.pid, duetos::core::kCapNetAdmin);
        ProcessCapsDisableMask(&synth, 1ULL << static_cast<u32>(duetos::core::kCapNetAdmin));
    }
    else if (netadmin_outcome != BrokerOutcome::NoLease || ProcessHasCap(&synth, duetos::core::kCapNetAdmin))
    {
        Panic("broker", "self-test: clockless sensitive capability lease did not fail closed");
    }

    req.cap = duetos::core::kCapFsRead;
    req.reason = "FILE READ (ceiling selftest)";
    ProcessCapsDropMask(&synth, 1ULL << static_cast<u32>(duetos::core::kCapFsRead));
    if (BrokerRequestElevation(req) != BrokerOutcome::CeilingDenied || ProcessHasCap(&synth, duetos::core::kCapFsRead))
        Panic("broker", "self-test: broker restored a dropped ceiling bit");

    // Verify monotonic no_new_privs denies future elevation to any non-durable cap.
    duetos::core::ProcessSetNoNewPrivs(&synth);
    if (!duetos::core::ProcessGetNoNewPrivs(&synth))
        Panic("broker", "self-test: ProcessSetNoNewPrivs did not latch");
    req.cap = duetos::core::kCapFsWrite;
    req.reason = "FILE WRITE (no_new_privs selftest)";
    if (BrokerRequestElevation(req) != BrokerOutcome::CeilingDenied || ProcessHasCap(&synth, duetos::core::kCapFsWrite))
        Panic("broker", "self-test: broker elevated past no_new_privs");

    BrokerSetPromptHook(nullptr);

    // Plain AuthLogout, not the desktop logout rule (LoginDesktopLogout):
    // this ends the synthetic admin session the self-test opened itself,
    // inside the boot self-test window before any login surface exists, so
    // no other console can have opened a session to protect.
    if (!had_session)
        duetos::core::AuthLogout();

    GraceCacheForgetProcess(&synth);
    if (!duetos::core::AuthorizationRelease(&synth.authorization))
        Panic("broker", "self-test: synthetic authorization release failed");

    arch::SerialWrite("[broker] self-test: PASS\n");
}

void BrokerRateLimitSelfTest()
{
    arch::SerialWrite("[broker-ratelimit-selftest] start\n");
    // Same credential window as BrokerSelfTest; skip when no usable credential.
    const bool had_session = AuthIsAuthenticated();
    if (!had_session)
    {
        char pw[32] = {};
        const bool have_pw = duetos::core::AuthSelfTestAdminPassword(pw, sizeof(pw)) &&
                             !duetos::core::AuthPasswordChangeRequired("admin");
        const bool logged_in = have_pw && duetos::core::AuthLogin("admin", pw);
        for (u32 i = 0; i < sizeof(pw); ++i)
            static_cast<volatile char*>(pw)[i] = '\0';
        if (!logged_in)
        {
            arch::SerialWrite("[broker-ratelimit-selftest] SKIP (no usable self-test credential)\n");
            return;
        }
    }

    static Process probe{};
    probe.pid = 0xFFFFFFFFFFFF0B01ull; // synthetic; never a real pid
    probe.security_state_lock = {};
    probe.no_new_privs = false;
    if (duetos::core::AuthorizationContextKeyIsValid(probe.authorization) &&
        !duetos::core::AuthorizationRelease(&probe.authorization))
        Panic("broker", "ratelimit self-test: authorization reset failed");
    if (!duetos::core::AuthorizationCreateTrusted(duetos::core::CapSetEmpty(), duetos::core::CapSetTrusted(),
                                                  duetos::core::kTickBudgetTrusted, &probe.authorization))
        Panic("broker", "ratelimit self-test: authorization create failed");

    g_rl_prompt_calls = 0;
    BrokerSetPromptHook(&SelfTestPromptCancelCounting);
    BrokerRequest req{};
    req.proc = &probe;
    req.cap = duetos::core::kCapFsWrite;
    req.reason = "ratelimit-selftest";
    req.origin = nullptr;
    req.rate_limit = true;
    const BrokerOutcome first = BrokerRequestElevation(req);
    const BrokerOutcome second = BrokerRequestElevation(req);
    const u32 calls_limited = g_rl_prompt_calls;
    req.rate_limit = false; // shell-style request: never throttled
    const BrokerOutcome third = BrokerRequestElevation(req);
    const u32 calls_total = g_rl_prompt_calls;
    BrokerSetPromptHook(nullptr);

    GraceCacheForgetProcess(&probe);
    if (!duetos::core::AuthorizationRelease(&probe.authorization))
        Panic("broker", "ratelimit self-test: authorization release failed");
    if (!had_session)
        duetos::core::AuthLogout();

    const char* failure = nullptr;
    if (first != BrokerOutcome::Cancelled)
        failure = "first request was not Cancelled";
    else if (second != BrokerOutcome::RateLimited || calls_limited != 1)
        failure = "second request was not suppressed by the cooldown";
    else if (third != BrokerOutcome::Cancelled || calls_total != 2)
        failure = "rate_limit=false request was throttled";
    if (failure != nullptr)
    {
        arch::SerialWrite("[broker-ratelimit-selftest] FAIL ");
        arch::SerialWrite(failure);
        arch::SerialWrite("\n");
        return;
    }
    arch::SerialWrite("[broker-ratelimit-selftest] PASS (cancel arms cooldown; shell requests exempt)\n");
}

namespace
{

constexpr u64 kBindSelfTestPid = 0xB1D0000000000001ull;
constexpr const char* kBindUser = "brkst-bind";
char g_bind_pw[25] = {}; // random per run; zeroed at cleanup

bool g_bind_prompt_called = false;
const char* g_bind_prompt_pw = "";

bool BindPromptAnswer(const char* /*reason*/, char* out_pw, u32 cap)
{
    g_bind_prompt_called = true;
    StrCopyBounded(out_pw, g_bind_prompt_pw, cap);
    return true;
}

RoleId g_bind_role = kRbacRoleInvalid;

// Answers the prompt correctly, but only after the policy changed while it was
// open (RunPrompt calls the hook synchronously with no lock held). Leg D: the
// role is dropped with NO revoke, so only the post-prompt role re-check can
// refuse the grant.
bool BindPromptAnswerAfterRoleDrop(const char* reason, char* out_pw, u32 cap)
{
    (void)RbacSelfTestDropRoleNoRevoke(kBindUser, g_bind_role);
    return BindPromptAnswer(reason, out_pw, cap);
}

// Leg E: a user revoke lands during the prompt while the role is still held.
// The role gate passes, so only the revoke epoch can refuse the grant.
bool BindPromptAnswerAfterUserRevoke(const char* reason, char* out_pw, u32 cap)
{
    GraceCacheRevokeUser(kBindUser);
    return BindPromptAnswer(reason, out_pw, cap);
}

bool g_bind_swap_done = false;
bool g_bind_swap_relogged = false;

// Leg F: another console replaces the session (same account, new generation)
// while the prompt is up, and what gets typed is not the original session's
// password. Swaps once; BindPromptAnswer then types g_bind_prompt_pw.
bool BindPromptAnswerAfterSessionSwap(const char* reason, char* out_pw, u32 cap)
{
    if (!g_bind_swap_done)
    {
        g_bind_swap_done = true;
        duetos::core::AuthLogout();
        g_bind_swap_relogged = duetos::core::AuthLogin(kBindUser, g_bind_pw);
    }
    return BindPromptAnswer(reason, out_pw, cap);
}

bool BindPromptCancel(const char* /*reason*/, char* out_pw, u32 cap)
{
    g_bind_prompt_called = true;
    if (cap > 0)
        out_pw[0] = '\0';
    return false;
}

BrokerOutcome BindElevate(Process* proc, Cap cap, BrokerPromptHook hook, const char* pw, bool* prompted)
{
    g_bind_prompt_called = false;
    g_bind_prompt_pw = pw;
    BrokerSetPromptHook(hook);
    BrokerRequest req{};
    req.proc = proc;
    req.cap = cap;
    req.reason = "broker-bind-selftest";
    const BrokerOutcome outcome = BrokerRequestElevation(req);
    BrokerSetPromptHook(nullptr);
    g_bind_prompt_pw = "";
    if (prompted != nullptr)
        *prompted = g_bind_prompt_called;
    return outcome;
}

} // namespace

void BrokerSessionBindingSelfTest()
{
    using duetos::core::AuthLogin;
    using duetos::core::AuthLogout;
    using duetos::core::kCapFsWrite;
    arch::SerialWrite("[broker-bind-selftest] lease bound to its session; role gate before grace\n");

    // Runs after the clock is up (BootBringupKernelServices): a lease needs a
    // non-zero MonotonicNs, and at the earlier security self-test site the
    // clock does not exist yet, so every lease leg would fail closed there. It
    // uses its own account (no admin self-test credential), and a clean session
    // slot: it logs in and out itself, so it must not displace a real session.
    if (duetos::time::MonotonicNs() == 0)
    {
        arch::SerialWrite("[broker-bind-selftest] SKIP (no monotonic clock)\n");
        return;
    }
    if (duetos::core::AuthCurrentSession().active)
    {
        arch::SerialWrite("[broker-bind-selftest] SKIP (a session is already open)\n");
        return;
    }
    static Process proc{};
    proc.security_state_lock = {};
    proc.no_new_privs = false;
    if (duetos::core::AuthorizationContextKeyIsValid(proc.authorization))
    {
        GraceCacheForgetProcess(&proc);
        (void)duetos::core::AuthorizationRelease(&proc.authorization);
    }
    proc.pid = kBindSelfTestPid;
    if (!duetos::core::AuthorizationCreateTrusted(duetos::core::CapSetEmpty(), duetos::core::CapSetTrusted(),
                                                  duetos::core::kTickBudgetTrusted, &proc.authorization))
    {
        arch::SerialWrite("[broker-bind-selftest] FAIL: synthetic authorization\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xB100);
        return;
    }

    const RoleId dev = RbacFindRole("developer");
    g_bind_role = dev;
    {
        // A fresh random password per run: no fixed credential for a developer-
        // role account, even briefly.
        u8 raw[12] = {};
        duetos::core::RandomFillBytes(raw, sizeof(raw));
        constexpr char kHex[] = "0123456789abcdef";
        for (u32 i = 0; i < sizeof(raw); ++i)
        {
            g_bind_pw[2 * i] = kHex[raw[i] >> 4];
            g_bind_pw[2 * i + 1] = kHex[raw[i] & 0xF];
        }
        g_bind_pw[2 * sizeof(raw)] = '\0';
        duetos::crypto::VolatileZero(raw, sizeof(raw));
    }
    const bool b_setup = dev != kRbacRoleInvalid &&
                         duetos::core::AuthAddUser(kBindUser, g_bind_pw, duetos::core::AuthRole::User) &&
                         RbacAddMembership(kBindUser, dev);

    // Leg A: a lease granted under a session dies with that session.
    const bool a_login = b_setup && AuthLogin(kBindUser, g_bind_pw);
    const BrokerOutcome a_grant =
        a_login ? BindElevate(&proc, kCapFsWrite, &BindPromptAnswer, g_bind_pw, nullptr) : BrokerOutcome::NoSession;
    const bool a_held = ProcessHasCap(&proc, kCapFsWrite);
    AuthLogout();
    const bool a_held_after = ProcessHasCap(&proc, kCapFsWrite);
    const bool a_row_after = GraceCacheLookup(proc.pid, kCapFsWrite);

    // Leg A2: the next session (even the same user) is prompted again.
    bool a2_prompted = false;
    const bool a2_login = b_setup && AuthLogin(kBindUser, g_bind_pw);
    const BrokerOutcome a2 =
        a2_login ? BindElevate(&proc, kCapFsWrite, &BindPromptCancel, "", &a2_prompted) : BrokerOutcome::NoSession;
    AuthLogout();

    // Leg B0 / B: the role is removed mid-session. A live lease must die with
    // it; a disabled one must not be re-published by its grace row.
    const bool b_login = b_setup && AuthLogin(kBindUser, g_bind_pw);
    BrokerOutcome b0_grant = BrokerOutcome::NoSession;
    bool b0_held_after = true;
    BrokerOutcome b_grant = BrokerOutcome::NoSession;
    BrokerOutcome b_again = BrokerOutcome::Granted;
    bool b_prompted = true;
    BrokerOutcome c_grant = BrokerOutcome::NoSession;
    BrokerOutcome c_again = BrokerOutcome::Granted;
    bool c_held_before = false;
    bool c_dropped = false;
    bool c_held_still = false;
    bool c_prompted = true;
    BrokerOutcome d_grant = BrokerOutcome::Granted;
    bool d_prompted = false;
    bool d_held = true;
    bool d_staged = false;
    BrokerOutcome e_grant = BrokerOutcome::Granted;
    bool e_prompted = false;
    bool e_held = true;
    bool e_staged = false;
    BrokerOutcome f_grant = BrokerOutcome::Granted;
    bool f_prompted = false;
    bool f_held = true;
    bool f_staged = false;
    if (b_login)
    {
        b0_grant = BindElevate(&proc, kCapFsWrite, &BindPromptAnswer, g_bind_pw, nullptr);
        (void)RbacRemoveMembership(kBindUser, dev);
        b0_held_after = ProcessHasCap(&proc, kCapFsWrite);
        (void)RbacAddMembership(kBindUser, dev); // re-arm for the disable leg

        b_grant = BindElevate(&proc, kCapFsWrite, &BindPromptAnswer, g_bind_pw, nullptr);
        (void)duetos::core::ProcessCapsDisableMask(&proc, 1ULL << static_cast<u32>(kCapFsWrite));
        (void)RbacRemoveMembership(kBindUser, dev);
        b_again = BindElevate(&proc, kCapFsWrite, &BindPromptCancel, "", &b_prompted);

        // Leg C: the role is lost with NO revoke while a lease is still live
        // and effective. Only the role gate ahead of the ProcessHasCap fast
        // path can refuse this request.
        (void)RbacAddMembership(kBindUser, dev);
        c_grant = BindElevate(&proc, kCapFsWrite, &BindPromptAnswer, g_bind_pw, nullptr);
        c_held_before = ProcessHasCap(&proc, kCapFsWrite);
        c_dropped = RbacSelfTestDropRoleNoRevoke(kBindUser, dev);
        c_held_still = ProcessHasCap(&proc, kCapFsWrite);
        c_again = BindElevate(&proc, kCapFsWrite, &BindPromptCancel, "", &c_prompted);

        // Leg D: the role is dropped (no revoke) WHILE the prompt is open. The
        // password verifies, the session is unchanged, so only the re-check
        // after the prompt can refuse. Stage a clean slate first: role held,
        // no live lease, no grace row (RbacRemoveMembership revokes both).
        (void)RbacAddMembership(kBindUser, dev);
        (void)RbacRemoveMembership(kBindUser, dev);
        d_staged = RbacAddMembership(kBindUser, dev) && !ProcessHasCap(&proc, kCapFsWrite);
        if (d_staged)
        {
            d_grant = BindElevate(&proc, kCapFsWrite, &BindPromptAnswerAfterRoleDrop, g_bind_pw, &d_prompted);
            d_held = ProcessHasCap(&proc, kCapFsWrite);
        }

        // Leg E: a user revoke lands during the prompt, role still held. The
        // role gate passes; only the revoke epoch can refuse the lease.
        (void)RbacAddMembership(kBindUser, dev);
        (void)RbacRemoveMembership(kBindUser, dev);
        e_staged = RbacAddMembership(kBindUser, dev) && !ProcessHasCap(&proc, kCapFsWrite);
        if (e_staged)
        {
            e_grant = BindElevate(&proc, kCapFsWrite, &BindPromptAnswerAfterUserRevoke, g_bind_pw, &e_prompted);
            e_held = ProcessHasCap(&proc, kCapFsWrite);
        }

        // Leg F: the session is replaced during the prompt. The typed text is
        // not this session's password, so it must be refused before it is
        // verified (no failed attempt counted against the account) and no
        // lease is published.
        (void)RbacAddMembership(kBindUser, dev);
        (void)RbacRemoveMembership(kBindUser, dev);
        f_staged = RbacAddMembership(kBindUser, dev) && !ProcessHasCap(&proc, kCapFsWrite);
        if (f_staged)
        {
            g_bind_swap_done = false;
            g_bind_swap_relogged = false;
            f_grant = BindElevate(&proc, kCapFsWrite, &BindPromptAnswerAfterSessionSwap, "typed-by-another-session",
                                  &f_prompted);
            f_held = ProcessHasCap(&proc, kCapFsWrite);
        }
    }

    // Cleanup: no test account, membership, row or lease survives, and no
    // session is left open (none was open at entry).
    AuthLogout();
    if (dev != kRbacRoleInvalid)
        (void)RbacRemoveMembership(kBindUser, dev);
    (void)duetos::core::AuthDeleteUser(kBindUser);
    duetos::crypto::VolatileZero(g_bind_pw, sizeof(g_bind_pw));
    GraceCacheForgetProcess(&proc);
    (void)duetos::core::AuthorizationRelease(&proc.authorization);


    u32 failed = 0;
    if (!a_login || a_grant != BrokerOutcome::Granted || !a_held)
        failed = 1; // setup: account elevation did not work at all
    else if (a_held_after || a_row_after)
        failed = 2; // lease or row outlived the session that granted it
    else if (!a2_login || a2 == BrokerOutcome::Granted || !a2_prompted)
        failed = 3; // next session re-used the old authority without a prompt
    else if (!b_login || b0_grant != BrokerOutcome::Granted || b_grant != BrokerOutcome::Granted)
        failed = 4; // setup: developer elevation did not work
    else if (b_again != BrokerOutcome::Denied || b_prompted)
        failed = 5; // grace row bypassed the role gate
    else if (b0_held_after)
        failed = 6; // live lease outlived the role that approved it
    else if (c_grant != BrokerOutcome::Granted || !c_held_before || !c_dropped || !c_held_still)
        failed = 7; // setup: could not stage a live lease with a role dropped silently
    else if (c_again != BrokerOutcome::Denied || c_prompted)
        failed = 8; // a live lease served a user whose role is gone
    else if (!d_staged || !d_prompted)
        failed = 9; // setup: could not reach the prompt for the role-drop leg
    else if (d_grant != BrokerOutcome::Denied || d_held)
        failed = 10; // a role dropped during the prompt still got a lease
    else if (!e_staged || !e_prompted)
        failed = 11; // setup: could not reach the prompt for the revoke leg
    else if (e_grant == BrokerOutcome::Granted || e_held)
        failed = 12; // a user revoke during the prompt was followed by a lease
    else if (!f_staged || !f_prompted || !g_bind_swap_relogged)
        failed = 13; // setup: could not reach the prompt for the session-swap leg
    else if (f_grant != BrokerOutcome::NoSession || f_held)
        failed = 14; // a session replaced during the prompt was still verified or granted
    if (failed != 0)
    {
        arch::SerialWrite("[broker-bind-selftest] FAIL leg=");
        if (failed >= 10)
            arch::SerialWrite("1");
        const char digit[2] = {static_cast<char>('0' + (failed % 10)), '\0'};
        arch::SerialWrite(digit);
        arch::SerialWrite(" a=");
        arch::SerialWrite(BrokerOutcomeName(a_grant));
        arch::SerialWrite(" b0=");
        arch::SerialWrite(BrokerOutcomeName(b0_grant));
        arch::SerialWrite(" b=");
        arch::SerialWrite(BrokerOutcomeName(b_grant));
        arch::SerialWrite(" b2=");
        arch::SerialWrite(BrokerOutcomeName(b_again));
        arch::SerialWrite(" c=");
        arch::SerialWrite(BrokerOutcomeName(c_grant));
        arch::SerialWrite(" c2=");
        arch::SerialWrite(BrokerOutcomeName(c_again));
        arch::SerialWrite(" d=");
        arch::SerialWrite(BrokerOutcomeName(d_grant));
        arch::SerialWrite(" e=");
        arch::SerialWrite(BrokerOutcomeName(e_grant));
        arch::SerialWrite(" f=");
        arch::SerialWrite(BrokerOutcomeName(f_grant));
        arch::SerialWrite(a_held ? " held" : " not-held");
        arch::SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xB100 + failed);
        return;
    }
    arch::SerialWrite("[broker-bind-selftest] PASS\n");
}

} // namespace duetos::security
