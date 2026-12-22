/*
 * DuetOS - Secure Attention Key: the kernel-drawn secure screen.
 *
 * See secure_attention.h for the contract and secure_attention_policy.h
 * for the key policy. This TU owns the secure screen's painter slot, the
 * shared frame, the SAK menu and the sequence the keyboard reader runs.
 */

#include "security/secure_attention.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/secure_attention_key.h"
#include "drivers/video/console.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "security/auth.h"
#include "security/broker.h"
#include "security/guard.h"
#include "security/guard_prompt_screen.h"
#include "security/login.h"
#include "security/secure_attention_policy.h"

namespace duetos::security
{

namespace
{

using duetos::drivers::input::KeyEvent;

// The secure screen's owner. Written only with the compositor lock held (by
// the keyboard-reader task); read with it held (SecureAttentionRepaint, on
// whichever task composes).
constinit SecureScreenPainter g_painter{};
// Lock-free mirror of `g_painter.paint != nullptr` for SecureAttentionScreenActive.
constinit bool g_active = false;

constexpr u32 kBg = 0x00101820;
constexpr u32 kTitleBg = 0x00203450;
constexpr u32 kText = 0x00E0E0E8;
constexpr u32 kAccent = 0x0070C0FF;
constexpr u32 kWarn = 0x00FFC060;

constexpr u32 kMenuReasonMax = 48;
constexpr u32 kMenuUserMax = 32;

// What the SAK menu shows. Lives on the keyboard-reader task's stack while
// the menu is up; changed only with the compositor lock held.
struct MenuView
{
    bool pending = false; // an elevation request is waiting for its prompt
    bool session = false; // a user is signed in
    char reason[kMenuReasonMax] = {};
    char origin[kBrokerOriginMax] = {};
    char user[kMenuUserMax] = {};
};

void CopyBounded(char* dst, const char* src, u32 cap)
{
    u32 i = 0;
    for (; i + 1 < cap && src != nullptr && src[i] != '\0'; ++i)
        dst[i] = src[i];
    dst[i] = '\0';
}

bool SameText(const char* a, const char* b)
{
    u32 i = 0;
    for (; a[i] != '\0' && a[i] == b[i]; ++i)
    {
    }
    return a[i] == b[i];
}

// Read the broker and session state the menu shows. No locks held by the caller.
void LoadMenuView(MenuView* v)
{
    *v = MenuView{};
    v->pending = BrokerPendingPromptInfo(v->reason, sizeof(v->reason), v->origin, sizeof(v->origin));
    v->session = duetos::core::AuthIsAuthenticated();
    if (v->session)
        CopyBounded(v->user, duetos::core::AuthCurrentUserName(), sizeof(v->user));
}

bool SameMenuView(const MenuView& a, const MenuView& b)
{
    return a.pending == b.pending && a.session == b.session && SameText(a.reason, b.reason) &&
           SameText(a.origin, b.origin) && SameText(a.user, b.user);
}

// Compositor lock held.
void PaintMenu(void* ctx)
{
    using namespace duetos::drivers::video;
    const MenuView& v = *static_cast<const MenuView*>(ctx);
    u32 y = SecureScreenPaintFrame();
    const u32 x = 16;

    if (v.session)
    {
        FramebufferDrawString(x, y, "SIGNED IN AS:", kText, kBg);
        FramebufferDrawString(x + 14 * 8, y, v.user, kAccent, kBg);
    }
    else
    {
        FramebufferDrawString(x, y, "NO USER IS SIGNED IN.", kText, kBg);
    }
    y += 28;

    if (v.pending)
    {
        FramebufferDrawString(x, y, "AN ELEVATION REQUEST IS WAITING FOR YOUR PASSWORD:", kText, kBg);
        y += 14;
        FramebufferDrawString(x + 16, y, v.reason[0] != '\0' ? v.reason : "(UNKNOWN)", kAccent, kBg);
        y += 14;
        if (v.origin[0] != '\0')
        {
            FramebufferDrawString(x + 16, y, "FROM:", kText, kBg);
            FramebufferDrawString(x + 16 + 6 * 8, y, v.origin, kAccent, kBg);
            y += 14;
        }
    }
    else
    {
        FramebufferDrawString(x, y, "NO ELEVATION REQUEST IS WAITING.", kText, kBg);
        y += 14;
        FramebufferDrawString(x, y, "A PASSWORD PROMPT THAT WAS ON SCREEN BEFORE THIS ONE WAS NOT DUETOS ASKING.",
                              kWarn, kBg);
        y += 14;
        FramebufferDrawString(x, y, "DO NOT TYPE YOUR PASSWORD INTO IT.", kWarn, kBg);
        y += 14;
    }
    y += 14;

    if (v.pending)
    {
        FramebufferDrawString(x, y, "[ENTER] ANSWER THE REQUEST ON THIS SCREEN", kText, kBg);
        y += 14;
    }
    if (v.session)
    {
        FramebufferDrawString(x, y, "[L]     LOCK THE SCREEN", kText, kBg);
        y += 14;
    }
    FramebufferDrawString(x, y, "[ESC]   RETURN TO THE DESKTOP", kText, kBg);
}

void Expect(bool cond, const char* what)
{
    if (cond)
        return;
    arch::SerialWrite("[sak] MISMATCH ");
    arch::SerialWrite(what);
    arch::SerialWrite("\n");
    core::Panic("security/secure_attention", "secure attention self-test mismatch");
}

} // namespace

SecureScreenPainter SecureScreenSwapPainter(SecureScreenPainter painter)
{
    const SecureScreenPainter prev = g_painter;
    g_painter = painter;
    __atomic_store_n(&g_active, painter.paint != nullptr, __ATOMIC_RELEASE);
    return prev;
}

bool SecureAttentionScreenActive()
{
    return __atomic_load_n(&g_active, __ATOMIC_ACQUIRE);
}

void SecureScreenPaintComposed(void (*paint)(void* ctx), void* ctx)
{
    using namespace duetos::drivers::video;
    // An image guard prompt that ended while another task had the compositor
    // may still hold the screen, and every write below would be dropped while
    // the caller reads keys. The gate takes the hold off, and the whole frame
    // is then new.
    if (GuardPromptComposeGate())
        return; // one is open: it is on the screen instead
    // Into the shadow surface, not the live framebuffer: EndCompose then
    // blits what changed and keeps the presented snapshot equal to the
    // screen, which is what lets the next DesktopCompose take these pixels
    // off again. If the shadow cannot be allocated BeginCompose leaves the
    // primitives on the live framebuffer and there is no snapshot to mislead.
    FramebufferBeginCompose();
    paint(ctx);
    // A caller that did not hide the cursor (the 1 Hz ticker compose) gets
    // the sprite composed into the frame; hidden, this is a no-op.
    CursorOverlayInCompose();
    FramebufferEndCompose();
    // Flush to a backend that needs it (virtio-gpu scanout).
    FramebufferPresent();
}

void SecureScreenForceFullRepaint()
{
    duetos::drivers::video::FramebufferDropSnapshot();
}

void TextConsolePaint()
{
    using namespace duetos::drivers::video;
    CompositorLock();
    ConsoleSelectShell();
    DesktopCompose(0x00000000, nullptr);
    CompositorUnlock();
}

void SecureAttentionRepaint()
{
    const SecureScreenPainter p = g_painter;
    if (p.paint != nullptr)
        SecureScreenPaintComposed(p.paint, p.ctx);
}

u32 SecureScreenPaintFrame()
{
    using namespace duetos::drivers::video;
    const auto fb = FramebufferGet();
    FramebufferFillRect(0, 0, fb.width, fb.height, kBg);
    FramebufferFillRect(0, 0, fb.width, 28, kTitleBg);
    FramebufferDrawString(16, 10, "DUETOS SECURE SCREEN", kAccent, kTitleBg);
    FramebufferDrawString(16, 44, "YOU PRESSED CTRL+ALT+DEL. THE KERNEL DREW THIS SCREEN.", kText, kBg);
    FramebufferDrawString(16, 58, "NO WINDOW CAN COVER IT AND NO APPLICATION CAN READ WHAT YOU TYPE HERE.", kText, kBg);
    return 88;
}

SakResult SecureAttentionRun()
{
    using namespace duetos::drivers::video;

    // The security-guard modal busy-waits on its own thread and owns the
    // framebuffer; it is kernel-drawn already. While this screen reads the
    // keyboard the guard in turn opens no prompt over it.
    if (!GuardPromptHoldOffBegin())
    {
        arch::SerialWrite("[sak] ignored: security guard prompt owns the screen\n");
        return SakResult::Ignored;
    }
    struct HoldOffGuard
    {
        ~HoldOffGuard() { GuardPromptHoldOffEnd(); }
    } hold_off_guard;

    // Login gate up: it is the kernel's own screen. Draw it again from kernel
    // state, over anything that got painted on top of it.
    if (duetos::core::LoginIsActive())
    {
        CompositorLock();
        // Whatever was painted over the gate went straight to the live
        // framebuffer; without this the gate's compose would skip every
        // pixel it believes is already on screen.
        SecureScreenForceFullRepaint();
        duetos::core::LoginRepaint();
        CompositorUnlock();
        arch::SerialWrite("[sak] login gate repainted\n");
        return SakResult::GateRepainted;
    }

    MenuView view{};
    LoadMenuView(&view);

    // TTY mode: the console is the kernel's own surface, there is nothing to
    // take over. Say so, and run a waiting request's prompt right here.
    if (GetDisplayMode() == DisplayMode::Tty)
    {
        ConsoleWriteScreen("\n[sak] secure attention: this console is drawn by the kernel.\n");
        if (view.pending)
        {
            ConsoleWriteScreen("[sak] an elevation request is waiting; its prompt follows.\n");
            arch::SerialWrite("[sak] tty notice pending=1\n");
            (void)BrokerKbdReaderPumpDeferred();
        }
        else
        {
            ConsoleWriteScreen("[sak] no elevation request is waiting. A password prompt that was on\n");
            ConsoleWriteScreen("[sak] screen before this line was not DuetOS asking.\n");
            arch::SerialWrite("[sak] tty notice pending=0\n");
        }
        TextConsolePaint();
        return SakResult::Returned;
    }

    CompositorLock();
    (void)SecureScreenSwapPainter(SecureScreenPainter{&PaintMenu, &view});
    CursorHide();
    SecureAttentionRepaint();
    CursorShow();
    CompositorUnlock();
    arch::SerialWrite(view.pending ? "[sak] secure screen up pending=1\n" : "[sak] secure screen up pending=0\n");

    SakResult result = SakResult::Returned;
    for (;;)
    {
        const KeyEvent ev = duetos::drivers::input::Ps2KeyboardReadEvent();

        // A request can arrive (or be withdrawn) while the menu is up; its
        // wake-up is an ordinary modifier-only event. Keep the menu truthful.
        MenuView fresh{};
        LoadMenuView(&fresh);
        if (!SameMenuView(fresh, view))
        {
            CompositorLock();
            view = fresh;
            CursorHide();
            SecureAttentionRepaint();
            CursorShow();
            CompositorUnlock();
        }

        const SakMenuAction act =
            SakMenuKey(ev.code, ev.is_release, ev.source, view.pending, view.session, duetos::core::LoginIsActive());
        if (act == SakMenuAction::None)
            continue;
        if (act == SakMenuAction::YieldToGate)
        {
            // Another task raised the login gate while the menu was up; the
            // gate is what the user sees. Hand this event back so the gate
            // gets it, ahead of the keys behind it (a SAK press is dropped:
            // the compose below repaints the gate).
            if (ev.code != duetos::drivers::input::kKeySecureAttention)
                duetos::drivers::input::KeyboardUnreadEvent(ev);
            result = SakResult::GateRepainted;
            break;
        }
        if (act == SakMenuAction::Repaint)
        {
            CompositorLock();
            CursorHide();
            SecureAttentionRepaint();
            CursorShow();
            CompositorUnlock();
            continue;
        }
        if (act == SakMenuAction::AnswerRequest)
        {
            // The prompt sees the secure screen is up and draws itself on it.
            arch::SerialWrite("[sak] answering the elevation request on the secure screen\n");
            (void)BrokerKbdReaderPumpDeferred();
            break;
        }
        if (act == SakMenuAction::Lock)
        {
            result = SakResult::LockRequested;
            break;
        }
        break; // Dismiss
    }

    CompositorLock();
    (void)SecureScreenSwapPainter(SecureScreenPainter{});
    // Whoever composes next (the desktop below, the login gate on the lock
    // and gate paths) must put every pixel back: leaving the secure screen
    // must leave none of it on the display.
    SecureScreenForceFullRepaint();
    if (result != SakResult::LockRequested)
    {
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
    }
    CompositorUnlock();
    arch::SerialWrite(result == SakResult::LockRequested   ? "[sak] lock requested\n"
                      : result == SakResult::GateRepainted ? "[sak] login gate took over the secure screen\n"
                                                           : "[sak] secure screen dismissed\n");
    return result;
}

void SecureAttentionSelfTest()
{
    using namespace duetos::drivers::input;

    // Key filter: Ctrl+Alt+Del from a local device is the SAK, exactly once.
    {
        SakFilter f{};
        KeyEvent del{};
        del.code = kKeyDelete;
        del.modifiers = static_cast<u8>(kKeyModCtrl | kKeyModAlt);
        del.source = kKeySourceLocal;
        Expect(f.Apply(del).code == kKeySecureAttention, "local ctrl+alt+del is the SAK");
        Expect(f.Apply(del).code == kKeyNone, "held chord repeat is swallowed");
        KeyEvent rel = del;
        rel.is_release = true;
        const KeyEvent out = f.Apply(rel);
        Expect(out.code == kKeyNone && !out.is_release, "chord delete release is swallowed");
        Expect(f.Apply(del).code == kKeySecureAttention, "a second chord is a second SAK");
    }
    // A USB or Bluetooth keypad Del (kKeyKeypadDelete) forms the chord like
    // the PS/2 one, and is no key at all otherwise.
    {
        SakFilter f{};
        KeyEvent kp{};
        kp.code = kKeyKeypadDelete;
        kp.source = kKeySourceLocal;
        Expect(f.Apply(kp).code == kKeyNone, "a plain keypad del is not a key");
        kp.modifiers = static_cast<u8>(kKeyModCtrl | kKeyModAlt);
        Expect(f.Apply(kp).code == kKeySecureAttention, "local ctrl+alt+keypad del is the SAK");
        KeyEvent rel = kp;
        rel.is_release = true;
        rel.modifiers = 0;
        const KeyEvent out = f.Apply(rel);
        Expect(out.code == kKeyNone && !out.is_release && !f.SwallowsDeleteRelease(),
               "keypad del release ends the chord and is swallowed");
        kp.source = kKeySourceRemote;
        Expect(f.Apply(kp).code == kKeyNone && !f.chord_delete_down, "a remote keypad del cannot raise the SAK");
    }
    // Remote injectors cannot raise it, and nobody can inject the code itself.
    {
        SakFilter f{};
        KeyEvent del{};
        del.code = kKeyDelete;
        del.modifiers = static_cast<u8>(kKeyModCtrl | kKeyModAlt);
        del.source = kKeySourceRemote;
        Expect(f.Apply(del).code == kKeyDelete, "remote ctrl+alt+del stays a delete key");
        KeyEvent forged{};
        forged.code = kKeySecureAttention;
        forged.source = kKeySourceLocal;
        Expect(f.Apply(forged).code == kKeyNone, "an injected SAK code is neutralised");
        KeyEvent plain{};
        plain.code = kKeyDelete;
        Expect(f.Apply(plain).code == kKeyDelete, "plain delete is untouched");
    }
    // The on-screen keyboard is pointer-driven (possibly a remote pointer):
    // its Ctrl+Alt+Del is a Delete key and it cannot act on the secure screen.
    {
        SakFilter f{};
        KeyEvent del{};
        del.code = kKeyDelete;
        del.modifiers = static_cast<u8>(kKeyModCtrl | kKeyModAlt);
        del.source = kKeySourceOnScreen;
        Expect(f.Apply(del).code == kKeyDelete && !f.chord_delete_down, "on-screen ctrl+alt+del stays a delete key");
        Expect(SakMenuKey(kKeyEsc, false, kKeySourceOnScreen, true, true) == SakMenuAction::None,
               "on-screen keys do nothing on the secure screen");
    }
    // A lost Delete release does not eat the next chord once Ctrl or Alt was
    // seen up.
    {
        SakFilter f{};
        KeyEvent del{};
        del.code = kKeyDelete;
        del.modifiers = static_cast<u8>(kKeyModCtrl | kKeyModAlt);
        Expect(f.Apply(del).code == kKeySecureAttention, "chord before the lost release");
        KeyEvent mods_up{};
        mods_up.code = kKeyNone;
        mods_up.modifiers = kKeyModAlt;
        (void)f.Apply(mods_up);
        Expect(f.Apply(del).code == kKeySecureAttention, "the chord after a lost release is a new SAK");
        // The broker's wake-up event is not a key and does not re-arm.
        KeyEvent wake{};
        wake.code = kKeyNone;
        wake.source = kKeySourceInternal;
        (void)f.Apply(wake);
        Expect(f.Apply(del).code == kKeyNone, "a kernel wake-up event does not re-arm a held chord");
    }
    // Menu policy.
    {
        Expect(SakMenuKey(kKeyEsc, false, kKeySourceLocal, false, false) == SakMenuAction::Dismiss, "esc dismisses");
        Expect(SakMenuKey(kKeyEsc, false, kKeySourceRemote, true, true) == SakMenuAction::None,
               "remote keys do nothing on the secure screen");
        Expect(SakMenuKey(kKeyEnter, false, kKeySourceLocal, false, true) == SakMenuAction::None,
               "enter needs a pending request");
        Expect(SakMenuKey(kKeyEnter, false, kKeySourceLocal, true, true) == SakMenuAction::AnswerRequest,
               "enter answers a pending request");
        Expect(SakMenuKey('l', false, kKeySourceLocal, false, false) == SakMenuAction::None, "lock needs a session");
        Expect(SakMenuKey('L', false, kKeySourceLocal, false, true) == SakMenuAction::Lock, "L locks");
        Expect(SakMenuKey(kKeyEsc, true, kKeySourceLocal, false, true) == SakMenuAction::None, "releases are ignored");
        Expect(SakMenuKey(kKeyEnter, false, kKeySourceLocal, true, true, true) == SakMenuAction::YieldToGate,
               "a login gate raised under the menu takes the key");
        // An elevation prompt on the secure screen: local keys only.
        Expect(SecurePromptActsOnKey(true, kKeySourceLocal), "local keys act on a secure prompt");
        Expect(!SecurePromptActsOnKey(true, kKeySourceRemote), "remote keys do nothing on a secure prompt");
        Expect(!SecurePromptActsOnKey(true, kKeySourceOnScreen), "on-screen keys do nothing on a secure prompt");
        Expect(SecurePromptActsOnKey(false, kKeySourceRemote), "the v0 modal prompt is unchanged");
    }
    // Painter slot bookkeeping (single-threaded boot: no compositor yet).
    {
        Expect(!SecureAttentionScreenActive(), "no secure screen at boot");
        const SecureScreenPainter prev = SecureScreenSwapPainter(SecureScreenPainter{&PaintMenu, nullptr});
        Expect(prev.paint == nullptr && SecureAttentionScreenActive(), "painter installed");
        (void)SecureScreenSwapPainter(prev);
        Expect(!SecureAttentionScreenActive(), "painter removed");
    }
    arch::SerialWrite("[sak] selftest pass\n");
}

} // namespace duetos::security
