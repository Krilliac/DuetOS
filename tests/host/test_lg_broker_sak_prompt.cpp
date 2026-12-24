// LG-input-keyboard (RBAC v1 Secure Attention Key): the elevation broker's
// password prompts and Ctrl+Alt+Del.
//
// The v0 GUI prompt is a modal panel drawn once over the desktop: a later
// compose can paint over it and a full-screen surface can cover or imitate
// it. With the Secure Attention Key the user can force the kernel's own
// prompt: Ctrl+Alt+Del during the prompt moves it onto the full-screen
// secure screen (which DesktopCompose repaints instead of composing windows)
// and restarts the entry, so nothing typed before the check is used.
//
// Real kernel code under test, compiled verbatim from
// kernel/security/broker.cpp via host_kernel_function() /
// fuvm_extract_span(): GuiPromptView, PaintGuiPrompt, PaintGuiPromptThunk,
// DefaultPromptGui, DefaultPromptCli. The key source, the framebuffer, the
// compositor lock and the secure-screen painter slot are test doubles.
#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "crypto/wipe.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/console.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "log/klog.h"
#include "security/broker.h"
#include "security/guard.h"
#include "security/login.h"
#include "security/secure_attention.h"
#include "security/secure_attention_policy.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#include "time/timekeeper.h"

#include <deque>
#include <initializer_list>
#include <string>
#include <vector>

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::drivers::input::KeyEvent;
using duetos::security::SecureScreenPainter;

namespace
{

// Test-double state.
std::deque<KeyEvent> g_keys;
int g_lock_depth = 0;
int g_paint_outside_lock = 0;
int g_swap_outside_lock = 0;
int g_frames = 0;           // SecureScreenPaintFrame calls
int g_desktop_composes = 0; // DesktopCompose calls
int g_secure_repaints = 0;  // SecureAttentionRepaint calls
// Compose coherence: every prompt paint must be a composed frame
// (SecureScreenPaintComposed), never a write straight to the live
// framebuffer, and the owner that takes the screen back must be told to
// repaint every pixel before it composes.
int g_compose_depth = 0;
int g_composed_paints = 0;
int g_keys_forgotten = 0; // the polled key state was cleared
int g_paint_outside_compose = 0;
bool g_force_full_pending = false;
int g_restore_without_force = 0;
std::vector<std::string> g_drawn;
std::string g_console;
std::string g_console_shown; // the console text the last compose put on the screen
std::string g_serial;
SecureScreenPainter g_painter{};
// The sign-in gate: up, or coming up while the prompt waits for the read with
// this many reads before it. Keys the prompt handed back to the reader.
bool g_gate_up = false;
int g_gate_after_reads = -1;
std::vector<KeyEvent> g_handed_back;
int g_composed_over_prompt = 0; // DesktopCompose while the panel is up
// Sampled each time the prompt asks for the next key.
std::vector<bool> g_secure_at_read;
std::vector<std::string> g_mask_at_read;  // what a compose would have painted in the field
std::vector<std::string> g_shown_at_read; // text mode: what is on the screen
int g_read_under_lock = 0;                // the reader would sleep with the compositor lock held
int g_lock_twice = 0;                     // the lock does not nest: a deadlock in the kernel

bool Drew(const char* text)
{
    for (const std::string& s : g_drawn)
    {
        if (s == text)
            return true;
    }
    return false;
}

void ResetDoubles()
{
    g_keys.clear();
    g_lock_depth = 0;
    g_paint_outside_lock = 0;
    g_swap_outside_lock = 0;
    g_frames = 0;
    g_desktop_composes = 0;
    g_secure_repaints = 0;
    g_compose_depth = 0;
    g_composed_paints = 0;
    g_keys_forgotten = 0;
    g_paint_outside_compose = 0;
    g_force_full_pending = false;
    g_restore_without_force = 0;
    g_drawn.clear();
    g_console.clear();
    g_console_shown.clear();
    g_shown_at_read.clear();
    g_read_under_lock = 0;
    g_lock_twice = 0;
    g_serial.clear();
    g_painter = SecureScreenPainter{};
    g_secure_at_read.clear();
    g_mask_at_read.clear();
    g_gate_up = false;
    g_gate_after_reads = -1;
    g_handed_back.clear();
    g_composed_over_prompt = 0;
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    g_serial += s;
}
} // namespace duetos::arch

namespace duetos::time
{
u64 MonotonicNs()
{
    return 1;
}
} // namespace duetos::time

namespace duetos::drivers::input
{
void KeyboardWakeReaderAfter(u64) {}
KeyEvent Ps2KeyboardReadEvent()
{
    // What another task's DesktopCompose would paint right now: while a
    // secure screen is up it repaints through the registered painter.
    g_secure_at_read.push_back(g_painter.paint != nullptr);
    g_shown_at_read.push_back(g_console_shown);
    g_read_under_lock += g_lock_depth != 0 ? 1 : 0;
    std::string field;
    if (g_painter.paint != nullptr)
    {
        g_drawn.clear();
        ++g_lock_depth;
        ++g_compose_depth;
        g_painter.paint(g_painter.ctx);
        --g_compose_depth;
        --g_lock_depth;
        for (const std::string& s : g_drawn)
        {
            if (!s.empty() && s.find_first_not_of('*') == std::string::npos)
                field = s;
        }
    }
    g_mask_at_read.push_back(field);
    if (g_gate_after_reads >= 0 && g_gate_after_reads-- == 0)
        g_gate_up = true;

    if (g_keys.empty())
    {
        std::fprintf(stderr, "FAIL: key script ran dry\n");
        std::exit(1);
    }
    const KeyEvent ev = g_keys.front();
    g_keys.pop_front();
    return ev;
}
void KeyboardUnreadEvent(const KeyEvent& ev)
{
    g_handed_back.push_back(ev);
    g_keys.push_front(ev);
}
} // namespace duetos::drivers::input

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
bool LoginIsActive()
{
    return g_gate_up;
}
} // namespace duetos::core

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return {};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::sched
{
constexpr u64 kReaderTid = 7;
u64 CurrentTaskId()
{
    return kReaderTid;
}
void SchedSleepTicks(u64) {}
struct PromptWaiters
{
    int woken = 0;
};
void WaitQueueWakeOne(PromptWaiters* q)
{
    ++q->woken;
}
} // namespace duetos::sched

namespace duetos::drivers::video
{
FramebufferInfo FramebufferGet()
{
    FramebufferInfo fb{};
    fb.width = 1024;
    fb.height = 768;
    return fb;
}
void FramebufferFillRect(u32, u32, u32, u32, u32)
{
    if (g_lock_depth == 0)
        ++g_paint_outside_lock;
    if (g_compose_depth == 0)
        ++g_paint_outside_compose;
}
void FramebufferDrawString(u32, u32, const char* text, u32, u32)
{
    if (g_lock_depth == 0)
        ++g_paint_outside_lock;
    if (g_compose_depth == 0)
        ++g_paint_outside_compose;
    g_drawn.emplace_back(text);
}
void CompositorLock()
{
    g_lock_twice += g_lock_depth != 0 ? 1 : 0;
    ++g_lock_depth;
}
void CompositorUnlock()
{
    --g_lock_depth;
}
void CursorHide() {}
void CursorShow() {}
void WindowInputReleaseAllKeys()
{
    ++g_keys_forgotten;
}
bool FramebufferScreenHeld()
{
    return false; // test_broker_prompt_gate.cpp
}
// As the kernel's: the secure screen's owner, if there is one, repaints.
void DesktopCompose(u32, const char*)
{
    if (g_lock_depth == 0)
        ++g_paint_outside_lock;
    g_composed_over_prompt += duetos::security::BrokerPromptActive() ? 1 : 0;
    if (duetos::security::SecureAttentionScreenActive())
    {
        duetos::security::SecureAttentionRepaint();
        return;
    }
    ++g_desktop_composes;
    g_console_shown = g_console;
    if (!g_force_full_pending)
        ++g_restore_without_force;
    g_force_full_pending = false;
}
const Theme& ThemeCurrent()
{
    static const Theme theme{};
    return theme;
}
DisplayMode GetDisplayMode()
{
    return DisplayMode::Desktop;
}
void ConsoleWriteScreen(const char* s)
{
    g_console += s;
}
void ConsoleSelectShell() {}
} // namespace duetos::drivers::video

namespace duetos::security
{
SecureScreenPainter SecureScreenSwapPainter(SecureScreenPainter painter)
{
    if (g_lock_depth == 0)
        ++g_swap_outside_lock;
    const SecureScreenPainter prev = g_painter;
    g_painter = painter;
    return prev;
}
bool SecureAttentionScreenActive()
{
    return g_painter.paint != nullptr;
}
void SecureAttentionRepaint()
{
    ++g_secure_repaints;
    if (!g_force_full_pending)
        ++g_restore_without_force;
    g_force_full_pending = false;
}
void SecureScreenPaintComposed(void (*paint)(void*), void* ctx)
{
    if (g_lock_depth == 0)
        ++g_paint_outside_lock;
    ++g_composed_paints;
    ++g_compose_depth;
    paint(ctx);
    --g_compose_depth;
}
void SecureScreenForceFullRepaint()
{
    if (g_lock_depth == 0)
        ++g_paint_outside_lock;
    g_force_full_pending = true;
}
u32 SecureScreenPaintFrame()
{
    ++g_frames;
    return 88;
}

bool GuardPromptActive()
{
    return false;
}
void GuardPromptHoldOffRaise() {}
void GuardPromptHoldOffEnd() {}

namespace
{
bool g_prompt_saw_remote = false;
constinit bool g_gui_prompt_active = false;
BrokerPromptHook g_prompt_hook = nullptr;
u64 g_kbd_reader_tid = duetos::sched::kReaderTid;

#include "lg_bsp_pw_buf_size.inc"
#include "lg_bsp_text_paint.inc"
#include "lg_bsp_gui_prompt_view.inc"
#include "lg_bsp_paint_gui_prompt.inc"
#include "lg_bsp_paint_gui_prompt_thunk.inc"
// Every request here lives as long as its prompt; test_broker_prompt_gate.cpp
// takes them away.
bool DeferredRequestLive(u64)
{
    return true;
}
void WakeKbdReader() {}
#include "lg_bsp_prompt_result.inc"
#include "lg_bsp_prompt_request.inc"
#include "lg_bsp_prompt_yields_to_gate.inc"
constinit GuiPromptView* g_gui_prompt_view = nullptr;
#include "lg_bsp_default_prompt_gui.inc"
#include "lg_bsp_default_prompt_cli.inc"
#include "lg_bsp_deferred.inc"
#include "lg_bsp_str_copy.inc"
duetos::sched::PromptWaiters g_deferred_waiters{};
PromptResult RunPromptDeferred(const char*, const char*, char*, u32)
{
    return PromptResult::Busy; // never here: this is the keyboard reader
}
#include "lg_bsp_run_prompt.inc"
} // namespace
bool BrokerPromptActive()
{
    return __atomic_load_n(&g_gui_prompt_active, __ATOMIC_ACQUIRE);
}
#include "lg_bsp_pump.inc"
} // namespace duetos::security

namespace
{
using namespace duetos::drivers::input;
using duetos::security::DefaultPromptCli;

// The panel, and what RunPrompt does with the screen before and after it.
bool GuiPrompt(const char* reason, const char* origin, char* out_pw, u32 cap)
{
    const bool ok =
        duetos::security::RunPrompt(reason, origin, out_pw, cap) == duetos::security::PromptResult::Answered;
    EXPECT_FALSE(duetos::security::BrokerPromptActive());
    EXPECT_TRUE(duetos::security::g_gui_prompt_view == nullptr);
    EXPECT_EQ(g_composed_over_prompt, 0);
    return ok;
}

KeyEvent Press(u16 code, InputSource source = kKeySourceLocal)
{
    KeyEvent ev{};
    ev.code = code;
    ev.source = source;
    return ev;
}

void Type(const char* text)
{
    for (const char* p = text; *p != '\0'; ++p)
        g_keys.push_back(Press(static_cast<u16>(*p)));
}

bool AllZero(const char* buf, std::size_t n)
{
    for (std::size_t i = 0; i < n; ++i)
    {
        if (buf[i] != 0)
            return false;
    }
    return true;
}

// Without Ctrl+Alt+Del the prompt is the v0 modal, and says how to verify it.
void TestGuiPromptWithoutSak()
{
    ResetDoubles();
    Type("ab");
    g_keys.push_back(Press(kKeyEnter));
    char pw[64] = {};
    EXPECT_TRUE(GuiPrompt("FILE WRITE", "COM1 SERIAL CONSOLE", pw, sizeof(pw)));
    EXPECT_EQ(std::string(pw), std::string("ab"));
    EXPECT_EQ(g_frames, 0);
    EXPECT_TRUE(g_painter.paint == nullptr);
    EXPECT_EQ(g_desktop_composes, 1); // the panel is taken off the desktop
    EXPECT_TRUE(Drew("CTRL+ALT+DEL: VERIFY THIS PROMPT"));
    EXPECT_TRUE(Drew("COM1 SERIAL CONSOLE"));
    EXPECT_EQ(g_paint_outside_lock, 0);
    // The v0 panel is a composed frame too: first paint plus one per key.
    EXPECT_EQ(g_paint_outside_compose, 0);
    EXPECT_EQ(g_composed_paints, 3);
    for (bool secure : g_secure_at_read)
        EXPECT_FALSE(secure);
}

// Ctrl+Alt+Del during the prompt: full-screen secure screen, entry restarted.
void TestGuiPromptSakPromotesAndRestarts()
{
    ResetDoubles();
    Type("ab");
    g_keys.push_back(Press(kKeySecureAttention));
    Type("cd");
    g_keys.push_back(Press(kKeyEnter));
    char pw[64] = {};
    EXPECT_TRUE(GuiPrompt("FILE WRITE", nullptr, pw, sizeof(pw)));
    // Only what was typed after the check is the password.
    EXPECT_EQ(std::string(pw), std::string("cd"));

    // Reads: 'a' 'b' SAK | 'c' 'd' Enter. The secure screen is up for every
    // read after the SAK, and a compose at that point paints the kernel's
    // frame with an EMPTY field first (the pre-check characters are gone).
    EXPECT_EQ(g_secure_at_read.size(), std::size_t{6});
    if (g_secure_at_read.size() == 6)
    {
        EXPECT_FALSE(g_secure_at_read[0]);
        EXPECT_FALSE(g_secure_at_read[2]);
        EXPECT_TRUE(g_secure_at_read[3]);
        EXPECT_TRUE(g_secure_at_read[4]);
        EXPECT_TRUE(g_secure_at_read[5]);
        EXPECT_EQ(g_mask_at_read[3], std::string(""));
        EXPECT_EQ(g_mask_at_read[4], std::string("*"));
        EXPECT_EQ(g_mask_at_read[5], std::string("**"));
    }
    EXPECT_TRUE(g_frames > 0);
    EXPECT_TRUE(g_serial.find("[sak] elevation prompt on the secure screen") != std::string::npos);

    // On exit the framebuffer goes back to the desktop.
    EXPECT_TRUE(g_painter.paint == nullptr);
    EXPECT_EQ(g_desktop_composes, 1);
    EXPECT_EQ(g_secure_repaints, 0);
    EXPECT_EQ(g_paint_outside_lock, 0);
    EXPECT_EQ(g_swap_outside_lock, 0);
    EXPECT_EQ(g_lock_depth, 0);
    // No secure-screen pixel was written straight to the live framebuffer
    // (the compositor's content diff cannot see such a write and would leave
    // it on screen), and the desktop was told to repaint every pixel.
    EXPECT_EQ(g_paint_outside_compose, 0);
    EXPECT_TRUE(g_composed_paints >= 6);
    EXPECT_EQ(g_restore_without_force, 0);
}

void TestGuiPromptSakThenCancel()
{
    ResetDoubles();
    Type("secret");
    g_keys.push_back(Press(kKeySecureAttention));
    g_keys.push_back(Press(kKeyEsc));
    char pw[64] = {};
    EXPECT_FALSE(GuiPrompt("FILE WRITE", nullptr, pw, sizeof(pw)));
    EXPECT_TRUE(AllZero(pw, sizeof(pw))); // the pre-check text was wiped
    EXPECT_TRUE(g_painter.paint == nullptr);
    EXPECT_EQ(g_desktop_composes, 1);
    EXPECT_EQ(g_lock_depth, 0);
    EXPECT_EQ(g_paint_outside_compose, 0);
    EXPECT_EQ(g_restore_without_force, 0);
}

// A second Ctrl+Alt+Del restarts the entry again and keeps the screen.
void TestGuiPromptSecondSakRestartsAgain()
{
    ResetDoubles();
    Type("a");
    g_keys.push_back(Press(kKeySecureAttention));
    Type("b");
    g_keys.push_back(Press(kKeySecureAttention));
    Type("c");
    g_keys.push_back(Press(kKeyEnter));
    char pw[64] = {};
    EXPECT_TRUE(GuiPrompt("X", nullptr, pw, sizeof(pw)));
    EXPECT_EQ(std::string(pw), std::string("c"));
    EXPECT_TRUE(g_painter.paint == nullptr);
    EXPECT_EQ(g_desktop_composes, 1);
    EXPECT_EQ(g_swap_outside_lock, 0);
}

void MenuPaint(void*) {}

// Started from the secure screen's menu: the prompt is secure from its first
// paint and hands the screen back to the menu, not to the desktop.
void TestGuiPromptStartedFromTheSecureScreen()
{
    ResetDoubles();
    int menu_ctx = 0;
    g_painter = SecureScreenPainter{&MenuPaint, &menu_ctx};
    Type("pw");
    g_keys.push_back(Press(kKeyEnter));
    char pw[64] = {};
    EXPECT_TRUE(GuiPrompt("FILE WRITE", nullptr, pw, sizeof(pw)));
    EXPECT_EQ(std::string(pw), std::string("pw"));
    EXPECT_TRUE(g_frames > 0);
    for (bool secure : g_secure_at_read)
        EXPECT_TRUE(secure);
    EXPECT_TRUE(g_painter.paint == &MenuPaint);
    EXPECT_TRUE(g_painter.ctx == &menu_ctx);
    EXPECT_EQ(g_secure_repaints, 1);
    EXPECT_EQ(g_desktop_composes, 0);
    EXPECT_EQ(g_swap_outside_lock, 0);
    // Back to the menu: composed paints only, and the menu repaints in full.
    EXPECT_EQ(g_paint_outside_compose, 0);
    EXPECT_EQ(g_restore_without_force, 0);
}

// The remote-keystroke flag (owner-authority prompts) is unchanged.
void TestRemoteKeyStillFlagged()
{
    ResetDoubles();
    duetos::security::g_prompt_saw_remote = false;
    g_keys.push_back(Press('a', kKeySourceRemote));
    g_keys.push_back(Press(kKeyEnter));
    char pw[64] = {};
    EXPECT_TRUE(GuiPrompt("X", nullptr, pw, sizeof(pw)));
    EXPECT_TRUE(duetos::security::g_prompt_saw_remote);
}

// The v0 modal prompt (no Ctrl+Alt+Del) drops a remote key after the remote
// flag records it (L07: the prompt belongs to the local console), so a remote
// Esc does not cancel it; the local Esc that follows does. An on-screen key
// is dropped the same way and is not a remote key.
void TestRemoteEscCancelsTheNormalPrompt()
{
    for (const InputSource source : {kKeySourceRemote, kKeySourceOnScreen})
    {
        ResetDoubles();
        duetos::security::g_prompt_saw_remote = false;
        g_keys.push_back(Press(kKeyEsc, source));
        g_keys.push_back(Press('x', source));
        g_keys.push_back(Press(kKeyEsc));
        char pw[64] = {};
        EXPECT_FALSE(GuiPrompt("X", nullptr, pw, sizeof(pw)));
        EXPECT_TRUE(g_keys.empty()); // the non-local Esc did not end the prompt
        EXPECT_TRUE(AllZero(pw, sizeof(pw)));
        EXPECT_EQ(duetos::security::g_prompt_saw_remote, source == kKeySourceRemote);
    }
}

// On the secure screen only local keyboard keys act. A remote injector (drsh
// desktop channel, virtio-console) or the on-screen keyboard must not take
// the screen down (Esc), submit (Enter) or edit the entry: a remote Esc right
// after the user's Ctrl+Alt+Del would hand the framebuffer back to the
// desktop, where a full-screen window could show a copy of the prompt.
void TestSecurePromptIgnoresNonLocalKeys()
{
    for (const InputSource source : {kKeySourceRemote, kKeySourceOnScreen})
    {
        ResetDoubles();
        duetos::security::g_prompt_saw_remote = false;
        Type("ab");
        g_keys.push_back(Press(kKeySecureAttention));   // read 2: promoted
        g_keys.push_back(Press(kKeyEsc, source));       // read 3: must not cancel
        g_keys.push_back(Press(kKeyEnter, source));     // read 4: must not submit
        g_keys.push_back(Press('x', source));           // read 5: must not type
        Type("c");                                      // read 6
        g_keys.push_back(Press(kKeyBackspace, source)); // read 7: must not erase
        Type("d");                                      // read 8
        g_keys.push_back(Press(kKeyEnter));             // read 9
        char pw[64] = {};
        EXPECT_TRUE(GuiPrompt("FILE WRITE", nullptr, pw, sizeof(pw)));
        EXPECT_EQ(std::string(pw), std::string("cd"));
        EXPECT_TRUE(g_keys.empty()); // every scripted key was read: nothing ended the prompt early

        // The secure screen stayed up for every read after the SAK, and the
        // field shows local keys only.
        EXPECT_EQ(g_secure_at_read.size(), std::size_t{10});
        if (g_secure_at_read.size() == 10)
        {
            for (std::size_t i = 3; i < 10; ++i)
                EXPECT_TRUE(g_secure_at_read[i]);
            EXPECT_EQ(g_mask_at_read[4], std::string(""));  // after the remote Esc
            EXPECT_EQ(g_mask_at_read[6], std::string(""));  // after the remote 'x'
            EXPECT_EQ(g_mask_at_read[8], std::string("*")); // after the remote Backspace
            EXPECT_EQ(g_mask_at_read[9], std::string("**"));
        }
        // Left the secure screen exactly once, at the local Enter.
        EXPECT_EQ(g_desktop_composes, 1);
        EXPECT_TRUE(g_painter.paint == nullptr);
        EXPECT_EQ(g_lock_depth, 0);
        // Only a remote injector sets the owner-presence flag (unchanged).
        EXPECT_EQ(duetos::security::g_prompt_saw_remote, source == kKeySourceRemote);
    }
}

// Same rule when the prompt was started from the secure screen's menu: it is
// secure from its first read, so a remote Esc cannot send it back to the menu
// and a remote Enter cannot submit an empty password.
void TestSecurePromptFromMenuIgnoresNonLocalKeys()
{
    for (const InputSource source : {kKeySourceRemote, kKeySourceOnScreen})
    {
        ResetDoubles();
        int menu_ctx = 0;
        g_painter = SecureScreenPainter{&MenuPaint, &menu_ctx};
        g_keys.push_back(Press(kKeyEsc, source));
        g_keys.push_back(Press(kKeyEnter, source));
        g_keys.push_back(Press('x', source));
        g_keys.push_back(Press(kKeyEsc)); // the local user cancels
        char pw[64] = {};
        EXPECT_FALSE(GuiPrompt("FILE WRITE", nullptr, pw, sizeof(pw)));
        EXPECT_TRUE(g_keys.empty());
        EXPECT_TRUE(AllZero(pw, sizeof(pw))); // the remote 'x' never reached the buffer
        EXPECT_EQ(g_secure_repaints, 1);      // back to the menu once, at the local Esc
        EXPECT_TRUE(g_painter.paint == &MenuPaint);
        EXPECT_EQ(g_desktop_composes, 0);
    }
}

// The policy the prompt uses, pinned directly.
void TestSecurePromptPolicy()
{
    using duetos::security::SecurePromptActsOnKey;
    EXPECT_TRUE(SecurePromptActsOnKey(true, kKeySourceLocal));
    EXPECT_FALSE(SecurePromptActsOnKey(true, kKeySourceRemote));
    EXPECT_FALSE(SecurePromptActsOnKey(true, kKeySourceOnScreen));
    for (unsigned source = 3; source < 256; ++source) // Internal and unknown tags are not local
        EXPECT_FALSE(SecurePromptActsOnKey(true, static_cast<InputSource>(source)));
    EXPECT_TRUE(SecurePromptActsOnKey(false, kKeySourceLocal));
    EXPECT_TRUE(SecurePromptActsOnKey(false, kKeySourceRemote));
    EXPECT_TRUE(SecurePromptActsOnKey(false, kKeySourceOnScreen));
}

// TTY prompt: the console is already the kernel's; SAK confirms and restarts.
void TestCliPromptSakRestarts()
{
    ResetDoubles();
    Type("ab");
    g_keys.push_back(Press(kKeySecureAttention));
    Type("c");
    g_keys.push_back(Press(kKeyEnter));
    char pw[64] = {};
    EXPECT_TRUE(DefaultPromptCli("FILE WRITE", nullptr, pw, sizeof(pw)));
    EXPECT_EQ(std::string(pw), std::string("c"));
    EXPECT_TRUE(g_console.find("[sak] secure attention") != std::string::npos);
    EXPECT_TRUE(g_painter.paint == nullptr); // no screen takeover in TTY mode
}

// sv6-1: the console is only a grid of characters until something composes it.
// Whoever is asked, and for what, is on the screen before a key is read, and
// so is everything that follows from a key before the next one.
void TestCliPromptIsOnTheScreen()
{
    ResetDoubles();
    Type("ab");
    g_keys.push_back(Press(kKeySecureAttention));
    Type("c");
    g_keys.push_back(Press(kKeyEnter));
    char pw[64] = {};
    EXPECT_TRUE(DefaultPromptCli("FILE WRITE", "PID 7 EVIL.EXE", pw, sizeof(pw)));
    EXPECT_EQ(g_shown_at_read.size(), std::size_t{5});
    if (g_shown_at_read.size() == 5)
    {
        const auto ends = [](const std::string& s, const std::string& tail)
        { return s.size() >= tail.size() && s.substr(s.size() - tail.size()) == tail; };
        EXPECT_TRUE(g_shown_at_read[0].find("requested from PID 7 EVIL.EXE") != std::string::npos);
        EXPECT_TRUE(ends(g_shown_at_read[0], "password required for FILE WRITE (esc to cancel): "));
        EXPECT_TRUE(ends(g_shown_at_read[1], "cancel): *"));
        EXPECT_TRUE(ends(g_shown_at_read[2], "cancel): **"));
        EXPECT_TRUE(g_shown_at_read[3].find("[sak] secure attention") != std::string::npos);
        EXPECT_TRUE(ends(g_shown_at_read[3], "cancel): "));
        EXPECT_TRUE(ends(g_shown_at_read[4], "cancel): *"));
    }
    EXPECT_EQ(g_read_under_lock, 0);
    EXPECT_EQ(g_lock_twice, 0);
    EXPECT_EQ(g_lock_depth, 0);
    EXPECT_EQ(g_paint_outside_lock, 0);
}

// sv4-2: the gate comes up (idle lock, a logout on another line) while the
// prompt reads the keyboard. What is typed from then on is for the gate, which
// is what the user sees: the prompt ends as cancelled and hands the key back.
void TestAGateEndsThePrompt()
{
    for (const bool cli : {false, true})
    {
        ResetDoubles();
        Type("ab");
        Type("S"); // the gate is up before this one
        g_keys.push_back(Press(kKeyEnter));
        g_gate_after_reads = 2;
        char pw[64] = {};
        EXPECT_FALSE(cli ? DefaultPromptCli("FILE WRITE", nullptr, pw, sizeof(pw))
                         : GuiPrompt("FILE WRITE", nullptr, pw, sizeof(pw)));
        EXPECT_TRUE(AllZero(pw, sizeof(pw)));
        EXPECT_EQ(g_keys.size(), std::size_t{2}); // the 'S', first again, and the Enter
        EXPECT_TRUE(!g_keys.empty() && g_keys.front().code == 'S');
        EXPECT_TRUE(g_handed_back.size() == 1 && g_handed_back[0].code == 'S' &&
                    g_handed_back[0].source == kKeySourceLocal);
        EXPECT_EQ(g_lock_depth, 0);
    }
    // On the secure screen, which it leaves.
    ResetDoubles();
    g_keys.push_back(Press(kKeySecureAttention));
    Type("S");
    g_gate_after_reads = 1;
    char pw[64] = {};
    EXPECT_FALSE(GuiPrompt("FILE WRITE", nullptr, pw, sizeof(pw)));
    EXPECT_TRUE(g_painter.paint == nullptr && g_handed_back.size() == 1);
    // Ctrl+Alt+Del and a wake event are not keys for the gate.
    for (const KeyEvent& ev : {Press(kKeySecureAttention), Press(kKeyNone, kKeySourceInternal)})
    {
        ResetDoubles();
        g_keys.push_back(ev);
        g_gate_after_reads = 0;
        EXPECT_FALSE(GuiPrompt("FILE WRITE", nullptr, pw, sizeof(pw)));
        EXPECT_TRUE(g_handed_back.empty() && g_keys.empty());
    }
    // Up before the prompt: there is none.
    ResetDoubles();
    g_gate_up = true;
    Type("S");
    EXPECT_FALSE(GuiPrompt("FILE WRITE", nullptr, pw, sizeof(pw)));
    EXPECT_TRUE(g_keys.size() == 1 && g_composed_paints == 0);
}

// A program asks while the screen is locked: no prompt starts, and the program
// is told that nobody answered.
void TestNoPromptUnderAGate()
{
    using namespace duetos::security;
    for (const bool gate : {true, false})
    {
        ResetDoubles();
        g_deferred = {};
        g_deferred.busy = true;
        g_deferred_waiters.woken = 0;
        g_gate_up = gate;
        if (!gate)
        {
            Type("pw");
            g_keys.push_back(Press(kKeyEnter));
        }
        // True only for a prompt: the reader drops the event it has in hand then.
        EXPECT_EQ(BrokerKbdReaderPumpDeferred(), !gate);
        EXPECT_EQ(g_composed_paints == 0, gate);
        // The prompt read the releases of the keys held when it came up.
        EXPECT_EQ(g_keys_forgotten, gate ? 0 : 1);
        EXPECT_TRUE(g_deferred.completed && g_deferred_waiters.woken == 1);
        EXPECT_EQ(g_deferred.result_ok, !gate);
        EXPECT_EQ(g_deferred.password[0] == '\0', gate);
    }
}

// The keyboard reader around that pump. True when the event goes on.
bool ReaderPasses(const KeyEvent& ev)
{
    struct
    {
    } window_keys;
    const auto LetGoWindowKeys = [](auto&) {};
    (void)ev;
    // clang-format off
    for (int once = 0; once < 1; ++once)
    {
#include "lg_bsp_reader_pump.inc"
        (void)LetGoWindowKeys;
        return true;
    }
    // clang-format on
    return false;
}

// The request may be noticed on a key the user has just typed, before its own
// wake-up event. At the gate that key is a character of the password.
void TestTheGateKeepsTheKeyThatFoundARequest()
{
    using namespace duetos::security;
    for (const bool gate : {true, false})
    {
        ResetDoubles();
        g_gate_up = gate;
        g_deferred = {};
        EXPECT_TRUE(ReaderPasses(Press('p'))); // nothing asked
        g_deferred.busy = true;
        if (!gate)
        {
            Type("pw");
            g_keys.push_back(Press(kKeyEnter));
        }
        EXPECT_EQ(ReaderPasses(Press('p')), gate);
        EXPECT_TRUE(g_deferred.completed);
        EXPECT_TRUE(ReaderPasses(Press('w'))); // the request is answered
        EXPECT_TRUE(g_keys.empty() && (g_composed_paints == 0) == gate);
    }
}

} // namespace

int main()
{
    TestAGateEndsThePrompt();
    TestNoPromptUnderAGate();
    TestTheGateKeepsTheKeyThatFoundARequest();
    TestGuiPromptWithoutSak();
    TestGuiPromptSakPromotesAndRestarts();
    TestGuiPromptSakThenCancel();
    TestGuiPromptSecondSakRestartsAgain();
    TestGuiPromptStartedFromTheSecureScreen();
    TestRemoteKeyStillFlagged();
    TestRemoteEscCancelsTheNormalPrompt();
    TestSecurePromptIgnoresNonLocalKeys();
    TestSecurePromptFromMenuIgnoresNonLocalKeys();
    TestSecurePromptPolicy();
    TestCliPromptSakRestarts();
    TestCliPromptIsOnTheScreen();
    return ::duetos_host_test::finish_main("lg_broker_sak_prompt");
}
