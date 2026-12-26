// Elevation broker: who owns the keyboard while a password prompt is wanted.
//
// 1. While the login gate is up every key belongs to the gate. A program that
//    asks for a right on a locked screen gets no prompt, and a prompt that is
//    open when the gate comes up ends without using what was typed.
// 2. The one prompt slot cannot be held for ever. A requester that is killed
//    withdraws its request, an unanswered request ends by itself, the prompt
//    closes with its request, and a second caller is told the slot is busy.
//
// Real kernel code under test: the whole prompt / deferred-slot / request part
// of kernel/security/broker.cpp, taken verbatim by fuvm_extract_span(). The
// key source, scheduler wait, compositor, session and role table are doubles.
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
#include "proc/process.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "security/broker.h"
#include "security/broker_cooldown.h"
#include "security/grace.h"
#include "security/guard.h"
#include "security/login.h"
#include "security/rbac.h"
#include "security/secure_attention.h"
#include "security/secure_attention_policy.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#include "time/timekeeper.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::drivers::input::KeyEvent;
using duetos::sched::WaitQueueBlockResult;

namespace
{

constexpr u64 kReaderTid = 7;
constexpr u64 kGuestTid = 42;

// Thrown where the kernel would sleep for ever.
struct SleepsForever
{
};

std::atomic<bool> g_gate_up{false};
std::recursive_mutex g_slot_mutex; // every kernel spinlock of the code under test
std::mutex g_keys_mutex;
std::deque<KeyEvent> g_keys;
int g_gate_after_reads = -1;       // raise the gate just before this read returns
int g_gate_after_checks = -1;      // raise the gate just after this LoginIsActive() returned
std::function<void()> g_on_no_key; // the reader is about to sleep on an empty ring
int g_paints = 0;
bool g_guard_panel_left = false; // the guard's closed panel still holds the screen
int g_paints_over_guard_panel = 0;
int g_composes = 0; // DesktopCompose: the desktop takes the screen back
std::string g_console;
std::string g_console_shown; // what the last TextConsolePaint put on the screen
std::string g_shown_at_read;
bool g_tty = false;
int g_verify_calls = 0;
int g_leases = 0;
int g_wakes = 0;
std::atomic<u64> g_now_ns{1'000'000'000};
std::function<WaitQueueBlockResult()> g_on_wait;
u64 g_last_wait_ticks = 0;
thread_local u64 g_tid = kGuestTid;
duetos::core::Process g_proc{};
u64 g_wake_at_tick = 0;            // KeyboardWakeReaderAfter; 0 = none asked for
std::function<void()> g_on_verify; // a password is being checked
int g_guard_prompt_sleeps = 0;     // the image guard's prompt is up for this many more waits
int g_guard_hold_offs = 0;
std::function<void()> g_on_guard_wait; // the broker's prompt waits for the guard's

std::size_t LocalKeysLeft()
{
    std::lock_guard<std::mutex> guard(g_keys_mutex);
    std::size_t n = 0;
    for (const KeyEvent& ev : g_keys)
        n += ev.source == duetos::drivers::input::kKeySourceLocal ? 1u : 0u;
    return n;
}

// The local keys still to be read, in order.
std::string LocalKeys()
{
    std::lock_guard<std::mutex> guard(g_keys_mutex);
    std::string keys;
    for (const KeyEvent& ev : g_keys)
    {
        if (ev.source == duetos::drivers::input::kKeySourceLocal)
            keys += ev.code == duetos::drivers::input::kKeyEnter ? '\n' : static_cast<char>(ev.code);
    }
    return keys;
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_slot_mutex.lock();
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_slot_mutex.unlock();
}
} // namespace duetos::sync

namespace duetos::time
{
u64 MonotonicNs()
{
    return g_now_ns.load();
}
} // namespace duetos::time

namespace duetos::sched
{
u64 CurrentTaskId()
{
    return g_tid;
}
u64 SchedNowTicks()
{
    return g_now_ns.load() / 10'000'000u;
}
void SchedSleepTicks(u64)
{
    --g_guard_prompt_sleeps;
    if (g_on_guard_wait)
        g_on_guard_wait();
}
Task* WaitQueueWakeOne(WaitQueue*)
{
    ++g_wakes;
    return nullptr;
}
// The wait that nothing but an answer ends: a kill or a timeout never
// reaches the caller, so a script that ends it that way means "for ever".
bool WaitQueueBlockIfSequenceUnchanged(WaitQueue*, const u64*, u64)
{
    if (!g_on_wait || g_on_wait() != WaitQueueBlockResult::Woken)
        throw SleepsForever{};
    return true;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64*, u64, u64 ticks)
{
    g_last_wait_ticks = ticks;
    if (!g_on_wait)
        throw SleepsForever{};
    return g_on_wait();
}
} // namespace duetos::sched

namespace duetos::drivers::input
{
KeyEvent Ps2KeyboardReadEvent()
{
    g_shown_at_read = g_console_shown;
    if (g_gate_after_reads == 0)
        g_gate_up.store(true);
    if (g_gate_after_reads >= 0)
        --g_gate_after_reads;
    bool empty = false;
    {
        std::lock_guard<std::mutex> guard(g_keys_mutex);
        empty = g_keys.empty();
    }
    if (empty && g_on_no_key)
    {
        const std::function<void()> hook = g_on_no_key;
        g_on_no_key = nullptr;
        hook();
    }
    std::lock_guard<std::mutex> guard(g_keys_mutex);
    if (g_keys.empty())
    {
        if (g_wake_at_tick == 0)
            throw SleepsForever{};
        // Nothing but the wake the prompt asked for: time passes until then.
        const u64 due_ns = g_wake_at_tick * duetos::time::TickPeriodNs();
        g_wake_at_tick = 0;
        if (g_now_ns.load() < due_ns)
            g_now_ns.store(due_ns);
        KeyEvent wake{};
        wake.code = kKeyNone;
        wake.source = kKeySourceInternal;
        return wake;
    }
    const KeyEvent ev = g_keys.front();
    g_keys.pop_front();
    return ev;
}
void KeyboardInjectEvent(const KeyEvent& ev)
{
    std::lock_guard<std::mutex> guard(g_keys_mutex);
    g_keys.push_back(ev);
}
void KeyboardUnreadEvent(const KeyEvent& ev)
{
    std::lock_guard<std::mutex> guard(g_keys_mutex);
    g_keys.push_front(ev);
}
void KeyboardWakeReaderAfter(u64 ticks)
{
    g_wake_at_tick = duetos::sched::SchedNowTicks() + ticks;
}
} // namespace duetos::drivers::input

namespace duetos::drivers::video
{
FramebufferInfo FramebufferGet()
{
    FramebufferInfo fb{};
    fb.width = 1024;
    fb.height = 768;
    return fb;
}
void FramebufferFillRect(u32, u32, u32, u32, u32) {}
void FramebufferDrawString(u32, u32, const char*, u32, u32) {}
void CompositorLock() {}
void CompositorUnlock() {}
void CursorHide() {}
void CursorShow() {}
void WindowInputReleaseAllKeys() {} // RunPrompt forgets the polled keys (test_lg_broker_sak_prompt)
bool FramebufferScreenHeld()
{
    return g_guard_panel_left;
}
void DesktopCompose(u32, const char*)
{
    ++g_composes;
    g_guard_panel_left = false;
    EXPECT_FALSE(duetos::security::BrokerPromptActive()); // else the kernel's leaves the panel up
}
DisplayMode GetDisplayMode()
{
    return g_tty ? DisplayMode::Tty : DisplayMode::Desktop;
}
const Theme& ThemeCurrent()
{
    static const Theme theme{};
    return theme;
}
void ConsoleWriteScreen(const char* s)
{
    g_console += s;
}
} // namespace duetos::drivers::video

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}

bool LoginIsActive()
{
    const bool up = g_gate_up.load();
    if (g_gate_after_checks == 0)
        g_gate_up.store(true);
    if (g_gate_after_checks >= 0)
        --g_gate_after_checks;
    return up;
}
const char* CapName(Cap)
{
    return "FsRead";
}
CapSet ProcessCapCeilingSnapshot(const Process*)
{
    return CapSetTrusted();
}
bool ProcessGetNoNewPrivs(const Process*)
{
    return false;
}
bool ProcessInspectAuthorization(const Process*, AuthorizationContextSnapshot*)
{
    return false;
}
bool ProcessHasCap(const Process*, Cap)
{
    return false;
}
AuthSessionSnapshot AuthCurrentSession()
{
    AuthSessionSnapshot s{};
    s.active = true;
    s.role = AuthRole::Admin;
    s.generation = 3;
    return s;
}
AuthSessionSnapshot AuthCurrentSessionUser(char* out_user, u32 out_cap)
{
    std::snprintf(out_user, out_cap, "%s", "admin");
    return AuthCurrentSession();
}
bool AuthVerify(const char*, const char* password)
{
    ++g_verify_calls;
    if (g_on_verify)
        g_on_verify();
    return std::strcmp(password, "secret") == 0;
}
} // namespace duetos::core

namespace duetos::security
{
void TextConsolePaint()
{
    g_console_shown = g_console;
}
bool GuardPromptActive()
{
    EXPECT_EQ(g_guard_hold_offs, 1); // the guard opens no other prompt from here on
    return g_guard_prompt_sleeps > 0;
}
void GuardPromptHoldOffRaise()
{
    ++g_guard_hold_offs;
}
void GuardPromptHoldOffEnd()
{
    --g_guard_hold_offs;
}
SecureScreenPainter SecureScreenSwapPainter(SecureScreenPainter)
{
    return SecureScreenPainter{};
}
bool SecureAttentionScreenActive()
{
    return false;
}
void SecureAttentionRepaint() {}
void SecureScreenPaintComposed(void (*paint)(void*), void* ctx)
{
    ++g_paints;
    g_paints_over_guard_panel += g_guard_panel_left;
    paint(ctx);
}
void SecureScreenForceFullRepaint() {}
u32 SecureScreenPaintFrame()
{
    return 88;
}
bool RbacResolveElevation(const char*, duetos::core::Cap, RoleId*, u32* out_grace_seconds)
{
    *out_grace_seconds = 300;
    return true;
}
u64 GraceCacheRevokeEpoch()
{
    return 1;
}
bool GraceCacheTryGrant(duetos::core::Process*, duetos::core::Cap, u64, const char*)
{
    return false;
}
bool GraceCacheGrantLease(duetos::core::Process*, duetos::core::Cap, u32, u64, const char*, u64)
{
    ++g_leases;
    return true;
}

using duetos::core::AuthVerify;
using duetos::core::Cap;
using duetos::core::CapName;
using duetos::core::kCapCount;
using duetos::core::kCapNone;
using duetos::core::ProcessCapCeilingSnapshot;
using duetos::core::ProcessHasCap;

namespace
{
#include "bpg_broker_requests.inc"
} // namespace duetos::security

namespace
{
using namespace duetos::drivers::input;
using duetos::security::BrokerOutcome;
using duetos::security::LocalAdminResult;

void Reset()
{
    g_gate_up.store(false);
    g_keys.clear();
    g_gate_after_reads = -1;
    g_gate_after_checks = -1;
    g_on_no_key = nullptr;
    g_paints = 0;
    g_composes = 0;
    g_console.clear();
    g_console_shown.clear();
    g_shown_at_read.clear();
    g_tty = false;
    g_verify_calls = 0;
    g_leases = 0;
    g_wakes = 0;
    g_on_wait = nullptr;
    g_last_wait_ticks = 0;
    g_tid = kGuestTid;
    g_wake_at_tick = 0;
    g_on_verify = nullptr;
    g_guard_prompt_sleeps = 0;
    g_on_guard_wait = nullptr;
    EXPECT_EQ(g_guard_hold_offs, 0);    // every way out of a prompt ends its hold-off
    g_now_ns.fetch_add(60'000'000'000); // past any cooldown the last case armed
    duetos::security::g_deferred = {};
    duetos::security::BrokerSetKbdReaderTid(kReaderTid);
}

void Type(const char* text)
{
    std::lock_guard<std::mutex> guard(g_keys_mutex);
    for (const char* p = text; *p != '\0'; ++p)
    {
        KeyEvent ev{};
        ev.code = *p == '\n' ? static_cast<u16>(kKeyEnter) : static_cast<u16>(*p);
        ev.source = kKeySourceLocal;
        g_keys.push_back(ev);
    }
}

// One turn of the keyboard reader's loop: read an event, offer it to the pump.
// True when the pump took the turn; false when the event goes on to the gate
// or the desktop.
bool ReaderTurn()
{
    const u64 saved = g_tid;
    g_tid = kReaderTid;
    (void)Ps2KeyboardReadEvent();
    const bool taken = duetos::security::BrokerKbdReaderPumpDeferred();
    g_tid = saved;
    return taken;
}

BrokerOutcome RequestAsGuest(bool* slept_forever = nullptr)
{
    duetos::security::BrokerRequest req{};
    req.proc = &g_proc;
    req.cap = duetos::core::kCapFsRead;
    req.reason = "FsRead";
    req.origin = "pid 9: evil.exe";
    req.rate_limit = true;
    try
    {
        return duetos::security::BrokerRequestElevation(req);
    }
    catch (const SleepsForever&)
    {
        if (slept_forever != nullptr)
            *slept_forever = true;
        return BrokerOutcome::NotInteractive;
    }
}

// The wake event is first in the ring; the user's keys follow it.
void UserAnswersWith(const char* keys)
{
    g_on_wait = [keys]
    {
        Type(keys);
        (void)ReaderTurn();
        return WaitQueueBlockResult::Woken;
    };
}

// Control: with no gate the deferred prompt works, in both display modes.
void TestPromptWorksWithoutGate()
{
    for (const bool tty : {false, true})
    {
        Reset();
        g_tty = tty;
        UserAnswersWith("secret\n");
        EXPECT_TRUE(RequestAsGuest() == BrokerOutcome::Granted);
        EXPECT_EQ(g_verify_calls, 1);
        EXPECT_EQ(g_leases, 1);
        EXPECT_EQ(LocalKeysLeft(), std::size_t{0});
    }
}

// While the panel is up the desktop is held back, and a compose for another
// reason (a mode change, a restarted driver) paints the panel again. When the
// prompt is over, however it ended, the desktop takes the screen once. In text
// mode the question and the outcome are on the screen.
void TestTheScreenDuringAndAfterThePrompt()
{
    for (const bool tty : {false, true})
        for (const bool gate : {false, true})
        {
            Reset();
            g_tty = tty;
            bool seen = false;
            g_on_no_key = [&]
            {
                seen = true;
                EXPECT_EQ(duetos::security::BrokerPromptActive(), !tty);
                const int before = g_paints;
                duetos::security::BrokerPromptRepaint();
                EXPECT_EQ(g_paints, before + (tty ? 0 : 1));
                if (gate)
                    g_gate_up.store(true);
                Type("secret\n");
            };
            UserAnswersWith("");
            EXPECT_TRUE(RequestAsGuest() == (gate ? BrokerOutcome::Cancelled : BrokerOutcome::Granted));
            EXPECT_TRUE(seen);
            EXPECT_FALSE(duetos::security::BrokerPromptActive());
            const int after = g_paints;
            duetos::security::BrokerPromptRepaint();
            EXPECT_EQ(g_paints, after);
            EXPECT_EQ(g_composes, tty ? 0 : 1);
            if (tty)
            {
                EXPECT_TRUE(g_shown_at_read.find("password required for") != std::string::npos);
                EXPECT_EQ(g_console_shown, g_console);
            }
        }
}

// The screen is locked when the program asks: no prompt, no key taken.
void TestNoPromptOverTheGate()
{
    Reset();
    g_gate_up.store(true);
    UserAnswersWith("secret\n");
    EXPECT_TRUE(RequestAsGuest() == BrokerOutcome::Cancelled);
    EXPECT_EQ(g_verify_calls, 0);
    EXPECT_EQ(g_leases, 0);
    EXPECT_EQ(g_paints, 0);
    EXPECT_TRUE(!duetos::security::g_deferred.busy);
}

// The boot self-tests answer through the hook. In a build without autologin the
// login gate is up when they run, and no gate covers the hook's answer.
void TestHookAnswersBehindTheGate()
{
    Reset();
    g_gate_up.store(true);
    duetos::security::BrokerSetPromptHook(
        [](const char*, char* out_pw, u32 cap)
        {
            std::snprintf(out_pw, cap, "%s", "secret");
            return true;
        });
    EXPECT_TRUE(RequestAsGuest() == BrokerOutcome::Granted);
    EXPECT_EQ(g_leases, 1);
    duetos::security::BrokerSetPromptHook(nullptr);
}

// The request was posted just before the screen locked. The pump runs with a
// key of the gate in hand: it must not start the prompt, must not claim the
// key (return true), and must let the waiter go.
void TestPumpLeavesKeysToTheGate()
{
    Reset();
    bool taken = true;
    g_on_wait = [&taken]
    {
        g_gate_up.store(true);
        Type("secret\n");
        taken = ReaderTurn();
        return WaitQueueBlockResult::Woken;
    };
    EXPECT_TRUE(RequestAsGuest() == BrokerOutcome::Cancelled);
    EXPECT_FALSE(taken);
    EXPECT_EQ(LocalKeys(), std::string("secret\n"));
    EXPECT_EQ(g_paints, 0);
    EXPECT_EQ(g_verify_calls, 0);
    EXPECT_EQ(g_leases, 0);
    EXPECT_EQ(g_wakes, 1);
}

// The idle lock raises the gate between the pump's own look at it and the
// prompt's: no prompt was shown, so the event in the reader's hand still
// belongs to the gate, and the waiter is let go.
void TestGateRaisedInsideThePump()
{
    for (const bool tty : {false, true})
    {
        Reset();
        g_tty = tty;
        bool taken = true;
        g_on_wait = [&taken]
        {
            Type("secret\n");
            g_gate_after_checks = 0;
            taken = ReaderTurn();
            return WaitQueueBlockResult::Woken;
        };
        EXPECT_TRUE(RequestAsGuest() == BrokerOutcome::Cancelled);
        EXPECT_FALSE(taken);
        EXPECT_EQ(LocalKeys(), std::string("secret\n"));
        EXPECT_EQ(g_paints, 0);
        EXPECT_EQ(g_verify_calls, 0);
        EXPECT_EQ(g_wakes, 1);
        EXPECT_TRUE(!duetos::security::g_deferred.busy);
    }
}

// The image guard's prompt is up when the pump starts this one, which waits for
// it. Then it opens; but when the gate came up during that wait it must not.
void TestGateRaisedWhileTheGuardPromptIsUp()
{
    for (const bool gate : {false, true})
    {
        Reset();
        bool taken = false;
        g_on_wait = [&taken]
        {
            Type("secret\n");
            taken = ReaderTurn();
            return WaitQueueBlockResult::Woken;
        };
        g_guard_prompt_sleeps = 3;
        g_on_guard_wait = [gate]
        {
            EXPECT_EQ(g_paints, 0);
            if (gate && g_guard_prompt_sleeps == 1)
                g_gate_up.store(true);
        };
        EXPECT_TRUE(RequestAsGuest() == (gate ? BrokerOutcome::Cancelled : BrokerOutcome::Granted));
        EXPECT_EQ(g_guard_prompt_sleeps, 0);
        EXPECT_EQ(taken, !gate);
        EXPECT_EQ(LocalKeys(), std::string(gate ? "secret\n" : ""));
        EXPECT_EQ(g_paints != 0, !gate);
        EXPECT_EQ(g_verify_calls, gate ? 0 : 1);
        EXPECT_EQ(g_guard_hold_offs, 0);
    }
}

// The guard's prompt closed while the compositor was busy, so its panel is
// still on the screen. It is larger than this prompt's and shows other keys.
void TestLeftoverGuardPanelGoesFirst()
{
    Reset();
    g_guard_panel_left = true;
    g_paints_over_guard_panel = 0;
    UserAnswersWith("secret\n");
    EXPECT_TRUE(RequestAsGuest() == BrokerOutcome::Granted);
    std::printf("%d of %d paints were over the guard's closed panel\n", g_paints_over_guard_panel, g_paints);
    EXPECT_TRUE(g_paints != 0);
    EXPECT_EQ(g_paints_over_guard_panel, 0);
}

// The gate comes up after two keys: the prompt ends, what was typed is not
// used, and every key from then on is still there for the gate, in the order
// it was typed.
void TestGateRaisedDuringThePrompt()
{
    for (const bool tty : {false, true})
    {
        Reset();
        g_tty = tty;
        g_gate_after_reads = 3; // the wake event and two typed keys come first
        UserAnswersWith("secret\n");
        EXPECT_TRUE(RequestAsGuest() == BrokerOutcome::Cancelled);
        EXPECT_EQ(g_verify_calls, 0);
        EXPECT_EQ(g_leases, 0);
        EXPECT_EQ(LocalKeys(), std::string("cret\n"));
    }
}

// The gate comes up between Enter and the check: the text is neither counted
// against the account nor used.
void TestGateRaisedBeforeVerify()
{
    for (const char* typed : {"secret\n", "admin\n"})
    {
        Reset();
        g_on_wait = [typed]
        {
            Type(typed);
            (void)ReaderTurn();
            g_gate_up.store(true);
            return WaitQueueBlockResult::Woken;
        };
        EXPECT_TRUE(RequestAsGuest() == BrokerOutcome::Cancelled);
        EXPECT_EQ(g_verify_calls, 0);
        EXPECT_EQ(g_leases, 0);

        Reset();
        g_on_wait = [typed]
        {
            Type(typed);
            (void)ReaderTurn();
            g_gate_up.store(true);
            return WaitQueueBlockResult::Woken;
        };
        EXPECT_TRUE(duetos::security::BrokerConfirmLocalAdminPassword("TPM") == LocalAdminResult::Cancelled);
        EXPECT_EQ(g_verify_calls, 0);
    }
}

// ---- 2. a request always ends --------------------------------------------

// A one-way signal between the test's threads. Bounded, so a missing step
// fails the case instead of hanging it.
class Signal
{
  public:
    void Set()
    {
        std::lock_guard<std::mutex> guard(m_mutex);
        m_set = true;
        m_cv.notify_all();
    }
    bool Wait()
    {
        std::unique_lock<std::mutex> guard(m_mutex);
        return m_cv.wait_for(guard, std::chrono::seconds(5), [this] { return m_set; });
    }

  private:
    std::mutex m_mutex;
    std::condition_variable m_cv;
    bool m_set = false;
};

bool ReaderTurnOrSleep(bool* slept)
{
    try
    {
        return ReaderTurn();
    }
    catch (const SleepsForever&)
    {
        g_tid = kGuestTid;
        *slept = true;
        return false;
    }
}

// The task that asked is killed while it waits: the slot is free again and
// the next request gets its prompt.
void TestKilledRequesterFreesTheSlot()
{
    Reset();
    g_on_wait = [] { return WaitQueueBlockResult::Cancelled; };
    bool slept = false;
    EXPECT_TRUE(RequestAsGuest(&slept) == BrokerOutcome::Cancelled);
    EXPECT_FALSE(slept);
    EXPECT_TRUE(!duetos::security::g_deferred.busy);

    g_now_ns.fetch_add(60'000'000'000);
    UserAnswersWith("secret\n");
    EXPECT_TRUE(RequestAsGuest() == BrokerOutcome::Granted);
}

// Nobody answers: the wait has an end, minutes away at most.
void TestUnansweredRequestEnds()
{
    Reset();
    g_on_wait = [] { return WaitQueueBlockResult::TimedOut; };
    bool slept = false;
    EXPECT_TRUE(RequestAsGuest(&slept) == BrokerOutcome::Cancelled);
    EXPECT_FALSE(slept);
    EXPECT_TRUE(g_last_wait_ticks > 0 && g_last_wait_ticks <= 5 * 60 * 100);
    EXPECT_TRUE(!duetos::security::g_deferred.busy);

    // An answer that arrived just before the timeout counts.
    Reset();
    g_on_wait = []
    {
        Type("secret\n");
        (void)ReaderTurn();
        return WaitQueueBlockResult::TimedOut;
    };
    EXPECT_TRUE(RequestAsGuest() == BrokerOutcome::Granted);
}

// A second caller learns that another request is waiting, and is not
// throttled for a prompt it never raised.
void TestSecondCallerIsToldBusy()
{
    Reset();
    std::string second;
    std::string third;
    g_on_wait = [&second, &third]
    {
        second = duetos::security::BrokerOutcomeName(RequestAsGuest());
        third = duetos::security::BrokerOutcomeName(RequestAsGuest());
        Type("secret\n");
        (void)ReaderTurn();
        return WaitQueueBlockResult::Woken;
    };
    EXPECT_TRUE(RequestAsGuest() == BrokerOutcome::Granted);
    EXPECT_EQ(second, std::string("Busy"));
    EXPECT_EQ(third, std::string("Busy"));
}

// The request goes away while the password is being typed. The rest of the
// password must not land in whatever window has the focus: the prompt keeps
// the keyboard until Enter, and the text answers nothing, not even a request
// that was posted in the meantime. That one gets its own prompt afterwards.
void TestWithdrawnWhileTyping()
{
    Reset();
    Signal posted;
    Signal killed;
    g_on_wait = [&posted, &killed]
    {
        posted.Set();
        (void)killed.Wait();
        return WaitQueueBlockResult::Cancelled;
    };
    std::thread asker([] { (void)RequestAsGuest(); });
    EXPECT_TRUE(posted.Wait());

    Signal second_posted;
    Signal second_answered;
    BrokerOutcome second_outcome = BrokerOutcome::NotInteractive;
    std::thread second;
    Type("se");
    g_on_no_key = [&]
    {
        killed.Set();
        asker.join();
        g_now_ns.fetch_add(1'000'000'000);
        g_on_wait = [&second_posted, &second_answered]
        {
            second_posted.Set();
            (void)second_answered.Wait();
            return WaitQueueBlockResult::Woken;
        };
        second = std::thread(
            [&second_outcome]
            {
                duetos::security::BrokerRequest req{};
                req.proc = &g_proc;
                req.cap = duetos::core::kCapFsRead;
                req.reason = "FsRead";
                try
                {
                    second_outcome = duetos::security::BrokerRequestElevation(req);
                }
                catch (const SleepsForever&)
                {
                }
            });
        EXPECT_TRUE(second_posted.Wait());
        Type("secret\n");
    };
    bool slept = false;
    EXPECT_TRUE(ReaderTurnOrSleep(&slept));
    EXPECT_FALSE(slept);
    EXPECT_EQ(LocalKeysLeft(), std::size_t{0});
    EXPECT_EQ(g_verify_calls, 0);
    EXPECT_TRUE(duetos::security::g_deferred.busy && !duetos::security::g_deferred.completed);

    // The reader is woken for the second request without a key press.
    g_on_no_key = [] { Type("secret\n"); };
    slept = false;
    EXPECT_TRUE(ReaderTurnOrSleep(&slept));
    second_answered.Set();
    if (asker.joinable())
        asker.join();
    if (second.joinable())
        second.join();
    EXPECT_TRUE(second_outcome == BrokerOutcome::Granted);
    EXPECT_EQ(g_leases, 1);
}

// Typing stopped and the user walked away: the orphaned prompt does not keep
// the keyboard from the next request for ever.
void TestAbandonedEntryCloses()
{
    Reset();
    Signal posted;
    Signal killed;
    g_on_wait = [&posted, &killed]
    {
        posted.Set();
        (void)killed.Wait();
        return WaitQueueBlockResult::TimedOut;
    };
    std::thread asker([] { (void)RequestAsGuest(); });
    EXPECT_TRUE(posted.Wait());
    Type("se");
    g_on_no_key = [&asker, &killed]
    {
        g_now_ns.fetch_add(60'000'000'000);
        killed.Set();
        asker.join();
    };
    bool slept = false;
    EXPECT_TRUE(ReaderTurnOrSleep(&slept));
    EXPECT_FALSE(slept);
    if (asker.joinable())
    {
        killed.Set();
        asker.join();
    }
    EXPECT_EQ(g_verify_calls, 0);
}

// A request whose program is killed once the prompt has read `typed`.
// `after_kill` runs the next time the reader finds no key after that.
struct KilledWhilePrompting
{
    Signal posted;
    Signal killed;
    std::thread asker;
    bool taken = false;
    bool slept = false;

    KilledWhilePrompting(const char* typed, const char* typed_before_wake, u64 kill_after_ns,
                         const std::function<void()>& after_kill)
    {
        g_on_wait = [this]
        {
            posted.Set();
            (void)killed.Wait();
            return WaitQueueBlockResult::Cancelled;
        };
        asker = std::thread([] { (void)RequestAsGuest(); });
        EXPECT_TRUE(posted.Wait());
        Type(typed);
        g_on_no_key = [this, typed_before_wake, kill_after_ns, after_kill]
        {
            g_now_ns.fetch_add(kill_after_ns);
            Type(typed_before_wake); // in the ring ahead of the withdrawal's wake
            killed.Set();
            asker.join();
            g_on_no_key = after_kill;
        };
        taken = ReaderTurnOrSleep(&slept);
        if (asker.joinable())
        {
            killed.Set();
            asker.join();
        }
    }
};

// The program is killed a few seconds after the last key, and the user has
// left: ten seconds after that key the prompt closes without any event.
void TestQuietAfterTheKillCloses()
{
    for (const bool tty : {false, true})
        for (const u64 kill_after_ns : {1'000'000'000ull, 5'000'000'000ull})
        {
            Reset();
            g_tty = tty;
            const u64 typed_at = g_now_ns.load();
            const KilledWhilePrompting run("se", "", kill_after_ns, nullptr);
            EXPECT_FALSE(run.slept);
            EXPECT_TRUE(run.taken);
            const u64 open_for = g_now_ns.load() - typed_at;
            EXPECT_TRUE(open_for >= 10'000'000'000 && open_for < 11'000'000'000);
            EXPECT_EQ(g_verify_calls, 0);
        }
}

// The prompt is on the screen, nothing typed, and its request goes away. The
// asking program picks that moment, so a prompt that is younger than ten
// seconds stays that long: the user may be about to press the first key. After
// that it closes at once. No key is needed either way.
void TestUntypedPromptClosesWithItsRequest()
{
    for (const bool tty : {false, true})
        for (const u64 kill_after_ns : {0ull, 3'000'000'000ull, 30'000'000'000ull})
        {
            Reset();
            g_tty = tty;
            const u64 opened_at = g_now_ns.load();
            const KilledWhilePrompting run("", "", kill_after_ns, nullptr);
            EXPECT_FALSE(run.slept);
            EXPECT_TRUE(run.taken);
            const u64 open_for = g_now_ns.load() - opened_at;
            const u64 least = kill_after_ns < 10'000'000'000 ? 10'000'000'000 : kill_after_ns;
            EXPECT_TRUE(open_for >= least && open_for < least + 1'000'000'000);
            EXPECT_EQ(g_verify_calls, 0);
        }
}

// Keys injected by a remote client, two per tick for 20 s: the prompt drops
// them, so they must not keep it open past the quiet time either.
void RemoteKeyFlood(u64 until_ns)
{
    if (g_now_ns.load() >= until_ns)
        return;
    g_now_ns.fetch_add(5'000'000);
    KeyEvent ev{};
    ev.code = 'r';
    ev.source = kKeySourceRemote;
    KeyboardInjectEvent(ev);
    g_on_no_key = [until_ns] { RemoteKeyFlood(until_ns); };
}

void TestRemoteKeysDoNotHoldAnEndedPrompt()
{
    for (const bool tty : {false, true})
    {
        Reset();
        g_tty = tty;
        const u64 opened_at = g_now_ns.load();
        const KilledWhilePrompting run("se", "", 1'000'000'000,
                                       [opened_at] { RemoteKeyFlood(opened_at + 20'000'000'000); });
        EXPECT_FALSE(run.slept);
        EXPECT_TRUE(run.taken);
        const u64 open_for = g_now_ns.load() - opened_at;
        EXPECT_TRUE(open_for >= 10'000'000'000 && open_for < 11'000'000'000);
        EXPECT_EQ(g_verify_calls, 0);
    }
}

// The program withdraws its request just before the user's first key.
void TestFirstKeyAfterTheWithdrawalStays()
{
    for (const bool tty : {false, true})
    {
        Reset();
        g_tty = tty;
        const KilledWhilePrompting run("", "", 1'000'000'000,
                                       []
                                       {
                                           g_now_ns.fetch_add(500'000'000);
                                           Type("secret\n");
                                       });
        EXPECT_FALSE(run.slept);
        EXPECT_TRUE(run.taken);
        if (g_on_no_key)
            g_on_no_key(); // the prompt is gone: the user types into the focused window
        EXPECT_EQ(LocalKeys(), std::string());
        EXPECT_EQ(g_verify_calls, 0);
    }
}

// The user goes on typing 11 s after the last key, before the prompt has been
// told that the quiet time is over. A key press never closes the prompt: that
// key would be lost and the rest would go to the focused window.
void TestKeyAfterTheQuietTimeStays()
{
    for (const bool tty : {false, true})
    {
        Reset();
        g_tty = tty;
        const KilledWhilePrompting run("se", "", 1'000'000'000,
                                       []
                                       {
                                           g_now_ns.fetch_add(11'000'000'000);
                                           Type("cret\n");
                                       });
        EXPECT_FALSE(run.slept);
        EXPECT_TRUE(run.taken);
        EXPECT_EQ(LocalKeysLeft(), std::size_t{0});
        EXPECT_EQ(g_verify_calls, 0);
    }
}

// The first key of the password is read after the request ended but before
// the wake that announces it.
void TestFirstKeyBeforeTheWakeStays()
{
    for (const bool tty : {false, true})
    {
        Reset();
        g_tty = tty;
        const KilledWhilePrompting run("", "secret\n", 0, nullptr);
        EXPECT_FALSE(run.slept);
        EXPECT_TRUE(run.taken);
        EXPECT_EQ(LocalKeysLeft(), std::size_t{0});
        EXPECT_EQ(g_verify_calls, 0);
    }
}

// A wrong password, and another program files its request before the second
// try. This caller did raise a prompt, so its cooldown starts.
void TestBusyOnRetryArmsTheCooldown()
{
    Reset();
    UserAnswersWith("wrong\n");
    g_on_verify = [] { duetos::security::g_deferred.busy = true; };
    EXPECT_EQ(std::string(duetos::security::BrokerOutcomeName(RequestAsGuest())), std::string("Busy"));
    EXPECT_EQ(g_verify_calls, 1);

    duetos::security::g_deferred = {};
    g_on_verify = nullptr;
    UserAnswersWith("secret\n");
    EXPECT_EQ(std::string(duetos::security::BrokerOutcomeName(RequestAsGuest())), std::string("RateLimited"));
}

} // namespace

int main()
{
    TestPromptWorksWithoutGate();
    TestTheScreenDuringAndAfterThePrompt();
    TestNoPromptOverTheGate();
    TestHookAnswersBehindTheGate();
    TestPumpLeavesKeysToTheGate();
    TestGateRaisedInsideThePump();
    TestGateRaisedWhileTheGuardPromptIsUp();
    TestLeftoverGuardPanelGoesFirst();
    TestGateRaisedDuringThePrompt();
    TestGateRaisedBeforeVerify();
    TestKilledRequesterFreesTheSlot();
    TestUnansweredRequestEnds();
    TestSecondCallerIsToldBusy();
    TestWithdrawnWhileTyping();
    TestAbandonedEntryCloses();
    TestQuietAfterTheKillCloses();
    TestUntypedPromptClosesWithItsRequest();
    TestRemoteKeysDoNotHoldAnEndedPrompt();
    TestFirstKeyAfterTheWithdrawalStays();
    TestKeyAfterTheQuietTimeStays();
    TestFirstKeyBeforeTheWakeStays();
    TestBusyOnRetryArmsTheCooldown();
    return ::duetos_host_test::finish_main("broker_prompt_gate");
}
