// Elevation broker: who owns the keyboard while a password prompt is wanted.
//
// 1. While the login gate is up every key belongs to the gate. A program that
//    asks for a right on a locked screen gets no prompt, and a prompt that is
//    open when the gate comes up ends without using what was typed.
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
#include "security/login.h"
#include "security/rbac.h"
#include "security/secure_attention.h"
#include "security/secure_attention_policy.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"

#include <atomic>
#include <cstring>
#include <deque>
#include <functional>
#include <mutex>
#include <string>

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
std::function<void()> g_on_no_key; // the reader is about to sleep on an empty ring
int g_paints = 0;
std::string g_console;
bool g_tty = false;
int g_verify_calls = 0;
int g_leases = 0;
int g_wakes = 0;
std::atomic<u64> g_now_ns{1'000'000'000};
std::function<WaitQueueBlockResult()> g_on_wait;
u64 g_last_wait_ticks = 0;
thread_local u64 g_tid = kGuestTid;
duetos::core::Process g_proc{};

std::size_t LocalKeysLeft()
{
    std::lock_guard<std::mutex> guard(g_keys_mutex);
    std::size_t n = 0;
    for (const KeyEvent& ev : g_keys)
        n += ev.source == duetos::drivers::input::kKeySourceLocal ? 1u : 0u;
    return n;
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
        throw SleepsForever{};
    const KeyEvent ev = g_keys.front();
    g_keys.pop_front();
    return ev;
}
void KeyboardInjectEvent(const KeyEvent& ev)
{
    std::lock_guard<std::mutex> guard(g_keys_mutex);
    g_keys.push_back(ev);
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
void DesktopCompose(u32, const char*) {}
DisplayMode GetDisplayMode()
{
    return g_tty ? DisplayMode::Tty : DisplayMode::Desktop;
}
const Theme& ThemeCurrent()
{
    static const Theme theme{};
    return theme;
}
void ConsoleWrite(const char* s)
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
    return g_gate_up.load();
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
    return std::strcmp(password, "secret") == 0;
}
} // namespace duetos::core

namespace duetos::security
{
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
    g_on_no_key = nullptr;
    g_paints = 0;
    g_console.clear();
    g_tty = false;
    g_verify_calls = 0;
    g_leases = 0;
    g_wakes = 0;
    g_on_wait = nullptr;
    g_last_wait_ticks = 0;
    g_tid = kGuestTid;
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
    EXPECT_EQ(LocalKeysLeft(), std::size_t{7});
    EXPECT_EQ(g_paints, 0);
    EXPECT_EQ(g_verify_calls, 0);
    EXPECT_EQ(g_leases, 0);
    EXPECT_EQ(g_wakes, 1);
}

// The gate comes up after two keys: the prompt ends, what was typed is not
// used, and every key from then on is still there for the gate.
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
        EXPECT_EQ(LocalKeysLeft(), std::size_t{5});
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

} // namespace

int main()
{
    TestPromptWorksWithoutGate();
    TestNoPromptOverTheGate();
    TestPumpLeavesKeysToTheGate();
    TestGateRaisedDuringThePrompt();
    TestGateRaisedBeforeVerify();
    return ::duetos_host_test::finish_main("broker_prompt_gate");
}
