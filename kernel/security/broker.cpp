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
#include "drivers/input/ps2kbd.h"
#include "drivers/video/console.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/widget.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "security/event_ring.h"
#include "security/grace.h"
#include "security/rbac.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"
#include "util/types.h"

namespace duetos::security
{

using duetos::core::AuthCurrentUserName;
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

constexpr u32 kPwBufSize = 64;

// Forward declarations — the deferred-prompt state is defined below
// the inline prompt functions, but RunPrompt selects between the two
// paths.
extern u64 g_kbd_reader_tid;
bool RunPromptDeferred(const char* reason, const char* origin, char* out_pw, u32 buf_size);

bool DefaultPromptCli(const char* reason, const char* origin, char* out_pw, u32 out_pw_cap)
{
    using namespace duetos::drivers::video;
    if (origin != nullptr && origin[0] != '\0')
    {
        ConsoleWrite("[elevate] requested from ");
        ConsoleWrite(origin);
        ConsoleWrite("\n");
    }
    ConsoleWrite("[elevate] password required for ");
    ConsoleWrite(reason != nullptr ? reason : "(unknown)");
    ConsoleWrite(" (esc to cancel): ");

    u32 pos = 0;
    for (;;)
    {
        const auto ev = duetos::drivers::input::Ps2KeyboardReadEvent();
        if (ev.is_release)
            continue;
        if (ev.code == duetos::drivers::input::kKeyEsc)
        {
            ConsoleWrite("\n[elevate] cancelled\n");
            return false;
        }
        if (ev.code == duetos::drivers::input::kKeyEnter)
        {
            ConsoleWrite("\n");
            if (pos < out_pw_cap)
                out_pw[pos] = '\0';
            else
                out_pw[out_pw_cap - 1] = '\0';
            return true;
        }
        if (ev.code == duetos::drivers::input::kKeyBackspace)
        {
            if (pos > 0)
                --pos;
            continue;
        }
        if (ev.code >= 0x20 && ev.code <= 0x7E && pos + 1 < out_pw_cap)
        {
            out_pw[pos++] = static_cast<char>(ev.code);
            // Echo a single mask char so the user sees they typed.
            ConsoleWrite("*");
        }
    }
}

bool DefaultPromptGui(const char* reason, const char* origin, char* out_pw, u32 out_pw_cap)
{
    using namespace duetos::drivers::video;

    // Centered modal panel — same draw discipline as the boot login.
    // Lives above the desktop but below the cursor; the compositor's
    // existing repaint flow renders other windows normally on eithe
    // side of each keypress (we re-take the lock per repaint).

    const auto fb = FramebufferGet();
    const u32 panel_w = 380;
    const u32 panel_h = 130;
    const u32 px = (fb.width > panel_w) ? (fb.width - panel_w) / 2 : 0;
    const u32 py = (fb.height > panel_h) ? (fb.height - panel_h) / 2 : 0;

    constexpr u32 kPanelBg = 0x00181820;
    constexpr u32 kPanelBorder = 0x00808090;
    constexpr u32 kTitleBg = 0x00282838;
    constexpr u32 kFieldBg = 0x00101018;
    constexpr u32 kText = 0x00E0E0E8;
    constexpr u32 kAccent = 0x0070C0FF;

    auto Repaint = [&](const char* mask_text)
    {
        CompositorLock();
        FramebufferFillRect(px, py, panel_w, panel_h, kPanelBg);
        FramebufferFillRect(px, py, panel_w, 1, kPanelBorder);
        FramebufferFillRect(px, py + panel_h - 1, panel_w, 1, kPanelBorder);
        FramebufferFillRect(px, py, 1, panel_h, kPanelBorder);
        FramebufferFillRect(px + panel_w - 1, py, 1, panel_h, kPanelBorder);
        FramebufferFillRect(px + 1, py + 1, panel_w - 2, 18, kTitleBg);
        FramebufferDrawString(px + 8, py + 4, "ELEVATE PRIVILEGES", kAccent, kTitleBg);
        FramebufferDrawString(px + 12, py + 32, "PASSWORD FOR:", kText, kPanelBg);
        FramebufferDrawString(px + 12, py + 44, reason != nullptr ? reason : "(unknown)", kAccent, kPanelBg);
        // Which console asked: the answer typed here grants that console.
        if (origin != nullptr && origin[0] != '\0')
        {
            FramebufferDrawString(px + 12, py + 56, "FROM:", kText, kPanelBg);
            FramebufferDrawString(px + 60, py + 56, origin, kAccent, kPanelBg);
        }
        FramebufferFillRect(px + 12, py + 70, panel_w - 24, 20, kFieldBg);
        FramebufferDrawString(px + 16, py + 75, mask_text, kText, kFieldBg);
        FramebufferDrawString(px + 12, py + 100, "[ENTER] OK    [ESC] CANCEL", kText, kPanelBg);
        CompositorUnlock();
    };

    char mask[kPwBufSize] = {};
    Repaint(mask);

    u32 pos = 0;
    for (;;)
    {
        const auto ev = duetos::drivers::input::Ps2KeyboardReadEvent();
        if (ev.is_release)
            continue;
        if (ev.code == duetos::drivers::input::kKeyEsc)
        {
            // Repaint without modal — desktop compose runs on next
            // input-loop iteration in main.cpp; force a no-op repaint
            // by drawing the panel area back as transparent isn't
            // safe (we'd race the compositor). Easier: leave the
            // panel; the next compositor recompose triggered by the
            // kbd reader's normal flow will clear it. v0 accepts
            // the brief flash.
            return false;
        }
        if (ev.code == duetos::drivers::input::kKeyEnter)
        {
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
                mask[pos] = '\0';
                Repaint(mask);
            }
            continue;
        }
        if (ev.code >= 0x20 && ev.code <= 0x7E && pos + 1 < out_pw_cap)
        {
            out_pw[pos++] = static_cast<char>(ev.code);
            if (pos < kPwBufSize)
            {
                mask[pos - 1] = '*';
                mask[pos] = '\0';
            }
            Repaint(mask);
        }
    }
}

bool RunPrompt(const char* reason, const char* origin, char* out_pw, u32 cap)
{
    if (g_prompt_hook != nullptr)
        return g_prompt_hook(reason, out_pw, cap);
    // Path selection — see deferred-prompt state below.
    //   * On the kbd-reader thread: Ps2KeyboardReadEvent is safe;
    //     run the prompt UI inline (TTY or GUI based on display mode).
    //   * Anywhere else: post to the deferred slot and block.
    const u64 kbd_tid = g_kbd_reader_tid;
    if (kbd_tid != 0 && duetos::sched::CurrentTaskId() != kbd_tid)
        return RunPromptDeferred(reason, origin, out_pw, cap);
    if (duetos::drivers::video::GetDisplayMode() == duetos::drivers::video::DisplayMode::Tty)
        return DefaultPromptCli(reason, origin, out_pw, cap);
    return DefaultPromptGui(reason, origin, out_pw, cap);
}

void ZeroBuf(char* buf, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        buf[i] = 0;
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
// arch::Cli/Sti — same discipline as Process::StdinRing
// (kernel/proc/process.cpp).
// --------------------------------------------------------------------

constexpr u32 kDeferredReasonMax = 48;
constexpr u32 kDeferredOriginMax = 32;
constexpr u32 kDeferredPasswordMax = kPwBufSize;

struct DeferredSlot
{
    bool busy;
    bool completed;
    bool result_ok;
    char reason[kDeferredReasonMax];
    char origin[kDeferredOriginMax]; // "" when the request named no origin
    char password[kDeferredPasswordMax];
};

constinit duetos::sync::SpinLock g_deferred_lock{};
constinit u64 g_deferred_seq = 0;
DeferredSlot g_deferred{};
duetos::sched::WaitQueue g_deferred_waiters{};
u64 g_kbd_reader_tid = 0;

bool RunPromptDeferred(const char* reason, const char* origin, char* out_pw, u32 buf_size)
{
    if (out_pw == nullptr || buf_size == 0)
        return false;

    // Single-flight: a second concurrent request fails fast.
    {
        duetos::sync::SpinLockGuard guard(g_deferred_lock);
        if (g_deferred.busy)
            return false;
        g_deferred.busy = true;
        g_deferred.completed = false;
        g_deferred.result_ok = false;
        StrCopyBounded(g_deferred.reason, reason, sizeof(g_deferred.reason));
        StrCopyBounded(g_deferred.origin, origin, sizeof(g_deferred.origin));
        ZeroBuf(g_deferred.password, sizeof(g_deferred.password));
        __atomic_store_n(&g_deferred_seq, g_deferred_seq + 1, __ATOMIC_RELEASE);
    }

    // Wake the kbd reader if it's currently blocked on the input
    // ring. kKeyNone is the modifier-only sentinel the reade
    // already tolerates as a no-op, so injecting it costs nothing
    // when the pump path has nothing to do.
    duetos::drivers::input::KeyEvent wake{};
    wake.code = duetos::drivers::input::kKeyNone;
    wake.is_release = false;
    duetos::drivers::input::KeyboardInjectEvent(wake);

    // Block on the wait queue using an atomic sequence handoff. The
    // kbd-reader pump fills in result_ok + password, sets completed =
    // true, advances g_deferred_seq under g_deferred_lock, and wakes
    // us after dropping the lock.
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
                ZeroBuf(g_deferred.password, sizeof(g_deferred.password));
                g_deferred.busy = false;
                g_deferred.completed = false;
                g_deferred.result_ok = false;
                __atomic_store_n(&g_deferred_seq, g_deferred_seq + 1, __ATOMIC_RELEASE);
                return ok;
            }
            observed_seq = __atomic_load_n(&g_deferred_seq, __ATOMIC_ACQUIRE);
        }
        (void)duetos::sched::WaitQueueBlockIfSequenceUnchanged(&g_deferred_waiters, &g_deferred_seq, observed_seq);
    }
}

} // namespace

void BrokerSetKbdReaderTid(u64 tid)
{
    __atomic_store_n(&g_kbd_reader_tid, tid, __ATOMIC_RELEASE);
}

bool BrokerKbdReaderPumpDeferred()
{
    char reason_local[kDeferredReasonMax] = {};
    char origin_local[kDeferredOriginMax] = {};
    {
        duetos::sync::SpinLockGuard guard(g_deferred_lock);
        if (!g_deferred.busy || g_deferred.completed)
            return false;
        // Snapshot reason + origin so we can release g_deferred_lock across the prompt UI.
        StrCopyBounded(reason_local, g_deferred.reason, sizeof(reason_local));
        StrCopyBounded(origin_local, g_deferred.origin, sizeof(origin_local));
    }

    // Run the prompt — we're the legal Ps2KeyboardReadEvent consumer.
    char pw_local[kPwBufSize] = {};
    const bool ok = RunPrompt(reason_local, origin_local, pw_local, sizeof(pw_local));

    // Hand the result back to the waiter.
    {
        duetos::sync::SpinLockGuard guard(g_deferred_lock);
        if (g_deferred.busy && !g_deferred.completed)
        {
            if (ok)
                StrCopyBounded(g_deferred.password, pw_local, sizeof(g_deferred.password));
            g_deferred.result_ok = ok;
            g_deferred.completed = true;
            __atomic_store_n(&g_deferred_seq, g_deferred_seq + 1, __ATOMIC_RELEASE);
        }
    }
    ZeroBuf(pw_local, sizeof(pw_local));
    duetos::sched::WaitQueueWakeOne(&g_deferred_waiters);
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
    if (!AuthIsAuthenticated())
        return BrokerOutcome::NoSession;

    // Fast path: authority is already effective, or cached metadata
    // can re-publish the original still-live Process lease.
    if (ProcessHasCap(req.proc, req.cap) || GraceCacheTryGrant(req.proc, req.cap))
    {
        return BrokerOutcome::Granted;
    }

    // Role gate. The signed-in user's roles decide whether this cap
    // is even reachable — a typed password against a role-less
    // account does NOT grant.
    const char* user = AuthCurrentUserName();
    RoleId role = kRbacRoleInvalid;
    u32 grace = kRbacDefaultGraceSeconds;
    if (!RbacResolveElevation(user, req.cap, &role, &grace))
    {
        KLOG_WARN("broker", "elevation denied: role gate refused");
        return BrokerOutcome::Denied;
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
        ZeroBuf(pw, sizeof(pw));
        const bool got = RunPrompt(req.reason != nullptr ? req.reason : CapName(req.cap), req.origin, pw, sizeof(pw));
        if (!got)
        {
            ZeroBuf(pw, sizeof(pw));
            return BrokerOutcome::Cancelled;
        }
        if (AuthVerify(user, pw))
        {
            ZeroBuf(pw, sizeof(pw));
            // Publish a positive-duration Process lease and retain
            // only enough cache metadata to reuse its original deadline.
            if (!GraceCacheGrantLease(req.proc, req.cap, grace))
            {
                return (ProcessCapCeilingSnapshot(req.proc).bits & bit) == 0 ? BrokerOutcome::CeilingDenied
                                                                             : BrokerOutcome::NoLease;
            }
            KLOG_WARN("broker", "elevation granted");
            return BrokerOutcome::Granted;
        }
        KLOG_WARN("broker", "elevation: bad password");
    }
    ZeroBuf(pw, sizeof(pw));
    return BrokerOutcome::BadPassword;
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

    if (!duetos::core::AuthorizationRelease(&synth.authorization))
        Panic("broker", "self-test: synthetic authorization release failed");

    arch::SerialWrite("[broker] self-test: PASS\n");
}

} // namespace duetos::security
