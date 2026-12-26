// Deep-pass wave 3, lane w3s-e2 (E-S4 history half, E-S24).
//
// Covers, compiled verbatim from the kernel sources via
// host_kernel_function():
//   kernel/shell/shell.cpp             LiveSessionView, ShellHistorySecureWipe,
//                                      ShellHistoryPrev, ShellHistoryNext,
//                                      LoadFallbackOriginLocked,
//                                      ShellActiveSession, ShellSwitchSession,
//                                      ShellSubmit, ShellFeedChar,
//                                      ShellSerialEditBegin/End,
//                                      ShellInterruptLine
//   kernel/shell/shell_live_update.cpp SubcmdCheckpointList,
//                                      SubcmdCheckpointVerify (+ ParseU32,
//                                      CheckpointStateName)
// against the real kernel/drivers/video/console_mux.cpp.
//
// E-S4: logout left the command history ring intact (and `clearhist`
// only reset the counters), so the next user's `history`, `!N` or
// arrow-up recall read the previous user's lines, including any that
// slipped past the secret filter. ShellHistorySecureWipe must zero the
// live ring AND every console session's saved ring (ShellMuxSaveLive
// copies the live ring into the outgoing session on each switch). The
// CmdLogout call site is covered in test_auth_snapshot_as.cpp.
//
// E-S24: `checkpoint list` / `checkpoint verify` ran for any shell user.
// Verify builds a SyscallCallerAuth with caller_pid = the session's pid
// and service-control authority, which skips the syscall's cross-pid
// NOT-FOUND masking. Both must refuse a non-admin before touching the
// registry or the syscall engine.
#include "host_test_helper.h"

// In-hold injection seam: shell_internal.h compiles DUETOS_SHELL_HOLD_POINT to
// nothing unless a host test defines it first. W3HoldPoint is declared below,
// before the extracted bodies that expand the macro.
#define DUETOS_SHELL_HOLD_POINT(point) ::W3HoldPoint(point)

#include "core/sys_checkpoint_livepatch.h"
#include "drivers/input/input_source.h"
#include "drivers/video/clipboard_utf8.h"
#include "drivers/video/console_mux.h"
#include "drivers/video/widget.h"
#include "proc/checkpoint_io.h"
#include "security/auth.h"
#include "security/login.h"
#include "shell/shell.h"
#include "shell/shell_internal.h"
#include "shell/shell_interrupt.h"
#include "shell/shell_secret_line.h"
#include "sync/spinlock.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>

#define KLOG_INFO_V(...) ((void)0)
#define KLOG_DEBUG(...) ((void)0)

// ---------------------------------------------------------------------------
// In-hold hook: fires `g_w3_hold_fn` once, at the armed ShellHoldPoint, with
// g_history_lock held. Every reached point is recorded so a test can prove
// the points it arms are really executed.
// ---------------------------------------------------------------------------
namespace
{
using HoldHookFn = void (*)();
constexpr duetos::u32 kW3HoldDisarmed = ~duetos::u32{0};
std::atomic<duetos::u32> g_w3_hold_arm{kW3HoldDisarmed};
std::atomic<HoldHookFn> g_w3_hold_fn{nullptr};
std::atomic<duetos::u32> g_w3_hold_seen{0};
} // namespace

void W3HoldPoint(duetos::core::shell::internal::ShellHoldPoint point)
{
    // The feeder-edit points sit inside g_input_lock, not inside a
    // g_history_lock hold: they belong to test_lg_shell_input_lock.cpp.
    if (point == duetos::core::shell::internal::ShellHoldPoint::FeedLenRead ||
        point == duetos::core::shell::internal::ShellHoldPoint::BackspaceLenRead)
    {
        return;
    }
    const duetos::u32 p = static_cast<duetos::u32>(point);
    g_w3_hold_seen.fetch_or(duetos::u32{1} << p, std::memory_order_relaxed);
    if (g_w3_hold_arm.load(std::memory_order_acquire) != p)
    {
        return;
    }
    g_w3_hold_arm.store(kW3HoldDisarmed, std::memory_order_release);
    HoldHookFn fn = g_w3_hold_fn.exchange(nullptr, std::memory_order_acq_rel);
    if (fn != nullptr)
    {
        fn();
    }
}

// ---------------------------------------------------------------------------
// Real mutex-backed spinlock for TSan concurrency testing of g_history_lock.
// ---------------------------------------------------------------------------
namespace duetos::sync
{
namespace
{
std::mutex g_w3_spin_mutex;
std::atomic<u32> g_w3_lock_acquires{0};
using UnlockHookFn = void (*)();
std::atomic<UnlockHookFn> g_w3_unlock_once{nullptr};
// Releases to let pass before g_w3_unlock_once fires (0 = the next one).
std::atomic<u32> g_w3_unlock_skip{0};
std::atomic<u32> g_w3_lock_releases{0};
} // namespace

// g_input_lock is a leaf taken inside g_history_lock holds and by the feeders
// the hold hooks inject, so it needs its own mutex; it stays out of the
// acquire / release counters and the unlock hook, which are about
// g_history_lock.
std::mutex g_w3_input_mutex;

IrqFlags SpinLockAcquire(SpinLock& lock)
{
    if (&lock == &duetos::core::shell::internal::g_input_lock)
    {
        g_w3_input_mutex.lock();
        return IrqFlags{0};
    }
    g_w3_spin_mutex.lock();
    g_w3_lock_acquires.fetch_add(1u, std::memory_order_relaxed);
    return IrqFlags{0};
}

void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    if (&lock == &duetos::core::shell::internal::g_input_lock)
    {
        g_w3_input_mutex.unlock();
        return;
    }
    g_w3_spin_mutex.unlock();
    g_w3_lock_releases.fetch_add(1u, std::memory_order_relaxed);
    if (g_w3_unlock_once.load(std::memory_order_acquire) == nullptr)
    {
        return;
    }
    if (g_w3_unlock_skip.load(std::memory_order_acquire) != 0u)
    {
        g_w3_unlock_skip.fetch_sub(1u, std::memory_order_acq_rel);
        return;
    }
    UnlockHookFn fn = g_w3_unlock_once.exchange(nullptr, std::memory_order_acq_rel);
    if (fn != nullptr)
    {
        fn();
    }
}
} // namespace duetos::sync

namespace duetos::sched
{
u64 CurrentTaskId()
{
    return 1u;
}
} // namespace duetos::sched

namespace duetos::drivers::video
{
std::atomic<u32> g_w3_console_chars{0};
void ConsoleWriteChar(char)
{
    g_w3_console_chars.fetch_add(1u, std::memory_order_relaxed);
}
bool ConsoleSetActiveSession(ConsoleSessionId)
{
    return true;
}
} // namespace duetos::drivers::video

// ---------------------------------------------------------------------------
// Checkpoint engine stand-ins: a two-slot registry and a recording syscall.
// ---------------------------------------------------------------------------
namespace duetos::core
{
u32 g_w3_lookups = 0;
u32 g_w3_summaries = 0;
u32 g_w3_ops = 0;
SyscallCallerAuth g_w3_last_auth{};

void CheckpointGetRegistrySummary(CheckpointRegistrySummary* out)
{
    ++g_w3_summaries;
    *out = CheckpointRegistrySummary{};
    out->live_count = 1u;
}

bool CheckpointLookupSlot(u32 slot_id, CheckpointSessionSlotView* out)
{
    ++g_w3_lookups;
    *out = CheckpointSessionSlotView{};
    if (slot_id != 1u)
    {
        return false;
    }
    out->live = true;
    out->slot = 1u;
    out->generation = 3u;
    out->pid = 77u; // another user's process
    out->state = proc::checkpoint::CheckpointSessionState::Committed;
    std::strcpy(out->base_path, "/tmp/victim.ckpt");
    return true;
}

i64 SysCheckpointOpExecute(CheckpointOp, SyscallCallerAuth* auth, CheckpointOpRequest* req, const UserMemCopyOps*)
{
    ++g_w3_ops;
    g_w3_last_auth = *auth;
    req->status = 0u;
    req->target_pid = 77u;
    return 0;
}

// One-task binding table: ShellSubmit binds Serial around a COM1 line, and
// Dispatch (below) records the channel the line actually ran on.
bool g_w3_bound = false;
AuthChannel g_w3_bound_channel = AuthChannel::Local;
// L07: the next bind fails (per-task channel table full).
bool g_w3_bind_fails = false;

AuthChannel AuthTaskChannelOr(u64, AuthChannel fallback)
{
    return g_w3_bound ? g_w3_bound_channel : fallback;
}
bool AuthTaskChannelBind(u64, AuthChannel channel)
{
    if (g_w3_bind_fails)
    {
        return false;
    }
    g_w3_bound = true;
    g_w3_bound_channel = channel;
    return true;
}
void AuthTaskChannelUnbind(u64)
{
    g_w3_bound = false;
    g_w3_bound_channel = AuthChannel::Local;
}
} // namespace duetos::core

namespace duetos::proc::checkpoint
{
const char* CheckpointIoStatusName(CheckpointIoStatus)
{
    return "Ok";
}
} // namespace duetos::proc::checkpoint

// ---------------------------------------------------------------------------
// Shell surface the extracted bodies use: console capture + an admin switch.
// ---------------------------------------------------------------------------
namespace duetos::core::shell::internal
{
std::string g_w3_console;
bool g_w3_admin = false;
u32 g_w3_admin_checks = 0;
i32 g_w3_exit = 0;
u32 g_w3_dispatch_calls = 0;
u32 g_w3_local_dispatches = 0;
// Local dispatches of a line holding COM1-typed text ("com1" marks it in
// these tests): the failure every serial-mark race test guards against.
u32 g_w3_local_com1_dispatches = 0;
// L07: Local dispatches of a line holding text a Remote (drsh desktop) line
// typed ("drsh" marks it in these tests).
u32 g_w3_local_drsh_dispatches = 0;
std::string g_w3_last_dispatched;
duetos::core::AuthChannel g_w3_last_dispatch_channel = duetos::core::AuthChannel::Local;

void ConsoleWrite(const char* s)
{
    g_w3_console += s;
}
void ConsoleWriteln(const char* s)
{
    g_w3_console += s;
    g_w3_console += '\n';
}
void ConsoleWriteChar(char c)
{
    g_w3_console += c;
}
void WriteU64Dec(u64 v)
{
    g_w3_console += std::to_string(v);
}
void WriteU64Hex(u64 v, u32)
{
    g_w3_console += std::to_string(v);
}
// What the running command does about Ctrl+C: nothing, poll it, or get one from another task first.
enum class W3Run
{
    Ignores,
    Polls,
    Interrupted,
};
W3Run g_w3_run = W3Run::Ignores;
bool g_w3_run_stopped = false;

void Dispatch(char* line)
{
    if (g_w3_run == W3Run::Interrupted)
        duetos::core::ShellInterrupt();
    if (g_w3_run != W3Run::Ignores)
        g_w3_run_stopped = duetos::core::ShellInterruptRequested();
    ++g_w3_dispatch_calls;
    g_w3_last_dispatched = (line != nullptr) ? line : "";
    g_w3_last_dispatch_channel = duetos::core::AuthTaskChannelOr(1u, duetos::core::AuthChannel::Local);
    if (g_w3_last_dispatch_channel == duetos::core::AuthChannel::Local)
    {
        ++g_w3_local_dispatches;
        if (g_w3_last_dispatched.find("com1") != std::string::npos)
        {
            ++g_w3_local_com1_dispatches;
        }
        if (g_w3_last_dispatched.find("drsh") != std::string::npos)
        {
            ++g_w3_local_drsh_dispatches;
        }
    }
}
void Prompt() {}
// RequireAdmin's contract (shell_security.cpp): false + a DENIED line for a
// non-admin line, true for an admin one.
bool RequireAdmin(const char* cmd)
{
    ++g_w3_admin_checks;
    if (!g_w3_admin)
    {
        g_w3_console += cmd;
        g_w3_console += ": DENIED\n";
        ShellSetExit(1);
    }
    return g_w3_admin;
}

#include "w3s_e2_parse_u32.inc"
#include "w3s_e2_checkpoint_state_name.inc"
#include "w3s_e2_checkpoint_list.inc"
#include "w3s_e2_checkpoint_verify.inc"
} // namespace duetos::core::shell::internal

namespace duetos::drivers::video
{
void ConsoleWriteln(const char* s) // shell_interrupt.cpp's "^C"
{
    duetos::core::shell::internal::ConsoleWriteln(s);
}
} // namespace duetos::drivers::video

// ---------------------------------------------------------------------------
// The live shell state ShellHistorySecureWipe reaches through LiveSessionView
// (real g_history*, g_history_lock, and HistoryOrigin* from shell_state.cpp).
// ---------------------------------------------------------------------------
namespace duetos::core
{
using namespace shell::internal;
duetos::drivers::video::ConsoleSessionId g_shell_session = duetos::drivers::video::kConsoleSessionDefault;
bool g_redraw_suppressed = false;
bool g_line_from_serial = false;
u32 g_serial_edits = 0;
// L07: the Remote line mark (kernel/shell/shell.cpp).
bool g_line_from_remote = false;
u32 g_remote_edits = 0;
bool g_session_line_remote[kOriginSessions] = {};

#include "w3s_e2_live_session_view.inc"
#include "w3s_e2_history_secure_wipe.inc"
#include "w3s_e2_history_prev.inc"
#include "w3s_e2_history_next.inc"
#include "w3s_e2_load_fallback_origin.inc"
#include "w3s_e2_active_session.inc"
#include "w3s_e2_switch_session.inc"
#include "w3s_e2_submit.inc"
#include "w3s_e2_feed_char.inc"
#include "w3s_e2_serial_edit_begin.inc"
#include "w3s_e2_serial_edit_end.inc"
#include "w3s_e2_interrupt_line.inc"
#include "w3s_e2_backspace.inc"
#include "w3s_e2_remote_edit_begin.inc"
#include "w3s_e2_remote_edit_end.inc"
} // namespace duetos::core

// ---------------------------------------------------------------------------
// L07 fix cycle 6 (smallest addition to this test file): the Terminal PASTE
// path. Real bodies: the clipboard and its origin mark (drivers/video/
// widget.cpp), DesktopInputChannel / DesktopInputLine / CurrentDesktopInputSource
// (security/login.cpp) over this file's one-task channel ledger, and
// TerminalPasteClipboard (core/menu_dispatch.cpp). TerminalFeedChar is a
// stand-in with the kernel-shell routing of apps/terminal.cpp.
// ---------------------------------------------------------------------------
namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
#include "w3s_e2_desktop_input_channel.inc"
#include "w3s_e2_desktop_input_line_ctor.inc"
#include "w3s_e2_desktop_input_line_dtor.inc"
} // namespace duetos::core

namespace duetos::drivers::input
{
#include "w3s_e2_current_desktop_input_source.inc"
} // namespace duetos::drivers::input

namespace duetos::drivers::video
{
// widget.cpp clipboard state.
char g_clipboard[kWindowClipboardMax] = {};
u32 g_clipboard_len = 0;
bool g_clipboard_remote = false;
struct ClipboardHistorySlot
{
    char text[kWindowClipboardMax];
    u32 len;
    bool used;
    bool remote;
};
ClipboardHistorySlot g_clipboard_hist[kWindowClipboardHistoryDepth] = {};
namespace
{
#include "w3s_e2_clipboard_equal.inc"
#include "w3s_e2_clipboard_history_push_front.inc"
#include "w3s_e2_clipboard_store.inc"
} // namespace
#include "w3s_e2_clipboard_set_text.inc"
#include "w3s_e2_clipboard_set_text_untrusted.inc"
#include "w3s_e2_clipboard_is_remote_origin.inc"
#include "w3s_e2_clipboard_clear.inc"
#include "w3s_e2_clipboard_get_text.inc"
#include "w3s_e2_clipboard_history_count.inc"
#include "w3s_e2_clipboard_history_rotate.inc"
} // namespace duetos::drivers::video

namespace duetos::apps::terminal
{
// apps/terminal.cpp TerminalFeedChar, kernel-shell session: a newline submits,
// Backspace / DEL edit, other control bytes are dropped.
bool TerminalFeedChar(char c)
{
    if (c == '\r' || c == '\n')
    {
        duetos::core::ShellSubmit();
        return true;
    }
    if (c == 0x08 || c == 0x7F)
    {
        duetos::core::ShellBackspace();
        return true;
    }
    if (static_cast<duetos::u8>(c) < 0x20)
    {
        return true;
    }
    duetos::core::ShellFeedChar(c);
    return true;
}
} // namespace duetos::apps::terminal

namespace duetos::core
{
#include "w3s_e2_terminal_paste_clipboard.inc"
} // namespace duetos::core

namespace
{
using duetos::u32;
using duetos::u64;
namespace sh = duetos::core::shell::internal;
namespace video = duetos::drivers::video;

void ResetShell(bool admin)
{
    sh::g_w3_console.clear();
    sh::g_w3_admin = admin;
    sh::g_w3_admin_checks = 0;
    sh::ShellSetExit(0);
    duetos::core::g_w3_lookups = 0;
    duetos::core::g_w3_summaries = 0;
    duetos::core::g_w3_ops = 0;
}

bool Has(const std::string& s, const char* needle)
{
    return s.find(needle) != std::string::npos;
}

// E-S24: a guest's list prints no session (pid, path, CRC) and never reads
// the registry; a guest's verify never reaches the syscall engine with the
// forged service-control auth. An admin keeps both.
void TestCheckpointListVerifyAdminOnly()
{
    char cmd[] = "checkpoint";
    char verify_sub[] = "verify";
    char slot[] = "1";
    char* verify_argv[] = {cmd, verify_sub, slot};

    ResetShell(false);
    sh::SubcmdCheckpointList();
    EXPECT_EQ(sh::g_w3_admin_checks, 1u);
    EXPECT_EQ(duetos::core::g_w3_summaries, 0u);
    EXPECT_EQ(duetos::core::g_w3_lookups, 0u);
    EXPECT_FALSE(Has(sh::g_w3_console, "/tmp/victim.ckpt"));
    EXPECT_FALSE(Has(sh::g_w3_console, "pid=77"));
    EXPECT_TRUE(Has(sh::g_w3_console, "CHECKPOINT: DENIED"));

    ResetShell(false);
    sh::SubcmdCheckpointVerify(3u, verify_argv);
    EXPECT_EQ(sh::g_w3_admin_checks, 1u);
    EXPECT_EQ(duetos::core::g_w3_ops, 0u);
    EXPECT_EQ(duetos::core::g_w3_lookups, 0u);
    EXPECT_FALSE(Has(sh::g_w3_console, "verify OK"));
    EXPECT_EQ(sh::ShellLastExit(), 1);

    ResetShell(true);
    sh::SubcmdCheckpointList();
    EXPECT_EQ(duetos::core::g_w3_summaries, 1u);
    EXPECT_TRUE(Has(sh::g_w3_console, "pid=77"));
    EXPECT_TRUE(Has(sh::g_w3_console, "path=/tmp/victim.ckpt"));

    ResetShell(true);
    sh::SubcmdCheckpointVerify(3u, verify_argv);
    EXPECT_EQ(duetos::core::g_w3_ops, 1u);
    EXPECT_EQ(duetos::core::g_w3_last_auth.caller_pid, u64{77});
    EXPECT_TRUE(Has(sh::g_w3_console, "verify OK slot=1"));
}

bool AllZero(const void* p, u64 n)
{
    const auto* b = static_cast<const unsigned char*>(p);
    for (u64 i = 0; i < n; ++i)
    {
        if (b[i] != 0u)
        {
            return false;
        }
    }
    return true;
}

void FillRing(char (*ring)[video::kMuxLineEditCap], const char* line)
{
    for (u32 h = 0; h < video::kMuxHistoryDepth; ++h)
    {
        std::strcpy(ring[h], line);
    }
}

// E-S4: the wipe zeroes every byte of the live ring, the live edit buffer
// (including a line recalled via ShellHistoryPrev), every open session's saved
// ring and saved edit_buf, g_line_from_serial, and every session's parked
// serial-origin marks.
void TestHistorySecureWipeAllSessions()
{
    using namespace duetos::core;
    EXPECT_EQ(g_history_lock.class_id, duetos::sync::kLockClassShellHistory);

    video::ConsoleMuxReset();
    g_shell_session = video::kConsoleSessionDefault;
    ShellHistorySecureWipe();

    const video::ConsoleSessionId s1 = video::ConsoleMuxCreateSession("w3-a");
    const video::ConsoleSessionId s2 = video::ConsoleMuxCreateSession("w3-b");
    EXPECT_NE(s1, video::kConsoleSessionInvalid);
    EXPECT_NE(s2, video::kConsoleSessionInvalid);

    // Session 0: push a serial-origin entry, recall it via Prev into g_input
    // (raising g_line_from_serial), then switch to s1 so session 0's edit_buf
    // and g_session_line_serial[0] are parked.
    HistoryPush("secret-s0-line", /*from_serial=*/true);
    ShellHistoryPrev();
    EXPECT_EQ(g_len, 14u);
    EXPECT_TRUE(std::strcmp(g_input, "secret-s0-line") == 0);
    EXPECT_TRUE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));
    EXPECT_TRUE(ShellSwitchSession(s1));

    // Session s1: push + recall a serial entry, then switch to s2 so s1's
    // edit_buf and g_session_line_serial[s1] are parked.
    HistoryPush("secret-s1-line", /*from_serial=*/true);
    ShellHistoryPrev();
    EXPECT_EQ(g_len, 14u);
    EXPECT_TRUE(std::strcmp(g_input, "secret-s1-line") == 0);
    EXPECT_TRUE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));
    EXPECT_TRUE(ShellSwitchSession(s2));

    // Session s2 (currently live): push + recall a serial entry so g_input
    // holds a live recalled history line right before logout / Ctrl+Alt+K.
    FillRing(g_history, "time passwd admin NewPw --force");
    g_history_head = 3u;
    g_history_count = kHistoryCap;
    g_history_cursor = 0u;
    g_history_serial = 0x5Au;
    HistoryPush("secret-s2-live", /*from_serial=*/true);
    ShellHistoryPrev();
    EXPECT_EQ(g_len, 14u);
    EXPECT_TRUE(std::strcmp(g_input, "secret-s2-live") == 0);
    EXPECT_TRUE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));

    for (const video::ConsoleSessionId sid : {video::kConsoleSessionDefault, s1, s2})
    {
        EXPECT_TRUE(video::ConsoleMuxPushCmdHistory(sid, "su admin hunter2"));
        EXPECT_TRUE(video::ConsoleMuxCmdHistoryCount(sid) > 0u);
    }

    ShellHistorySecureWipe();

    EXPECT_TRUE(AllZero(g_history, sizeof(g_history)));
    EXPECT_EQ(g_history_head, 0u);
    EXPECT_EQ(g_history_count, 0u);
    EXPECT_EQ(g_history_cursor, 0u);
    EXPECT_EQ(g_history_serial, 0u);
    EXPECT_EQ(g_len, 0u);
    EXPECT_TRUE(AllZero(g_input, sizeof(g_input)));
    EXPECT_FALSE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));

    for (const video::ConsoleSessionId sid : {video::kConsoleSessionDefault, s1, s2})
    {
        const video::ConsoleMuxSession* sess = video::ConsoleMuxGetSession(sid);
        EXPECT_TRUE(sess != nullptr);
        if (sess == nullptr)
        {
            continue;
        }
        EXPECT_TRUE(AllZero(sess->history, sizeof(sess->history)));
        EXPECT_EQ(sess->history_count, 0u);
        EXPECT_EQ(sess->history_head, 0u);
        EXPECT_EQ(sess->history_cursor, 0u);
        EXPECT_TRUE(AllZero(sess->edit_buf, sizeof(sess->edit_buf)));
        EXPECT_EQ(sess->edit_len, 0u);
        EXPECT_EQ(video::ConsoleMuxCmdHistoryCount(sid), 0u);
    }

    // Switching to each session after the wipe must restore an empty ring,
    // empty edit buffer, cleared history origin bits, AND cleared
    // g_session_line_serial marks.
    for (const video::ConsoleSessionId sid : {video::kConsoleSessionDefault, s1, s2})
    {
        EXPECT_TRUE(ShellSwitchSession(sid));
        EXPECT_EQ(g_history_count, 0u);
        EXPECT_EQ(g_history_serial, 0u);
        EXPECT_EQ(g_len, 0u);
        EXPECT_TRUE(AllZero(g_input, sizeof(g_input)));
        EXPECT_TRUE(AllZero(g_history, sizeof(g_history)));
        EXPECT_FALSE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));
    }
    {
        duetos::sync::SpinLockGuard guard(g_history_lock);
        EXPECT_FALSE(HistoryOriginFallbackLocked());
    }
}

// LG-auth-store-seal: the console output ring of every open session is wiped with the history (it can echo
// what the ended user typed or read), and closing a slot leaves no residue of its output, line or history.
void TestWipeScrubsConsoleOutputAndClosedSlotResidue()
{
    using namespace duetos::core;
    video::ConsoleMuxReset();
    g_shell_session = video::kConsoleSessionDefault;
    ShellHistorySecureWipe();

    const video::ConsoleSessionId s1 = video::ConsoleMuxCreateSession("lg-a");
    const video::ConsoleSessionId s2 = video::ConsoleMuxCreateSession("lg-b");
    EXPECT_NE(s1, video::kConsoleSessionInvalid);
    EXPECT_NE(s2, video::kConsoleSessionInvalid);
    const char* kSecret = "hunter2-secret-output";
    for (const video::ConsoleSessionId sid : {video::kConsoleSessionDefault, s1, s2})
    {
        EXPECT_TRUE(video::ConsoleMuxWriteSession(sid, kSecret, 21u) == 21u);
        const video::ConsoleMuxSession* sess = video::ConsoleMuxGetSession(sid);
        EXPECT_TRUE(sess != nullptr);
        EXPECT_FALSE(AllZero(sess->out_ring, sizeof(sess->out_ring)));
        EXPECT_TRUE(sess->out_len > 0u);
    }

    ShellHistorySecureWipe();
    for (const video::ConsoleSessionId sid : {video::kConsoleSessionDefault, s1, s2})
    {
        const video::ConsoleMuxSession* sess = video::ConsoleMuxGetSession(sid);
        EXPECT_TRUE(sess != nullptr);
        EXPECT_TRUE(AllZero(sess->out_ring, sizeof(sess->out_ring)));
        EXPECT_EQ(sess->out_len, 0u);
        EXPECT_EQ(sess->out_head, 0u);
    }

    // Closed slot: hold the pointer across the close (slots are static storage).
    EXPECT_TRUE(video::ConsoleMuxWriteSession(s1, kSecret, 21u) == 21u);
    EXPECT_TRUE(video::ConsoleMuxPushCmdHistory(s1, "su admin hunter2"));
    EXPECT_TRUE(video::ConsoleMuxSetEditBuffer(s1, "half-typed-secret", 17u));
    const video::ConsoleMuxSession* slot = video::ConsoleMuxGetSession(s1);
    EXPECT_TRUE(slot != nullptr);
    EXPECT_TRUE(video::ConsoleMuxCloseSession(s1));
    EXPECT_TRUE(AllZero(slot->out_ring, sizeof(slot->out_ring)));
    EXPECT_TRUE(AllZero(slot->edit_buf, sizeof(slot->edit_buf)));
    EXPECT_TRUE(AllZero(slot->history, sizeof(slot->history)));
    EXPECT_TRUE(AllZero(slot->name, sizeof(slot->name)));
}

// Review5 follow-up: an in-flight ShellSubmit that copied g_input before
// ShellHistorySecureWipe must NOT push the pre-wipe line into the new
// session's ring once the wipe bumps g_history_wipe_gen.
void TestSubmitRacingWipeDoesNotPush()
{
    using namespace duetos::core;
    video::ConsoleMuxReset();
    g_shell_session = video::kConsoleSessionDefault;
    ShellHistorySecureWipe();

    u64 captured_gen = 0;
    {
        duetos::sync::SpinLockGuard guard(g_history_lock);
        captured_gen = g_history_wipe_gen;
    }

    // Matching generation: push succeeds.
    EXPECT_TRUE(HistoryPush("echo before-wipe", /*from_serial=*/true, &captured_gen));
    EXPECT_EQ(g_history_count, 1u);

    // Wipe intervenes before a second in-flight submit pushes its snapshot.
    ShellHistorySecureWipe();
    EXPECT_EQ(g_history_count, 0u);
    EXPECT_FALSE(HistoryPush("echo stale-pre-wipe", /*from_serial=*/true, &captured_gen));
    EXPECT_EQ(g_history_count, 0u);
    EXPECT_EQ(g_history_serial, 0u);
    EXPECT_TRUE(AllZero(g_history, sizeof(g_history)));

    // Drive the real ShellSubmit() path:
    // (1) Without an intervening wipe, ShellSubmit snapshots g_input, clears it,
    //     pushes the line to history, and dispatches it.
    sh::g_w3_dispatch_calls = 0;
    sh::g_w3_local_dispatches = 0;
    sh::g_w3_last_dispatched.clear();
    std::strcpy(g_input, "echo live-submit");
    g_len = 16u;
    __atomic_store_n(&g_line_from_serial, true, __ATOMIC_SEQ_CST);
    ShellSubmit();
    EXPECT_EQ(sh::g_w3_dispatch_calls, 1u);
    EXPECT_TRUE(sh::g_w3_last_dispatched == "echo live-submit");
    EXPECT_EQ(g_len, 0u);
    EXPECT_TRUE(AllZero(g_input, sizeof(g_input)));
    EXPECT_EQ(g_history_count, 1u);
    EXPECT_EQ(g_history_serial, 1u);
    {
        duetos::sync::SpinLockGuard guard(g_history_lock);
        const char* newest = HistoryAt(1);
        EXPECT_TRUE(newest != nullptr && std::strcmp(newest, "echo live-submit") == 0);
    }

    EXPECT_EQ(sh::g_w3_local_dispatches, 0u);
    EXPECT_TRUE(sh::g_w3_last_dispatch_channel == AuthChannel::Serial);
    EXPECT_FALSE(g_w3_bound);

    // (2) Inject ShellHistorySecureWipe() on the exact g_history_lock release
    //     after ShellSubmit() snapshots g_input and submit_wipe_gen, BEFORE
    //     ShellSubmit() calls HistoryPush(..., &submit_wipe_gen). The stale
    //     pre-wipe line must NOT be pushed into the wiped ring (catches passing
    //     nullptr instead of &submit_wipe_gen in shell.cpp), must NOT be
    //     dispatched in the session the wipe started, and above all must not
    //     run as Local: the wipe clears g_line_from_serial, so reading the mark
    //     after the snapshot's lock hold lost the COM1 origin.
    sh::g_w3_dispatch_calls = 0;
    sh::g_w3_local_dispatches = 0;
    std::strcpy(g_input, "echo pre-wipe-real-submit");
    g_len = 25u;
    __atomic_store_n(&g_line_from_serial, true, __ATOMIC_SEQ_CST);
    duetos::sync::g_w3_unlock_once.store(&ShellHistorySecureWipe, std::memory_order_release);
    ShellSubmit();
    EXPECT_EQ(duetos::sync::g_w3_unlock_once.load(std::memory_order_acquire), nullptr);
    EXPECT_EQ(g_len, 0u);
    EXPECT_TRUE(AllZero(g_input, sizeof(g_input)));
    EXPECT_EQ(g_history_count, 0u);
    EXPECT_EQ(g_history_serial, 0u);
    EXPECT_TRUE(AllZero(g_history, sizeof(g_history)));
    EXPECT_EQ(sh::g_w3_dispatch_calls, 0u);
    EXPECT_EQ(sh::g_w3_local_dispatches, 0u);
    EXPECT_FALSE(g_w3_bound);
    EXPECT_FALSE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));
}

// A COM1-typed line racing a wipe at EVERY lock release inside ShellSubmit:
// it never runs as Local, and it runs at all only when the wipe lands after
// the final pre-Dispatch generation check (the wipe is then ordered after the
// line, which keeps its Serial binding). Every earlier wipe drops the line
// (old code dispatched it: as Local at release 0, as stale Serial later).
void TestSerialSubmitRacingWipeNeverRunsLocal()
{
    using namespace duetos::core;
    video::ConsoleMuxReset();
    g_shell_session = video::kConsoleSessionDefault;
    ShellHistorySecureWipe();

    // Count the lock releases of an un-raced COM1 submit.
    sh::g_w3_dispatch_calls = 0;
    std::strcpy(g_input, "echo count-releases");
    g_len = 19u;
    __atomic_store_n(&g_line_from_serial, true, __ATOMIC_SEQ_CST);
    const u32 before = duetos::sync::g_w3_lock_releases.load(std::memory_order_relaxed);
    ShellSubmit();
    const u32 releases = duetos::sync::g_w3_lock_releases.load(std::memory_order_relaxed) - before;
    EXPECT_EQ(sh::g_w3_dispatch_calls, 1u);
    EXPECT_TRUE(releases >= 2u); // snapshot + pre-Dispatch check, at least

    for (u32 k = 0; k < releases; ++k)
    {
        ShellHistorySecureWipe();
        sh::g_w3_dispatch_calls = 0;
        sh::g_w3_local_dispatches = 0;
        std::strcpy(g_input, "echo com1-racing-wipe");
        g_len = 21u;
        __atomic_store_n(&g_line_from_serial, true, __ATOMIC_SEQ_CST);
        duetos::sync::g_w3_unlock_skip.store(k, std::memory_order_release);
        duetos::sync::g_w3_unlock_once.store(&ShellHistorySecureWipe, std::memory_order_release);
        ShellSubmit();
        EXPECT_EQ(duetos::sync::g_w3_unlock_once.load(std::memory_order_acquire), nullptr); // the wipe ran
        EXPECT_EQ(sh::g_w3_local_dispatches, 0u);
        EXPECT_EQ(sh::g_w3_dispatch_calls, (k + 1u == releases) ? 1u : 0u);
        if (sh::g_w3_dispatch_calls != 0u)
        {
            EXPECT_TRUE(sh::g_w3_last_dispatch_channel == AuthChannel::Serial);
        }
        EXPECT_FALSE(g_w3_bound); // the drop path released the binding too
        EXPECT_EQ(g_history_count, 0u);
        EXPECT_TRUE(AllZero(g_history, sizeof(g_history)));
    }
    duetos::sync::g_w3_unlock_skip.store(0u, std::memory_order_release);
}

// A complete COM1 edit (what serial_input.cpp's HandleByte does for each
// printable byte under ShellSerialEditScope).
constexpr const char* kW3SerialAfterIntr = "echo com1-after-intr";
void InjectSerialEdit()
{
    using namespace duetos::core;
    ShellSerialEditBegin();
    for (const char* c = kW3SerialAfterIntr; *c != '\0'; ++c)
    {
        ShellFeedChar(*c);
    }
    ShellSerialEditEnd();
}

// Ctrl+C (ShellInterruptLine) racing a complete COM1 edit at EVERY lock
// release inside it: the edit lands in the fresh line, its serial mark
// survives, and a later local Enter runs it bound as Serial, never as Local.
// Old code cleared the mark unlocked after ReplaceLine's hold, so an edit in
// that gap lost its mark and the local Enter dispatched it as Local.
void TestInterruptRacingSerialEditKeepsMark()
{
    using namespace duetos::core;
    video::ConsoleMuxReset();
    g_shell_session = video::kConsoleSessionDefault;
    ShellHistorySecureWipe();

    // Count the lock releases of an un-raced Ctrl+C on a local line.
    std::strcpy(g_input, "echo local-typed");
    g_len = 16u;
    const u32 before = duetos::sync::g_w3_lock_releases.load(std::memory_order_relaxed);
    ShellInterruptLine();
    const u32 releases = duetos::sync::g_w3_lock_releases.load(std::memory_order_relaxed) - before;
    EXPECT_TRUE(releases >= 1u);
    EXPECT_EQ(g_len, 0u);
    EXPECT_TRUE(AllZero(g_input, sizeof(g_input)));
    EXPECT_TRUE(g_interrupt);
    g_interrupt = false;

    for (u32 k = 0; k < releases; ++k)
    {
        ShellHistorySecureWipe();
        sh::g_w3_dispatch_calls = 0;
        sh::g_w3_local_dispatches = 0;
        sh::g_w3_last_dispatched.clear();
        std::strcpy(g_input, "echo local-typed");
        g_len = 16u;
        duetos::sync::g_w3_unlock_skip.store(k, std::memory_order_release);
        duetos::sync::g_w3_unlock_once.store(&InjectSerialEdit, std::memory_order_release);
        ShellInterruptLine();
        EXPECT_EQ(duetos::sync::g_w3_unlock_once.load(std::memory_order_acquire), nullptr); // the edit ran
        g_interrupt = false;
        // The line now holds COM1 text: it must still carry the serial mark.
        EXPECT_TRUE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));
        // A local Enter (unbound task) submits it: Serial, never Local.
        EXPECT_FALSE(g_w3_bound);
        ShellSubmit();
        EXPECT_EQ(sh::g_w3_local_dispatches, 0u);
        if (sh::g_w3_dispatch_calls != 0u)
        {
            EXPECT_TRUE(sh::g_w3_last_dispatch_channel == AuthChannel::Serial);
            EXPECT_TRUE(sh::g_w3_last_dispatched == kW3SerialAfterIntr);
        }
        EXPECT_FALSE(g_w3_bound);
        EXPECT_FALSE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));
    }
    duetos::sync::g_w3_unlock_skip.store(0u, std::memory_order_release);

    // An edit still open across Ctrl+C re-marks the new line when it ends:
    // over-marking fails safe.
    ShellHistorySecureWipe();
    ShellSerialEditBegin();
    ShellInterruptLine();
    g_interrupt = false;
    ShellSerialEditEnd();
    EXPECT_TRUE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));
    EXPECT_EQ(g_serial_edits, 0u);
    ShellHistorySecureWipe();
    EXPECT_FALSE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));
}

// ---------------------------------------------------------------------------
// COM1 edits never take g_history_lock, so a complete edit can land between
// any two statements INSIDE the holds that drop / take the line and clear its
// mark. The lock-release hook above cannot reach those points; the in-hold
// hook (DUETOS_SHELL_HOLD_POINT) injects InjectSerialEdit (or the End of an
// edit already open across the hold) at each one. In every case COM1 text
// left in the buffer carries the mark, and no local Enter ever runs it as
// Local; a local line may over-mark as Serial, which fails safe.
// ---------------------------------------------------------------------------
using duetos::core::shell::internal::ShellHoldPoint;

constexpr const char* kW3LocalLine = "echo local-typed";
constexpr u32 kW3LocalLen = 16u;
constexpr u32 kW3SerialLen = 20u; // strlen(kW3SerialAfterIntr)

u32 HoldBit(ShellHoldPoint p)
{
    return u32{1} << static_cast<u32>(p);
}

// A clean live line holding local-typed text, no mark, no binding.
void ResetLocalLine()
{
    using namespace duetos::core;
    video::ConsoleMuxReset();
    g_shell_session = video::kConsoleSessionDefault;
    ShellHistorySecureWipe();
    sh::g_w3_dispatch_calls = 0;
    sh::g_w3_local_dispatches = 0;
    sh::g_w3_local_com1_dispatches = 0;
    sh::g_w3_last_dispatched.clear();
    std::strcpy(g_input, kW3LocalLine);
    g_len = kW3LocalLen;
    __atomic_store_n(&g_line_from_serial, false, __ATOMIC_SEQ_CST);
    EXPECT_EQ(g_serial_edits, 0u);
    EXPECT_FALSE(g_w3_bound);
}

void ArmHold(ShellHoldPoint p, HoldHookFn fn = &InjectSerialEdit)
{
    g_w3_hold_fn.store(fn, std::memory_order_release);
    g_w3_hold_arm.store(static_cast<u32>(p), std::memory_order_release);
}

// What the injected edit left in the live line once the raced call returned.
struct LineAfter
{
    u32 len;
    bool mark;
    bool com1_text; // g_input holds exactly the COM1 edit's text
};

void ExpectLineAfter(const LineAfter& want)
{
    using namespace duetos::core;
    EXPECT_EQ(g_w3_hold_fn.load(std::memory_order_acquire), nullptr); // the edit ran
    EXPECT_EQ(g_serial_edits, 0u);
    EXPECT_EQ(g_len, want.len);
    EXPECT_EQ(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST), want.mark);
    // The safety invariant itself: a non-empty line is never unmarked here
    // (every injected edit is COM1).
    if (g_len != 0u)
    {
        EXPECT_TRUE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));
    }
    if (want.com1_text)
    {
        EXPECT_TRUE(std::strcmp(g_input, kW3SerialAfterIntr) == 0);
    }
    else
    {
        EXPECT_TRUE(AllZero(g_input, sizeof(g_input)));
    }
}

// Names the hold point a failing case injected at.
void NoteCaseFailures(int failures_before, const char* fn, ShellHoldPoint point)
{
    if (duetos_host_test::failure_count() != failures_before)
    {
        std::fprintf(stderr, "  ^ %s: COM1 edit injected at hold point %u\n", fn, static_cast<unsigned>(point));
    }
}

// A local Enter (unbound task) on whatever the race left: COM1 text runs as
// Serial or not at all, never as Local; afterwards the line is clean.
void ExpectLocalEnterSafe(bool com1_text_left)
{
    using namespace duetos::core;
    EXPECT_FALSE(g_w3_bound);
    sh::g_w3_dispatch_calls = 0;
    ShellSubmit();
    EXPECT_EQ(sh::g_w3_local_com1_dispatches, 0u);
    EXPECT_EQ(sh::g_w3_dispatch_calls, 1u);
    if (com1_text_left)
    {
        EXPECT_TRUE(sh::g_w3_last_dispatched == kW3SerialAfterIntr);
        EXPECT_TRUE(sh::g_w3_last_dispatch_channel == AuthChannel::Serial);
    }
    EXPECT_FALSE(g_w3_bound);
    EXPECT_EQ(g_len, 0u);
    EXPECT_FALSE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));
}

void TestInterruptInHoldSerialEdit()
{
    using namespace duetos::core;
    // Every point is really executed by an un-raced Ctrl+C.
    ResetLocalLine();
    g_w3_hold_seen.store(0u, std::memory_order_relaxed);
    ShellInterruptLine();
    g_interrupt = false;
    const u32 all = HoldBit(ShellHoldPoint::InterruptHoldStart) | HoldBit(ShellHoldPoint::InterruptMarkCleared) |
                    HoldBit(ShellHoldPoint::InterruptLenDropped) | HoldBit(ShellHoldPoint::InterruptLineZeroed);
    EXPECT_EQ(g_w3_hold_seen.load(std::memory_order_relaxed), all);

    struct Case
    {
        ShellHoldPoint point;
        LineAfter after;
    };
    const Case cases[] = {
        // Before the clear: the edit leaves with the dropped line, mark cleared.
        {ShellHoldPoint::InterruptHoldStart, {0u, false, false}},
        // After the clear, before the drop: text dropped, End over-marks.
        {ShellHoldPoint::InterruptMarkCleared, {0u, true, false}},
        // Between g_len = 0 and the zero: length kept, bytes zeroed, marked.
        {ShellHoldPoint::InterruptLenDropped, {kW3SerialLen, true, false}},
        // After the drop: the edit is the next line, and End marks it.
        {ShellHoldPoint::InterruptLineZeroed, {kW3SerialLen, true, true}},
    };
    for (const Case& c : cases)
    {
        const int failures_before = duetos_host_test::failure_count();
        ResetLocalLine();
        ArmHold(c.point);
        ShellInterruptLine();
        g_interrupt = false;
        ExpectLineAfter(c.after);
        ExpectLocalEnterSafe(c.after.com1_text);
        NoteCaseFailures(failures_before, "ShellInterruptLine", c.point);
    }
}

void TestSubmitInHoldSerialEdit()
{
    using namespace duetos::core;
    ResetLocalLine();
    g_w3_hold_seen.store(0u, std::memory_order_relaxed);
    ShellSubmit();
    const u32 all = HoldBit(ShellHoldPoint::SubmitHoldStart) | HoldBit(ShellHoldPoint::SubmitLineCopied) |
                    HoldBit(ShellHoldPoint::SubmitLenDropped) | HoldBit(ShellHoldPoint::SubmitLineZeroed) |
                    HoldBit(ShellHoldPoint::SubmitEditsRead) | HoldBit(ShellHoldPoint::SubmitMarkTaken) |
                    HoldBit(ShellHoldPoint::SubmitReMarkChecked);
    EXPECT_EQ(g_w3_hold_seen.load(std::memory_order_relaxed), all);
    EXPECT_TRUE(sh::g_w3_last_dispatch_channel == AuthChannel::Local); // un-raced local line stays Local

    struct Case
    {
        ShellHoldPoint point;
        bool submitted_serial; // channel of the line this Enter submitted
        const char* submitted;
        LineAfter after;
    };
    const Case cases[] = {
        // Before the copy: the edit joins the submitted line, which runs Serial.
        {ShellHoldPoint::SubmitHoldStart, true, "echo local-typedecho com1-after-intr", {0u, false, false}},
        // After the copy: its text is dropped; the take consumes End's mark
        // (the local line over-marks as Serial) and nothing is left.
        {ShellHoldPoint::SubmitLineCopied, true, kW3LocalLine, {0u, false, false}},
        // Between g_len = 0 and the zero: the length survives with zeroed
        // bytes; the re-check re-marks it.
        {ShellHoldPoint::SubmitLenDropped, true, kW3LocalLine, {kW3SerialLen, true, false}},
        // After the zero, before the take: the take consumes End's mark, the
        // re-check re-marks the COM1 text it left.
        {ShellHoldPoint::SubmitLineZeroed, true, kW3LocalLine, {kW3SerialLen, true, true}},
        // After the count read, before the take: the same as above.
        {ShellHoldPoint::SubmitEditsRead, true, kW3LocalLine, {kW3SerialLen, true, true}},
        // After the take: the local line stays Local; End (and the re-check)
        // mark the COM1 text.
        {ShellHoldPoint::SubmitMarkTaken, false, kW3LocalLine, {kW3SerialLen, true, true}},
        {ShellHoldPoint::SubmitReMarkChecked, false, kW3LocalLine, {kW3SerialLen, true, true}},
    };
    for (const Case& c : cases)
    {
        const int failures_before = duetos_host_test::failure_count();
        ResetLocalLine();
        ArmHold(c.point);
        ShellSubmit();
        EXPECT_EQ(sh::g_w3_dispatch_calls, 1u);
        EXPECT_TRUE(sh::g_w3_last_dispatched == c.submitted);
        EXPECT_TRUE(sh::g_w3_last_dispatch_channel == (c.submitted_serial ? AuthChannel::Serial : AuthChannel::Local));
        EXPECT_EQ(sh::g_w3_local_com1_dispatches, 0u);
        ExpectLineAfter(c.after);
        ExpectLocalEnterSafe(c.after.com1_text);
        NoteCaseFailures(failures_before, "ShellSubmit", c.point);
    }
}

void TestWipeInHoldSerialEdit()
{
    using namespace duetos::core;
    ResetLocalLine();
    g_w3_hold_seen.store(0u, std::memory_order_relaxed);
    ShellHistorySecureWipe();
    const u32 all = HoldBit(ShellHoldPoint::WipeHoldStart) | HoldBit(ShellHoldPoint::WipeGenBumped) |
                    HoldBit(ShellHoldPoint::WipeMarksCleared) | HoldBit(ShellHoldPoint::WipeOriginsCleared) |
                    HoldBit(ShellHoldPoint::WipeBuffersZeroed);
    EXPECT_EQ(g_w3_hold_seen.load(std::memory_order_relaxed), all);

    struct Case
    {
        ShellHoldPoint point;
        LineAfter after;
    };
    const Case cases[] = {
        // Before the mark clear: the edit is wiped with the line, mark cleared.
        {ShellHoldPoint::WipeHoldStart, {0u, false, false}},
        {ShellHoldPoint::WipeGenBumped, {0u, false, false}},
        // After the clear, before the buffers are zeroed: text wiped, End
        // over-marks the empty line.
        {ShellHoldPoint::WipeMarksCleared, {0u, true, false}},
        {ShellHoldPoint::WipeOriginsCleared, {0u, true, false}},
        // After the zero: the edit is the next line, and End marks it.
        {ShellHoldPoint::WipeBuffersZeroed, {kW3SerialLen, true, true}},
    };
    for (const Case& c : cases)
    {
        const int failures_before = duetos_host_test::failure_count();
        ResetLocalLine();
        HistoryPush("history-before-wipe", /*from_serial=*/true);
        ArmHold(c.point);
        ShellHistorySecureWipe();
        EXPECT_EQ(g_history_count, 0u);
        EXPECT_EQ(g_history_serial, 0u);
        EXPECT_TRUE(AllZero(g_history, sizeof(g_history)));
        ExpectLineAfter(c.after);
        ExpectLocalEnterSafe(c.after.com1_text);
        NoteCaseFailures(failures_before, "ShellHistorySecureWipe", c.point);
    }
}

// An edit split across a clear: ShellSerialEditBegin runs, then a Ctrl+C or a
// history wipe clears the mark, then the edit's chars land and a local Enter
// submits them while the edit is still open; its End lands at each hold
// point inside ShellSubmit. The line holds only COM1 text, so it must run as
// Serial at every point. Taking the mark before reading the open count lost
// the End at SubmitMarkTaken: End marked and decremented between the two, the
// take saw the cleared mark and the count read 0, and the line ran Local.
constexpr const char* kW3SerialSplit = "echo com1-split";

void FeedSerialSplitChars()
{
    using namespace duetos::core;
    for (const char* c = kW3SerialSplit; *c != '\0'; ++c)
    {
        ShellFeedChar(*c);
    }
}

void TestSubmitSplitSerialEditAcrossClear()
{
    using namespace duetos::core;
    const ShellHoldPoint points[] = {
        ShellHoldPoint::SubmitHoldStart,     ShellHoldPoint::SubmitLineCopied, ShellHoldPoint::SubmitLenDropped,
        ShellHoldPoint::SubmitLineZeroed,    ShellHoldPoint::SubmitEditsRead,  ShellHoldPoint::SubmitMarkTaken,
        ShellHoldPoint::SubmitReMarkChecked,
    };
    for (int clear_by_wipe = 0; clear_by_wipe < 2; ++clear_by_wipe)
    {
        for (const ShellHoldPoint point : points)
        {
            const int failures_before = duetos_host_test::failure_count();
            ResetLocalLine();
            ShellSerialEditBegin();
            if (clear_by_wipe != 0)
            {
                ShellHistorySecureWipe();
            }
            else
            {
                ShellInterruptLine();
                g_interrupt = false;
            }
            EXPECT_FALSE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST)); // the clear ran
            EXPECT_EQ(g_serial_edits, 1u);                                        // the edit is still open
            FeedSerialSplitChars();
            ArmHold(point, &ShellSerialEditEnd);
            ShellSubmit();
            EXPECT_EQ(g_w3_hold_fn.load(std::memory_order_acquire), nullptr); // End ran inside the hold
            EXPECT_EQ(g_serial_edits, 0u);
            EXPECT_EQ(sh::g_w3_dispatch_calls, 1u);
            EXPECT_TRUE(sh::g_w3_last_dispatched == kW3SerialSplit);
            EXPECT_TRUE(sh::g_w3_last_dispatch_channel == AuthChannel::Serial);
            EXPECT_EQ(sh::g_w3_local_com1_dispatches, 0u);
            ExpectLocalEnterSafe(false);
            NoteCaseFailures(failures_before,
                             clear_by_wipe != 0 ? "ShellSubmit (split, wipe)" : "ShellSubmit (split, Ctrl+C)", point);
        }
    }
}

// A local Enter (unbound task) on the live line: it must submit `want`, bound
// as Serial when `serial`, and never run COM1 text as Local.
void ExpectLocalEnterRuns(const char* want, bool serial)
{
    using namespace duetos::core;
    EXPECT_FALSE(g_w3_bound);
    sh::g_w3_dispatch_calls = 0;
    ShellSubmit();
    EXPECT_EQ(sh::g_w3_dispatch_calls, 1u);
    EXPECT_TRUE(sh::g_w3_last_dispatched == want);
    EXPECT_TRUE(sh::g_w3_last_dispatch_channel == (serial ? AuthChannel::Serial : AuthChannel::Local));
    EXPECT_EQ(sh::g_w3_local_com1_dispatches, 0u);
    EXPECT_FALSE(g_w3_bound);
}

// ShellSwitchSession swaps the live line for the incoming session's inside
// its g_history_lock hold; a complete COM1 edit can land at any point of it.
// A mark taken before the swap parks with the outgoing line only; a mark
// raised during the swap marks both lines. One take after the swap parked a
// mark raised at SwitchRingSwapped on the outgoing session while the COM1
// text sat in the incoming line, and the next local Enter ran it as Local.
void TestSwitchInHoldSerialEdit()
{
    using namespace duetos::core;
    ResetLocalLine();
    video::ConsoleSessionId s1 = video::ConsoleMuxCreateSession("s1");
    EXPECT_NE(s1, video::kConsoleSessionInvalid);
    g_w3_hold_seen.store(0u, std::memory_order_relaxed);
    EXPECT_TRUE(ShellSwitchSession(s1));
    const u32 all = HoldBit(ShellHoldPoint::SwitchMarkTaken) | HoldBit(ShellHoldPoint::SwitchRingSwapped) |
                    HoldBit(ShellHoldPoint::SwitchEditsRead) | HoldBit(ShellHoldPoint::SwitchMarkRetaken);
    EXPECT_EQ(g_w3_hold_seen.load(std::memory_order_relaxed), all);
    EXPECT_FALSE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST)); // an un-raced local switch stays Local

    struct Case
    {
        ShellHoldPoint point;
        const char* incoming; // the live line once the switch returns
        bool incoming_serial;
        const char* outgoing; // the parked line, back after switching back
        bool outgoing_serial;
    };
    const Case cases[] = {
        // Before the swap: the edit joins the outgoing line, which parks
        // marked; the mark is raised during the hold, so the (empty)
        // incoming line over-marks too.
        {ShellHoldPoint::SwitchMarkTaken, "", true, "echo local-typedecho com1-after-intr", true},
        // After the swap: the edit is the incoming line and must be marked;
        // the outgoing local line over-marks.
        {ShellHoldPoint::SwitchRingSwapped, kW3SerialAfterIntr, true, kW3LocalLine, true},
        // After the open count was read but before the second take: the edit
        // is complete, so the count read 0 and only the second take's own
        // exchange sees the mark. It must still mark BOTH sides; taking the
        // mark before reading the count would leave the outgoing line Local.
        {ShellHoldPoint::SwitchEditsRead, kW3SerialAfterIntr, true, kW3LocalLine, true},
        // After the second take: End's own mark marks the incoming line; the
        // outgoing local line stays Local.
        {ShellHoldPoint::SwitchMarkRetaken, kW3SerialAfterIntr, true, kW3LocalLine, false},
    };
    for (const Case& c : cases)
    {
        const int failures_before = duetos_host_test::failure_count();
        ResetLocalLine();
        s1 = video::ConsoleMuxCreateSession("s1");
        EXPECT_NE(s1, video::kConsoleSessionInvalid);
        ArmHold(c.point);
        EXPECT_TRUE(ShellSwitchSession(s1));
        EXPECT_EQ(g_w3_hold_fn.load(std::memory_order_acquire), nullptr); // the edit ran
        EXPECT_EQ(g_serial_edits, 0u);
        EXPECT_TRUE(std::strcmp(g_input, c.incoming) == 0);
        EXPECT_EQ(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST), c.incoming_serial);
        ExpectLocalEnterRuns(c.incoming, c.incoming_serial);
        EXPECT_TRUE(ShellSwitchSession(video::kConsoleSessionDefault));
        EXPECT_TRUE(std::strcmp(g_input, c.outgoing) == 0);
        EXPECT_EQ(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST), c.outgoing_serial);
        ExpectLocalEnterRuns(c.outgoing, c.outgoing_serial);
        NoteCaseFailures(failures_before, "ShellSwitchSession", c.point);
    }
}

// The outgoing side: an edit begun before a Ctrl+C cleared the mark has its
// chars in the outgoing line when ShellMuxSaveLive parks it, and its End
// lands at each hold point of the switch. The parked line holds only COM1
// text and must come back marked. One take after the swap that never read
// the open count parked it unmarked when End landed after that take.
void TestSwitchSplitSerialEditParksMarked()
{
    using namespace duetos::core;
    const ShellHoldPoint points[] = {
        ShellHoldPoint::SwitchMarkTaken,
        ShellHoldPoint::SwitchRingSwapped,
        ShellHoldPoint::SwitchMarkRetaken,
    };
    for (const ShellHoldPoint point : points)
    {
        const int failures_before = duetos_host_test::failure_count();
        ResetLocalLine();
        const video::ConsoleSessionId s1 = video::ConsoleMuxCreateSession("s1");
        EXPECT_NE(s1, video::kConsoleSessionInvalid);
        ShellSerialEditBegin();
        ShellInterruptLine();
        g_interrupt = false;
        EXPECT_FALSE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST)); // the clear ran
        FeedSerialSplitChars();
        ArmHold(point, &ShellSerialEditEnd);
        EXPECT_TRUE(ShellSwitchSession(s1));
        EXPECT_EQ(g_w3_hold_fn.load(std::memory_order_acquire), nullptr); // End ran inside the hold
        EXPECT_EQ(g_serial_edits, 0u);
        EXPECT_EQ(g_len, 0u); // the incoming line is s1's empty one
        // Whatever the incoming line's mark, a local Enter on it runs nothing
        // COM1-typed as Local.
        ExpectLocalEnterRuns("", __atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));
        EXPECT_TRUE(ShellSwitchSession(video::kConsoleSessionDefault));
        EXPECT_TRUE(std::strcmp(g_input, kW3SerialSplit) == 0);
        EXPECT_TRUE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));
        ExpectLocalEnterRuns(kW3SerialSplit, true);
        NoteCaseFailures(failures_before, "ShellSwitchSession (split)", point);
    }
}

// The no-swap legs of ShellSwitchSession: a switch to a session that is not
// open fails, and a switch to the current session swaps nothing. In both the
// `before || during` restore must put the taken mark back on the live line,
// or a COM1 edit landing in the hold is run as Local by the next local Enter.
void TestSwitchWithoutSwapKeepsSerialMark()
{
    using namespace duetos::core;
    enum class Target
    {
        NotOpen,
        Current,
    };
    const Target targets[] = {Target::NotOpen, Target::Current};
    const ShellHoldPoint points[] = {ShellHoldPoint::SwitchMarkTaken, ShellHoldPoint::SwitchRingSwapped};
    for (const Target target : targets)
    {
        const bool not_open = target == Target::NotOpen;
        const char* name = not_open ? "ShellSwitchSession (not open)" : "ShellSwitchSession (same session)";
        for (int injected = 0; injected < 2; ++injected)
        {
            for (const ShellHoldPoint point : points)
            {
                if (injected == 0 && point != points[0])
                {
                    continue; // one clean run per target
                }
                const int failures_before = duetos_host_test::failure_count();
                ResetLocalLine();
                video::ConsoleSessionId sid = video::kConsoleSessionDefault;
                if (not_open)
                {
                    sid = video::ConsoleMuxCreateSession("gone");
                    EXPECT_NE(sid, video::kConsoleSessionInvalid);
                    EXPECT_TRUE(video::ConsoleMuxCloseSession(sid));
                    EXPECT_FALSE(video::ConsoleMuxIsSessionOpen(sid));
                }
                g_w3_hold_seen.store(0u, std::memory_order_relaxed);
                if (injected != 0)
                {
                    ArmHold(point);
                }
                EXPECT_EQ(ShellSwitchSession(sid), !not_open);
                EXPECT_EQ(g_serial_edits, 0u);
                if (injected == 0)
                {
                    // A clean local line stays Local through the switch.
                    EXPECT_TRUE(std::strcmp(g_input, kW3LocalLine) == 0);
                    EXPECT_FALSE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));
                    ExpectLocalEnterRuns(kW3LocalLine, false);
                }
                else
                {
                    EXPECT_EQ(g_w3_hold_fn.load(std::memory_order_acquire), nullptr); // the edit ran
                    EXPECT_EQ(g_len, kW3LocalLen + kW3SerialLen);
                    EXPECT_TRUE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));
                    ExpectLocalEnterRuns("echo local-typedecho com1-after-intr", true);
                }
                NoteCaseFailures(failures_before, name, point);
            }
        }
    }
}

// Deterministic recall-vs-wipe race proof: when ShellHistorySecureWipe runs
// right after ShellHistoryPrev or ShellHistoryNext copies an entry out of
// g_history (triggered on the exact lock release between copy and apply),
// the stale recall must NOT write g_input, must NOT raise g_line_from_serial,
// and must NOT echo the wiped entry to the console.
void TestRecallRacingWipeDoesNotLand()
{
    using namespace duetos::core;
    video::ConsoleMuxReset();
    g_shell_session = video::kConsoleSessionDefault;
    ShellHistorySecureWipe();

    // (1) ShellHistoryPrev racing ShellHistorySecureWipe.
    HistoryPush("prev-secret-serial", /*from_serial=*/true);
    video::g_w3_console_chars.store(0u, std::memory_order_relaxed);
    duetos::sync::g_w3_unlock_once.store(&ShellHistorySecureWipe, std::memory_order_release);
    ShellHistoryPrev();
    EXPECT_EQ(duetos::sync::g_w3_unlock_once.load(std::memory_order_acquire), nullptr);
    EXPECT_EQ(g_len, 0u);
    EXPECT_TRUE(AllZero(g_input, sizeof(g_input)));
    EXPECT_FALSE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));
    EXPECT_EQ(video::g_w3_console_chars.load(std::memory_order_relaxed), 0u);

    // (2) ShellHistoryNext racing ShellHistorySecureWipe.
    HistoryPush("next-older-serial", /*from_serial=*/true);
    HistoryPush("next-newer-serial", /*from_serial=*/true);
    ShellHistoryPrev();
    ShellHistoryPrev();
    EXPECT_TRUE(std::strcmp(g_input, "next-older-serial") == 0);
    EXPECT_TRUE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));

    video::g_w3_console_chars.store(0u, std::memory_order_relaxed);
    duetos::sync::g_w3_unlock_once.store(&ShellHistorySecureWipe, std::memory_order_release);
    ShellHistoryNext();
    EXPECT_EQ(duetos::sync::g_w3_unlock_once.load(std::memory_order_acquire), nullptr);
    EXPECT_EQ(g_len, 0u);
    EXPECT_TRUE(AllZero(g_input, sizeof(g_input)));
    EXPECT_FALSE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));
    EXPECT_EQ(video::g_w3_console_chars.load(std::memory_order_relaxed), 0u);
}

// Single-lock proof for ShellSwitchSession and ShellActiveSession: ring swap
// and origin-bit switch run in ONE g_history_lock acquisition, so no
// HistoryPush can interleave between them.
void TestMergedSwitchAndFallbackSingleLock()
{
    using namespace duetos::core;
    video::ConsoleMuxReset();
    g_shell_session = video::kConsoleSessionDefault;
    ShellHistorySecureWipe();

    const video::ConsoleSessionId s1 = video::ConsoleMuxCreateSession("s1");
    EXPECT_NE(s1, video::kConsoleSessionInvalid);

    HistoryPush("local-s0", /*from_serial=*/false);
    duetos::sync::g_w3_lock_acquires.store(0u, std::memory_order_relaxed);
    EXPECT_TRUE(ShellSwitchSession(s1));
    EXPECT_EQ(duetos::sync::g_w3_lock_acquires.load(std::memory_order_relaxed), 1u);

    HistoryPush("serial-s1", /*from_serial=*/true);
    __atomic_store_n(&g_line_from_serial, true, __ATOMIC_SEQ_CST);

    duetos::sync::g_w3_lock_acquires.store(0u, std::memory_order_relaxed);
    EXPECT_TRUE(ShellSwitchSession(video::kConsoleSessionDefault));
    EXPECT_EQ(duetos::sync::g_w3_lock_acquires.load(std::memory_order_relaxed), 1u);
    EXPECT_EQ(g_history_serial, 0u);
    EXPECT_FALSE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));

    EXPECT_TRUE(ShellSwitchSession(s1));
    EXPECT_TRUE(g_history_serial != 0u);
    EXPECT_TRUE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));

    // External close of active session s1: ShellActiveSession reloads session 0's
    // ring AND origin marks in ONE lock acquisition.
    EXPECT_TRUE(video::ConsoleMuxCloseSession(s1));
    duetos::sync::g_w3_lock_acquires.store(0u, std::memory_order_relaxed);
    EXPECT_EQ(ShellActiveSession(), video::kConsoleSessionDefault);
    EXPECT_EQ(duetos::sync::g_w3_lock_acquires.load(std::memory_order_relaxed), 1u);
    EXPECT_EQ(g_history_serial, 0u);
}

// Concurrency proof (run under TSan): merged ring+origin switch in
// ShellSwitchSession / ShellActiveSession racing concurrent HistoryPush and
// HistoryRecallInto must never lose the serial-origin bit of a serial entry.
void TestConcurrentSwitchPreservesSerialOrigin()
{
    using namespace duetos::core;
    video::ConsoleMuxReset();
    const video::ConsoleSessionId s1 = video::ConsoleMuxCreateSession("tsan-orig-s1");
    EXPECT_NE(s1, video::kConsoleSessionInvalid);
    g_shell_session = video::kConsoleSessionDefault;
    ShellHistorySecureWipe();

    std::atomic<bool> stop{false};
    constexpr int kIters = 2000;

    std::thread pusher(
        [&]()
        {
            for (int i = 0; i < kIters; ++i)
            {
                char cmd[32];
                const bool serial = (i & 1) != 0;
                std::snprintf(cmd, sizeof(cmd), "%s-%d", serial ? "serial" : "local", i);
                HistoryPush(cmd, serial);
            }
            stop.store(true, std::memory_order_release);
        });

    std::thread switcher(
        [&]()
        {
            video::ConsoleSessionId next = s1;
            while (!stop.load(std::memory_order_acquire))
            {
                (void)ShellSwitchSession(next);
                (void)ShellActiveSession();
                next = (next == s1) ? video::kConsoleSessionDefault : s1;
            }
        });

    std::thread verifier(
        [&]()
        {
            char out[kInputMax];
            while (!stop.load(std::memory_order_acquire))
            {
                bool from_serial = false;
                if (HistoryRecallInto("!!", out, sizeof(out), &from_serial) == HistoryRecallResult::Expanded)
                {
                    if (std::strncmp(out, "serial-", 7) == 0)
                    {
                        EXPECT_TRUE(from_serial);
                    }
                    else if (std::strncmp(out, "local-", 6) == 0)
                    {
                        EXPECT_FALSE(from_serial);
                    }
                }
            }
        });

    pusher.join();
    switcher.join();
    verifier.join();
    ShellHistorySecureWipe();
}

// Concurrency proof (run under TSan): ShellHistorySecureWipe called from the
// UI/compositor task (desktop logout, Ctrl+Alt+K) racing concurrent shell
// HistoryPush, HistoryRecallInto, ShellHistoryPrev/Next, and
// ShellSwitchSession/ShellActiveSession must have zero data races and leave
// every byte and counter zeroed after the final wipe.
void TestConcurrentHistoryPushRecallSwitchAndWipe()
{
    using namespace duetos::core;
    video::ConsoleMuxReset();
    const video::ConsoleSessionId s1 = video::ConsoleMuxCreateSession("tsan-s1");
    EXPECT_NE(s1, video::kConsoleSessionInvalid);
    g_shell_session = video::kConsoleSessionDefault;
    ShellHistorySecureWipe();

    std::atomic<bool> stop{false};
    constexpr int kIters = 2000;

    std::thread pusher(
        [&]()
        {
            for (int i = 0; i < kIters; ++i)
            {
                char cmd[32];
                std::snprintf(cmd, sizeof(cmd), "echo job-%d", i);
                HistoryPush(cmd, (i & 1) != 0);
                HistoryResetCursor();
            }
            stop.store(true, std::memory_order_release);
        });

    std::thread recaller(
        [&]()
        {
            char out[kInputMax];
            while (!stop.load(std::memory_order_acquire))
            {
                bool from_serial = false;
                const HistoryRecallResult r = HistoryRecallInto("!!", out, sizeof(out), &from_serial);
                if (r == HistoryRecallResult::Expanded)
                {
                    EXPECT_TRUE(out[0] != '\0');
                }
                (void)HistoryRecallInto("!1", out, sizeof(out), &from_serial);
            }
        });

    std::thread arrow_recaller(
        [&]()
        {
            while (!stop.load(std::memory_order_acquire))
            {
                ShellHistoryPrev();
                ShellHistoryPrev();
                ShellHistoryNext();
                ShellHistoryNext();
            }
        });

    std::thread switcher(
        [&]()
        {
            video::ConsoleSessionId next = s1;
            while (!stop.load(std::memory_order_acquire))
            {
                (void)ShellSwitchSession(next);
                (void)ShellActiveSession();
                next = (next == s1) ? video::kConsoleSessionDefault : s1;
            }
        });

    std::thread wiper(
        [&]()
        {
            while (!stop.load(std::memory_order_acquire))
            {
                ShellHistorySecureWipe();
                // Each wipe zeroes ~32 KiB via VolatileZero under g_history_lock +
                // ConsoleMux's MuxLock; under TSan, immediate re-lock lets Linux
                // futex barging starve pusher's 2000-iter termination loop for 25+ min.
                std::this_thread::sleep_for(std::chrono::microseconds(50));
            }
        });

    pusher.join();
    recaller.join();
    arrow_recaller.join();
    switcher.join();
    wiper.join();

    // Final wipe leaves every byte, edit buffer, origin mark, and counter zeroed.
    ShellHistorySecureWipe();
    EXPECT_TRUE(AllZero(g_history, sizeof(g_history)));
    EXPECT_EQ(g_history_head, 0u);
    EXPECT_EQ(g_history_count, 0u);
    EXPECT_EQ(g_history_cursor, 0u);
    EXPECT_EQ(g_history_serial, 0u);
    EXPECT_EQ(g_len, 0u);
    EXPECT_TRUE(AllZero(g_input, sizeof(g_input)));
    EXPECT_FALSE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));
}

// ---------------------------------------------------------------------------
// L07-user-isolation (fix cycle 5; smallest addition to this test file): the
// Remote line mark. Keys the drsh desktop channel injects are dispatched by a
// reader task bound to the Remote line, and they edit the same line buffer as
// the local keyboard. Before the fix nothing recorded that, so text a Remote
// client typed ran with Local authority when a Local Enter submitted it. The
// shell edit entry points (ShellFeedChar, ShellBackspace, ShellHistoryPrev /
// Next, ShellTabComplete) now mark the line themselves; ShellSubmit binds
// Remote around the Dispatch. "drsh" marks Remote-typed text in these tests;
// g_w3_local_drsh_dispatches counts the failure.
// ---------------------------------------------------------------------------
constexpr const char* kL07RemoteLine = "echo drsh-typed";

bool L07RemoteMark()
{
    return __atomic_load_n(&duetos::core::g_line_from_remote, __ATOMIC_SEQ_CST);
}

// Runs `fn` as a reader task dispatching an event on `line` does: bound for
// the duration (core::DesktopInputLine), then back to what it was.
template <typename Fn> void L07OnLine(duetos::core::AuthChannel line, Fn fn)
{
    using namespace duetos::core;
    const bool was_bound = g_w3_bound;
    const AuthChannel was_channel = g_w3_bound_channel;
    g_w3_bound = line != AuthChannel::Local;
    g_w3_bound_channel = line;
    fn();
    g_w3_bound = was_bound;
    g_w3_bound_channel = was_channel;
}

void L07Feed(duetos::core::AuthChannel line, const char* text)
{
    L07OnLine(line,
              [text]()
              {
                  for (const char* c = text; *c != '\0'; ++c)
                  {
                      duetos::core::ShellFeedChar(*c);
                  }
              });
}

// A clean, empty live line: no marks, no binding, counters at zero.
void L07Reset()
{
    using namespace duetos::core;
    video::ConsoleMuxReset();
    g_shell_session = video::kConsoleSessionDefault;
    g_w3_bound = false;
    g_w3_bound_channel = AuthChannel::Local;
    g_w3_bind_fails = false;
    ShellHistorySecureWipe();
    sh::g_w3_console.clear();
    sh::g_w3_dispatch_calls = 0;
    sh::g_w3_local_dispatches = 0;
    sh::g_w3_local_com1_dispatches = 0;
    sh::g_w3_local_drsh_dispatches = 0;
    sh::g_w3_last_dispatched.clear();
    EXPECT_EQ(g_len, 0u);
    EXPECT_FALSE(L07RemoteMark());
    EXPECT_EQ(g_remote_edits, 0u);
}

// A Local Enter (unbound task) that must run `want` on `line`.
void L07LocalEnterRuns(const char* want, duetos::core::AuthChannel line)
{
    using namespace duetos::core;
    EXPECT_FALSE(g_w3_bound);
    const u32 calls_before = sh::g_w3_dispatch_calls;
    ShellSubmit();
    EXPECT_EQ(sh::g_w3_dispatch_calls, calls_before + 1u);
    EXPECT_TRUE(sh::g_w3_last_dispatched == want);
    EXPECT_TRUE(sh::g_w3_last_dispatch_channel == line);
    EXPECT_EQ(sh::g_w3_local_drsh_dispatches, 0u);
    EXPECT_FALSE(g_w3_bound); // the bind ended with the line
}

// The reported path, and every edit entry point: Remote input on the line,
// then a Local Enter. The line runs bound as Remote, never as Local, and is
// not stored in history.
void TestL07RemoteTypedLocalEnterRunsRemote()
{
    using namespace duetos::core;
    // Control: a line typed and submitted at the machine runs as Local and is
    // stored.
    L07Reset();
    L07Feed(AuthChannel::Local, "echo local-typed");
    EXPECT_FALSE(L07RemoteMark());
    L07LocalEnterRuns("echo local-typed", AuthChannel::Local);
    EXPECT_EQ(g_history_count, 1u);

    // Remote chars + Local Enter.
    L07Reset();
    L07Feed(AuthChannel::Remote, kL07RemoteLine);
    EXPECT_TRUE(L07RemoteMark());
    EXPECT_EQ(g_remote_edits, 0u);
    L07LocalEnterRuns(kL07RemoteLine, AuthChannel::Remote);
    EXPECT_EQ(g_history_count, 0u);
    EXPECT_FALSE(L07RemoteMark());
    // The mark belonged to that line: the next Local line is Local again.
    L07Feed(AuthChannel::Local, "echo local-next");
    L07LocalEnterRuns("echo local-next", AuthChannel::Local);
    EXPECT_EQ(g_history_count, 1u);

    // One Remote character in a Local line is enough.
    L07Reset();
    L07Feed(AuthChannel::Local, "echo dr");
    L07Feed(AuthChannel::Remote, "s");
    L07Feed(AuthChannel::Local, "h-mixed");
    L07LocalEnterRuns("echo drsh-mixed", AuthChannel::Remote);
    EXPECT_EQ(g_history_count, 0u);

    // A Remote Backspace changes the command too ("drsh-safe-not" -> "drsh").
    L07Reset();
    L07Feed(AuthChannel::Local, "rm drsh-safe-not");
    L07OnLine(AuthChannel::Remote,
              []()
              {
                  for (int i = 0; i < 9; ++i)
                  {
                      ShellBackspace();
                  }
              });
    EXPECT_TRUE(L07RemoteMark());
    L07LocalEnterRuns("rm drsh", AuthChannel::Remote);

    // A Remote history recall (arrow up / down) loads a line the Local user
    // did not choose.
    L07Reset();
    HistoryPush("halt drsh-recalled", /*from_serial=*/false);
    L07OnLine(AuthChannel::Remote, []() { ShellHistoryPrev(); });
    EXPECT_TRUE(std::strcmp(g_input, "halt drsh-recalled") == 0);
    EXPECT_TRUE(L07RemoteMark());
    L07LocalEnterRuns("halt drsh-recalled", AuthChannel::Remote);

    L07Reset();
    HistoryPush("halt drsh-older", /*from_serial=*/false);
    HistoryPush("echo newer", /*from_serial=*/false);
    ShellHistoryPrev();
    ShellHistoryPrev();
    EXPECT_FALSE(L07RemoteMark()); // Local recalls do not mark
    ShellHistoryPrev();            // already at the oldest: no change
    L07OnLine(AuthChannel::Remote, []() { ShellHistoryNext(); });
    EXPECT_TRUE(std::strcmp(g_input, "echo newer") == 0);
    EXPECT_TRUE(L07RemoteMark());
    L07LocalEnterRuns("echo newer", AuthChannel::Remote);

    // A Remote Enter on text the Local user typed runs on the Remote line it
    // is already bound to, keeps that binding, and is not stored either.
    L07Reset();
    L07Feed(AuthChannel::Local, "echo local-typed");
    L07OnLine(AuthChannel::Remote,
              []()
              {
                  ShellSubmit();
                  EXPECT_TRUE(g_w3_bound);
                  EXPECT_TRUE(g_w3_bound_channel == AuthChannel::Remote);
              });
    EXPECT_EQ(sh::g_w3_dispatch_calls, 1u);
    EXPECT_TRUE(sh::g_w3_last_dispatch_channel == AuthChannel::Remote);
    EXPECT_EQ(sh::g_w3_local_dispatches, 0u);
    EXPECT_EQ(g_history_count, 0u);
}

// A line with both a Serial and a Remote origin has no single line to run
// on, and a line whose Remote bind fails has none either: neither runs.
void TestL07MixedOriginAndBindFailureRefused()
{
    using namespace duetos::core;
    // COM1 text + Remote text, Local Enter.
    L07Reset();
    {
        ShellSerialEditScope serial_edit;
        ShellFeedChar('c');
    }
    L07Feed(AuthChannel::Remote, "drsh");
    EXPECT_TRUE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));
    EXPECT_TRUE(L07RemoteMark());
    ShellSubmit();
    EXPECT_EQ(sh::g_w3_dispatch_calls, 0u);
    EXPECT_TRUE(Has(sh::g_w3_console, "LINE NOT RUN"));
    EXPECT_FALSE(g_w3_bound);
    EXPECT_EQ(g_history_count, 0u);
    EXPECT_EQ(g_len, 0u);
    EXPECT_FALSE(L07RemoteMark());
    EXPECT_FALSE(__atomic_load_n(&g_line_from_serial, __ATOMIC_SEQ_CST));

    // COM1 text, Remote Enter.
    L07Reset();
    {
        ShellSerialEditScope serial_edit;
        ShellFeedChar('c');
    }
    L07OnLine(AuthChannel::Remote, []() { ShellSubmit(); });
    EXPECT_EQ(sh::g_w3_dispatch_calls, 0u);
    EXPECT_TRUE(Has(sh::g_w3_console, "LINE NOT RUN"));

    // Remote text, COM1 Enter (the serial pump is bound Serial).
    L07Reset();
    L07Feed(AuthChannel::Remote, kL07RemoteLine);
    L07OnLine(AuthChannel::Serial, []() { ShellSubmit(); });
    EXPECT_EQ(sh::g_w3_dispatch_calls, 0u);
    EXPECT_TRUE(Has(sh::g_w3_console, "LINE NOT RUN"));

    // A Serial history entry recalled with `!!` on a Remote-typed line.
    L07Reset();
    HistoryPush("echo com1-entry", /*from_serial=*/true);
    L07Feed(AuthChannel::Remote, "!!");
    ShellSubmit();
    EXPECT_EQ(sh::g_w3_dispatch_calls, 0u);
    EXPECT_TRUE(Has(sh::g_w3_console, "LINE NOT RUN"));

    // The Remote bind fails: the line is dropped, not run as Local.
    L07Reset();
    L07Feed(AuthChannel::Remote, kL07RemoteLine);
    g_w3_bind_fails = true;
    ShellSubmit();
    g_w3_bind_fails = false;
    EXPECT_EQ(sh::g_w3_dispatch_calls, 0u);
    EXPECT_TRUE(Has(sh::g_w3_console, "LINE NOT RUN"));
    EXPECT_FALSE(g_w3_bound);
    EXPECT_EQ(g_len, 0u);
}

// The mark follows its line: Ctrl+C and a wipe drop both together, a session
// switch parks the mark with the outgoing line and brings it back with it,
// and a fallback to session 0 reloads session 0's parked mark.
void TestL07RemoteMarkFollowsItsLine()
{
    using namespace duetos::core;
    // Ctrl+C at the machine discards the Remote text and its mark.
    L07Reset();
    L07Feed(AuthChannel::Remote, kL07RemoteLine);
    ShellInterruptLine();
    g_interrupt = false;
    EXPECT_EQ(g_len, 0u);
    EXPECT_FALSE(L07RemoteMark());
    L07Feed(AuthChannel::Local, "echo local-typed");
    L07LocalEnterRuns("echo local-typed", AuthChannel::Local);

    // A Remote edit still open across the Ctrl+C re-marks the new line.
    L07Reset();
    bool opened = false;
    L07OnLine(AuthChannel::Remote, [&opened]() { opened = ShellRemoteEditBegin(); });
    EXPECT_TRUE(opened);
    EXPECT_EQ(g_remote_edits, 1u);
    ShellInterruptLine();
    g_interrupt = false;
    EXPECT_FALSE(L07RemoteMark());
    ShellRemoteEditEnd();
    EXPECT_TRUE(L07RemoteMark());
    EXPECT_EQ(g_remote_edits, 0u);

    // Begin is a no-op on a Local and on a Serial line.
    L07Reset();
    EXPECT_FALSE(ShellRemoteEditBegin());
    L07OnLine(AuthChannel::Serial, [&opened]() { opened = ShellRemoteEditBegin(); });
    EXPECT_FALSE(opened);
    EXPECT_FALSE(L07RemoteMark());
    EXPECT_EQ(g_remote_edits, 0u);

    // A wipe (logout, handover) drops the line, the mark and parked marks.
    L07Reset();
    const video::ConsoleSessionId w1 = video::ConsoleMuxCreateSession("w1");
    EXPECT_NE(w1, video::kConsoleSessionInvalid);
    L07Feed(AuthChannel::Remote, kL07RemoteLine);
    EXPECT_TRUE(ShellSwitchSession(w1));
    EXPECT_TRUE(g_session_line_remote[video::kConsoleSessionDefault]);
    L07Feed(AuthChannel::Remote, kL07RemoteLine);
    ShellHistorySecureWipe();
    EXPECT_FALSE(L07RemoteMark());
    EXPECT_EQ(g_len, 0u);
    for (u32 i = 0; i < kOriginSessions; ++i)
    {
        EXPECT_FALSE(g_session_line_remote[i]);
    }

    // Switch: the Remote line parks with session 0; session s1's line is the
    // Local user's; switching back brings the Remote text AND its mark.
    L07Reset();
    const video::ConsoleSessionId s1 = video::ConsoleMuxCreateSession("s1");
    EXPECT_NE(s1, video::kConsoleSessionInvalid);
    L07Feed(AuthChannel::Remote, kL07RemoteLine);
    EXPECT_TRUE(ShellSwitchSession(s1));
    EXPECT_EQ(g_len, 0u);
    EXPECT_FALSE(L07RemoteMark());
    L07Feed(AuthChannel::Local, "echo local-s1");
    L07LocalEnterRuns("echo local-s1", AuthChannel::Local);
    EXPECT_TRUE(ShellSwitchSession(video::kConsoleSessionDefault));
    EXPECT_TRUE(std::strcmp(g_input, kL07RemoteLine) == 0);
    EXPECT_TRUE(L07RemoteMark());
    L07LocalEnterRuns(kL07RemoteLine, AuthChannel::Remote);

    // A switch that does not swap (same session) keeps the mark on the line.
    L07Reset();
    L07Feed(AuthChannel::Remote, kL07RemoteLine);
    (void)ShellSwitchSession(video::kConsoleSessionDefault);
    EXPECT_TRUE(L07RemoteMark());
    L07LocalEnterRuns(kL07RemoteLine, AuthChannel::Remote);

    // Fallback: the Remote line is parked in session 0, the active session
    // is closed from outside, and the mux falls back to session 0.
    L07Reset();
    const video::ConsoleSessionId f1 = video::ConsoleMuxCreateSession("f1");
    EXPECT_NE(f1, video::kConsoleSessionInvalid);
    L07Feed(AuthChannel::Remote, kL07RemoteLine);
    EXPECT_TRUE(ShellSwitchSession(f1));
    EXPECT_FALSE(L07RemoteMark());
    EXPECT_TRUE(video::ConsoleMuxCloseSession(f1));
    EXPECT_EQ(ShellActiveSession(), video::kConsoleSessionDefault);
    EXPECT_TRUE(std::strcmp(g_input, kL07RemoteLine) == 0);
    EXPECT_TRUE(L07RemoteMark());
    L07LocalEnterRuns(kL07RemoteLine, AuthChannel::Remote);
}

// A complete Remote edit, as a reader task on another CPU makes it (the
// mouse reader's on-screen keyboard, the kbd reader), landing inside a hold.
void L07InjectRemoteEdit()
{
    L07Feed(duetos::core::AuthChannel::Remote, kL07RemoteLine);
}

// Local Enters on whatever a raced call left: Remote text runs as Remote or
// not at all. Two Enters, because the edit may have landed in the next line.
void L07ExpectLocalEntersSafe()
{
    using namespace duetos::core;
    for (int i = 0; i < 2; ++i)
    {
        EXPECT_FALSE(g_w3_bound);
        ShellSubmit();
        EXPECT_FALSE(g_w3_bound);
    }
    EXPECT_EQ(sh::g_w3_local_drsh_dispatches, 0u);
    EXPECT_EQ(g_len, 0u);
    EXPECT_FALSE(L07RemoteMark());
    EXPECT_EQ(g_remote_edits, 0u);
}

void L07NoteCase(int failures_before, const char* fn, ShellHoldPoint point)
{
    if (duetos_host_test::failure_count() != failures_before)
    {
        std::fprintf(stderr, "  ^ %s: Remote edit injected at hold point %u\n", fn, static_cast<unsigned>(point));
    }
}

// Remote edits take no lock either, so one can land between any two
// statements of the holds that take, drop or swap the line. At every hold
// point of ShellSubmit, ShellInterruptLine, ShellHistorySecureWipe and
// ShellSwitchSession the Remote text must stay marked.
void TestL07InHoldRemoteEdit()
{
    using namespace duetos::core;
    struct Raced
    {
        const char* name;
        void (*call)();
        ShellHoldPoint points[8];
        u32 count;
    };
    const Raced raced[] = {
        {"ShellSubmit",
         []() { ShellSubmit(); },
         {ShellHoldPoint::SubmitHoldStart, ShellHoldPoint::SubmitLineCopied, ShellHoldPoint::SubmitLenDropped,
          ShellHoldPoint::SubmitLineZeroed, ShellHoldPoint::SubmitEditsRead, ShellHoldPoint::SubmitMarkTaken,
          ShellHoldPoint::SubmitReMarkChecked},
         7u},
        {"ShellInterruptLine",
         []()
         {
             ShellInterruptLine();
             g_interrupt = false;
         },
         {ShellHoldPoint::InterruptHoldStart, ShellHoldPoint::InterruptMarkCleared, ShellHoldPoint::InterruptLenDropped,
          ShellHoldPoint::InterruptLineZeroed},
         4u},
        {"ShellHistorySecureWipe",
         []() { ShellHistorySecureWipe(); },
         {ShellHoldPoint::WipeHoldStart, ShellHoldPoint::WipeGenBumped, ShellHoldPoint::WipeMarksCleared,
          ShellHoldPoint::WipeOriginsCleared, ShellHoldPoint::WipeBuffersZeroed},
         5u},
    };
    for (const Raced& r : raced)
    {
        for (u32 i = 0; i < r.count; ++i)
        {
            const int failures_before = duetos_host_test::failure_count();
            L07Reset();
            L07Feed(AuthChannel::Local, "echo local-typed");
            ArmHold(r.points[i], &L07InjectRemoteEdit);
            r.call();
            EXPECT_EQ(g_w3_hold_fn.load(std::memory_order_acquire), nullptr); // the edit ran
            // The invariant itself: Remote text in the live line is marked.
            if (std::strstr(g_input, "drsh") != nullptr)
            {
                EXPECT_TRUE(L07RemoteMark());
            }
            L07ExpectLocalEntersSafe();
            L07NoteCase(failures_before, r.name, r.points[i]);
        }
    }

    // ShellSwitchSession: the edit lands in the outgoing or the incoming
    // line; Local Enters in both sessions never run it as Local.
    const ShellHoldPoint switch_points[] = {
        ShellHoldPoint::SwitchMarkTaken,
        ShellHoldPoint::SwitchRingSwapped,
        ShellHoldPoint::SwitchEditsRead,
        ShellHoldPoint::SwitchMarkRetaken,
    };
    for (const ShellHoldPoint point : switch_points)
    {
        const int failures_before = duetos_host_test::failure_count();
        L07Reset();
        const video::ConsoleSessionId s1 = video::ConsoleMuxCreateSession("s1");
        EXPECT_NE(s1, video::kConsoleSessionInvalid);
        L07Feed(AuthChannel::Local, "echo local-typed");
        ArmHold(point, &L07InjectRemoteEdit);
        EXPECT_TRUE(ShellSwitchSession(s1));
        EXPECT_EQ(g_w3_hold_fn.load(std::memory_order_acquire), nullptr);
        if (std::strstr(g_input, "drsh") != nullptr)
        {
            EXPECT_TRUE(L07RemoteMark());
        }
        ShellSubmit(); // the incoming line
        EXPECT_FALSE(g_w3_bound);
        EXPECT_TRUE(ShellSwitchSession(video::kConsoleSessionDefault));
        if (std::strstr(g_input, "drsh") != nullptr)
        {
            EXPECT_TRUE(L07RemoteMark());
        }
        ShellSubmit(); // the parked outgoing line
        EXPECT_FALSE(g_w3_bound);
        EXPECT_EQ(sh::g_w3_local_drsh_dispatches, 0u);
        L07NoteCase(failures_before, "ShellSwitchSession", point);
    }
}

// A Remote edit split across a clear, as TestSubmitSplitSerialEditAcrossClear
// does for COM1: Begin runs, a Ctrl+C or a wipe clears the mark, the edit's
// chars land, and a Local Enter submits them while the edit is still open;
// its End lands at each hold point inside ShellSubmit. The line holds only
// Remote text, so it runs as Remote at every point.
void TestL07SubmitSplitRemoteEditAcrossClear()
{
    using namespace duetos::core;
    const ShellHoldPoint points[] = {
        ShellHoldPoint::SubmitHoldStart,     ShellHoldPoint::SubmitLineCopied, ShellHoldPoint::SubmitLenDropped,
        ShellHoldPoint::SubmitLineZeroed,    ShellHoldPoint::SubmitEditsRead,  ShellHoldPoint::SubmitMarkTaken,
        ShellHoldPoint::SubmitReMarkChecked,
    };
    for (int clear_by_wipe = 0; clear_by_wipe < 2; ++clear_by_wipe)
    {
        for (const ShellHoldPoint point : points)
        {
            const int failures_before = duetos_host_test::failure_count();
            L07Reset();
            bool opened = false;
            L07OnLine(AuthChannel::Remote, [&opened]() { opened = ShellRemoteEditBegin(); });
            EXPECT_TRUE(opened);
            if (clear_by_wipe != 0)
            {
                ShellHistorySecureWipe();
            }
            else
            {
                ShellInterruptLine();
                g_interrupt = false;
            }
            EXPECT_FALSE(L07RemoteMark()); // the clear ran
            EXPECT_EQ(g_remote_edits, 1u); // the edit is still open
            // The open edit's chars (its own scope is the Begin above).
            std::strcpy(g_input, kL07RemoteLine);
            g_len = static_cast<u32>(std::strlen(kL07RemoteLine));
            ArmHold(point, &ShellRemoteEditEnd);
            ShellSubmit();
            EXPECT_EQ(g_w3_hold_fn.load(std::memory_order_acquire), nullptr); // End ran inside the hold
            EXPECT_EQ(g_remote_edits, 0u);
            EXPECT_EQ(sh::g_w3_dispatch_calls, 1u);
            EXPECT_TRUE(sh::g_w3_last_dispatched == kL07RemoteLine);
            EXPECT_TRUE(sh::g_w3_last_dispatch_channel == AuthChannel::Remote);
            EXPECT_EQ(sh::g_w3_local_drsh_dispatches, 0u);
            EXPECT_FALSE(g_w3_bound);
            L07NoteCase(failures_before,
                        clear_by_wipe != 0 ? "ShellSubmit (split, wipe)" : "ShellSubmit (split, Ctrl+C)", point);
        }
    }
}

// L07 fix cycle 6: the clipboard carries its writer's line into the shell.
// Text the local console did not write (a drsh desktop client's copy, the
// Win32 clipboard syscall, a Remote choice from the history ring) is pasted
// on the Remote line, so a Local paste followed by a Local Enter runs it
// bound Remote. A paste never submits. "drsh" marks such text here, like the
// tests above; g_w3_local_drsh_dispatches counts the failure.
void L07SetActiveClipboardRaw(const char* text, bool remote)
{
    namespace video = duetos::drivers::video;
    const std::size_t n = std::strlen(text);
    std::memcpy(video::g_clipboard, text, n + 1u);
    video::g_clipboard_len = static_cast<u32>(n);
    video::g_clipboard_remote = remote;
}

void TestL07ClipboardPasteKeepsItsLine()
{
    using namespace duetos::core;
    namespace video = duetos::drivers::video;

    // Control: the console's own copy and paste stays Local.
    L07Reset();
    video::WindowClipboardClear();
    video::WindowClipboardSetText("echo local-clip");
    EXPECT_FALSE(video::WindowClipboardIsRemoteOrigin());
    TerminalPasteClipboard();
    EXPECT_TRUE(std::strcmp(g_input, "echo local-clip") == 0);
    EXPECT_FALSE(L07RemoteMark());
    L07LocalEnterRuns("echo local-clip", AuthChannel::Local);
    EXPECT_EQ(sh::g_w3_local_dispatches, 1u);

    // The reported path: a drsh desktop client copies (Remote line), the
    // person at the machine pastes and presses Enter (both Local).
    L07Reset();
    video::WindowClipboardClear();
    L07OnLine(AuthChannel::Remote, []() { video::WindowClipboardSetText("echo drsh-clip"); });
    EXPECT_TRUE(video::WindowClipboardIsRemoteOrigin());
    EXPECT_FALSE(g_w3_bound);
    TerminalPasteClipboard();
    EXPECT_FALSE(g_w3_bound); // the paste's Remote bind ended with it
    EXPECT_TRUE(std::strcmp(g_input, "echo drsh-clip") == 0);
    EXPECT_TRUE(L07RemoteMark());
    EXPECT_EQ(sh::g_w3_dispatch_calls, 0u);
    L07LocalEnterRuns("echo drsh-clip", AuthChannel::Remote);
    EXPECT_EQ(sh::g_w3_local_dispatches, 0u);
    // Not stored: an arrow-up cannot bring it back as a Local line.
    ShellHistoryPrev();
    EXPECT_EQ(g_len, 0u);

    // Local text first, then the Remote clipboard pasted behind it.
    L07Reset();
    L07Feed(AuthChannel::Local, "sudo ");
    TerminalPasteClipboard();
    EXPECT_TRUE(std::strcmp(g_input, "sudo echo drsh-clip") == 0);
    L07LocalEnterRuns("sudo echo drsh-clip", AuthChannel::Remote);

    // The Win32 clipboard syscall: a ring-3 writer on an unbound task.
    L07Reset();
    video::WindowClipboardClear();
    video::WindowClipboardSetTextUntrusted("echo drsh-ring3");
    EXPECT_TRUE(video::WindowClipboardIsRemoteOrigin());
    TerminalPasteClipboard();
    EXPECT_TRUE(L07RemoteMark());
    L07LocalEnterRuns("echo drsh-ring3", AuthChannel::Remote);

    // The console overwrites it: Local again.
    video::WindowClipboardSetText("echo local-again");
    EXPECT_FALSE(video::WindowClipboardIsRemoteOrigin());
    TerminalPasteClipboard();
    EXPECT_FALSE(L07RemoteMark());
    L07LocalEnterRuns("echo local-again", AuthChannel::Local);

    // A Remote paste of the console's clipboard is Remote input all the same.
    L07Reset();
    L07OnLine(AuthChannel::Remote, []() { TerminalPasteClipboard(); });
    EXPECT_TRUE(L07RemoteMark());
    L07LocalEnterRuns("echo local-again", AuthChannel::Remote);

    // The Remote bind fails (channel table full): nothing is pasted.
    L07Reset();
    video::WindowClipboardClear();
    L07OnLine(AuthChannel::Remote, []() { video::WindowClipboardSetText("echo drsh-nobind"); });
    g_w3_bind_fails = true;
    TerminalPasteClipboard();
    g_w3_bind_fails = false;
    EXPECT_EQ(g_len, 0u);
    EXPECT_FALSE(g_w3_bound);
    EXPECT_EQ(sh::g_w3_dispatch_calls, 0u);

    // A COM1-bound task is no desktop line: a Remote clipboard is refused.
    L07OnLine(AuthChannel::Serial, []() { TerminalPasteClipboard(); });
    EXPECT_EQ(g_len, 0u);
    EXPECT_EQ(sh::g_w3_dispatch_calls, 0u);
}

void TestL07ClipboardHistoryKeepsOrigin()
{
    using namespace duetos::core;
    namespace video = duetos::drivers::video;

    // Remote copies A, the console copies B: B is active and Local, A waits in
    // the ring with its origin. A Local Ctrl+Shift+V brings A back as Remote.
    L07Reset();
    video::WindowClipboardClear();
    L07OnLine(AuthChannel::Remote, []() { video::WindowClipboardSetText("halt drsh-old"); });
    video::WindowClipboardSetText("echo local-new");
    EXPECT_FALSE(video::WindowClipboardIsRemoteOrigin());
    EXPECT_EQ(video::WindowClipboardHistoryCount(), 1u);
    EXPECT_TRUE(video::WindowClipboardHistoryRotate());
    EXPECT_TRUE(video::WindowClipboardIsRemoteOrigin());
    TerminalPasteClipboard();
    EXPECT_TRUE(std::strcmp(g_input, "halt drsh-old") == 0);
    L07LocalEnterRuns("halt drsh-old", AuthChannel::Remote);
    // Rotating back gives the console's own text, still Local.
    EXPECT_TRUE(video::WindowClipboardHistoryRotate());
    EXPECT_FALSE(video::WindowClipboardIsRemoteOrigin());
    TerminalPasteClipboard();
    EXPECT_FALSE(L07RemoteMark());
    L07LocalEnterRuns("echo local-new", AuthChannel::Local);

    // Both entries are the console's own, but a Remote Ctrl+Shift+V picks
    // which one is active: the pick is Remote input.
    L07Reset();
    video::WindowClipboardClear();
    video::WindowClipboardSetText("halt drsh-picked");
    video::WindowClipboardSetText("echo harmless");
    L07OnLine(AuthChannel::Remote, []() { EXPECT_TRUE(video::WindowClipboardHistoryRotate()); });
    EXPECT_TRUE(video::WindowClipboardIsRemoteOrigin());
    TerminalPasteClipboard();
    L07LocalEnterRuns("halt drsh-picked", AuthChannel::Remote);

    // Texts that fill the clipboard, one of them too long: both survive the
    // scrub of the stack copies, whole and cut to size.
    video::WindowClipboardClear();
    video::WindowClipboardSetText(std::string(video::kWindowClipboardMax - 1, 'a').c_str());
    video::WindowClipboardSetText(std::string(2 * video::kWindowClipboardMax, 'b').c_str());
    for (const char expected : {'a', 'b', 'a'})
    {
        char full[video::kWindowClipboardMax + 8] = {};
        EXPECT_TRUE(video::WindowClipboardHistoryRotate());
        EXPECT_EQ(video::WindowClipboardGetText(full, sizeof(full)), video::kWindowClipboardMax - 1);
        EXPECT_TRUE(std::string(full) == std::string(video::kWindowClipboardMax - 1, expected));
    }

    // The handover scrub drops the origin with the text.
    video::WindowClipboardClear();
    EXPECT_FALSE(video::WindowClipboardIsRemoteOrigin());
    EXPECT_EQ(video::WindowClipboardHistoryCount(), 0u);
    char probe[8] = {'x'};
    EXPECT_EQ(video::WindowClipboardGetText(probe, sizeof(probe)), 0u);
    EXPECT_EQ(sh::g_w3_local_drsh_dispatches, 0u);
}

void TestL07PasteNeverSubmits()
{
    using namespace duetos::core;
    namespace video = duetos::drivers::video;

    // WindowClipboardSetText stores every control byte as '?'.
    L07Reset();
    video::WindowClipboardClear();
    L07OnLine(AuthChannel::Remote, []() { video::WindowClipboardSetText("halt drsh-a\nhalt drsh-b\r"); });
    char stored[64] = {};
    EXPECT_EQ(video::WindowClipboardGetText(stored, sizeof(stored)), 24u);
    EXPECT_TRUE(std::strcmp(stored, "halt drsh-a?halt drsh-b?") == 0);

    // The paste does not rely on that: control bytes put straight into the
    // clipboard buffer are dropped, whoever wrote it, and nothing runs.
    for (const bool remote : {true, false})
    {
        L07Reset();
        L07SetActiveClipboardRaw("halt drsh-nl\nhalt drsh-cr\rab\b\x7f\x0c!", remote);
        TerminalPasteClipboard();
        EXPECT_EQ(sh::g_w3_dispatch_calls, 0u);
        EXPECT_EQ(sh::g_w3_local_dispatches, 0u);
        EXPECT_TRUE(std::strcmp(g_input, "halt drsh-nlhalt drsh-crab!") == 0);
        EXPECT_TRUE(L07RemoteMark() == remote);
        EXPECT_FALSE(g_w3_bound);
    }
    L07Reset();
    video::WindowClipboardClear();
}

// Ctrl+C at an idle prompt, or typed during a run that the keyboard reader itself was busy with, is over when the next
// line is submitted: it must not stop that line's command. One that arrives while a command runs still does.
void TestStaleInterruptDoesNotStopTheNextLine()
{
    using namespace duetos::core;
    const auto run = [](sh::W3Run how)
    {
        ResetLocalLine();
        sh::g_w3_run = how;
        sh::g_w3_run_stopped = false;
        ShellSubmit();
        EXPECT_EQ(sh::g_w3_dispatch_calls, 1u);
        sh::g_w3_run = sh::W3Run::Ignores;
        return sh::g_w3_run_stopped;
    };
    ShellInterruptLine();
    EXPECT_FALSE(run(sh::W3Run::Polls));
    ShellInterrupt();
    EXPECT_FALSE(run(sh::W3Run::Polls));
    EXPECT_TRUE(run(sh::W3Run::Interrupted));
    EXPECT_FALSE(run(sh::W3Run::Polls));
    // One that a command did not look at does not reach the next one either.
    (void)run(sh::W3Run::Ignores);
    ShellInterrupt();
    (void)run(sh::W3Run::Ignores);
    EXPECT_FALSE(run(sh::W3Run::Polls));
}

} // namespace

// Ctrl+C asks the chain's stop hook first (shell_depth.cpp): one task here.
namespace duetos::core::shell::internal
{
duetos::u64 ShellChainKey()
{
    return 1;
}
} // namespace duetos::core::shell::internal

int main()
{
    TestStaleInterruptDoesNotStopTheNextLine();
    TestCheckpointListVerifyAdminOnly();
    TestHistorySecureWipeAllSessions();
    TestWipeScrubsConsoleOutputAndClosedSlotResidue();
    TestSubmitRacingWipeDoesNotPush();
    TestSerialSubmitRacingWipeNeverRunsLocal();
    TestInterruptRacingSerialEditKeepsMark();
    TestInterruptInHoldSerialEdit();
    TestSubmitInHoldSerialEdit();
    TestWipeInHoldSerialEdit();
    TestSubmitSplitSerialEditAcrossClear();
    TestSwitchInHoldSerialEdit();
    TestSwitchSplitSerialEditParksMarked();
    TestSwitchWithoutSwapKeepsSerialMark();
    TestRecallRacingWipeDoesNotLand();
    TestMergedSwitchAndFallbackSingleLock();
    TestConcurrentSwitchPreservesSerialOrigin();
    TestConcurrentHistoryPushRecallSwitchAndWipe();
    TestL07RemoteTypedLocalEnterRunsRemote();
    TestL07MixedOriginAndBindFailureRefused();
    TestL07RemoteMarkFollowsItsLine();
    TestL07InHoldRemoteEdit();
    TestL07SubmitSplitRemoteEditAcrossClear();
    TestL07ClipboardPasteKeepsItsLine();
    TestL07ClipboardHistoryKeepsOrigin();
    TestL07PasteNeverSubmits();
    return duetos_host_test::finish_main("w3s_e2_shell");
}
