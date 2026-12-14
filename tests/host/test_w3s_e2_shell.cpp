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

#include "core/sys_checkpoint_livepatch.h"
#include "drivers/video/console_mux.h"
#include "proc/checkpoint_io.h"
#include "security/auth.h"
#include "shell/shell.h"
#include "shell/shell_internal.h"
#include "shell/shell_secret_line.h"
#include "sync/spinlock.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>

#define KLOG_INFO_V(...) ((void)0)
#define KLOG_DEBUG(...) ((void)0)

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

IrqFlags SpinLockAcquire(SpinLock&)
{
    g_w3_spin_mutex.lock();
    g_w3_lock_acquires.fetch_add(1u, std::memory_order_relaxed);
    return IrqFlags{0};
}

void SpinLockRelease(SpinLock&, IrqFlags)
{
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

AuthChannel AuthTaskChannelOr(u64, AuthChannel fallback)
{
    return g_w3_bound ? g_w3_bound_channel : fallback;
}
bool AuthTaskChannelBind(u64, AuthChannel channel)
{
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
void Dispatch(char* line)
{
    ++g_w3_dispatch_calls;
    g_w3_last_dispatched = (line != nullptr) ? line : "";
    g_w3_last_dispatch_channel = duetos::core::AuthTaskChannelOr(1u, duetos::core::AuthChannel::Local);
    if (g_w3_last_dispatch_channel == duetos::core::AuthChannel::Local)
    {
        ++g_w3_local_dispatches;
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

} // namespace

int main()
{
    TestCheckpointListVerifyAdminOnly();
    TestHistorySecureWipeAllSessions();
    TestSubmitRacingWipeDoesNotPush();
    TestSerialSubmitRacingWipeNeverRunsLocal();
    TestInterruptRacingSerialEditKeepsMark();
    TestRecallRacingWipeDoesNotLand();
    TestMergedSwitchAndFallbackSingleLock();
    TestConcurrentSwitchPreservesSerialOrigin();
    TestConcurrentHistoryPushRecallSwitchAndWipe();
    return duetos_host_test::finish_main("w3s_e2_shell");
}
