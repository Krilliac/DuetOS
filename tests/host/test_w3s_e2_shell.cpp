// Deep-pass wave 3, lane w3s-e2 (E-S4 history half, E-S24).
//
// Covers, compiled verbatim from the kernel sources via
// host_kernel_function():
//   kernel/shell/shell.cpp             LiveSessionView, ShellHistorySecureWipe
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
#include "shell/shell.h"
#include "shell/shell_internal.h"
#include "sync/spinlock.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>

#define KLOG_INFO_V(...) ((void)0)

// ---------------------------------------------------------------------------
// Real mutex-backed spinlock for TSan concurrency testing of g_history_lock.
// ---------------------------------------------------------------------------
namespace duetos::sync
{
namespace
{
std::mutex g_w3_spin_mutex;
} // namespace

IrqFlags SpinLockAcquire(SpinLock&)
{
    g_w3_spin_mutex.lock();
    return IrqFlags{0};
}

void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_w3_spin_mutex.unlock();
}
} // namespace duetos::sync

namespace duetos::drivers::video
{
void ConsoleWriteChar(char) {}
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

#include "w3s_e2_live_session_view.inc"
#include "w3s_e2_history_secure_wipe.inc"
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

// E-S4: the wipe zeroes every byte of the live ring and of each open
// session's saved ring and resets every counter, so neither `history` nor a
// session switch (ShellMuxLoadLive) can bring a previous user's line back.
void TestHistorySecureWipeAllSessions()
{
    using namespace duetos::core;
    video::ConsoleMuxInit();
    const video::ConsoleSessionId s1 = video::ConsoleMuxCreateSession("w3-a");
    const video::ConsoleSessionId s2 = video::ConsoleMuxCreateSession("w3-b");
    EXPECT_NE(s1, video::kConsoleSessionInvalid);
    EXPECT_NE(s2, video::kConsoleSessionInvalid);

    FillRing(g_history, "time passwd admin NewPw --force");
    g_history_head = 3u;
    g_history_count = kHistoryCap;
    g_history_cursor = 2u;
    g_history_serial = 0x5Au;
    // Park a non-zero serial-origin mask in session s1 too.
    (void)HistoryOriginSwitch(video::kConsoleSessionDefault, s1, false);
    g_history_serial = 0xA5u;
    (void)HistoryOriginSwitch(s1, video::kConsoleSessionDefault, false);
    std::strcpy(g_input, "kept");
    g_len = 4u;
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
    // The live edit buffer is not history: untouched.
    EXPECT_EQ(g_len, 4u);
    EXPECT_TRUE(std::strcmp(g_input, "kept") == 0);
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
        EXPECT_EQ(video::ConsoleMuxCmdHistoryCount(sid), 0u);
    }

    // A switch after the wipe restores an empty ring and cleared origin bits.
    EXPECT_TRUE(ShellMuxSwitchLive(s1, LiveSessionView()));
    (void)HistoryOriginSwitch(video::kConsoleSessionDefault, s1, false);
    EXPECT_EQ(g_history_count, 0u);
    EXPECT_EQ(g_history_serial, 0u);
    EXPECT_TRUE(AllZero(g_history, sizeof(g_history)));
}

// Concurrency proof (run under TSan): ShellHistorySecureWipe called from the
// UI/compositor task (desktop logout, Ctrl+Alt+K) racing concurrent shell
// HistoryPush, HistoryRecallInto, and locked session switches must have zero
// data races and always leave the ring in a valid state.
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

    std::thread switcher(
        [&]()
        {
            u32 cur = video::kConsoleSessionDefault;
            while (!stop.load(std::memory_order_acquire))
            {
                const u32 next = (cur == video::kConsoleSessionDefault) ? s1 : video::kConsoleSessionDefault;
                {
                    duetos::sync::SpinLockGuard guard(g_history_lock);
                    (void)ShellMuxSwitchLive(next, LiveSessionView());
                }
                (void)HistoryOriginSwitch(cur, next, false);
                cur = next;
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
    switcher.join();
    wiper.join();

    // Final wipe leaves every byte and counter zeroed.
    ShellHistorySecureWipe();
    EXPECT_TRUE(AllZero(g_history, sizeof(g_history)));
    EXPECT_EQ(g_history_head, 0u);
    EXPECT_EQ(g_history_count, 0u);
    EXPECT_EQ(g_history_cursor, 0u);
    EXPECT_EQ(g_history_serial, 0u);
}

} // namespace

int main()
{
    TestCheckpointListVerifyAdminOnly();
    TestHistorySecureWipeAllSessions();
    TestConcurrentHistoryPushRecallSwitchAndWipe();
    return duetos_host_test::finish_main("w3s_e2_shell");
}
