// tests/host/test_shell_pty_fl03_fl05_wave23.cpp
//
// Wave 23 Track 13 host regression tests covering:
//   1. Failure Ledger FL-05 (`kernel/subsystems/linux/cgroup_linux.{h,cpp}` +
//      `syscall_io.cpp` kernel-sourced `sendfile`/`copy_file_range` path):
//      - `LinuxCgroupWriteKernel` rejects dead/nonexistent PIDs (`-ESRCH`),
//        malformed PIDs (`-EINVAL`), overflow PIDs (`-ERANGE`), RO control
//        files (`-EACCES`), directory FDs (`-EISDIR`), invalid FDs (`-EBADF`),
//        and null/oversized buffers (`-EINVAL`).
//      - `LinuxCgroupWriteKernel` admits live PIDs (pinning and releasing via
//        `SchedFindProcessByPidRetained` with exact zero ref balance) and
//        writes writable control files (`cpu.max`), matching `LinuxCgroupWrite`.
//   2. Failure Ledger FL-03 (`kernel/drivers/virtio/virtio_blk.cpp`):
//      - `VirtioBlkEffectiveBudgetTicks(false) == 200` (bare metal, 2 s) and
//        `VirtioBlkEffectiveBudgetTicks(true) == 600` (emulator/TCG, 6 s).
//      - `VirtioBlkWaitExpiryRecovery` post-expiry completion recovery seam:
//        performs one final `vq_lock`-guarded drain + `slot->done` check before
//        abandoning a slot on deadline expiry, skips the sweep when already
//        done or not expired, and times out cleanly when the used ring is empty.
//   3. Interactive Usershell PTY Slave Attachment (`userland/shell/shell.c` +
//      `kernel/apps/terminal.{h,cpp}`):
//      - `--pts <N>`, `--pts=<N>`, `--pts /dev/pts/<N>`, `--pty-fd <fd>`,
//        `DUET_PTS`, CLI precedence, echo flags, and hostile-input rejection.
//      - Default serial/console `usershell` boot preserved byte-for-byte.
//      - End-to-end `Terminal` <-> `usershell` DevPts slave lifecycle:
//        `TerminalAttachUsershellSlave`, zero double-echo in both
//        `ShellLocalEcho` and `PtyLineDisciplineEcho` (`--no-echo`) modes,
//        `TIOCGWINSZ` + `SIGWINCH` resize notifications, dynamic `/dev/pts/<N>`
//        reporting, pre-attach termios restoration on explicit detach, and
//        automatic EOF detach with zero leaked DevPts/PTY handles.

#include "host_test_helper.h"

#include "accessibility/a11y_compositor.h"
#include "accessibility/screen_reader.h"
#include "apps/terminal.h"
#include "crypto_host_shims.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/tty/devpts.h"
#include "drivers/tty/pty.h"
#include "drivers/video/console_mux.h"
#include "i18n/locale_table.h"
#include "proc/cgroup.h"
#include "proc/cgroup_fs.h"
#include "proc/debug_access_policy.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/linux/cgroup_linux.h"
#include "sync/spinlock.h"

#define DUETOS_VIRTIO_BLK_PURE_ONLY 1
#include "drivers/virtio/virtio_blk.cpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <string>

namespace
{

constexpr duetos::u64 kO_RDONLY = 0x0ULL;
constexpr duetos::u64 kO_RDWR = 0x2ULL;

struct HostCgroupEnv
{
    duetos::u64 denial_count = 0ULL;
    duetos::core::Cap last_denied_cap = duetos::core::kCapNone;
    duetos::i64 process_ref_balance = 0;
    std::map<const duetos::core::Process*, duetos::core::CapSet> proc_caps;
    std::map<duetos::u64, duetos::core::Process*> pid_to_proc;

    void Reset()
    {
        denial_count = 0ULL;
        last_denied_cap = duetos::core::kCapNone;
        process_ref_balance = 0;
        proc_caps.clear();
        pid_to_proc.clear();
    }
};

HostCgroupEnv g_cg_env;

std::unique_ptr<duetos::core::Process> MakeHostProcess(duetos::u64 pid, duetos::core::CapSet caps)
{
    auto p = std::make_unique<duetos::core::Process>();
    p->pid = pid;
    p->linux_rlimit_nofile_cur = 16ULL;
    g_cg_env.proc_caps[p.get()] = caps;
    g_cg_env.pid_to_proc[pid] = p.get();
    return p;
}

} // namespace

// ===========================================================================
// Host Shims for Linked Kernel TUs (terminal.cpp, devpts.cpp, pty.cpp,
// cgroup_linux.cpp, cgroup.cpp, cgroup_fs.cpp)
// ===========================================================================

namespace duetos::sync
{

IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0u};
}

void SpinLockRelease(SpinLock&, IrqFlags) {}

} // namespace duetos::sync

namespace duetos::mm
{

bool CopyFromUser(void* kernel_dst, const void* user_src, u64 len)
{
    if (kernel_dst == nullptr || user_src == nullptr)
    {
        return false;
    }
    if (len > 0ULL)
    {
        std::memcpy(kernel_dst, user_src, static_cast<std::size_t>(len));
    }
    return true;
}

bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    if (user_dst == nullptr || kernel_src == nullptr)
    {
        return false;
    }
    if (len > 0ULL)
    {
        std::memcpy(user_dst, kernel_src, static_cast<std::size_t>(len));
    }
    return true;
}

} // namespace duetos::mm

namespace duetos::core
{

bool ProcessHasCap(const Process* process, Cap cap)
{
    if (process == nullptr)
    {
        return false;
    }
    const auto it = g_cg_env.proc_caps.find(process);
    if (it == g_cg_env.proc_caps.end())
    {
        return false;
    }
    return CapSetHas(it->second, cap);
}

void ProcessRelease(Process* p)
{
    if (p != nullptr)
    {
        --g_cg_env.process_ref_balance;
    }
}

u64 RecordSandboxDenial(Cap cap)
{
    ++g_cg_env.denial_count;
    g_cg_env.last_denied_cap = cap;
    return g_cg_env.denial_count;
}

// cgroup.procs re-checks its target after the attach; fixture processes never exit.
ProcessLifecycleState ProcessLifecycleLoad(const Process*)
{
    return ProcessLifecycleState::Published;
}

// The production subset rule (proc/debug_access_policy.h) over the fixture's
// caps; effective == ceiling here.
bool ProcessMayDebug(const Process* caller, const Process* target)
{
    if (caller == nullptr || target == nullptr)
    {
        return false;
    }
    if (caller == target)
    {
        return true;
    }
    const auto c = g_cg_env.proc_caps.find(caller);
    const auto t = g_cg_env.proc_caps.find(target);
    const u64 caller_bits = c == g_cg_env.proc_caps.end() ? 0ULL : c->second.bits;
    const u64 target_bits = t == g_cg_env.proc_caps.end() ? 0ULL : t->second.bits;
    return DebugAccessAllowed(caller_bits, caller_bits, target_bits, target_bits, 1ULL << static_cast<u32>(kCapDebug));
}

bool LinuxFdPrepare(LinuxFdPrepared* prepared, const Process::LinuxFd& payload, ipc::KObject* owned_kfile,
                    u32 status_flags)
{
    (void)status_flags;
    if (prepared == nullptr)
    {
        return false;
    }
    prepared->snapshot = payload;
    prepared->kfile_ref = owned_kfile;
    prepared->owns_ofd_ref = true;
    return true;
}

void LinuxFdPreparedRelease(LinuxFdPrepared* prepared)
{
    if (prepared != nullptr)
    {
        *prepared = LinuxFdPrepared{};
    }
}

i32 LinuxFdBindLowest(Process* p, u32 lo, LinuxFdPrepared* prepared, bool cloexec, LinuxFdAcquired* acquired_out)
{
    if (p == nullptr || prepared == nullptr || lo >= 16u)
    {
        return -1;
    }
    for (u32 fd = lo; fd < 16u; ++fd)
    {
        if (p->linux_fds[fd].state == 0u)
        {
            Process::LinuxFd installed = prepared->snapshot;
            if (cloexec)
            {
                installed.flags = static_cast<u8>(installed.flags | Process::kLinuxFdFlagCloexec);
            }
            installed.generation = 1u;
            p->linux_fds[fd] = installed;
            if (acquired_out != nullptr)
            {
                acquired_out->snapshot = installed;
                acquired_out->kfile_ref = prepared->kfile_ref;
                acquired_out->owns_ofd_ref = true;
            }
            *prepared = LinuxFdPrepared{};
            return static_cast<i32>(fd);
        }
    }
    return -1;
}

} // namespace duetos::core

namespace duetos::sched
{

core::Process* SchedFindProcessByPidRetained(u64 target_pid)
{
    const auto it = g_cg_env.pid_to_proc.find(target_pid);
    if (it == g_cg_env.pid_to_proc.end() || it->second == nullptr)
    {
        return nullptr;
    }
    ++g_cg_env.process_ref_balance;
    return it->second;
}

} // namespace duetos::sched

namespace duetos::subsystems::linux
{

bool LinuxSchedRtSelfTestStep()
{
    return true;
}

} // namespace duetos::subsystems::linux

// ===========================================================================
// Isolated Inclusion of Real `userland/shell/shell.c` Under Host Test Harness
// ===========================================================================

namespace shell_host_under_test
{

using std::memcpy;
using std::memset;
using std::size_t;
using std::strcmp;
using std::strlen;
using ssize_t = long;

#ifndef STDIN_FILENO
constexpr int STDIN_FILENO = 0;
#endif
#ifndef STDOUT_FILENO
constexpr int STDOUT_FILENO = 1;
#endif
#ifndef STDERR_FILENO
constexpr int STDERR_FILENO = 2;
#endif

constexpr unsigned long DUET_SPAWN_FLAG_LEAST_PRIV = (1UL << 5);
constexpr unsigned long DUET_SPAWN_FLAG_LINUX_ABI = (1UL << 6);

struct duet_spawn_stdio_t
{
    unsigned long stdin_handle;
    unsigned long stdout_handle;
    unsigned long stderr_handle;
};

struct ConsoleMockState
{
    std::string rx;
    size_t rx_pos = 0u;
    std::string tx;
    int pid = 77;
    unsigned long inherited_std[3] = {0UL, 0UL, 0UL};
    int spawn_calls = 0;
    unsigned long last_spawn_flags = 0UL;
    std::string last_spawn_path;
    std::string last_spawn_cmdline;
    std::string accept_spawn_path;

    void Reset(int mock_pid = 77)
    {
        rx.clear();
        rx_pos = 0u;
        tx.clear();
        pid = mock_pid;
        inherited_std[0] = 0UL;
        inherited_std[1] = 0UL;
        inherited_std[2] = 0UL;
        spawn_calls = 0;
        last_spawn_flags = 0UL;
        last_spawn_path.clear();
        last_spawn_cmdline.clear();
        accept_spawn_path.clear();
    }
};

ConsoleMockState g_console_mock;

unsigned long duet_get_inherited_std(int idx)
{
    if (idx < 0 || idx > 2)
    {
        return 0UL;
    }
    return g_console_mock.inherited_std[static_cast<size_t>(idx)];
}

int duet_pipe_create(unsigned long* out_r, unsigned long* out_w)
{
    (void)out_r;
    (void)out_w;
    return -1;
}

long duet_handle_read(unsigned long handle, void* buf, size_t len)
{
    (void)handle;
    (void)buf;
    (void)len;
    return -1L;
}

long duet_handle_write(unsigned long handle, const void* buf, size_t len)
{
    (void)handle;
    (void)buf;
    (void)len;
    return -1L;
}

int duet_handle_close(unsigned long handle)
{
    (void)handle;
    return 0;
}

long duet_spawn_ex(const char* path, unsigned long flags, const duet_spawn_stdio_t* stdio, const char* cmdline,
                   unsigned long* out_proc_handle)
{
    (void)stdio;
    ++g_console_mock.spawn_calls;
    g_console_mock.last_spawn_flags = flags;
    g_console_mock.last_spawn_path = (path != nullptr) ? path : "";
    g_console_mock.last_spawn_cmdline = (cmdline != nullptr) ? cmdline : "";
    if (!g_console_mock.accept_spawn_path.empty() && path != nullptr && g_console_mock.accept_spawn_path == path)
    {
        if (out_proc_handle != nullptr)
        {
            *out_proc_handle = 0x42UL;
        }
        return 123L;
    }
    if (out_proc_handle != nullptr)
    {
        *out_proc_handle = 0UL;
    }
    return -1L;
}

int duet_process_wait(unsigned long proc_handle, unsigned int* out_exit_code)
{
    if (proc_handle == 0x42UL)
    {
        if (out_exit_code != nullptr)
        {
            *out_exit_code = 0u;
        }
        return 0;
    }
    return -1;
}

ssize_t read(int fd, void* buf, size_t len)
{
    if (fd != STDIN_FILENO || buf == nullptr)
    {
        return -1L;
    }
    if (g_console_mock.rx_pos >= g_console_mock.rx.size())
    {
        return 0L;
    }
    const size_t avail = g_console_mock.rx.size() - g_console_mock.rx_pos;
    const size_t take = (len < avail) ? len : avail;
    std::memcpy(buf, g_console_mock.rx.data() + g_console_mock.rx_pos, take);
    g_console_mock.rx_pos += take;
    return static_cast<ssize_t>(take);
}

ssize_t write(int fd, const void* buf, size_t len)
{
    if ((fd != STDOUT_FILENO && fd != STDERR_FILENO) || buf == nullptr)
    {
        return -1L;
    }
    g_console_mock.tx.append(static_cast<const char*>(buf), len);
    return static_cast<ssize_t>(len);
}

int getpid(void)
{
    return g_console_mock.pid;
}

#define DUET_SHELL_HOST_TEST 1
#include "../../userland/shell/shell.c"
#undef DUET_SHELL_HOST_TEST

} // namespace shell_host_under_test

namespace
{

using namespace duetos;
using namespace duetos::apps::terminal;
using namespace duetos::core;
using namespace duetos::drivers::tty;
using namespace duetos::drivers::video;
using namespace duetos::drivers::virtio;
using namespace duetos::proc::cgroup;
using namespace duetos::subsystems::linux;

void ResetTerminalEnv()
{
    DevPtsResetAll();
    PtyResetAll();
    ConsoleMuxReset();
    duetos::i18n::ResetLocaleState();
    duetos::accessibility::GlobalA11yCompositor().Reset(true, true);
    g_crypto_serial.clear();
}

// ===========================================================================
// 1. Failure Ledger FL-05: `LinuxCgroupWriteKernel` Live-PID Validation
// ===========================================================================

void TestFl05LinuxCgroupWriteKernel()
{
    g_cg_env.Reset();
    CgroupInit();
    CgroupFsResetMetadata(nullptr);
    CgroupFsInit();

    auto admin = MakeHostProcess(100ULL, CapSet{1ULL << static_cast<u32>(kCapServiceControl)});
    auto target = MakeHostProcess(201ULL, CapSetEmpty());
    EXPECT_EQ(target->pid, 201ULL);

    EXPECT_EQ(LinuxCgroupMkdir(admin.get(), "/sys/fs/cgroup/w23_fl05"), 0);

    const i64 procs_fd = LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w23_fl05/cgroup.procs", kO_RDWR);
    const i64 cpumax_fd = LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w23_fl05/cpu.max", kO_RDWR);
    const i64 ctrl_fd = LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w23_fl05/cgroup.controllers", kO_RDONLY);
    const i64 dir_fd = LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w23_fl05", kO_RDONLY);
    EXPECT_TRUE(procs_fd >= 3);
    EXPECT_TRUE(cpumax_fd >= 3);
    EXPECT_TRUE(ctrl_fd >= 3);
    EXPECT_TRUE(dir_fd >= 3);

    const Process::LinuxFd& procs_snap = admin->linux_fds[static_cast<std::size_t>(procs_fd)];
    const Process::LinuxFd& cpumax_snap = admin->linux_fds[static_cast<std::size_t>(cpumax_fd)];
    const Process::LinuxFd& ctrl_snap = admin->linux_fds[static_cast<std::size_t>(ctrl_fd)];
    const Process::LinuxFd& dir_snap = admin->linux_fds[static_cast<std::size_t>(dir_fd)];

    // FL-05 core regression: kernel-sourced write (`sendfile`/`copy_file_range`)
    // of a nonexistent/dead PID into `cgroup.procs` MUST fail with `-ESRCH` (-3)
    // and must NOT attach that dead PID to the cgroup!
    EXPECT_EQ(LinuxCgroupWriteKernel(admin.get(), procs_snap, "99999\n", 6u), -3);
    EXPECT_EQ(g_cg_env.process_ref_balance, 0);

    char read_buf[64] = {};
    EXPECT_EQ(LinuxCgroupReadKernel(procs_snap, 0ULL, read_buf, sizeof(read_buf)), 0);

    // Malformed & out-of-range PIDs rejected strictly before touching cgroup state.
    EXPECT_EQ(LinuxCgroupWriteKernel(admin.get(), procs_snap, "0\n", 2u), -22);
    EXPECT_EQ(LinuxCgroupWriteKernel(admin.get(), procs_snap, "-5\n", 3u), -22);
    EXPECT_EQ(LinuxCgroupWriteKernel(admin.get(), procs_snap, "abc\n", 4u), -22);
    EXPECT_EQ(LinuxCgroupWriteKernel(admin.get(), procs_snap, "201 extra\n", 10u), -22);
    const char embedded_nul[4] = {'2', '0', '1', '\0'};
    EXPECT_EQ(LinuxCgroupWriteKernel(admin.get(), procs_snap, embedded_nul, 4u), -22);
    EXPECT_EQ(LinuxCgroupWriteKernel(admin.get(), procs_snap, "4294967296\n", 11u), -34);

    // Live PID (201) succeeds via `LinuxCgroupWriteKernel`, balances its retained
    // process ref cleanly, and appears in `cgroup.procs`.
    EXPECT_EQ(LinuxCgroupWriteKernel(admin.get(), procs_snap, "201\n", 4u), 4);
    EXPECT_EQ(g_cg_env.process_ref_balance, 0);

    const i64 n_procs = LinuxCgroupReadKernel(procs_snap, 0ULL, read_buf, sizeof(read_buf) - 1u);
    EXPECT_EQ(n_procs, 4);
    read_buf[static_cast<std::size_t>(n_procs)] = '\0';
    EXPECT_STREQ(read_buf, "201\n");

    // Once target PID exits (removed from live PID table), re-writing it via
    // `LinuxCgroupWriteKernel` is rejected with `-ESRCH`.
    LinuxCgroupOnProcessExit(201u);
    g_cg_env.pid_to_proc.erase(201ULL);
    EXPECT_EQ(LinuxCgroupWriteKernel(admin.get(), procs_snap, "201\n", 4u), -3);
    EXPECT_EQ(g_cg_env.process_ref_balance, 0);

    // Parity check: user-buffer `LinuxCgroupWrite` uses the exact same validation.
    const char dead_pid[] = "77777\n";
    const u64 dead_addr = static_cast<u64>(reinterpret_cast<std::uintptr_t>(dead_pid));
    EXPECT_EQ(LinuxCgroupWrite(admin.get(), procs_snap, dead_addr, 6ULL), -3);

    // Non-`cgroup.procs` writable control file (`cpu.max`) succeeds and persists.
    const char cpu_cfg[] = "50000 100000\n";
    EXPECT_EQ(LinuxCgroupWriteKernel(admin.get(), cpumax_snap, cpu_cfg, std::strlen(cpu_cfg)),
              static_cast<i64>(std::strlen(cpu_cfg)));
    const i64 n_cpu = LinuxCgroupReadKernel(cpumax_snap, 0ULL, read_buf, sizeof(read_buf) - 1u);
    EXPECT_EQ(n_cpu, static_cast<i64>(std::strlen(cpu_cfg)));
    read_buf[static_cast<std::size_t>(n_cpu)] = '\0';
    EXPECT_STREQ(read_buf, "50000 100000\n");

    // Guard rails: RO control file (`-EACCES`), directory (`-EISDIR`), invalid FD
    // (`-EBADF`), zero-length write (`0`), null/oversized payload (`-EINVAL`).
    EXPECT_EQ(LinuxCgroupWriteKernel(admin.get(), ctrl_snap, "cpu\n", 4u), -13);
    EXPECT_EQ(LinuxCgroupWriteKernel(admin.get(), dir_snap, "100\n", 4u), -21);
    // There is no trusted null caller: a kernel-sourced write always names its process.
    EXPECT_EQ(LinuxCgroupWriteKernel(nullptr, cpumax_snap, "max\n", 4u), -13);
    Process::LinuxFd bad_fd{};
    EXPECT_EQ(LinuxCgroupWriteKernel(admin.get(), bad_fd, "100\n", 4u), -9);
    EXPECT_EQ(LinuxCgroupWriteKernel(admin.get(), cpumax_snap, nullptr, 0u), 0);
    EXPECT_EQ(LinuxCgroupWriteKernel(admin.get(), cpumax_snap, nullptr, 4u), -22);
    char oversized[kCgroupFsMaxWriteLen + 8u];
    std::memset(oversized, '1', sizeof(oversized));
    EXPECT_EQ(LinuxCgroupWriteKernel(admin.get(), cpumax_snap, oversized, sizeof(oversized)), -22);

    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/w23_fl05"), 0);
}

// ===========================================================================
// 2. Failure Ledger FL-03: `VirtioBlkEffectiveBudgetTicks` + Post-Expiry
//    Completion Recovery Seam
// ===========================================================================

struct SimulatedFinalSweep
{
    static constexpr u32 kSlots = 10u;
    static constexpr u32 kDescsPerSlot = 3u;

    u32 used_heads[16] = {};
    u32 used_write = 0u;
    u32 used_read = 0u;
    u8 slot_done[kSlots] = {};
    u32 target_slot = 0u;
    u32 lock_acquires = 0u;
    u32 lock_releases = 0u;

    void CompleteSlot(u32 slot) { used_heads[used_write++] = slot * kDescsPerSlot; }

    static u32 LockedDrainCallback(void* raw_ctx, u8* out_slot_done)
    {
        auto* sim = static_cast<SimulatedFinalSweep*>(raw_ctx);
        ++sim->lock_acquires;
        u32 drained = 0u;
        while (sim->used_read < sim->used_write)
        {
            const u32 slot = sim->used_heads[sim->used_read++] / kDescsPerSlot;
            if (slot < kSlots)
            {
                sim->slot_done[slot] = 1u;
            }
            ++drained;
        }
        if (out_slot_done != nullptr)
        {
            *out_slot_done = sim->slot_done[sim->target_slot];
        }
        ++sim->lock_releases;
        return drained;
    }
};

void TestFl03VirtioBlkBudgetAndExpiryRecovery()
{
    // Pure budget helper: 200 ticks (2 s) on bare metal, 600 ticks (6 s) under emulator/TCG.
    EXPECT_EQ(kBlkBudgetTicks, 200ULL);
    EXPECT_EQ(kBlkEmulatorBudgetTicks, 600ULL);
    EXPECT_EQ(VirtioBlkEffectiveBudgetTicks(/*is_emulator=*/false), 200ULL);
    EXPECT_EQ(VirtioBlkEffectiveBudgetTicks(/*is_emulator=*/true), 600ULL);

    // Case 1: Already completed before expiry -> fast complete without invoking final drain.
    {
        SimulatedFinalSweep sim{};
        sim.target_slot = 2u;
        const VirtioBlkExpiryRecoveryResult r = VirtioBlkWaitExpiryRecovery(
            /*slot_done_now=*/true, /*deadline_expired=*/true, &SimulatedFinalSweep::LockedDrainCallback, &sim);
        EXPECT_TRUE(r.completed);
        EXPECT_FALSE(r.final_sweep_ran);
        EXPECT_EQ(r.drained, 0u);
        EXPECT_EQ(sim.lock_acquires, 0u);
    }

    // Case 2: Not done and deadline not expired -> keep waiting, do not run final sweep.
    {
        SimulatedFinalSweep sim{};
        sim.target_slot = 2u;
        sim.CompleteSlot(2u);
        const VirtioBlkExpiryRecoveryResult r = VirtioBlkWaitExpiryRecovery(
            /*slot_done_now=*/false, /*deadline_expired=*/false, &SimulatedFinalSweep::LockedDrainCallback, &sim);
        EXPECT_FALSE(r.completed);
        EXPECT_FALSE(r.final_sweep_ran);
        EXPECT_EQ(r.drained, 0u);
        EXPECT_EQ(sim.lock_acquires, 0u);
    }

    // Case 3: Completion arrived in used ring right as tick counter rolled past
    // deadline -> final vq_lock-guarded drain recovers slot cleanly!
    {
        SimulatedFinalSweep sim{};
        sim.target_slot = 4u;
        sim.CompleteSlot(4u);
        const VirtioBlkExpiryRecoveryResult r = VirtioBlkWaitExpiryRecovery(
            /*slot_done_now=*/false, /*deadline_expired=*/true, &SimulatedFinalSweep::LockedDrainCallback, &sim);
        EXPECT_TRUE(r.completed);
        EXPECT_TRUE(r.final_sweep_ran);
        EXPECT_EQ(r.drained, 1u);
        EXPECT_EQ(sim.slot_done[4u], 1u);
        EXPECT_EQ(sim.lock_acquires, 1u);
        EXPECT_EQ(sim.lock_releases, 1u);
    }

    // Case 4: Sibling slot completed at deadline expiry, target slot still missing ->
    // sibling slot is marked done while target slot times out cleanly.
    {
        SimulatedFinalSweep sim{};
        sim.target_slot = 5u;
        sim.CompleteSlot(1u);
        const VirtioBlkExpiryRecoveryResult r = VirtioBlkWaitExpiryRecovery(
            /*slot_done_now=*/false, /*deadline_expired=*/true, &SimulatedFinalSweep::LockedDrainCallback, &sim);
        EXPECT_FALSE(r.completed);
        EXPECT_TRUE(r.final_sweep_ran);
        EXPECT_EQ(r.drained, 1u);
        EXPECT_EQ(sim.slot_done[1u], 1u);
        EXPECT_EQ(sim.slot_done[5u], 0u);
        EXPECT_EQ(sim.lock_acquires, 1u);
        EXPECT_EQ(sim.lock_releases, 1u);
    }

    // Case 5: Empty used ring or null drain callback on expiry fails closed.
    {
        SimulatedFinalSweep sim{};
        sim.target_slot = 0u;
        const VirtioBlkExpiryRecoveryResult empty_r = VirtioBlkWaitExpiryRecovery(
            /*slot_done_now=*/false, /*deadline_expired=*/true, &SimulatedFinalSweep::LockedDrainCallback, &sim);
        EXPECT_FALSE(empty_r.completed);
        EXPECT_TRUE(empty_r.final_sweep_ran);
        EXPECT_EQ(empty_r.drained, 0u);

        const VirtioBlkExpiryRecoveryResult null_r =
            VirtioBlkWaitExpiryRecovery(/*slot_done_now=*/false, /*deadline_expired=*/true, nullptr, nullptr);
        EXPECT_FALSE(null_r.completed);
        EXPECT_TRUE(null_r.final_sweep_ran);
        EXPECT_EQ(null_r.drained, 0u);
    }

    // Boot `no-disk-write` / `hw-safe=1` safety gate (Cycle 1 BLOCKING #2):
    // reads remain allowed while write (1), flush (4), and discard (11) fail closed.
    EXPECT_FALSE(VirtioBlkHdrTypeMutatesDisk(0u));
    EXPECT_TRUE(VirtioBlkHdrTypeMutatesDisk(1u));
    EXPECT_TRUE(VirtioBlkHdrTypeMutatesDisk(4u));
    EXPECT_TRUE(VirtioBlkHdrTypeMutatesDisk(11u));
    EXPECT_TRUE(VirtioBlkMutationAllowed(/*dev_read_only=*/false, /*boot_no_disk_write=*/false));
    EXPECT_FALSE(VirtioBlkMutationAllowed(/*dev_read_only=*/true, /*boot_no_disk_write=*/false));
    EXPECT_FALSE(VirtioBlkMutationAllowed(/*dev_read_only=*/false, /*boot_no_disk_write=*/true));
    EXPECT_FALSE(VirtioBlkMutationAllowed(/*dev_read_only=*/true, /*boot_no_disk_write=*/true));

    BootSafetyPolicyInit("");
    EXPECT_FALSE(BootNoDiskWrite());
    EXPECT_TRUE(VirtioBlkAllowsDiskMutation(/*dev_read_only=*/false));
    EXPECT_FALSE(VirtioBlkAllowsDiskMutation(/*dev_read_only=*/true));

    BootSafetyPolicyInit("no-disk-write=1");
    EXPECT_TRUE(BootNoDiskWrite());
    EXPECT_FALSE(VirtioBlkAllowsDiskMutation(/*dev_read_only=*/false));

    BootSafetyPolicyInit("hw-safe=1");
    EXPECT_TRUE(BootNoDiskWrite());
    EXPECT_FALSE(VirtioBlkAllowsDiskMutation(/*dev_read_only=*/false));

    BootSafetyPolicyInit("");
}

// Under QEMU/TCG on a loaded host a virtio-blk write can complete later than
// the 6 s emulator budget; the boot self-test then failed sub-check 3 and the
// abandoned request left the caller's buffer in a live descriptor. The wait
// policy must keep waiting past the soft budget (reporting it once), fail only
// at the hard ceiling, and route every failure through a device quiesce so the
// caller's buffer is never handed back while the device can still DMA into it.
void TestVirtioBlkSlowCompletionPolicy()
{
    using A = VirtioBlkWaitAction;
    const u64 soft_emu = VirtioBlkEffectiveBudgetTicks(/*is_emulator=*/true);
    const u64 hard_emu = VirtioBlkHardBudgetTicks(/*is_emulator=*/true);
    const u64 soft_hw = VirtioBlkEffectiveBudgetTicks(/*is_emulator=*/false);
    const u64 hard_hw = VirtioBlkHardBudgetTicks(/*is_emulator=*/false);
    EXPECT_TRUE(hard_emu > soft_emu);
    EXPECT_TRUE(hard_hw > soft_hw);
    // The self-test join must outlast one request's hard ceiling, or it
    // declares a lane wedged while that lane is still legitimately waiting.
    EXPECT_TRUE(VirtioBlkSelfTestJoinTicks(/*is_emulator=*/true) > hard_emu);
    EXPECT_TRUE(VirtioBlkSelfTestJoinTicks(/*is_emulator=*/false) > hard_hw);

    // Replay the observed failure: the device completes a write 8 s (800
    // ticks) after submission, past the 600-tick emulator budget.
    constexpr u64 kLandsAt = 800;
    bool reported = false;
    bool completed = false;
    bool failed = false;
    u32 reports = 0;
    for (u64 t = 0; t <= hard_emu && !completed && !failed; t += 2)
    {
        const A action = VirtioBlkDecideWait(t >= kLandsAt, /*device_usable=*/true, t, reported, true);
        if (action == A::Complete)
            completed = true;
        else if (action == A::FailQuiesce)
            failed = true;
        else if (action == A::ReportSlow)
        {
            reported = true;
            ++reports;
        }
    }
    EXPECT_TRUE(completed);
    EXPECT_FALSE(failed);
    EXPECT_EQ(reports, 1u);

    // A device that never completes fails at the hard ceiling, not before.
    EXPECT_TRUE(VirtioBlkDecideWait(false, true, soft_emu, false, true) == A::ReportSlow);
    EXPECT_TRUE(VirtioBlkDecideWait(false, true, soft_emu, true, true) == A::KeepWaiting);
    EXPECT_TRUE(VirtioBlkDecideWait(false, true, hard_emu - 1, true, true) == A::KeepWaiting);
    EXPECT_TRUE(VirtioBlkDecideWait(false, true, hard_emu, true, true) == A::FailQuiesce);
    EXPECT_TRUE(VirtioBlkDecideWait(false, true, soft_hw - 1, false, false) == A::KeepWaiting);
    EXPECT_TRUE(VirtioBlkDecideWait(false, true, soft_hw, false, false) == A::ReportSlow);
    EXPECT_TRUE(VirtioBlkDecideWait(false, true, hard_hw, true, false) == A::FailQuiesce);

    // A device that vanished or was quiesced by another waiter fails now,
    // still through the quiesce step; a landed completion always wins.
    EXPECT_TRUE(VirtioBlkDecideWait(false, /*device_usable=*/false, 0, false, true) == A::FailQuiesce);
    EXPECT_TRUE(VirtioBlkDecideWait(true, /*device_usable=*/false, hard_emu * 2, true, true) == A::Complete);
}

// ===========================================================================
// 3. `userland/shell/shell.c` PTY Arg/Env Parsing & Default Console Boot
// ===========================================================================

void TestUsershellPtyArgParsingAndConsoleDefault()
{
    using namespace shell_host_under_test;

    // Formatting `/dev/pts/<N>`.
    char path_buf[32] = {};
    EXPECT_EQ(duet_shell_format_pts_path(0u, path_buf, sizeof(path_buf)), 1);
    EXPECT_STREQ(path_buf, "/dev/pts/0");
    EXPECT_EQ(duet_shell_format_pts_path(15u, path_buf, sizeof(path_buf)), 1);
    EXPECT_STREQ(path_buf, "/dev/pts/15");
    EXPECT_EQ(duet_shell_format_pts_path(3u, path_buf, 8u), 0);

    // Default (no args, no env).
    duet_shell_pty_config_t cfg{};
    EXPECT_EQ(duet_shell_parse_pty_args(0, nullptr, nullptr, &cfg), 0);
    EXPECT_EQ(cfg.kind, DUET_SHELL_ATTACH_NONE);
    EXPECT_EQ(cfg.local_echo, 1);
    EXPECT_EQ(cfg.explicit_echo_set, 0);

    // `--pts <N>`, `--pts=<N>`, `--pts /dev/pts/<N>`.
    {
        const char* argv1[] = {"usershell", "--pts", "3"};
        EXPECT_EQ(duet_shell_parse_pty_args(3, argv1, nullptr, &cfg), 0);
        EXPECT_EQ(cfg.kind, DUET_SHELL_ATTACH_PTS_INDEX);
        EXPECT_EQ(cfg.pts_index, 3u);

        const char* argv2[] = {"usershell", "--pts=0"};
        EXPECT_EQ(duet_shell_parse_pty_args(2, argv2, nullptr, &cfg), 0);
        EXPECT_EQ(cfg.kind, DUET_SHELL_ATTACH_PTS_INDEX);
        EXPECT_EQ(cfg.pts_index, 0u);

        const char* argv3[] = {"usershell", "--pts", "/dev/pts/11", "--no-echo"};
        EXPECT_EQ(duet_shell_parse_pty_args(4, argv3, nullptr, &cfg), 0);
        EXPECT_EQ(cfg.kind, DUET_SHELL_ATTACH_PTS_INDEX);
        EXPECT_EQ(cfg.pts_index, 11u);
        EXPECT_EQ(cfg.local_echo, 0);
        EXPECT_EQ(cfg.explicit_echo_set, 1);
    }

    // `--pty-fd <fd>` and `--pty-fd=<fd>`.
    {
        const char* argv1[] = {"usershell", "--pty-fd", "4"};
        EXPECT_EQ(duet_shell_parse_pty_args(3, argv1, "9", &cfg), 0);
        EXPECT_EQ(cfg.kind, DUET_SHELL_ATTACH_PTY_FD);
        EXPECT_EQ(cfg.pty_fd, 4L);

        const char* argv2[] = {"usershell", "--pty-fd=7", "--local-echo"};
        EXPECT_EQ(duet_shell_parse_pty_args(3, argv2, nullptr, &cfg), 0);
        EXPECT_EQ(cfg.kind, DUET_SHELL_ATTACH_PTY_FD);
        EXPECT_EQ(cfg.pty_fd, 7L);
        EXPECT_EQ(cfg.local_echo, 1);
        EXPECT_EQ(cfg.explicit_echo_set, 1);
    }

    // `DUET_PTS` env fallback (`<N>` and `/dev/pts/<N>`) + CLI override.
    {
        const char* argv0[] = {"usershell"};
        EXPECT_EQ(duet_shell_parse_pty_args(1, argv0, "5", &cfg), 0);
        EXPECT_EQ(cfg.kind, DUET_SHELL_ATTACH_PTS_INDEX);
        EXPECT_EQ(cfg.pts_index, 5u);

        EXPECT_EQ(duet_shell_parse_pty_args(1, argv0, "/dev/pts/8", &cfg), 0);
        EXPECT_EQ(cfg.kind, DUET_SHELL_ATTACH_PTS_INDEX);
        EXPECT_EQ(cfg.pts_index, 8u);

        const char* argv_cli[] = {"usershell", "--pts", "2"};
        EXPECT_EQ(duet_shell_parse_pty_args(3, argv_cli, "9", &cfg), 0);
        EXPECT_EQ(cfg.kind, DUET_SHELL_ATTACH_PTS_INDEX);
        EXPECT_EQ(cfg.pts_index, 2u);
    }

    // Hostile / malformed flags rejected cleanly.
    {
        const char* bad_missing[] = {"usershell", "--pts"};
        const char* bad_neg[] = {"usershell", "--pts", "-1"};
        const char* bad_lead0[] = {"usershell", "--pts", "01"};
        const char* bad_trav[] = {"usershell", "--pts", "/dev/pts/../0"};
        const char* bad_ovf[] = {"usershell", "--pts", "4294967296"};
        const char* bad_fd_neg[] = {"usershell", "--pty-fd", "-2"};
        const char* bad_fd_lead0[] = {"usershell", "--pty-fd=01"};
        const char* bad_both[] = {"usershell", "--pts", "0", "--pty-fd", "3"};
        const char* bad_unknown[] = {"usershell", "--bogus"};
        const char* argv0[] = {"usershell"};

        EXPECT_EQ(duet_shell_parse_pty_args(2, bad_missing, nullptr, &cfg), -1);
        EXPECT_EQ(duet_shell_parse_pty_args(3, bad_neg, nullptr, &cfg), -1);
        EXPECT_EQ(duet_shell_parse_pty_args(3, bad_lead0, nullptr, &cfg), -1);
        EXPECT_EQ(duet_shell_parse_pty_args(3, bad_trav, nullptr, &cfg), -1);
        EXPECT_EQ(duet_shell_parse_pty_args(3, bad_ovf, nullptr, &cfg), -1);
        EXPECT_EQ(duet_shell_parse_pty_args(3, bad_fd_neg, nullptr, &cfg), -1);
        EXPECT_EQ(duet_shell_parse_pty_args(2, bad_fd_lead0, nullptr, &cfg), -1);
        EXPECT_EQ(duet_shell_parse_pty_args(5, bad_both, nullptr, &cfg), -1);
        EXPECT_EQ(duet_shell_parse_pty_args(2, bad_unknown, nullptr, &cfg), -1);
        EXPECT_EQ(duet_shell_parse_pty_args(1, argv0, "01", &cfg), -1);
        EXPECT_EQ(duet_shell_parse_pty_args(1, argv0, "/dev/pts/bad", &cfg), -1);
        EXPECT_EQ(duet_shell_parse_pty_args(0, nullptr, nullptr, nullptr), -1);
    }

    // Default serial/console boot behavior preserved 100% for ctest-boot-smoke.
    {
        g_console_mock.Reset(77);
        g_console_mock.rx = "help\ntty\n";

        duet_shell_io_ops_t ops{};
        ops.getpid_fn = [](void*) -> int { return g_console_mock.pid; };
        const int rc = duet_shell_run_with_args(0, nullptr, nullptr, &ops);
        EXPECT_EQ(rc, 77);
        const char* expect_banner = "DuetOS userland shell v0\npid=77\ntype 'help' for commands.\nduet$ ";
        EXPECT_EQ(g_console_mock.tx.find(expect_banner), 0u);
        EXPECT_TRUE(g_console_mock.tx.find(
                        "commands: help, pid, echo <args>, exit, tty, pwd, whoami, uname [-a|-s|-r|-m|-n], clear, "
                        "<path> [args...] [| <cmd> ...]\n") != std::string::npos);
        EXPECT_TRUE(g_console_mock.tx.find("/dev/tty\n") != std::string::npos);
        EXPECT_TRUE(g_console_mock.tx.find("\n[shell] stdin closed — exiting\n") != std::string::npos);
    }
}

// ===========================================================================
// 4. End-to-End `Terminal` <-> `usershell` DevPts Slave Bridge Harness
// ===========================================================================

struct DevPtsShellBridge
{
    static constexpr std::size_t kMaxFds = 16u;
    DevPtsHandle fds[kMaxFds] = {};
    u32 shell_pid = 101u;
    u32 close_count = 0u;

    void Reset(u32 pid)
    {
        for (std::size_t i = 0u; i < kMaxFds; ++i)
        {
            fds[i] = kInvalidDevPtsHandle;
        }
        shell_pid = pid;
        close_count = 0u;
    }

    long InstallHandle(DevPtsHandle h)
    {
        for (std::size_t i = 0u; i < kMaxFds; ++i)
        {
            if (!fds[i].IsValid())
            {
                fds[i] = h;
                return static_cast<long>(i);
            }
        }
        return -1L;
    }

    DevPtsHandle Lookup(long fd) const
    {
        if (fd < 0L || static_cast<std::size_t>(fd) >= kMaxFds)
        {
            return kInvalidDevPtsHandle;
        }
        return fds[static_cast<std::size_t>(fd)];
    }

    static long OpenPts(void* raw_ctx, unsigned int pts_index, int* out_pty_echo)
    {
        auto* b = static_cast<DevPtsShellBridge*>(raw_ctx);
        DevPtsHandle slave = kInvalidDevPtsHandle;
        if (DevPtsOpenPts(pts_index, b->shell_pid, &slave, /*privileged=*/true) != kDevPtsOk || !slave.IsValid())
        {
            return -1L;
        }
        PtyTermios t{};
        if (out_pty_echo != nullptr)
        {
            *out_pty_echo =
                (DevPtsIoctl(slave, kIoctlTcgets, &t, sizeof(t)) == kDevPtsOk && (t.lflag & kPtyEcho) != 0u) ? 1 : 0;
        }
        const long fd = b->InstallHandle(slave);
        if (fd < 0L)
        {
            (void)DevPtsCloseHandle(slave);
        }
        return fd;
    }

    static int ConfigurePty(void* raw_ctx, long fd, int want_raw_no_echo, int* out_pty_echo)
    {
        auto* b = static_cast<DevPtsShellBridge*>(raw_ctx);
        const DevPtsHandle h = b->Lookup(fd);
        if (!h.IsValid())
        {
            return -1;
        }
        PtyTermios t{};
        if (DevPtsIoctl(h, kIoctlTcgets, &t, sizeof(t)) != kDevPtsOk)
        {
            return -1;
        }
        if (want_raw_no_echo)
        {
            t.iflag = kPtyIcrnl;
            t.oflag = kPtyOnlcr;
            t.lflag &= ~(kPtyIcanon | kPtyEcho | kPtyEchoe | kPtyEchok | kPtyIsig);
        }
        else
        {
            t.iflag = kPtyIcrnl;
            t.oflag = kPtyOnlcr;
            t.lflag |= (kPtyIcanon | kPtyEcho | kPtyEchoe | kPtyIsig);
        }
        if (DevPtsIoctl(h, kIoctlTcsets, &t, sizeof(t)) != kDevPtsOk)
        {
            return -1;
        }
        if (out_pty_echo != nullptr)
        {
            *out_pty_echo = ((t.lflag & kPtyEcho) != 0u) ? 1 : 0;
        }
        return 0;
    }

    static int GetWinsize(void* raw_ctx, long fd, shell_host_under_test::duet_shell_winsize_t* out_ws)
    {
        auto* b = static_cast<DevPtsShellBridge*>(raw_ctx);
        const DevPtsHandle h = b->Lookup(fd);
        if (!h.IsValid() || out_ws == nullptr)
        {
            return -1;
        }
        DevPtsWinsize ws{};
        if (DevPtsIoctl(h, kIoctlTiocgwinsz, &ws, sizeof(ws)) != kDevPtsOk)
        {
            return -1;
        }
        out_ws->rows = ws.ws_row;
        out_ws->cols = ws.ws_col;
        out_ws->xpixel = ws.ws_xpixel;
        out_ws->ypixel = ws.ws_ypixel;
        return 0;
    }

    static long ReadFn(void* raw_ctx, long fd, void* buf, std::size_t len)
    {
        auto* b = static_cast<DevPtsShellBridge*>(raw_ctx);
        const DevPtsHandle h = b->Lookup(fd);
        if (!h.IsValid())
        {
            return -1L;
        }
        return static_cast<long>(DevPtsRead(h, static_cast<u8*>(buf), len));
    }

    static long WriteFn(void* raw_ctx, long fd, const void* buf, std::size_t len)
    {
        auto* b = static_cast<DevPtsShellBridge*>(raw_ctx);
        const DevPtsHandle h = b->Lookup(fd);
        if (!h.IsValid())
        {
            return -1L;
        }
        return static_cast<long>(DevPtsWrite(h, static_cast<const u8*>(buf), len));
    }

    static int CloseFn(void* raw_ctx, long fd)
    {
        auto* b = static_cast<DevPtsShellBridge*>(raw_ctx);
        const DevPtsHandle h = b->Lookup(fd);
        if (!h.IsValid())
        {
            return -1;
        }
        b->fds[static_cast<std::size_t>(fd)] = kInvalidDevPtsHandle;
        ++b->close_count;
        return (DevPtsCloseHandle(h) == kDevPtsOk) ? 0 : -1;
    }

    static int GetPidFn(void* raw_ctx) { return static_cast<int>(static_cast<DevPtsShellBridge*>(raw_ctx)->shell_pid); }

    shell_host_under_test::duet_shell_io_ops_t MakeOps()
    {
        shell_host_under_test::duet_shell_io_ops_t ops{};
        ops.ctx = this;
        ops.open_pts = &DevPtsShellBridge::OpenPts;
        ops.configure_pty = &DevPtsShellBridge::ConfigurePty;
        ops.get_winsize = &DevPtsShellBridge::GetWinsize;
        ops.read_fn = &DevPtsShellBridge::ReadFn;
        ops.write_fn = &DevPtsShellBridge::WriteFn;
        ops.close_fn = &DevPtsShellBridge::CloseFn;
        ops.getpid_fn = &DevPtsShellBridge::GetPidFn;
        ops.sleep_ms_fn = nullptr;
        return ops;
    }
};

void FeedMasterString(const char* s)
{
    for (std::size_t i = 0u; s[i] != '\0'; ++i)
    {
        EXPECT_TRUE(TerminalFeedChar(s[i]));
    }
}

void TestTerminalUsershellAttachResizeNoDoubleEchoAndDetach()
{
    using namespace shell_host_under_test;

    ResetTerminalEnv();
    TerminalInit(0u);

    // Non-PTY session 0 rejects usershell slave attach.
    EXPECT_FALSE(TerminalAttachUsershellSlave(kConsoleSessionDefault, 101u));

    DevPtsHandle master_h = kInvalidDevPtsHandle;
    u32 pts_id = kInvalidPtyId;
    const ConsoleSessionId pty_sid = TerminalOpenPtySession("usershell", 0u, &master_h, &pts_id);
    EXPECT_NE(pty_sid, kConsoleSessionInvalid);
    EXPECT_TRUE(master_h.IsValid());
    EXPECT_TRUE(TerminalSwitchSession(pty_sid));

    // A. `ShellLocalEcho` mode + `--pts <N>` attach: PTY ECHO disabled, shell echoes once.
    {
        TerminalUsershellAttachment att{};
        EXPECT_TRUE(TerminalAttachUsershellSlave(pty_sid, 101u, TerminalEchoMode::ShellLocalEcho, &att));
        EXPECT_TRUE(att.attached);
        EXPECT_FALSE(att.eof_detached);
        EXPECT_FALSE(att.pty_echo_enabled);
        EXPECT_TRUE(att.shell_local_echo);
        EXPECT_EQ(att.pts_id, pts_id);
        EXPECT_EQ(att.shell_pid, 101u);
        EXPECT_TRUE(att.slave_handle.IsValid());
        EXPECT_TRUE(std::strstr(TerminalHeaderText(), "[PTY]") != nullptr);
        EXPECT_TRUE(std::strstr(TerminalHeaderText(), "[SH]") != nullptr);

        // Duplicate attach on same session rejected cleanly.
        EXPECT_FALSE(TerminalAttachUsershellSlave(pty_sid, 102u));

        // Verify PTY termios disabled ECHO/ICANON while keeping ONLCR.
        PtyTermios term{};
        EXPECT_EQ(DevPtsIoctl(att.slave_handle, kIoctlTcgets, &term, sizeof(term)), kDevPtsOk);
        EXPECT_EQ(term.lflag & kPtyEcho, 0u);
        EXPECT_EQ(term.lflag & kPtyIcanon, 0u);
        EXPECT_NE(term.oflag & kPtyOnlcr, 0u);

        // Attach real `usershell` via `--pts <pts_id>` onto the PTY slave.
        DevPtsShellBridge bridge{};
        bridge.Reset(101u);
        const auto ops = bridge.MakeOps();

        char pts_arg[16] = {};
        EXPECT_EQ(duet_shell_format_pts_path(pts_id, pts_arg, sizeof(pts_arg)), 1);
        const char* argv_pts[] = {"usershell", "--pts", pts_arg};
        duet_shell_pty_config_t cfg{};
        EXPECT_EQ(duet_shell_parse_pty_args(3, argv_pts, nullptr, &cfg), 0);

        duet_shell_session_t sh{};
        EXPECT_EQ(duet_shell_session_attach(&sh, &cfg, &ops), 0);
        EXPECT_EQ(sh.attached, 1);
        EXPECT_EQ(sh.local_echo, 1);
        EXPECT_EQ(sh.pty_echo_enabled, 0);

        // Pump banner into VT grid, then clear so command/output rows start at row 0.
        EXPECT_TRUE(TerminalPumpPtySession(pty_sid) > 0u);
        TerminalClearScreen();

        // Feed "tty\n" from Terminal master -> PTY must NOT echo before shell reads!
        FeedMasterString("tty\n");
        EXPECT_EQ(TerminalPumpPtySession(pty_sid), 0u);

        EXPECT_EQ(duet_shell_session_poll_once(&sh), 1);
        EXPECT_TRUE(TerminalPumpPtySession(pty_sid) > 0u);

        char lines[6][64] = {};
        const u32 got = TerminalSnapshotRecentLines(&lines[0][0], 6u, 64u);
        EXPECT_EQ(got, 3u);
        EXPECT_STREQ(lines[0], "tty"); // Single echo, NEVER "ttttttyy"!
        EXPECT_STREQ(lines[1], pts_arg);
        EXPECT_STREQ(lines[2], "duet$");

        // Interactive Backspace editing + `echo` over raw PTY without double-echo.
        TerminalClearScreen();
        FeedMasterString("ecxh\x7F\x7Fho wave23\n");
        EXPECT_EQ(TerminalPumpPtySession(pty_sid), 0u);
        EXPECT_EQ(duet_shell_session_poll_once(&sh), 1);
        EXPECT_TRUE(TerminalPumpPtySession(pty_sid) > 0u);

        const u32 got2 = TerminalSnapshotRecentLines(&lines[0][0], 6u, 64u);
        EXPECT_EQ(got2, 3u);
        EXPECT_STREQ(lines[0], "echo wave23");
        EXPECT_STREQ(lines[1], "wave23");
        EXPECT_STREQ(lines[2], "duet$");

        // Window-size `TIOCGWINSZ` + `SIGWINCH` resize notification.
        struct ResizeLog
        {
            u32 calls = 0u;
            ConsoleSessionId sid = kConsoleSessionInvalid;
            DevPtsWinsize last_ws{};
        } rlog{};
        auto on_resize = [](ConsoleSessionId sid, const DevPtsWinsize& ws, void* ctx)
        {
            auto* l = static_cast<ResizeLog*>(ctx);
            ++l->calls;
            l->sid = sid;
            l->last_ws = ws;
        };
        EXPECT_TRUE(TerminalSetUsershellResizeCallback(pty_sid, on_resize, &rlog));
        EXPECT_TRUE(TerminalResizeSession(pty_sid, 92u, 28u, 736u, 280u));

        EXPECT_EQ(rlog.calls, 1u);
        EXPECT_EQ(rlog.sid, pty_sid);
        EXPECT_EQ(rlog.last_ws.ws_col, static_cast<u16>(92u));
        EXPECT_EQ(rlog.last_ws.ws_row, static_cast<u16>(28u));
        EXPECT_EQ(rlog.last_ws.ws_xpixel, static_cast<u16>(736u));
        EXPECT_EQ(rlog.last_ws.ws_ypixel, static_cast<u16>(280u));

        DevPtsWinsize live_ws{};
        u32 rgen = 0u;
        EXPECT_TRUE(TerminalGetUsershellWinsize(pty_sid, &live_ws, &rgen));
        EXPECT_EQ(rgen, 1u);
        EXPECT_EQ(live_ws.ws_col, static_cast<u16>(92u));
        EXPECT_EQ(live_ws.ws_row, static_cast<u16>(28u));

        DevPtsWinsize consumed_ws{};
        EXPECT_TRUE(TerminalConsumeUsershellResize(pty_sid, &consumed_ws));
        EXPECT_EQ(consumed_ws.ws_col, static_cast<u16>(92u));
        EXPECT_EQ(consumed_ws.ws_row, static_cast<u16>(28u));
        EXPECT_FALSE(TerminalConsumeUsershellResize(pty_sid, &consumed_ws));

        // Usershell queries live TIOCGWINSZ and observes exact resized dimensions.
        EXPECT_EQ(duet_shell_session_refresh_winsize(&sh), 1);
        EXPECT_EQ(sh.winsize.cols, static_cast<unsigned short>(92u));
        EXPECT_EQ(sh.winsize.rows, static_cast<unsigned short>(28u));
        EXPECT_EQ(duet_shell_session_refresh_winsize(&sh), 0);

        // Detach usershell cleanly (closes its owned slave handle).
        duet_shell_session_detach(&sh);
        EXPECT_EQ(sh.attached, 0);
        EXPECT_EQ(sh.detached, 1);
        EXPECT_EQ(bridge.close_count, 1u);

        // Explicit `TerminalDetachUsershellSlave` restores pre-attach termios!
        EXPECT_TRUE(TerminalDetachUsershellSlave(pty_sid));
        EXPECT_FALSE(TerminalDetachUsershellSlave(pty_sid));
        PtyTermios restored{};
        EXPECT_EQ(DevPtsIoctl(master_h, kIoctlTcgets, &restored, sizeof(restored)), kDevPtsOk);
        EXPECT_NE(restored.lflag & kPtyEcho, 0u);
        EXPECT_NE(restored.lflag & kPtyIcanon, 0u);
    }

    // B. `PtyLineDisciplineEcho` mode + `--pty-fd <fd> --no-echo` + automatic EOF detach.
    {
        DevPtsHandle ext_slave = kInvalidDevPtsHandle;
        EXPECT_EQ(DevPtsOpenPts(pts_id, 202u, &ext_slave, /*privileged=*/true), kDevPtsOk);
        EXPECT_TRUE(ext_slave.IsValid());

        TerminalUsershellAttachment att{};
        EXPECT_TRUE(TerminalAttachUsershellSlave(pty_sid, 202u, TerminalEchoMode::PtyLineDisciplineEcho, &att,
                                                 ext_slave, /*owns_slave=*/false));
        EXPECT_TRUE(att.attached);
        EXPECT_TRUE(att.pty_echo_enabled);
        EXPECT_FALSE(att.shell_local_echo);

        DevPtsShellBridge bridge{};
        bridge.Reset(202u);
        const long slave_fd = bridge.InstallHandle(ext_slave);
        EXPECT_TRUE(slave_fd >= 0L);
        const auto ops = bridge.MakeOps();

        char fd_str[16] = {};
        const std::size_t fd_len = uint_to_dec(static_cast<unsigned int>(slave_fd), fd_str);
        fd_str[fd_len] = '\0';
        const char* argv_fd[] = {"usershell", "--pty-fd", fd_str, "--no-echo"};
        duet_shell_pty_config_t cfg{};
        EXPECT_EQ(duet_shell_parse_pty_args(4, argv_fd, nullptr, &cfg), 0);

        duet_shell_session_t sh{};
        EXPECT_EQ(duet_shell_session_attach(&sh, &cfg, &ops), 0);
        EXPECT_EQ(sh.attached, 1);
        EXPECT_EQ(sh.local_echo, 0);
        EXPECT_EQ(sh.pty_echo_enabled, 1);

        EXPECT_TRUE(TerminalPumpPtySession(pty_sid) > 0u);
        TerminalClearScreen();

        // Feed "echo ok\n": PTY echoes ONCE; shell suppresses local echo and emits only "ok\nduet$ ".
        FeedMasterString("echo ok\n");
        EXPECT_EQ(duet_shell_session_poll_once(&sh), 1);
        EXPECT_TRUE(TerminalPumpPtySession(pty_sid) > 0u);

        char lines[6][64] = {};
        const u32 got = TerminalSnapshotRecentLines(&lines[0][0], 6u, 64u);
        EXPECT_EQ(got, 3u);
        EXPECT_STREQ(lines[0], "echo ok"); // Zero double-echo!
        EXPECT_STREQ(lines[1], "ok");
        EXPECT_STREQ(lines[2], "duet$");

        // Exit command terminates shell cleanly; closing the slave triggers
        // automatic EOF detach on `TerminalPumpPtySession`.
        FeedMasterString("exit\n");
        EXPECT_EQ(duet_shell_session_poll_once(&sh), 2);
        EXPECT_EQ(sh.exited, 1);
        EXPECT_EQ(sh.exit_code, 202);
        duet_shell_session_detach(&sh);
        EXPECT_EQ(bridge.CloseFn(&bridge, slave_fd), 0);

        // Drain any echoed "exit\r\n" then pump again to observe EOF (0) -> auto-detach.
        (void)TerminalPumpPtySession(pty_sid);
        (void)TerminalPumpPtySession(pty_sid);

        TerminalUsershellAttachment after{};
        EXPECT_TRUE(TerminalGetUsershellAttachment(pty_sid, &after));
        EXPECT_FALSE(after.attached);
        EXPECT_TRUE(after.eof_detached);
        EXPECT_TRUE(std::strstr(TerminalHeaderText(), "[SH]") == nullptr);
    }

    // Teardown releases every PTY pair and handle with zero leaks.
    EXPECT_TRUE(TerminalCloseSession(pty_sid));
    EXPECT_EQ(TerminalActiveSession(), kConsoleSessionDefault);
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
    EXPECT_EQ(PtyActiveCount(), 0u);

    // Existing TerminalSelfTest remains 100% green.
    TerminalSelfTest();
    EXPECT_TRUE(TerminalSelfTestPassed());
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

// ===========================================================================
// 6. L24: Usershell UTF-8 Codepoint-Aware Backspace / Ctrl-U / Ctrl-W Erase
// ===========================================================================

void TestUsershellUtf8LineErase()
{
    using namespace shell_host_under_test;

    struct EraseCapture
    {
        std::string out;
        const char* in = nullptr;
        size_t in_len = 0u;
        size_t in_off = 0u;
    };

    auto read_cb = [](void* ctx, long, void* buf, size_t len) -> long
    {
        auto* cap = static_cast<EraseCapture*>(ctx);
        if (cap->in_off >= cap->in_len)
            return 0L;
        const size_t avail = cap->in_len - cap->in_off;
        const size_t take = (len < avail) ? len : avail;
        std::memcpy(buf, cap->in + cap->in_off, take);
        cap->in_off += take;
        return static_cast<long>(take);
    };
    auto write_cb = [](void* ctx, long, const void* buf, size_t len) -> long
    {
        auto* cap = static_cast<EraseCapture*>(ctx);
        cap->out.append(static_cast<const char*>(buf), len);
        return static_cast<long>(len);
    };
    auto getpid_cb = [](void*) -> int { return 42; };

    auto count_erases = [](const std::string& out) -> int
    {
        int n = 0;
        for (size_t i = 0u; i + 3u <= out.size(); ++i)
        {
            if (out[i] == '\b' && out[i + 1u] == ' ' && out[i + 2u] == '\b')
            {
                ++n;
                i += 2u;
            }
        }
        return n;
    };

    auto run_case = [&](const char* input, size_t len, int local_echo, int want_erases, size_t want_pos)
    {
        EraseCapture cap{};
        cap.in = input;
        cap.in_len = len;

        duet_shell_io_ops_t ops{};
        ops.ctx = &cap;
        ops.read_fn = read_cb;
        ops.write_fn = write_cb;
        ops.getpid_fn = getpid_cb;

        duet_shell_pty_config_t cfg{};
        if (local_echo != 0)
        {
            cfg.kind = DUET_SHELL_ATTACH_NONE;
            cfg.pty_fd = -1L;
            cfg.local_echo = 1;
        }
        else
        {
            cfg.kind = DUET_SHELL_ATTACH_PTY_FD;
            cfg.pty_fd = 5L;
            cfg.explicit_echo_set = 1;
            cfg.local_echo = 0;
        }

        duet_shell_session_t s{};
        EXPECT_EQ(duet_shell_session_attach(&s, &cfg, &ops), 0);
        cap.out.clear(); // Drop banner + initial prompt.
        while (cap.in_off < cap.in_len)
        {
            if (duet_shell_session_poll_once(&s) != 1)
                break;
        }
        EXPECT_EQ(count_erases(cap.out), want_erases);
        EXPECT_EQ(s.pos, want_pos);
    };

    auto run_lit = [&](const char* lit, size_t n_with_nul, int local_echo, int want_erases, size_t want_pos)
    { run_case(lit, n_with_nul - 1u, local_echo, want_erases, want_pos); };

    // Ctrl-U and Ctrl-W must erase one display column per UTF-8 codepoint.
    run_lit("h\xC3\xA9llo\x15", sizeof("h\xC3\xA9llo\x15"), 1, 5, 0u);
    run_lit("ab h\xC3\xA9llo\x17", sizeof("ab h\xC3\xA9llo\x17"), 1, 5, 3u);
    run_lit("x\xC3\xA9  \x17", sizeof("x\xC3\xA9  \x17"), 1, 4, 0u);
    run_lit("ab \x80\x17", sizeof("ab \x80\x17"), 1, 1, 3u);
    // 3-byte and 4-byte valid UTF-8 codepoints.
    run_lit("\xE2\x82\xAC\x7F", sizeof("\xE2\x82\xAC\x7F"), 1, 1, 0u);
    run_lit("\xF0\x9F\x98\x80\x7F", sizeof("\xF0\x9F\x98\x80\x7F"), 1, 1, 0u);
    // Malformed continuation sequences pop one byte only (never swallow ASCII or valid lead).
    run_lit("a \x80\x7F", sizeof("a \x80\x7F"), 1, 1, 2u);
    run_lit("\xC3\xA9\x80\x7F", sizeof("\xC3\xA9\x80\x7F"), 1, 1, 2u);
    run_lit("\x80\x80\x7F", sizeof("\x80\x80\x7F"), 1, 1, 1u);
    run_lit("\xF0\x9F\x98\x80\x80\x7F", sizeof("\xF0\x9F\x98\x80\x80\x7F"), 1, 1, 4u);
    // PTY-echo mode emits zero local erase sequences while still clearing the line.
    run_lit("h\xC3\xA9llo\x15", sizeof("h\xC3\xA9llo\x15"), 0, 0, 0u);
}

// ===========================================================================
// 7. L24: Usershell Line-Overflow Refusal, Cmdline Overflow & Quoted Tokens
// ===========================================================================

void TestUsershellLineLimitsAndQuoting()
{
    using namespace shell_host_under_test;

    struct ScriptCapture
    {
        std::string out;
        std::string in;
        size_t in_off = 0u;
    };

    auto read_cb = [](void* ctx, long, void* buf, size_t len) -> long
    {
        auto* cap = static_cast<ScriptCapture*>(ctx);
        if (cap->in_off >= cap->in.size())
            return 0L;
        const size_t avail = cap->in.size() - cap->in_off;
        const size_t take = (len < avail) ? len : avail;
        std::memcpy(buf, cap->in.data() + cap->in_off, take);
        cap->in_off += take;
        return static_cast<long>(take);
    };
    auto write_cb = [](void* ctx, long, const void* buf, size_t len) -> long
    {
        auto* cap = static_cast<ScriptCapture*>(ctx);
        cap->out.append(static_cast<const char*>(buf), len);
        return static_cast<long>(len);
    };
    auto getpid_cb = [](void*) -> int { return 88; };

    auto run_script = [&](const std::string& input, int local_echo, const std::string& accept_path = "") -> std::string
    {
        g_console_mock.Reset(88);
        g_console_mock.accept_spawn_path = accept_path;

        ScriptCapture cap{};
        cap.in = input;

        duet_shell_io_ops_t ops{};
        ops.ctx = &cap;
        ops.read_fn = read_cb;
        ops.write_fn = write_cb;
        ops.getpid_fn = getpid_cb;

        duet_shell_pty_config_t cfg{};
        if (local_echo != 0)
        {
            cfg.kind = DUET_SHELL_ATTACH_NONE;
            cfg.pty_fd = -1L;
            cfg.local_echo = 1;
        }
        else
        {
            cfg.kind = DUET_SHELL_ATTACH_PTY_FD;
            cfg.pty_fd = 6L;
            cfg.explicit_echo_set = 1;
            cfg.local_echo = 0;
        }

        duet_shell_session_t s{};
        EXPECT_EQ(duet_shell_session_attach(&s, &cfg, &ops), 0);
        cap.out.clear();
        while (cap.in_off < cap.in.size())
        {
            if (duet_shell_session_poll_once(&s) != 1)
                break;
        }
        return cap.out;
    };

    // 1. 305-byte line over PTY-echo: refused on Enter without executing, next line works cleanly.
    {
        std::string in = "echo " + std::string(300u, 'a') + "\necho ok\n";
        const std::string out = run_script(in, /*local_echo=*/0);
        EXPECT_TRUE(out.find("error: line too long (max 255 bytes); not run\n") != std::string::npos);
        EXPECT_TRUE(out.find("aaaaaaaaaa\n") == std::string::npos);
        EXPECT_TRUE(out.find("duet$ ok\nduet$ ") != std::string::npos);
    }

    // 2. Exact 255-byte boundary executes cleanly (5 bytes "echo " + 250 'b's = 255).
    {
        const std::string payload(250u, 'b');
        const std::string out = run_script("echo " + payload + "\n", /*local_echo=*/0);
        EXPECT_TRUE(out.find("error: line too long") == std::string::npos);
        EXPECT_TRUE(out.find(payload + "\nduet$ ") != std::string::npos);
    }

    // 3. 255-byte external line whose `/bin/` prefix expands cmdline past 255 bytes:
    //    rejected as `command line too long` with zero spawn calls.
    {
        const std::string line = "foo " + std::string(250u, 'x') + "\n"; // 254 bytes
        const std::string out = run_script(line, /*local_echo=*/0);
        EXPECT_TRUE(out.find("command line too long: foo\n") != std::string::npos);
        EXPECT_EQ(g_console_mock.spawn_calls, 0);
    }

    // 4. Quoted path with spaces invokes exact unquoted path and re-quoted argv[0] + intact args.
    {
        const std::string out = run_script("\"/disk/0/my prog\" a \"b c\"\n", /*local_echo=*/0, "/disk/0/my prog");
        EXPECT_EQ(out, "duet$ ");
        EXPECT_EQ(g_console_mock.spawn_calls, 1);
        EXPECT_EQ(g_console_mock.last_spawn_path, "/disk/0/my prog");
        EXPECT_EQ(g_console_mock.last_spawn_cmdline, "\"/disk/0/my prog\" a \"b c\"");
        EXPECT_EQ(g_console_mock.last_spawn_flags, DUET_SPAWN_FLAG_LEAST_PRIV);
    }

    // 5. Quoted command with single quotes containing double quotes re-quotes with single quotes.
    {
        const std::string out = run_script("'/disk/0/a\"b c' arg1\n", /*local_echo=*/0, "/disk/0/a\"b c");
        EXPECT_EQ(out, "duet$ ");
        EXPECT_EQ(g_console_mock.spawn_calls, 1);
        EXPECT_EQ(g_console_mock.last_spawn_path, "/disk/0/a\"b c");
        EXPECT_EQ(g_console_mock.last_spawn_cmdline, "'/disk/0/a\"b c' arg1");
    }

    // 6. Glued quote (`"/bin/x"y`) is rejected as `syntax error: bad quoting` with 0 spawns.
    {
        const std::string out = run_script("\"/bin/x\"y\n", /*local_echo=*/0);
        EXPECT_TRUE(out.find("syntax error: bad quoting:") != std::string::npos);
        EXPECT_EQ(g_console_mock.spawn_calls, 0);
    }

    // 7. Unterminated quote is rejected as `syntax error: invalid pipeline`.
    {
        const std::string out = run_script("\"/disk/0/my prog\n", /*local_echo=*/0);
        EXPECT_TRUE(out.find("syntax error: invalid pipeline\n") != std::string::npos);
        EXPECT_EQ(g_console_mock.spawn_calls, 0);
    }

    // 8. `linuxexec` prefix with quoted path preserves DUET_SPAWN_FLAG_LINUX_ABI | LEAST_PRIV.
    {
        const std::string out = run_script("linuxexec \"/disk/0/my prog\" arg\n", /*local_echo=*/0, "/disk/0/my prog");
        EXPECT_EQ(out, "duet$ ");
        EXPECT_EQ(g_console_mock.spawn_calls, 1);
        EXPECT_EQ(g_console_mock.last_spawn_path, "/disk/0/my prog");
        EXPECT_EQ(g_console_mock.last_spawn_cmdline, "\"/disk/0/my prog\" arg");
        EXPECT_EQ(g_console_mock.last_spawn_flags, DUET_SPAWN_FLAG_LEAST_PRIV | DUET_SPAWN_FLAG_LINUX_ABI);
    }

    // 9. Single 140-byte command token exceeds 128-byte token cap -> `command line too long`.
    {
        const std::string out = run_script(std::string(140u, 'z') + "\n", /*local_echo=*/0);
        EXPECT_TRUE(out.find("command line too long:") != std::string::npos);
        EXPECT_EQ(g_console_mock.spawn_calls, 0);
    }

    // 10. Ctrl-U and Ctrl-C both clear sticky `line_overflow` even in PTY-echo mode.
    {
        const std::string ctrl_u = std::string(270u, 'q') + "\x15" + "echo after-u\n";
        const std::string out_u = run_script(ctrl_u, /*local_echo=*/0);
        EXPECT_TRUE(out_u.find("error: line too long") == std::string::npos);
        EXPECT_TRUE(out_u.find("after-u\nduet$ ") != std::string::npos);

        const std::string ctrl_c = std::string(270u, 'q') + "\x03" + "echo after-c\n";
        const std::string out_c = run_script(ctrl_c, /*local_echo=*/0);
        EXPECT_TRUE(out_c.find("error: line too long") == std::string::npos);
        EXPECT_TRUE(out_c.find("after-c\nduet$ ") != std::string::npos);
    }

    // 11. Backspace and Ctrl-W clear overflow in `local_echo=1` (screen matches buffer),
    //     but keep overflow sticky in `local_echo=0` (PTY already echoed dropped tail).
    {
        const std::string bs_line = "echo " + std::string(260u, 'k') + "\x7F\n";
        const std::string out_local = run_script(bs_line, /*local_echo=*/1);
        EXPECT_TRUE(out_local.find("error: line too long") == std::string::npos);
        EXPECT_TRUE(out_local.find("\n" + std::string(249u, 'k') + "\nduet$ ") != std::string::npos);

        const std::string out_pty = run_script(bs_line, /*local_echo=*/0);
        EXPECT_TRUE(out_pty.find("error: line too long (max 255 bytes); not run\n") != std::string::npos);

        const std::string cw_line = "echo " + std::string(245u, 'm') + " " + std::string(15u, 'n') + "\x17\n";
        const std::string out_cw_local = run_script(cw_line, /*local_echo=*/1);
        EXPECT_TRUE(out_cw_local.find("error: line too long") == std::string::npos);
        EXPECT_TRUE(out_cw_local.find("\n" + std::string(245u, 'm') + "\nduet$ ") != std::string::npos);

        const std::string out_cw_pty = run_script(cw_line, /*local_echo=*/0);
        EXPECT_TRUE(out_cw_pty.find("error: line too long (max 255 bytes); not run\n") != std::string::npos);
    }

    // 12. Direct `dispatch()` defence-in-depth rejects >255-byte lines without truncating.
    {
        ScriptCapture cap{};
        duet_shell_session_t s{};
        s.ops.ctx = &cap;
        s.ops.write_fn = write_cb;
        s.ops.getpid_fn = getpid_cb;
        const std::string huge = "echo " + std::string(300u, 'd');
        EXPECT_EQ(dispatch(&s, huge.c_str()), 0);
        EXPECT_EQ(cap.out, "error: line too long; not run\n");
    }
}

} // namespace

int main()
{
    TestFl05LinuxCgroupWriteKernel();
    TestFl03VirtioBlkBudgetAndExpiryRecovery();
    TestVirtioBlkSlowCompletionPolicy();
    TestUsershellPtyArgParsingAndConsoleDefault();
    TestTerminalUsershellAttachResizeNoDoubleEchoAndDetach();
    TestUsershellUtf8LineErase();
    TestUsershellLineLimitsAndQuoting();
    return duetos_host_test::finish_main("shell_pty_fl03_fl05_wave23");
}
