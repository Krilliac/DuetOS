// tests/host/test_linux_cgroup_rt_wave22.cpp
//
// Wave 22 host regression test suite covering:
//   - kernel/subsystems/linux/cgroup_linux.{h,cpp}
//   - kernel/subsystems/linux/syscall_sched.cpp
//   - kernel/proc/cgroup.{h,cpp}
//   - kernel/proc/cgroup_fs.{h,cpp}
//   - kernel/sched/rt_policy.{h,cpp}
//
// Verifies:
//   1. `/sys/fs/cgroup` mount-prefix matching (`LinuxCgroupIsPath`) and
//      relative-path translation (`LinuxCgroupToRelativePath`).
//   2. Strict capability enforcement: `kCapFsWrite` is DENIED (`-EACCES`) on
//      cgroup v2 mutation while `kCapServiceControl` / `kCapDebug` succeed;
//      nonexistent PID writes to `cgroup.procs` are rejected with `-ESRCH`.
//   3. Full `/sys/fs/cgroup...` path retention in `LinuxFd::path`, unified
//      global cgroup table visibility (`cgroup.cpp` <-> `cgroup_fs.cpp`), and
//      process-lifecycle hooks (`LinuxCgroupCheckForkAllowed`,
//      `LinuxCgroupAttachChildOnFork`, `LinuxCgroupOnProcessExit`).
//   4. End-to-end cgroup v2 directory/file round-trips (`mkdir`, `open`,
//      `stat`/`fstat` 144-byte Linux ABI, chunked `read`, `write`, RO control
//      file `-EACCES`, paginated `getdents64`, `rmdir`, and error guards).
//   5. Live Linux `sched_*` syscall wiring (`DoSchedSetscheduler`,
//      `DoSchedGetscheduler`, `DoSchedSetparam`, `DoSchedGetparam`,
//      `DoSchedGetPriorityMin`, `DoSchedGetPriorityMax`,
//      `DoSchedRrGetInterval`, and `LinuxSchedOnTaskExit`), including
//      `SCHED_BATCH`/`SCHED_IDLE` persistence, `kCapSchedPriority`-only
//      cross-process denial, `kCapDebug` cross-process mutation, priority
//      bounds, `-ESRCH`/`-EFAULT`/`-EINVAL`/`-EPERM`, and unprivileged lowering.
//   6. `CgroupLinuxSelfTest()` emitting PASS in `g_crypto_serial`.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "proc/cgroup.h"
#include "proc/cgroup_fs.h"
#include "proc/debug_access_policy.h"
#include "proc/process.h"
#include "sched/rt_policy.h"
#include "sched/sched.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/syscall_internal.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <atomic>
#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <thread>
#include <utility>

namespace
{

constexpr duetos::u64 kHostFaultUserAddr = 0xDEAD0000ULL;

constexpr duetos::u64 kO_RDONLY = 0x0ULL;
constexpr duetos::u64 kO_WRONLY = 0x1ULL;
constexpr duetos::u64 kO_RDWR = 0x2ULL;
constexpr duetos::u64 kO_CREAT = 0x40ULL;
constexpr duetos::u64 kO_EXCL = 0x80ULL;
constexpr duetos::u64 kO_TRUNC = 0x200ULL;
constexpr duetos::u64 kO_DIRECTORY = 0x10000ULL;
constexpr duetos::u64 kO_CLOEXEC = 0x80000ULL;

struct HostTestEnv
{
    duetos::core::Process* current_proc = nullptr;
    duetos::u64 current_tid = 0ULL;
    duetos::u64 denied_count = 0ULL;
    duetos::core::Cap last_denied_cap = duetos::core::kCapNone;
    duetos::i64 process_ref_balance = 0;
    bool fail_fd_prepare = false;
    bool fail_task_create = false;
    duetos::u32 tasks_published = 0u;
    // A pid whose process exits (reaper hook included) inside the next
    // SchedFindProcessByPidRetained for it: the lookup still returns it.
    duetos::u64 exits_during_lookup_pid = 0ULL;
    duetos::core::ProcessLifecycleState exit_state_during_lookup = duetos::core::ProcessLifecycleState::Exiting;
    // Runs once, inside the next retained lookup of any pid.
    std::function<void()> during_lookup;
    std::map<const duetos::core::Process*, duetos::core::ProcessLifecycleState> lifecycle;
    std::map<const duetos::core::Process*, duetos::core::CapSet> proc_caps;
    std::map<duetos::u64, duetos::core::Process*> pid_to_proc;
    std::map<duetos::u64, duetos::core::Process*> tid_to_proc;
    std::map<duetos::u64, duetos::u32> tid_affinity;

    void Reset()
    {
        current_proc = nullptr;
        current_tid = 0ULL;
        denied_count = 0ULL;
        last_denied_cap = duetos::core::kCapNone;
        process_ref_balance = 0;
        fail_fd_prepare = false;
        fail_task_create = false;
        tasks_published = 0u;
        exits_during_lookup_pid = 0ULL;
        exit_state_during_lookup = duetos::core::ProcessLifecycleState::Exiting;
        during_lookup = nullptr;
        lifecycle.clear();
        proc_caps.clear();
        pid_to_proc.clear();
        tid_to_proc.clear();
        tid_affinity.clear();
    }
};

HostTestEnv g_env;

duetos::u64 UserAddr(void* ptr)
{
    return static_cast<duetos::u64>(reinterpret_cast<std::uintptr_t>(ptr));
}

duetos::u64 UserAddrConst(const void* ptr)
{
    return static_cast<duetos::u64>(reinterpret_cast<std::uintptr_t>(ptr));
}

duetos::u64 ReadLe64(const duetos::u8* buf, std::size_t off)
{
    duetos::u64 v = 0ULL;
    for (std::size_t i = 0u; i < 8u; ++i)
    {
        v |= static_cast<duetos::u64>(buf[off + i]) << (i * 8u);
    }
    return v;
}

duetos::u32 ReadLe32(const duetos::u8* buf, std::size_t off)
{
    duetos::u32 v = 0u;
    for (std::size_t i = 0u; i < 4u; ++i)
    {
        v |= static_cast<duetos::u32>(buf[off + i]) << (i * 8u);
    }
    return v;
}

duetos::u16 ReadLe16(const duetos::u8* buf, std::size_t off)
{
    return static_cast<duetos::u16>(static_cast<duetos::u16>(buf[off]) |
                                    static_cast<duetos::u16>(static_cast<duetos::u16>(buf[off + 1u]) << 8u));
}

std::unique_ptr<duetos::core::Process> MakeHostProcess(duetos::u64 pid, duetos::core::CapSet caps)
{
    auto p = std::make_unique<duetos::core::Process>();
    p->pid = pid;
    p->linux_rlimit_nofile_cur = 16ULL;
    g_env.proc_caps[p.get()] = caps;
    g_env.pid_to_proc[pid] = p.get();
    return p;
}

void CloseHostFd(duetos::core::Process* p, duetos::i64 fd)
{
    if (p != nullptr && fd >= 0 && fd < 16)
    {
        p->linux_fds[static_cast<std::size_t>(fd)] = duetos::core::Process::LinuxFd{};
    }
}

} // namespace

// ===========================================================================
// Host Shims for Kernel Interfaces Referenced by cgroup_linux.cpp &
// syscall_sched.cpp
// ===========================================================================

namespace duetos::mm
{

bool CopyFromUser(void* kernel_dst, const void* user_src, u64 len)
{
    const u64 addr = static_cast<u64>(reinterpret_cast<std::uintptr_t>(user_src));
    if (kernel_dst == nullptr || user_src == nullptr || addr == kHostFaultUserAddr)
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
    const u64 addr = static_cast<u64>(reinterpret_cast<std::uintptr_t>(user_dst));
    if (user_dst == nullptr || kernel_src == nullptr || addr == kHostFaultUserAddr)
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

Process* CurrentProcess()
{
    return g_env.current_proc;
}

bool ProcessHasCap(const Process* process, Cap cap)
{
    if (process == nullptr)
    {
        return false;
    }
    const auto it = g_env.proc_caps.find(process);
    if (it == g_env.proc_caps.end())
    {
        return false;
    }
    return CapSetHas(it->second, cap);
}

void ProcessRelease(Process* p)
{
    if (p != nullptr)
    {
        --g_env.process_ref_balance;
    }
}

// Every fixture process is Published until a test says otherwise.
ProcessLifecycleState ProcessLifecycleLoad(const Process* process)
{
    const auto it = g_env.lifecycle.find(process);
    return it == g_env.lifecycle.end() ? ProcessLifecycleState::Published : it->second;
}

u64 RecordSandboxDenial(Cap cap)
{
    ++g_env.denied_count;
    g_env.last_denied_cap = cap;
    return g_env.denied_count;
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
    const auto c = g_env.proc_caps.find(caller);
    const auto t = g_env.proc_caps.find(target);
    const u64 caller_bits = c == g_env.proc_caps.end() ? 0ULL : c->second.bits;
    const u64 target_bits = t == g_env.proc_caps.end() ? 0ULL : t->second.bits;
    return DebugAccessAllowed(caller_bits, caller_bits, target_bits, target_bits, 1ULL << static_cast<u32>(kCapDebug));
}

bool LinuxFdPrepare(LinuxFdPrepared* prepared, const Process::LinuxFd& payload, ipc::KObject* owned_kfile,
                    u32 status_flags)
{
    (void)status_flags;
    if (prepared == nullptr || g_env.fail_fd_prepare)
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
    u32 max_fd = 16u;
    if (p->linux_rlimit_nofile_cur < 16ULL)
    {
        max_fd = static_cast<u32>(p->linux_rlimit_nofile_cur);
    }
    for (u32 fd = lo; fd < max_fd; ++fd)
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

// LinuxSchedOnTaskExit (syscall_sched.cpp) also drops the exiting thread's
// private signal queue and per-thread POSIX timers; neither subsystem
// (proc/process.cpp, linux/syscall_timer.cpp) is linked into this fixture,
// which only exercises the RT run-queue side of task exit.
void ProcessLinuxSignalReleaseThread(Process*, u64) {}

} // namespace duetos::core

namespace duetos::subsystems::linux::internal
{
void LinuxTimerOnThreadExit(::duetos::core::Process*, u64) {}
void LinuxSignalRetargetOnThreadExit(::duetos::core::Process*, u64) {}
} // namespace duetos::subsystems::linux::internal

namespace duetos::sched
{

u64 CurrentTaskId()
{
    return g_env.current_tid;
}

core::Process* SchedFindProcessByPidRetained(u64 target_pid)
{
    if (g_env.during_lookup)
    {
        const std::function<void()> step = std::exchange(g_env.during_lookup, nullptr);
        step();
    }
    const auto it = g_env.pid_to_proc.find(target_pid);
    if (it == g_env.pid_to_proc.end() || it->second == nullptr)
    {
        return nullptr;
    }
    ++g_env.process_ref_balance;
    if (target_pid == g_env.exits_during_lookup_pid)
    {
        // Found alive and pinned; the other CPU now reaps its last task. The
        // reaper marks the process before it runs the exit hooks, once.
        g_env.exits_during_lookup_pid = 0ULL;
        g_env.lifecycle[it->second] = g_env.exit_state_during_lookup;
        subsystems::linux::LinuxCgroupOnProcessExit(static_cast<u32>(target_pid));
    }
    return it->second;
}

core::Process* SchedFindProcessByTidRetained(u64 target_tid)
{
    const auto it = g_env.tid_to_proc.find(target_tid);
    if (it == g_env.tid_to_proc.end() || it->second == nullptr)
    {
        return nullptr;
    }
    ++g_env.process_ref_balance;
    return it->second;
}

AffinityResult SchedSetAffinityMaskByTid(u64 target_tid, u32 mask)
{
    if (!g_env.tid_to_proc.contains(target_tid))
    {
        return AffinityResult::NotFound;
    }
    if (mask == 0u)
    {
        return AffinityResult::InvalidMask;
    }
    g_env.tid_affinity[target_tid] = mask;
    return AffinityResult::Success;
}

AffinityResult SchedGetAffinityMaskByTid(u64 target_tid, u32* mask_out)
{
    if (mask_out == nullptr)
    {
        return AffinityResult::InvalidMask;
    }
    if (!g_env.tid_to_proc.contains(target_tid))
    {
        return AffinityResult::NotFound;
    }
    const auto it = g_env.tid_affinity.find(target_tid);
    *mask_out = (it != g_env.tid_affinity.end()) ? it->second : 1u;
    return AffinityResult::Success;
}

// Like the scheduler, a failed creation consumes the creator's reference.
TaskCreateResult HostPublishTask(core::Process* process)
{
    if (g_env.fail_task_create)
    {
        core::ProcessRelease(process);
        return TaskCreateResult{false, 0ULL};
    }
    ++g_env.tasks_published;
    return TaskCreateResult{true, 7000ULL + process->pid};
}

TaskCreateResult SchedCreateUser(TaskEntry, void*, const char*, core::Process* process)
{
    return HostPublishTask(process);
}

TaskCreateResult SchedCreateUserPrepared(TaskEntry, void*, const char*, core::Process* process, TaskPrepareFn, void*)
{
    return HostPublishTask(process);
}

} // namespace duetos::sched

// The shared steps of SpawnElfFile, SpawnElfLinux and SpawnPeCommon
// (kernel/proc/spawn.cpp), lifted.
namespace duetos::core
{
[[noreturn]] void Ring3UserEntry(void*)
{
    std::abort();
}
#include "lcr_spawn_allows.inc"
#include "lcr_spawn_publish.inc"

bool HostSpawnAdmitted()
{
    return SpawnCallerCgroupAllowsChild();
}

sched::TaskCreateResult HostSpawnTail(Process* child)
{
    return SpawnPublishPrimaryTask(child, nullptr, nullptr);
}
} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::core;
using namespace duetos::proc::cgroup;
using namespace duetos::subsystems::linux;
using namespace duetos::subsystems::linux::internal;

// ===========================================================================
// 1. Cgroup Path Matching & Relative-Path Stripping / Translation
// ===========================================================================
void TestCgroupPathTranslation()
{
    EXPECT_TRUE(LinuxCgroupIsPath("/sys/fs/cgroup"));
    EXPECT_TRUE(LinuxCgroupIsPath("/sys/fs/cgroup/"));
    EXPECT_TRUE(LinuxCgroupIsPath("/sys/fs/cgroup/app"));
    EXPECT_TRUE(LinuxCgroupIsPath("/sys/fs/cgroup/app/cpu.max"));

    EXPECT_FALSE(LinuxCgroupIsPath(nullptr));
    EXPECT_FALSE(LinuxCgroupIsPath(""));
    EXPECT_FALSE(LinuxCgroupIsPath("/"));
    EXPECT_FALSE(LinuxCgroupIsPath("/sys/fs/cgro"));
    EXPECT_FALSE(LinuxCgroupIsPath("/sys/fs/cgroup2"));
    EXPECT_FALSE(LinuxCgroupIsPath("/sys/fs/cgroup2/app"));
    EXPECT_FALSE(LinuxCgroupIsPath("/sys/fs/cgroups"));
    EXPECT_FALSE(LinuxCgroupIsPath("/proc/self/cgroup"));

    char rel[kCgroupFsMaxPath];
    EXPECT_TRUE(LinuxCgroupToRelativePath("/sys/fs/cgroup", rel, sizeof(rel)));
    EXPECT_STREQ(rel, "/");

    EXPECT_TRUE(LinuxCgroupToRelativePath("/sys/fs/cgroup/", rel, sizeof(rel)));
    EXPECT_STREQ(rel, "/");

    EXPECT_TRUE(LinuxCgroupToRelativePath("/sys/fs/cgroup/team/worker", rel, sizeof(rel)));
    EXPECT_STREQ(rel, "/team/worker");

    EXPECT_TRUE(LinuxCgroupToRelativePath("/sys/fs/cgroup/team/cpu.max", rel, sizeof(rel)));
    EXPECT_STREQ(rel, "/team/cpu.max");

    // Non-cgroup and undersized buffers must fail cleanly.
    EXPECT_FALSE(LinuxCgroupToRelativePath("/sys/fs/cgroup2/team", rel, sizeof(rel)));
    EXPECT_FALSE(LinuxCgroupToRelativePath(nullptr, rel, sizeof(rel)));
    EXPECT_FALSE(LinuxCgroupToRelativePath("/sys/fs/cgroup", nullptr, sizeof(rel)));
    EXPECT_FALSE(LinuxCgroupToRelativePath("/sys/fs/cgroup", rel, 1u));
    EXPECT_FALSE(LinuxCgroupToRelativePath("/sys/fs/cgroup/team/cpu.max", rel, 8u));

    std::string overlong = "/sys/fs/cgroup/";
    overlong.append(kCgroupFsMaxPath, 'x');
    EXPECT_FALSE(LinuxCgroupToRelativePath(overlong.c_str(), rel, sizeof(rel)));
}

// ===========================================================================
// 2. Strict Capability Gates (`kCapFsWrite` Denied!), Open Flags, & PID Checks
// ===========================================================================
void TestCgroupCapabilityGatesAndErrors()
{
    g_env.Reset();
    CgroupInit();
    CgroupFsResetMetadata(nullptr);
    CgroupFsInit();

    auto sandbox = MakeHostProcess(10ULL, CapSetEmpty());
    auto reader = MakeHostProcess(11ULL, CapSet{1ULL << static_cast<u32>(kCapFsRead)});
    // Ordinary filesystem writer (`kCapFsRead | kCapFsWrite`) MUST NOT mutate cgroups!
    auto fs_writer = MakeHostProcess(
        12ULL, CapSet{(1ULL << static_cast<u32>(kCapFsRead)) | (1ULL << static_cast<u32>(kCapFsWrite))});
    auto serviced = MakeHostProcess(13ULL, CapSet{1ULL << static_cast<u32>(kCapServiceControl)});
    auto debugger = MakeHostProcess(14ULL, CapSet{1ULL << static_cast<u32>(kCapDebug)});

    // Setup test cgroup with serviced (`kCapServiceControl`).
    EXPECT_EQ(LinuxCgroupMkdir(serviced.get(), "/sys/fs/cgroup/w22_caps"), 0);

    // Sandbox (zero caps): denied on every operation without leaking existence.
    EXPECT_EQ(LinuxCgroupOpen(sandbox.get(), "/sys/fs/cgroup", kO_RDONLY), kEACCES);
    EXPECT_EQ(LinuxCgroupOpen(sandbox.get(), "/sys/fs/cgroup/w22_caps/cpu.max", kO_RDONLY), kEACCES);
    EXPECT_EQ(LinuxCgroupOpen(sandbox.get(), "/sys/fs/cgroup/w22_caps/cpu.max", kO_WRONLY), kEACCES);
    EXPECT_EQ(LinuxCgroupOpen(sandbox.get(), "/sys/fs/cgroup/nonexistent", kO_RDONLY), kEACCES);
    EXPECT_EQ(LinuxCgroupMkdir(sandbox.get(), "/sys/fs/cgroup/w22_denied"), kEACCES);
    EXPECT_EQ(LinuxCgroupRmdir(sandbox.get(), "/sys/fs/cgroup/w22_caps"), kEACCES);
    EXPECT_EQ(LinuxCgroupOpen(nullptr, "/sys/fs/cgroup", kO_RDONLY), kEACCES);
    EXPECT_TRUE(g_env.denied_count >= 6ULL);

    // Ordinary `kCapFsWrite` process: may read, MUST be denied (-EACCES) on ALL
    // cgroup mutations (mkdir, rmdir, mutating open, write on any control file).
    const i64 fsw_ro_fd = LinuxCgroupOpen(fs_writer.get(), "/sys/fs/cgroup/w22_caps/cpu.max", kO_RDONLY | kO_CLOEXEC);
    EXPECT_TRUE(fsw_ro_fd >= 3);
    const auto& fsw_snap = fs_writer->linux_fds[static_cast<std::size_t>(fsw_ro_fd)];
    EXPECT_TRUE(LinuxCgroupIsFd(fsw_snap));
    EXPECT_FALSE(LinuxCgroupIsDirFd(fsw_snap));
    // Full mount path stored in LinuxFd::path for `/proc/self/fd/<fd>`.
    EXPECT_STREQ(fsw_snap.path, "/sys/fs/cgroup/w22_caps/cpu.max");
    EXPECT_NE(static_cast<u32>(fsw_snap.flags & Process::kLinuxFdFlagCloexec), 0u);

    const char* cpu_val = "50000 100000\n";
    EXPECT_EQ(LinuxCgroupWrite(fs_writer.get(), fsw_snap, UserAddrConst(cpu_val), std::strlen(cpu_val)), kEACCES);
    EXPECT_EQ(LinuxCgroupOpen(fs_writer.get(), "/sys/fs/cgroup/w22_caps/cpu.max", kO_WRONLY), kEACCES);
    EXPECT_EQ(LinuxCgroupOpen(fs_writer.get(), "/sys/fs/cgroup/w22_caps/cpu.max", kO_RDWR), kEACCES);
    EXPECT_EQ(LinuxCgroupOpen(fs_writer.get(), "/sys/fs/cgroup/w22_caps/cpu.max", kO_RDONLY | kO_TRUNC), kEACCES);
    EXPECT_EQ(LinuxCgroupOpen(fs_writer.get(), "/sys/fs/cgroup/w22_caps/memory.max", kO_WRONLY), kEACCES);
    EXPECT_EQ(LinuxCgroupOpen(fs_writer.get(), "/sys/fs/cgroup/w22_caps/pids.max", kO_WRONLY), kEACCES);
    EXPECT_EQ(LinuxCgroupOpen(fs_writer.get(), "/sys/fs/cgroup/w22_caps/cgroup.procs", kO_WRONLY), kEACCES);
    EXPECT_EQ(LinuxCgroupMkdir(fs_writer.get(), "/sys/fs/cgroup/w22_caps/child"), kEACCES);
    EXPECT_EQ(LinuxCgroupRmdir(fs_writer.get(), "/sys/fs/cgroup/w22_caps"), kEACCES);
    CloseHostFd(fs_writer.get(), fsw_ro_fd);

    // Reader (`kCapFsRead` only): directory write -> -EISDIR, file O_DIRECTORY -> -ENOTDIR.
    EXPECT_EQ(LinuxCgroupOpen(reader.get(), "/sys/fs/cgroup/w22_caps", kO_WRONLY), kEISDIR);
    EXPECT_EQ(LinuxCgroupOpen(reader.get(), "/sys/fs/cgroup/w22_caps/cpu.max", kO_RDONLY | kO_DIRECTORY), kENOTDIR);

    // Privileged `serviced` (`kCapServiceControl`): RO control files still reject writes.
    EXPECT_EQ(LinuxCgroupOpen(serviced.get(), "/sys/fs/cgroup/w22_caps/cgroup.controllers", kO_WRONLY), kEACCES);
    EXPECT_EQ(LinuxCgroupOpen(serviced.get(), "/sys/fs/cgroup/w22_caps/cgroup.controllers", kO_RDWR), kEACCES);
    EXPECT_EQ(LinuxCgroupOpen(serviced.get(), "/sys/fs/cgroup/w22_caps/memory.current", kO_RDONLY | kO_TRUNC), kEACCES);
    EXPECT_EQ(LinuxCgroupOpen(serviced.get(), "/sys/fs/cgroup/w22_caps/cpu.max", kO_WRONLY | kO_CREAT | kO_EXCL),
              kEEXIST);
    EXPECT_EQ(LinuxCgroupOpen(serviced.get(), "/sys/fs/cgroup/w22_caps/arbitrary.txt", kO_WRONLY | kO_CREAT), kEACCES);
    EXPECT_EQ(LinuxCgroupOpen(serviced.get(), "/sys/fs/cgroup/w22_caps/arbitrary.txt", kO_RDONLY), kENOENT);
    EXPECT_EQ(LinuxCgroupOpen(serviced.get(), "/sys/fs/cgroup/w22_caps/cpu.max", 3ULL), kEINVAL);
    EXPECT_EQ(LinuxCgroupOpen(serviced.get(), "/sys/fs/cgroup/../etc/passwd", kO_RDONLY), kEINVAL);
    EXPECT_EQ(LinuxCgroupMkdir(serviced.get(), "/sys/fs/cgroup/w22_caps/../escape"), kEINVAL);

    // Writing to an RO control file via an open FD fails with -EACCES.
    const i64 ctrl_fd = LinuxCgroupOpen(serviced.get(), "/sys/fs/cgroup/w22_caps/cgroup.controllers", kO_RDONLY);
    EXPECT_TRUE(ctrl_fd >= 3);
    EXPECT_EQ(LinuxCgroupWrite(serviced.get(), serviced->linux_fds[static_cast<std::size_t>(ctrl_fd)],
                               UserAddrConst("cpu\n"), 4ULL),
              kEACCES);
    CloseHostFd(serviced.get(), ctrl_fd);

    // `cgroup.procs` rejects nonexistent PIDs with -ESRCH (no slot leak).
    const i64 procs_fd = LinuxCgroupOpen(serviced.get(), "/sys/fs/cgroup/w22_caps/cgroup.procs", kO_RDWR);
    EXPECT_TRUE(procs_fd >= 3);
    EXPECT_EQ(LinuxCgroupWrite(serviced.get(), serviced->linux_fds[static_cast<std::size_t>(procs_fd)],
                               UserAddrConst("99999\n"), 6ULL),
              kESRCH);
    EXPECT_EQ(LinuxCgroupWrite(serviced.get(), serviced->linux_fds[static_cast<std::size_t>(procs_fd)],
                               UserAddrConst("0\n"), 2ULL),
              kEINVAL);
    EXPECT_EQ(LinuxCgroupWrite(serviced.get(), serviced->linux_fds[static_cast<std::size_t>(procs_fd)],
                               UserAddrConst("-5\n"), 3ULL),
              kEINVAL);
    EXPECT_EQ(LinuxCgroupWrite(serviced.get(), serviced->linux_fds[static_cast<std::size_t>(procs_fd)],
                               UserAddrConst("4294967296\n"), 11ULL),
              kERANGE);
    CloseHostFd(serviced.get(), procs_fd);

    // Both `kCapServiceControl` and `kCapDebug` grant full cgroup management.
    const i64 sc_fd = LinuxCgroupOpen(debugger.get(), "/sys/fs/cgroup/w22_caps/cgroup.subtree_control", kO_RDWR);
    EXPECT_TRUE(sc_fd >= 3);
    EXPECT_EQ(LinuxCgroupWrite(debugger.get(), debugger->linux_fds[static_cast<std::size_t>(sc_fd)],
                               UserAddrConst("+cpu\n"), 5ULL),
              5);
    CloseHostFd(debugger.get(), sc_fd);
    EXPECT_EQ(LinuxCgroupMkdir(debugger.get(), "/sys/fs/cgroup/w22_caps/dbg_sub"), 0);
    const i64 dbg_fd =
        LinuxCgroupOpen(debugger.get(), "/sys/fs/cgroup/w22_caps/dbg_sub/cpu.weight", kO_RDWR | kO_CREAT | kO_TRUNC);
    EXPECT_TRUE(dbg_fd >= 3);
    EXPECT_EQ(LinuxCgroupWrite(debugger.get(), debugger->linux_fds[static_cast<std::size_t>(dbg_fd)],
                               UserAddrConst("300\n"), 4ULL),
              4);
    char rbuf[32] = {};
    u64 new_off = 0ULL;
    const i64 rn = LinuxCgroupRead(debugger->linux_fds[static_cast<std::size_t>(dbg_fd)], UserAddr(rbuf),
                                   sizeof(rbuf) - 1u, 0ULL, &new_off);
    EXPECT_EQ(rn, 4);
    EXPECT_EQ(new_off, 4ULL);
    if (rn >= 0)
    {
        rbuf[static_cast<std::size_t>(rn)] = '\0';
    }
    EXPECT_STREQ(rbuf, "300\n");
    CloseHostFd(debugger.get(), dbg_fd);

    // FD table exhaustion returns -EMFILE.
    serviced->linux_rlimit_nofile_cur = 3ULL;
    EXPECT_EQ(LinuxCgroupOpen(serviced.get(), "/sys/fs/cgroup/w22_caps/cpu.max", kO_RDONLY), kEMFILE);
    serviced->linux_rlimit_nofile_cur = 16ULL;

    EXPECT_EQ(LinuxCgroupRmdir(debugger.get(), "/sys/fs/cgroup/w22_caps/dbg_sub"), 0);
    EXPECT_EQ(LinuxCgroupRmdir(serviced.get(), "/sys/fs/cgroup/w22_caps"), 0);
    EXPECT_EQ(g_env.process_ref_balance, 0);
}

// ===========================================================================
// 2b. kCapDebug cgroup writes are narrowed by ProcessMayDebug (LSEC-sec-boundary)
// ===========================================================================
// A developer-role Debug holder passes CanMutateCgroup, but must not throttle
// (limit writes) or move (cgroup.procs) a process holding caps it lacks. A
// kCapServiceControl holder is not narrowed. Refusals are -EACCES and are not
// counted as sandbox denials.
i64 WriteFile(Process* p, const char* path, const char* text)
{
    const i64 fd = LinuxCgroupOpen(p, path, kO_WRONLY);
    if (fd < 3)
    {
        return fd < 0 ? fd : -1;
    }
    const i64 rc =
        LinuxCgroupWrite(p, p->linux_fds[static_cast<std::size_t>(fd)], UserAddrConst(text), std::strlen(text));
    CloseHostFd(p, fd);
    return rc;
}

i64 WriteFileKernel(Process* p, const char* path, const char* text)
{
    const i64 fd = LinuxCgroupOpen(p, path, kO_WRONLY);
    if (fd < 3)
    {
        return fd < 0 ? fd : -1;
    }
    const i64 rc = LinuxCgroupWriteKernel(p, p->linux_fds[static_cast<std::size_t>(fd)], text, std::strlen(text));
    CloseHostFd(p, fd);
    return rc;
}

void TestCgroupDebugHolderNarrowedByMayDebug()
{
    g_env.Reset();
    CgroupInit();
    CgroupFsResetMetadata(nullptr);
    CgroupFsInit();

    constexpr u64 kDbg = 1ULL << static_cast<u32>(kCapDebug);
    constexpr u64 kFsRead = 1ULL << static_cast<u32>(kCapFsRead);
    constexpr u64 kSpawn = 1ULL << static_cast<u32>(kCapSpawnThread);
    auto supervisor = MakeHostProcess(30ULL, CapSet{1ULL << static_cast<u32>(kCapServiceControl)});
    auto trusted = MakeHostProcess(31ULL, CapSetTrusted());
    auto dev = MakeHostProcess(32ULL, CapSet{kFsRead | kSpawn | kDbg}); // developer-role debugger
    auto peer = MakeHostProcess(33ULL, CapSet{kFsRead});                // strictly weaker

    EXPECT_EQ(LinuxCgroupMkdir(supervisor.get(), "/sys/fs/cgroup/svc"), 0);
    EXPECT_EQ(WriteFile(supervisor.get(), "/sys/fs/cgroup/svc/cgroup.subtree_control", "+cpu +memory +pids\n"), 19);
    EXPECT_EQ(LinuxCgroupMkdir(supervisor.get(), "/sys/fs/cgroup/svc/inner"), 0);
    EXPECT_EQ(LinuxCgroupMkdir(supervisor.get(), "/sys/fs/cgroup/svc/sib"), 0);
    EXPECT_EQ(WriteFile(supervisor.get(), "/sys/fs/cgroup/svc/inner/cgroup.procs", "31\n"), 3);

    const u64 denials_before = g_env.denied_count;
    // Limit writes on the trusted process's cgroup, on an ancestor, and on root.
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/svc/inner/cpu.max", "1000 100000\n"), kEACCES);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/svc/inner/memory.max", "4096\n"), kEACCES);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/svc/inner/memory.high", "4096\n"), kEACCES);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/svc/inner/pids.max", "1\n"), kEACCES);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/svc/inner/io.max", "8:0 rbps=1 wiops=1\n"), kEACCES);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/svc/inner/cgroup.subtree_control", "-cpu\n"), kEACCES);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/svc/pids.max", "1\n"), kEACCES);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/cpu.max", "1000 100000\n"), kEACCES);
    // cpu.weight on a sibling reshapes the parent's split, which holds the trusted pid.
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/svc/sib/cpu.weight", "10000\n"), kEACCES);
    // Moving the trusted pid, by write() and by the kernel-sourced (sendfile) path.
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/svc/sib/cgroup.procs", "31\n"), kEACCES);
    EXPECT_EQ(WriteFileKernel(dev.get(), "/sys/fs/cgroup/svc/sib/cgroup.procs", "31\n"), kEACCES);
    EXPECT_EQ(WriteFileKernel(dev.get(), "/sys/fs/cgroup/svc/inner/cpu.max", "1000 100000\n"), kEACCES);
    EXPECT_EQ(g_env.denied_count, denials_before);
    // Nothing changed: the trusted pid stayed in /svc/inner and no limit landed.
    CgroupNodeSnapshot inner{};
    const u32 inner_id = CgroupLookupPid(31u);
    EXPECT_NE(inner_id, kCgroupInvalidId);
    EXPECT_TRUE(CgroupGetNodeSnapshot(inner_id, &inner));
    EXPECT_STREQ(inner.name, "inner");
    EXPECT_EQ(inner.cpu_quota_us, kCgroupUnlimitedCpuQuota);
    EXPECT_EQ(inner.memory_max, kCgroupUnlimitedMemory);
    EXPECT_EQ(inner.memory_high, kCgroupUnlimitedMemory);
    EXPECT_EQ(inner.pids_max, kCgroupUnlimitedPids);
    CgroupNodeSnapshot root{};
    EXPECT_TRUE(CgroupGetNodeSnapshot(kCgroupRootId, &root));
    EXPECT_EQ(root.cpu_quota_us, kCgroupUnlimitedCpuQuota);

    // A subtree whose members the debugger may debug stays manageable.
    EXPECT_EQ(LinuxCgroupMkdir(dev.get(), "/sys/fs/cgroup/devonly"), 0);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/devonly/cgroup.procs", "33\n"), 3);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/devonly/cpu.max", "1000 100000\n"), 12);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/devonly/pids.max", "4\n"), 2);
    EXPECT_EQ(WriteFileKernel(dev.get(), "/sys/fs/cgroup/devonly/pids.max", "5\n"), 2);
    // The supervisor is not narrowed.
    EXPECT_EQ(WriteFile(supervisor.get(), "/sys/fs/cgroup/svc/inner/pids.max", "8\n"), 2);
    EXPECT_EQ(WriteFile(supervisor.get(), "/sys/fs/cgroup/svc/sib/cgroup.procs", "31\n"), 3);
    EXPECT_EQ(g_env.process_ref_balance, 0);
}

// ===========================================================================
// 2c. cgroup.procs: the DESTINATION is gated too (LSEC-sec-boundary, ADDED REQUIREMENT 2)
// ===========================================================================
// A Debug-only holder may debug the pid it moves, but must not put it where it
// spends a budget shared with a process it may not debug: the destination
// subtree and every limited ancestor subtree must pass ProcessMayDebug. Both
// the user-buffer path and the kernel-buffer (write(2)/sendfile) path.
void TestCgroupProcsDestinationGate()
{
    g_env.Reset();
    CgroupInit();
    CgroupFsResetMetadata(nullptr);
    CgroupFsInit();

    constexpr u64 kDbg = 1ULL << static_cast<u32>(kCapDebug);
    constexpr u64 kFsRead = 1ULL << static_cast<u32>(kCapFsRead);
    constexpr u64 kSpawn = 1ULL << static_cast<u32>(kCapSpawnThread);
    auto supervisor = MakeHostProcess(40ULL, CapSet{1ULL << static_cast<u32>(kCapServiceControl)});
    auto trusted = MakeHostProcess(41ULL, CapSetTrusted());
    auto dev = MakeHostProcess(42ULL, CapSet{kFsRead | kSpawn | kDbg}); // developer-role debugger
    auto child = MakeHostProcess(43ULL, CapSet{kFsRead});               // the debugger's weaker child
    auto trusted_io = MakeHostProcess(44ULL, CapSetTrusted());

    // /svc carries the limit; the trusted service sits in /svc/inner; /svc/sib is empty.
    EXPECT_EQ(LinuxCgroupMkdir(supervisor.get(), "/sys/fs/cgroup/svc"), 0);
    EXPECT_EQ(WriteFile(supervisor.get(), "/sys/fs/cgroup/svc/cgroup.subtree_control", "+cpu +memory +pids\n"), 19);
    EXPECT_EQ(LinuxCgroupMkdir(supervisor.get(), "/sys/fs/cgroup/svc/inner"), 0);
    EXPECT_EQ(LinuxCgroupMkdir(supervisor.get(), "/sys/fs/cgroup/svc/sib"), 0);
    EXPECT_EQ(WriteFile(supervisor.get(), "/sys/fs/cgroup/svc/inner/cgroup.procs", "41\n"), 3);
    EXPECT_EQ(WriteFile(supervisor.get(), "/sys/fs/cgroup/svc/pids.max", "8\n"), 2);
    // /open has no limit; the second trusted service sits in /open/held; /open/free is empty.
    EXPECT_EQ(LinuxCgroupMkdir(supervisor.get(), "/sys/fs/cgroup/open"), 0);
    EXPECT_EQ(LinuxCgroupMkdir(supervisor.get(), "/sys/fs/cgroup/open/held"), 0);
    EXPECT_EQ(LinuxCgroupMkdir(supervisor.get(), "/sys/fs/cgroup/open/free"), 0);
    EXPECT_EQ(WriteFile(supervisor.get(), "/sys/fs/cgroup/open/held/cgroup.procs", "44\n"), 3);
    EXPECT_EQ(LinuxCgroupMkdir(dev.get(), "/sys/fs/cgroup/devonly"), 0);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/devonly/cgroup.procs", "43\n"), 3);
    const u32 devonly_id = CgroupLookupPid(43u);
    EXPECT_NE(devonly_id, kCgroupInvalidId);

    const u64 denials_before = g_env.denied_count;
    // Destination holds a process the caller may not debug.
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/svc/inner/cgroup.procs", "43\n"), kEACCES);
    EXPECT_EQ(WriteFileKernel(dev.get(), "/sys/fs/cgroup/svc/inner/cgroup.procs", "43\n"), kEACCES);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/open/held/cgroup.procs", "43\n"), kEACCES);
    EXPECT_EQ(WriteFileKernel(dev.get(), "/sys/fs/cgroup/open/held/cgroup.procs", "43\n"), kEACCES);
    // Destination is empty, but a limited ancestor's budget is shared with one.
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/svc/sib/cgroup.procs", "43\n"), kEACCES);
    EXPECT_EQ(WriteFileKernel(dev.get(), "/sys/fs/cgroup/svc/sib/cgroup.procs", "43\n"), kEACCES);
    // The limited ancestor itself.
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/svc/cgroup.procs", "43\n"), kEACCES);
    EXPECT_EQ(WriteFileKernel(dev.get(), "/sys/fs/cgroup/svc/cgroup.procs", "43\n"), kEACCES);
    // The caller's own pid is no exception: the gate is about the destination.
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/svc/inner/cgroup.procs", "42\n"), kEACCES);
    // Refusals moved nothing, charged nothing, and are not sandbox denials.
    EXPECT_EQ(g_env.denied_count, denials_before);
    EXPECT_EQ(CgroupLookupPid(43u), devonly_id);
    EXPECT_EQ(CgroupLookupPid(42u), kCgroupInvalidId);
    CgroupNodeSnapshot svc{};
    const u32 inner_id = CgroupLookupPid(41u);
    EXPECT_NE(inner_id, kCgroupInvalidId);
    CgroupNodeSnapshot inner{};
    EXPECT_TRUE(CgroupGetNodeSnapshot(inner_id, &inner));
    EXPECT_EQ(inner.pids_current, 1u);
    EXPECT_TRUE(CgroupGetNodeSnapshot(inner.parent_id, &svc));
    EXPECT_STREQ(svc.name, "svc");
    EXPECT_EQ(svc.pids_current, 1u);

    // An unlimited ancestor shares no budget: the empty sibling stays usable,
    // on both paths, and the debugger can always take its child back out.
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/open/free/cgroup.procs", "43\n"), 3);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/devonly/cgroup.procs", "43\n"), 3);
    EXPECT_EQ(WriteFileKernel(dev.get(), "/sys/fs/cgroup/open/free/cgroup.procs", "43\n"), 3);
    EXPECT_EQ(WriteFileKernel(dev.get(), "/sys/fs/cgroup/devonly/cgroup.procs", "43\n"), 3);
    // Once the supervisor limits /open, the same move is refused.
    EXPECT_EQ(WriteFile(supervisor.get(), "/sys/fs/cgroup/open/memory.max", "1048576\n"), 8);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/open/free/cgroup.procs", "43\n"), kEACCES);
    EXPECT_EQ(WriteFileKernel(dev.get(), "/sys/fs/cgroup/open/free/cgroup.procs", "43\n"), kEACCES);
    EXPECT_EQ(WriteFile(supervisor.get(), "/sys/fs/cgroup/open/memory.max", "max\n"), 4);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/open/free/cgroup.procs", "43\n"), 3);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/devonly/cgroup.procs", "43\n"), 3);
    // cpu.max and an io.max rule on the ancestor count as limits as well.
    EXPECT_EQ(WriteFile(supervisor.get(), "/sys/fs/cgroup/open/cpu.max", "1000 100000\n"), 12);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/open/free/cgroup.procs", "43\n"), kEACCES);
    EXPECT_EQ(WriteFile(supervisor.get(), "/sys/fs/cgroup/open/cpu.max", "max 100000\n"), 11);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/open/free/cgroup.procs", "43\n"), 3);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/devonly/cgroup.procs", "43\n"), 3);
    EXPECT_EQ(WriteFile(supervisor.get(), "/sys/fs/cgroup/open/io.max", "8:0 rbps=1 wiops=1\n"), 19);
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/open/free/cgroup.procs", "43\n"), kEACCES);
    EXPECT_EQ(WriteFileKernel(dev.get(), "/sys/fs/cgroup/open/free/cgroup.procs", "43\n"), kEACCES);
    EXPECT_EQ(CgroupLookupPid(43u), devonly_id);
    EXPECT_EQ(g_env.denied_count, denials_before);

    // The supervisor is not narrowed.
    EXPECT_EQ(WriteFile(supervisor.get(), "/sys/fs/cgroup/svc/inner/cgroup.procs", "43\n"), 3);
    EXPECT_EQ(WriteFileKernel(supervisor.get(), "/sys/fs/cgroup/svc/sib/cgroup.procs", "43\n"), 3);
    // Clear the io.max rule so no state leaks into later tests.
    EXPECT_EQ(WriteFile(supervisor.get(), "/sys/fs/cgroup/open/io.max", "8:0 rbps=max wiops=max\n"), 23);
    EXPECT_EQ(g_env.process_ref_balance, 0);
}

// ===========================================================================
// 3. Unified Cgroup Table, Lifecycle Hooks (Fork / Exit), & VFS Round-Trips
// ===========================================================================
void TestCgroupUnifiedTableLifecycleAndRoundTrips()
{
    g_env.Reset();
    CgroupInit();
    CgroupFsResetMetadata(nullptr);
    CgroupFsInit();

    auto admin = MakeHostProcess(20ULL, CapSetTrusted());
    auto worker_proc = MakeHostProcess(777ULL, CapSetEmpty());
    auto child_proc_1 = MakeHostProcess(778ULL, CapSetEmpty());
    auto child_proc_2 = MakeHostProcess(779ULL, CapSetEmpty());
    (void)worker_proc;
    (void)child_proc_1;
    (void)child_proc_2;

    EXPECT_EQ(LinuxCgroupMkdir(admin.get(), "/sys/fs/cgroup/w22_rt"), 0);
    EXPECT_EQ(LinuxCgroupMkdir(admin.get(), "/sys/fs/cgroup/w22_rt/worker"), 0);

    // 1. Stat & Fstat (144-byte Linux struct stat ABI + -EFAULT guards).
    u8 dir_stat[144] = {};
    u8 file_stat[144] = {};
    u8 ro_stat[144] = {};
    EXPECT_EQ(LinuxCgroupStat("/sys/fs/cgroup/w22_rt", 0ULL), kEFAULT);
    EXPECT_EQ(LinuxCgroupStat("/sys/fs/cgroup/w22_rt", kHostFaultUserAddr), kEFAULT);
    EXPECT_EQ(LinuxCgroupStat("/sys/fs/cgroup/missing", UserAddr(dir_stat)), kENOENT);
    EXPECT_EQ(LinuxCgroupStat("/sys/fs/cgroup/w22_rt", UserAddr(dir_stat)), 0);
    EXPECT_EQ(LinuxCgroupStat("/sys/fs/cgroup/w22_rt/cpu.max", UserAddr(file_stat)), 0);
    EXPECT_EQ(LinuxCgroupStat("/sys/fs/cgroup/w22_rt/cgroup.controllers", UserAddr(ro_stat)), 0);

    EXPECT_EQ(ReadLe64(dir_stat, 0u), static_cast<u64>(kLinuxFdBackingCgroup));
    EXPECT_EQ(ReadLe64(dir_stat, 16u), 2ULL);     // st_nlink
    EXPECT_EQ(ReadLe32(dir_stat, 24u), 0x41EDu);  // S_IFDIR | 0755
    EXPECT_EQ(ReadLe64(file_stat, 16u), 1ULL);    // st_nlink
    EXPECT_EQ(ReadLe32(file_stat, 24u), 0x81A4u); // S_IFREG | 0644
    EXPECT_EQ(ReadLe32(ro_stat, 24u), 0x8124u);   // S_IFREG | 0444
    EXPECT_NE(ReadLe64(dir_stat, 8u), ReadLe64(file_stat, 8u));
    EXPECT_NE(ReadLe64(file_stat, 8u), ReadLe64(ro_stat, 8u));

    // 2. Write + chunked offset-advancing Read on cpu.max.
    const i64 cpu_fd = LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w22_rt/cpu.max", kO_RDWR);
    EXPECT_TRUE(cpu_fd >= 3);
    const auto& cpu_snap = admin->linux_fds[static_cast<std::size_t>(cpu_fd)];
    EXPECT_STREQ(cpu_snap.path, "/sys/fs/cgroup/w22_rt/cpu.max");

    EXPECT_EQ(LinuxCgroupWrite(admin.get(), cpu_snap, 0ULL, 4ULL), kEFAULT);
    EXPECT_EQ(LinuxCgroupWrite(admin.get(), cpu_snap, kHostFaultUserAddr, 4ULL), kEFAULT);
    EXPECT_EQ(LinuxCgroupWrite(admin.get(), cpu_snap, UserAddrConst("1"), kCgroupFsMaxWriteLen + 1u), kEINVAL);
    EXPECT_EQ(LinuxCgroupWrite(admin.get(), cpu_snap, UserAddrConst("-1 100000\n"), 10ULL), kEINVAL);
    EXPECT_EQ(LinuxCgroupWrite(admin.get(), cpu_snap, UserAddrConst("40000 100000\n"), 13ULL), 13);

    char part1[8] = {};
    char part2[32] = {};
    u64 off = 0ULL;
    EXPECT_EQ(LinuxCgroupRead(cpu_snap, 0ULL, 5ULL, 0ULL, &off), kEFAULT);
    EXPECT_EQ(LinuxCgroupRead(cpu_snap, kHostFaultUserAddr, 5ULL, 0ULL, &off), kEFAULT);
    EXPECT_EQ(LinuxCgroupRead(cpu_snap, UserAddr(part1), 5ULL, 0ULL, &off), 5);
    EXPECT_EQ(off, 5ULL);
    EXPECT_EQ(LinuxCgroupRead(cpu_snap, UserAddr(part2), sizeof(part2) - 1u, off, &off), 8);
    EXPECT_EQ(off, 13ULL);
    EXPECT_EQ(LinuxCgroupRead(cpu_snap, UserAddr(part2), sizeof(part2) - 1u, off, &off), 0);
    EXPECT_EQ(off, 13ULL);
    std::string combined(part1, 5u);
    combined.append(part2, 8u);
    EXPECT_STREQ(combined.c_str(), "40000 100000\n");

    // Fstat reports updated st_size == 13.
    u8 fstat_buf[144] = {};
    EXPECT_EQ(LinuxCgroupFstat(cpu_snap, 0ULL), kEFAULT);
    EXPECT_EQ(LinuxCgroupFstat(cpu_snap, kHostFaultUserAddr), kEFAULT);
    EXPECT_EQ(LinuxCgroupFstat(cpu_snap, UserAddr(fstat_buf)), 0);
    EXPECT_EQ(ReadLe64(fstat_buf, 48u), 13ULL);

    // getdents64 on a control file FD returns -ENOTDIR.
    u8 dent_tmp[128] = {};
    u64 bad_cursor = 0ULL;
    EXPECT_EQ(LinuxCgroupGetdents64(cpu_snap, UserAddr(dent_tmp), sizeof(dent_tmp), &bad_cursor), kENOTDIR);

    // 3. Unified global cgroup table visibility + PID attach/migrate + Fork/Exit hooks.
    const i64 procs_parent_fd = LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w22_rt/cgroup.procs", kO_RDWR);
    const i64 procs_child_fd = LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w22_rt/worker/cgroup.procs", kO_RDWR);
    const i64 pids_max_fd = LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w22_rt/pids.max", kO_RDWR);
    EXPECT_TRUE(procs_parent_fd >= 3);
    EXPECT_TRUE(procs_child_fd >= 3);
    EXPECT_TRUE(pids_max_fd >= 3);

    EXPECT_EQ(LinuxCgroupWrite(admin.get(), admin->linux_fds[static_cast<std::size_t>(pids_max_fd)],
                               UserAddrConst("2\n"), 2ULL),
              2);
    EXPECT_EQ(LinuxCgroupWrite(admin.get(), admin->linux_fds[static_cast<std::size_t>(procs_parent_fd)],
                               UserAddrConst("777\n"), 4ULL),
              4);
    EXPECT_EQ(LinuxCgroupWrite(admin.get(), admin->linux_fds[static_cast<std::size_t>(procs_child_fd)],
                               UserAddrConst("777\n"), 4ULL),
              4);

    // Prove cgroup.cpp's global facade sees the EXACT same cgroup & PID state!
    const u32 worker_cg_id = CgroupLookupPid(777u);
    EXPECT_NE(worker_cg_id, kCgroupInvalidId);
    EXPECT_NE(worker_cg_id, kCgroupRootId);
    CgroupNodeSnapshot worker_node{};
    EXPECT_TRUE(CgroupGetNodeSnapshot(worker_cg_id, &worker_node));
    EXPECT_STREQ(worker_node.name, "worker");
    EXPECT_EQ(worker_node.pids_current, 1u);
    CgroupNodeSnapshot parent_node{};
    EXPECT_TRUE(CgroupGetNodeSnapshot(worker_node.parent_id, &parent_node));
    EXPECT_STREQ(parent_node.name, "w22_rt");
    EXPECT_EQ(parent_node.cpu_quota_us, 40000ULL);
    EXPECT_EQ(parent_node.pids_max, 2u);
    EXPECT_EQ(parent_node.pids_current, 1u);

    // Fork admission + attachment under ancestor `pids.max == 2`:
    // Unattached parent (PID 20) is always allowed.
    EXPECT_TRUE(LinuxCgroupCheckForkAllowed(20u));
    EXPECT_TRUE(LinuxCgroupAttachChildOnFork(20u, 888u));
    EXPECT_EQ(CgroupLookupPid(888u), kCgroupInvalidId);

    // Attached parent (PID 777, count 1/2): first child (778) admitted -> count 2/2.
    EXPECT_TRUE(LinuxCgroupCheckForkAllowed(777u));
    EXPECT_TRUE(LinuxCgroupAttachChildOnFork(777u, 778u));
    EXPECT_EQ(CgroupLookupPid(778u), worker_cg_id);

    // Now at pids.max == 2: second child (779) MUST be rejected by both pre-check and attach!
    EXPECT_FALSE(LinuxCgroupCheckForkAllowed(777u));
    EXPECT_FALSE(LinuxCgroupAttachChildOnFork(777u, 779u));
    EXPECT_EQ(CgroupLookupPid(779u), kCgroupInvalidId);

    // `cgroup.procs` in parent is empty; child shows sorted 777 & 778.
    char pid_buf[64] = {};
    EXPECT_EQ(LinuxCgroupRead(admin->linux_fds[static_cast<std::size_t>(procs_parent_fd)], UserAddr(pid_buf),
                              sizeof(pid_buf), 0ULL, nullptr),
              0);
    const i64 child_pid_n = LinuxCgroupRead(admin->linux_fds[static_cast<std::size_t>(procs_child_fd)],
                                            UserAddr(pid_buf), sizeof(pid_buf) - 1u, 0ULL, nullptr);
    EXPECT_EQ(child_pid_n, 8);
    if (child_pid_n >= 0)
    {
        pid_buf[static_cast<std::size_t>(child_pid_n)] = '\0';
    }
    EXPECT_STREQ(pid_buf, "777\n778\n");

    // 4. Directory FD: full mount path in `snap.path`, read/write -> -EISDIR,
    //    paginated getdents64 -> ., .., 12 control files (DT_REG), "worker" (DT_DIR).
    const i64 dir_fd = LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w22_rt", kO_RDONLY | kO_DIRECTORY);
    EXPECT_TRUE(dir_fd >= 3);
    const auto& dir_snap = admin->linux_fds[static_cast<std::size_t>(dir_fd)];
    EXPECT_TRUE(LinuxCgroupIsDirFd(dir_snap));
    EXPECT_STREQ(dir_snap.path, "/sys/fs/cgroup/w22_rt");
    EXPECT_EQ(LinuxCgroupRead(dir_snap, UserAddr(part1), 4ULL, 0ULL, nullptr), kEISDIR);
    EXPECT_EQ(LinuxCgroupWrite(admin.get(), dir_snap, UserAddrConst("1\n"), 2ULL), kEISDIR);

    u64 cursor = 0ULL;
    EXPECT_EQ(LinuxCgroupGetdents64(dir_snap, UserAddr(dent_tmp), 8ULL, &cursor), kEINVAL);
    EXPECT_EQ(cursor, 0ULL);
    EXPECT_EQ(LinuxCgroupGetdents64(dir_snap, kHostFaultUserAddr, 128ULL, &cursor), kEFAULT);
    EXPECT_EQ(cursor, 0ULL);

    std::set<std::string> seen_dirs;
    std::set<std::string> seen_files;
    std::size_t total_entries = 0u;
    for (;;)
    {
        u8 page[128] = {};
        const i64 bytes = LinuxCgroupGetdents64(dir_snap, UserAddr(page), sizeof(page), &cursor);
        EXPECT_TRUE(bytes >= 0);
        if (bytes <= 0)
        {
            break;
        }
        std::size_t pos = 0u;
        while (pos < static_cast<std::size_t>(bytes))
        {
            const u64 d_ino = ReadLe64(page, pos);
            const u16 d_reclen = ReadLe16(page, pos + 16u);
            const u8 d_type = page[pos + 18u];
            const char* d_name = reinterpret_cast<const char*>(page + pos + 19u);
            EXPECT_NE(d_ino, 0ULL);
            EXPECT_TRUE(d_reclen >= 24u);
            EXPECT_EQ(static_cast<u32>(d_reclen) & 7u, 0u);
            EXPECT_TRUE(pos + d_reclen <= static_cast<std::size_t>(bytes));
            if (d_type == 4u)
            {
                seen_dirs.insert(d_name);
            }
            else if (d_type == 8u)
            {
                seen_files.insert(d_name);
            }
            ++total_entries;
            pos += d_reclen;
        }
    }
    // Every file lookup resolves must also enumerate: the core table files plus
    // the Linux-bridge memory.events / pids.events / io.max (w3u-a12 U28).
    EXPECT_EQ(total_entries,
              static_cast<std::size_t>(2u + kCgroupFsControlFileCount + kLinuxCgroupExtControlFileCount + 1u));
    EXPECT_TRUE(seen_dirs.contains("."));
    EXPECT_TRUE(seen_dirs.contains(".."));
    EXPECT_TRUE(seen_dirs.contains("worker"));
    EXPECT_EQ(seen_files.size(), static_cast<std::size_t>(kCgroupFsControlFileCount + kLinuxCgroupExtControlFileCount));
    EXPECT_TRUE(seen_files.contains("cpu.max"));
    EXPECT_TRUE(seen_files.contains("cgroup.procs"));
    EXPECT_TRUE(seen_files.contains("memory.current"));
    EXPECT_TRUE(seen_files.contains("memory.events"));
    EXPECT_TRUE(seen_files.contains("pids.events"));
    EXPECT_TRUE(seen_files.contains("io.max"));

    // 5. Process exit teardown releases PIDs cleanly so rmdir succeeds (no -ENOTEMPTY leak).
    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup"), kCgroupFsErrBusy);
    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/w22_rt/cpu.max"), kENOTDIR);
    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/w22_rt/worker"), kENOTEMPTY);

    LinuxCgroupOnProcessExit(778u);
    EXPECT_EQ(CgroupLookupPid(778u), kCgroupInvalidId);
    EXPECT_TRUE(LinuxCgroupCheckForkAllowed(777u)); // back to 1/2
    LinuxCgroupOnProcessExit(777u);
    LinuxCgroupOnProcessExit(777u); // idempotent no-op
    EXPECT_EQ(CgroupLookupPid(777u), kCgroupInvalidId);
    EXPECT_EQ(CgroupGetStats().active_pids, 0u);

    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/w22_rt/worker"), 0);
    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/w22_rt"), 0);

    // Open FD still yields POSIX-valid fstat with st_nlink == 0 after rmdir.
    u8 removed_stat[144] = {};
    EXPECT_EQ(LinuxCgroupFstat(cpu_snap, UserAddr(removed_stat)), 0);
    EXPECT_EQ(ReadLe64(removed_stat, 16u), 0ULL);

    CloseHostFd(admin.get(), dir_fd);
    CloseHostFd(admin.get(), pids_max_fd);
    CloseHostFd(admin.get(), procs_child_fd);
    CloseHostFd(admin.get(), procs_parent_fd);
    CloseHostFd(admin.get(), cpu_fd);
    EXPECT_EQ(g_env.process_ref_balance, 0);
}

// ===========================================================================
// 4. Live Linux `sched_*` Syscalls, `SCHED_BATCH`/`SCHED_IDLE`, & Cross-Proc
// ===========================================================================
void TestLinuxSchedRtSyscalls()
{
    g_env.Reset();
    LinuxSchedResetRtStateForTest();

    // Priority min/max bounds (including 64-bit upper-bits truncation guard).
    EXPECT_EQ(DoSchedGetPriorityMin(static_cast<u64>(kLinuxSchedOther)), 0);
    EXPECT_EQ(DoSchedGetPriorityMax(static_cast<u64>(kLinuxSchedOther)), 0);
    EXPECT_EQ(DoSchedGetPriorityMin(static_cast<u64>(kLinuxSchedBatch)), 0);
    EXPECT_EQ(DoSchedGetPriorityMax(static_cast<u64>(kLinuxSchedIdle)), 0);
    EXPECT_EQ(DoSchedGetPriorityMin(static_cast<u64>(kLinuxSchedFifo)), 1);
    EXPECT_EQ(DoSchedGetPriorityMax(static_cast<u64>(kLinuxSchedFifo)), 99);
    EXPECT_EQ(DoSchedGetPriorityMin(static_cast<u64>(kLinuxSchedRr)), 1);
    EXPECT_EQ(DoSchedGetPriorityMax(static_cast<u64>(kLinuxSchedRr)), 99);
    EXPECT_EQ(DoSchedGetPriorityMin(99ULL), kEINVAL);
    EXPECT_EQ(DoSchedGetPriorityMax(0x100000001ULL), kEINVAL);

    auto unpriv = MakeHostProcess(100ULL, CapSetEmpty());
    auto rt_cap_proc = MakeHostProcess(101ULL, CapSet{1ULL << static_cast<u32>(kCapSchedPriority)});
    auto dbg_cap_proc = MakeHostProcess(102ULL, CapSet{1ULL << static_cast<u32>(kCapDebug)});

    const u64 tid_unpriv = 1001ULL;
    const u64 tid_rt = 1002ULL;
    const u64 tid_dbg = 1003ULL;
    const u64 tid_missing = 9999ULL;

    g_env.tid_to_proc[tid_unpriv] = unpriv.get();
    g_env.tid_to_proc[tid_rt] = rt_cap_proc.get();
    g_env.tid_to_proc[tid_dbg] = dbg_cap_proc.get();

    // Missing/dead TID -> -ESRCH; negative PID -> -EINVAL; null/bad user ptr -> -EFAULT.
    g_env.current_proc = rt_cap_proc.get();
    g_env.current_tid = tid_rt;

    i32 prio = 50;
    struct Timespec
    {
        i64 tv_sec;
        i64 tv_nsec;
    } ts{};

    EXPECT_EQ(DoSchedGetscheduler(tid_missing), kESRCH);
    EXPECT_EQ(DoSchedSetscheduler(tid_missing, static_cast<u64>(kLinuxSchedFifo), UserAddr(&prio)), kESRCH);
    EXPECT_EQ(DoSchedGetparam(tid_missing, UserAddr(&prio)), kESRCH);
    EXPECT_EQ(DoSchedSetparam(tid_missing, UserAddr(&prio)), kESRCH);
    EXPECT_EQ(DoSchedRrGetInterval(tid_missing, UserAddr(&ts)), kESRCH);

    EXPECT_EQ(DoSchedGetscheduler(static_cast<u64>(-1LL)), kEINVAL);
    EXPECT_EQ(DoSchedSetscheduler(static_cast<u64>(-1LL), static_cast<u64>(kLinuxSchedOther), UserAddr(&prio)),
              kEINVAL);

    EXPECT_EQ(DoSchedSetscheduler(0ULL, static_cast<u64>(kLinuxSchedOther), 0ULL), kEFAULT);
    EXPECT_EQ(DoSchedSetscheduler(0ULL, static_cast<u64>(kLinuxSchedOther), kHostFaultUserAddr), kEFAULT);
    EXPECT_EQ(DoSchedGetparam(0ULL, 0ULL), kEFAULT);
    EXPECT_EQ(DoSchedGetparam(0ULL, kHostFaultUserAddr), kEFAULT);
    EXPECT_EQ(DoSchedSetparam(0ULL, 0ULL), kEFAULT);
    EXPECT_EQ(DoSchedSetparam(0ULL, kHostFaultUserAddr), kEFAULT);
    EXPECT_EQ(DoSchedRrGetInterval(0ULL, 0ULL), kEFAULT);
    EXPECT_EQ(DoSchedRrGetInterval(0ULL, kHostFaultUserAddr), kEFAULT);

    // Unprivileged caller: default SCHED_OTHER prio 0; RT refused with -EPERM.
    g_env.current_proc = unpriv.get();
    g_env.current_tid = tid_unpriv;

    EXPECT_EQ(DoSchedGetscheduler(0ULL), kLinuxSchedOther);
    prio = -1;
    EXPECT_EQ(DoSchedGetparam(0ULL, UserAddr(&prio)), 0);
    EXPECT_EQ(prio, 0);
    EXPECT_EQ(DoSchedRrGetInterval(0ULL, UserAddr(&ts)), 0);
    EXPECT_EQ(ts.tv_sec, 0);
    EXPECT_EQ(ts.tv_nsec, static_cast<i64>(sched::rt::kRtDefaultRrQuantumTicks * kLinuxDefaultTickNs));

    prio = 50;
    const u64 denials_before = g_env.denied_count;
    EXPECT_EQ(DoSchedSetscheduler(0ULL, static_cast<u64>(kLinuxSchedFifo), UserAddr(&prio)), kEPERM);
    EXPECT_EQ(DoSchedSetscheduler(0ULL, static_cast<u64>(kLinuxSchedRr), UserAddr(&prio)), kEPERM);
    EXPECT_EQ(g_env.denied_count, denials_before + 2ULL);

    // Invalid priorities & policies return -EINVAL even without privilege.
    prio = 0;
    EXPECT_EQ(DoSchedSetscheduler(0ULL, static_cast<u64>(kLinuxSchedFifo), UserAddr(&prio)), kEINVAL);
    prio = 100;
    EXPECT_EQ(DoSchedSetscheduler(0ULL, static_cast<u64>(kLinuxSchedRr), UserAddr(&prio)), kEINVAL);
    prio = 1;
    EXPECT_EQ(DoSchedSetscheduler(0ULL, static_cast<u64>(kLinuxSchedOther), UserAddr(&prio)), kEINVAL);
    prio = 0;
    EXPECT_EQ(DoSchedSetscheduler(0ULL, 99ULL, UserAddr(&prio)), kEINVAL);
    EXPECT_EQ(DoSchedSetscheduler(0ULL, 0x100000001ULL, UserAddr(&prio)), kEINVAL);

    // SCHED_BATCH & SCHED_IDLE round-trip accurately through DoSchedGetscheduler!
    prio = 0;
    EXPECT_EQ(DoSchedSetscheduler(0ULL, static_cast<u64>(kLinuxSchedBatch), UserAddr(&prio)), 0);
    EXPECT_EQ(DoSchedGetscheduler(0ULL), kLinuxSchedBatch);
    EXPECT_EQ(DoSchedSetparam(0ULL, UserAddr(&prio)), 0);
    EXPECT_EQ(DoSchedGetscheduler(0ULL), kLinuxSchedBatch);

    EXPECT_EQ(DoSchedSetscheduler(0ULL, static_cast<u64>(kLinuxSchedIdle), UserAddr(&prio)), 0);
    EXPECT_EQ(DoSchedGetscheduler(0ULL), kLinuxSchedIdle);
    prio = 5;
    EXPECT_EQ(DoSchedSetparam(0ULL, UserAddr(&prio)), kEINVAL);

    // Exit clears non-RT policy state back to default SCHED_OTHER.
    LinuxSchedOnTaskExit(tid_unpriv);
    EXPECT_EQ(DoSchedGetscheduler(0ULL), kLinuxSchedOther);

    // Privileged caller with kCapSchedPriority: full self FIFO/RR/BATCH lifecycle.
    g_env.current_proc = rt_cap_proc.get();
    g_env.current_tid = tid_rt;

    prio = 55;
    EXPECT_EQ(DoSchedSetscheduler(0ULL, static_cast<u64>(kLinuxSchedFifo), UserAddr(&prio)), 0);
    EXPECT_EQ(DoSchedGetscheduler(0ULL), kLinuxSchedFifo);
    prio = 0;
    EXPECT_EQ(DoSchedGetparam(0ULL, UserAddr(&prio)), 0);
    EXPECT_EQ(prio, 55);
    ts = {99, 99};
    EXPECT_EQ(DoSchedRrGetInterval(0ULL, UserAddr(&ts)), 0);
    EXPECT_EQ(ts.tv_sec, 0);
    EXPECT_EQ(ts.tv_nsec, 0); // SCHED_FIFO has 0 interval

    // sched_setparam updates RT priority while preserving SCHED_FIFO.
    prio = 80;
    EXPECT_EQ(DoSchedSetparam(0ULL, UserAddr(&prio)), 0);
    prio = 0;
    EXPECT_EQ(DoSchedGetparam(0ULL, UserAddr(&prio)), 0);
    EXPECT_EQ(prio, 80);
    EXPECT_EQ(DoSchedGetscheduler(0ULL), kLinuxSchedFifo);

    prio = 0;
    EXPECT_EQ(DoSchedSetparam(0ULL, UserAddr(&prio)), kEINVAL);
    prio = 100;
    EXPECT_EQ(DoSchedSetparam(0ULL, UserAddr(&prio)), kEINVAL);

    // Transition FIFO -> RR and check RR interval.
    prio = 42;
    EXPECT_EQ(DoSchedSetscheduler(0ULL, static_cast<u64>(kLinuxSchedRr), UserAddr(&prio)), 0);
    EXPECT_EQ(DoSchedGetscheduler(0ULL), kLinuxSchedRr);
    prio = 0;
    EXPECT_EQ(DoSchedGetparam(0ULL, UserAddr(&prio)), 0);
    EXPECT_EQ(prio, 42);
    EXPECT_EQ(DoSchedRrGetInterval(0ULL, UserAddr(&ts)), 0);
    EXPECT_EQ(ts.tv_sec, 0);
    EXPECT_EQ(ts.tv_nsec, static_cast<i64>(sched::rt::kRtDefaultRrQuantumTicks * kLinuxDefaultTickNs));

    // Cross-process isolation: `kCapSchedPriority` alone MUST NOT mutate a foreign process!
    prio = 50;
    EXPECT_EQ(DoSchedSetscheduler(tid_unpriv, static_cast<u64>(kLinuxSchedFifo), UserAddr(&prio)), kEPERM);
    prio = 0;
    EXPECT_EQ(DoSchedSetscheduler(tid_unpriv, static_cast<u64>(kLinuxSchedBatch), UserAddr(&prio)), kEPERM);
    EXPECT_EQ(DoSchedSetparam(tid_unpriv, UserAddr(&prio)), kEPERM);
    EXPECT_EQ(DoSchedGetscheduler(tid_unpriv), kLinuxSchedOther);

    // Drop kCapSchedPriority: SetParam fails with -EPERM, lowering to SCHED_BATCH/OTHER succeeds.
    g_env.proc_caps[rt_cap_proc.get()] = CapSetEmpty();
    prio = 45;
    EXPECT_EQ(DoSchedSetparam(0ULL, UserAddr(&prio)), kEPERM);
    prio = 0;
    EXPECT_EQ(DoSchedGetparam(0ULL, UserAddr(&prio)), 0);
    EXPECT_EQ(prio, 42);
    prio = 0;
    EXPECT_EQ(DoSchedSetscheduler(0ULL, static_cast<u64>(kLinuxSchedBatch), UserAddr(&prio)), 0);
    EXPECT_EQ(DoSchedGetscheduler(0ULL), kLinuxSchedBatch);
    EXPECT_EQ(DoSchedGetparam(0ULL, UserAddr(&prio)), 0);
    EXPECT_EQ(prio, 0);
    EXPECT_EQ(DoSchedSetscheduler(0ULL, static_cast<u64>(kLinuxSchedOther), UserAddr(&prio)), 0);
    EXPECT_EQ(DoSchedGetscheduler(0ULL), kLinuxSchedOther);

    // `kCapDebug` caller may mutate foreign TID; LinuxSchedOnTaskExit cleans up RT state.
    g_env.current_proc = dbg_cap_proc.get();
    g_env.current_tid = tid_dbg;
    prio = 65;
    EXPECT_EQ(DoSchedSetscheduler(tid_unpriv, static_cast<u64>(kLinuxSchedFifo), UserAddr(&prio)), 0);
    EXPECT_EQ(DoSchedGetscheduler(tid_unpriv), kLinuxSchedFifo);
    prio = 0;
    EXPECT_EQ(DoSchedGetparam(tid_unpriv, UserAddr(&prio)), 0);
    EXPECT_EQ(prio, 65);

    LinuxSchedOnTaskExit(tid_unpriv);
    EXPECT_EQ(DoSchedGetscheduler(tid_unpriv), kLinuxSchedOther);
    EXPECT_EQ(DoSchedGetparam(tid_unpriv, UserAddr(&prio)), 0);
    EXPECT_EQ(prio, 0);

    // kCapDebug is not total (ProcessMayDebug, LSEC-sec-boundary): the debugger
    // may not retune a thread whose process holds a cap it lacks (rt_cap_proc
    // gets kCapSchedPriority back); a weaker target still works. Not a counted
    // denial.
    g_env.proc_caps[rt_cap_proc.get()] = CapSet{1ULL << static_cast<u32>(kCapSchedPriority)};
    g_env.current_proc = dbg_cap_proc.get();
    g_env.current_tid = tid_dbg;
    const u64 denials_before_dbg = g_env.denied_count;
    const i64 rt_policy_before = DoSchedGetscheduler(tid_rt);
    prio = 10;
    EXPECT_EQ(DoSchedSetscheduler(tid_rt, static_cast<u64>(kLinuxSchedFifo), UserAddr(&prio)), kEPERM);
    EXPECT_EQ(DoSchedGetscheduler(tid_rt), rt_policy_before);
    u8 one_cpu[8] = {1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    EXPECT_EQ(DoSchedSetaffinity(tid_rt, sizeof(one_cpu), UserAddr(one_cpu)), kEPERM);
    EXPECT_FALSE(g_env.tid_affinity.contains(tid_rt));
    EXPECT_EQ(DoSchedSetaffinity(tid_unpriv, sizeof(one_cpu), UserAddr(one_cpu)), 0);
    EXPECT_EQ(g_env.denied_count, denials_before_dbg);

    // Every ScopedProcessRef retention must have been balanced.
    EXPECT_EQ(g_env.process_ref_balance, 0);
}

// ===========================================================================
// 4b. CLONE_THREAD admission: pids.max counts threads (w3u-a12 U13)
// ===========================================================================
u32 PidsCurrentOf(u32 cgroup_id)
{
    CgroupNodeSnapshot snap{};
    EXPECT_TRUE(CgroupGetNodeSnapshot(cgroup_id, &snap));
    return snap.pids_current;
}

void TestCgroupCloneThreadPidsMax()
{
    g_env.Reset();
    CgroupInit();
    CgroupFsResetMetadata(nullptr);
    CgroupFsInit();
    LinuxCgroupResetExtendedStateForTest();

    auto admin = MakeHostProcess(20ULL, CapSetTrusted());
    EXPECT_EQ(LinuxCgroupMkdir(admin.get(), "/sys/fs/cgroup/thr"), 0);
    EXPECT_EQ(LinuxCgroupMkdir(admin.get(), "/sys/fs/cgroup/thr2"), 0);
    CgroupFsResolvedPath res{};
    EXPECT_EQ(CgroupFsResolvePath(nullptr, "/thr", &res), 0);
    const u32 thr = res.cgroup_id;
    EXPECT_EQ(CgroupFsResolvePath(nullptr, "/thr2", &res), 0);
    const u32 thr2 = res.cgroup_id;
    EXPECT_EQ(CgroupSetPidsMax(thr, 2u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupAttachPid(thr, 900u), CgroupStatus::Ok);
    EXPECT_EQ(PidsCurrentOf(thr), 1u);

    // An unattached process is unconstrained and takes no ledger row.
    u32 slot = 0u;
    EXPECT_EQ(LinuxCgroupReserveThreadCharge(901u, &slot), 0);
    EXPECT_EQ(slot, kLinuxCgroupNoThreadCharge);

    // First thread fits (process + 1 thread == pids.max 2).
    EXPECT_EQ(LinuxCgroupReserveThreadCharge(900u, &slot), 0);
    EXPECT_NE(slot, kLinuxCgroupNoThreadCharge);
    LinuxCgroupBindThreadCharge(slot, 5001u);
    EXPECT_EQ(PidsCurrentOf(thr), 2u);
    EXPECT_EQ(LinuxCgroupThreadChargeCount(900u), 1u);

    // Second thread breaches pids.max: refused, counted in pids.events, and a
    // fork is refused too because threads occupy the budget.
    u32 refused = 0u;
    EXPECT_EQ(LinuxCgroupReserveThreadCharge(900u, &refused), kEAGAIN);
    EXPECT_EQ(refused, kLinuxCgroupNoThreadCharge);
    EXPECT_EQ(PidsCurrentOf(thr), 2u);
    LinuxCgroupPidsEvents ev{};
    EXPECT_TRUE(LinuxCgroupGetPidsEvents(thr, &ev));
    EXPECT_EQ(ev.max, 1ULL);
    EXPECT_FALSE(LinuxCgroupCheckForkAllowed(900u));

    // The real per-task exit hook releases the charge exactly once.
    LinuxSchedOnTaskExit(5001u);
    LinuxSchedOnTaskExit(5001u);
    EXPECT_EQ(PidsCurrentOf(thr), 1u);
    EXPECT_EQ(LinuxCgroupThreadChargeCount(900u), 0u);
    EXPECT_TRUE(LinuxCgroupCheckForkAllowed(900u));

    // Creation failure rolls the reservation back (pending or bound).
    EXPECT_EQ(LinuxCgroupReserveThreadCharge(900u, &slot), 0);
    LinuxCgroupCancelThreadCharge(slot);
    EXPECT_EQ(PidsCurrentOf(thr), 1u);
    EXPECT_EQ(LinuxCgroupReserveThreadCharge(900u, &slot), 0);
    LinuxCgroupBindThreadCharge(slot, 5002u);
    LinuxCgroupCancelThreadCharge(slot);
    LinuxCgroupCancelThreadCharge(slot);
    EXPECT_EQ(PidsCurrentOf(thr), 1u);
    EXPECT_EQ(LinuxCgroupThreadChargeCount(900u), 0u);

    // Migration moves the whole thread group: a destination that fits the
    // process but not its thread is refused; a large enough one takes both.
    EXPECT_EQ(LinuxCgroupReserveThreadCharge(900u, &slot), 0);
    LinuxCgroupBindThreadCharge(slot, 5003u);
    EXPECT_EQ(CgroupSetPidsMax(thr2, 1u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupMigratePid(900u, thr2), CgroupStatus::PidsLimitExceeded);
    EXPECT_EQ(CgroupSetPidsMax(thr2, 2u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupMigratePid(900u, thr2), CgroupStatus::Ok);
    EXPECT_EQ(PidsCurrentOf(thr), 0u);
    EXPECT_EQ(PidsCurrentOf(thr2), 2u);
    LinuxSchedOnTaskExit(5003u);
    EXPECT_EQ(PidsCurrentOf(thr2), 1u);

    // Process teardown releases every unit still charged (process + threads)
    // and drops ledger rows, so a recycled pid inherits nothing.
    EXPECT_EQ(LinuxCgroupReserveThreadCharge(900u, &slot), 0);
    LinuxCgroupBindThreadCharge(slot, 5004u);
    EXPECT_EQ(PidsCurrentOf(thr2), 2u);
    LinuxCgroupOnProcessExit(900u);
    EXPECT_EQ(PidsCurrentOf(thr2), 0u);
    EXPECT_EQ(LinuxCgroupThreadChargeCount(900u), 0u);
    LinuxSchedOnTaskExit(5004u); // stale tid: no-op, no underflow
    EXPECT_EQ(PidsCurrentOf(thr2), 0u);
    EXPECT_EQ(CgroupUnchargePidTask(900u), CgroupStatus::NotFound);

    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/thr"), 0);
    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/thr2"), 0);
}

// ===========================================================================
// 4c. Lock-free LinuxCgroupOnTaskExit fast path (L11 Commit 1)
// ===========================================================================
void TestThreadChargeExitFastPath()
{
    g_env.Reset();
    CgroupInit();
    CgroupFsResetMetadata(nullptr);
    CgroupFsInit();

    auto stats = []()
    {
        LinuxCgroupThreadChargeStats s{};
        LinuxCgroupGetThreadChargeStats(&s);
        EXPECT_EQ(s.bound_rows, s.bound_rows_recount);
        return s;
    };

    LinuxCgroupResetExtendedStateForTest();
    EXPECT_EQ(stats().bound_rows, 0u);

    // No Bound row: the exit hook takes the lock-free fast path and never scans.
    LinuxCgroupOnTaskExit(424242u);
    LinuxCgroupOnTaskExit(424243u);
    EXPECT_EQ(stats().exit_scans, 0u);

    u32 cg_id = kCgroupInvalidId;
    EXPECT_EQ(CgroupCreate(kCgroupRootId, "exit-fastpath", &cg_id), CgroupStatus::Ok);
    constexpr u32 kPid = 9301u;
    EXPECT_EQ(CgroupAttachPid(cg_id, kPid), CgroupStatus::Ok);

    u32 slot = kLinuxCgroupNoThreadCharge;
    EXPECT_EQ(LinuxCgroupReserveThreadCharge(kPid, &slot), 0);
    EXPECT_NE(slot, kLinuxCgroupNoThreadCharge);
    EXPECT_EQ(stats().bound_rows, 0u); // Pending is not counted
    LinuxCgroupOnTaskExit(424244u);    // still fast: only a Pending row exists
    EXPECT_EQ(stats().exit_scans, 0u);

    LinuxCgroupBindThreadCharge(slot, 77001u);
    LinuxCgroupBindThreadCharge(slot, 77001u); // already Bound: no double count
    EXPECT_EQ(stats().bound_rows, 1u);

    CgroupNodeSnapshot snap{};
    EXPECT_TRUE(CgroupGetNodeSnapshot(cg_id, &snap));
    EXPECT_EQ(snap.pids_current, 2u);

    LinuxCgroupOnTaskExit(77002u); // unrelated tid: slow path, releases nothing
    EXPECT_EQ(stats().exit_scans, 1u);
    EXPECT_EQ(stats().bound_rows, 1u);

    LinuxCgroupOnTaskExit(77001u);
    EXPECT_EQ(stats().exit_scans, 2u);
    EXPECT_EQ(stats().bound_rows, 0u);
    EXPECT_EQ(LinuxCgroupThreadChargeCount(kPid), 0u);
    EXPECT_TRUE(CgroupGetNodeSnapshot(cg_id, &snap));
    EXPECT_EQ(snap.pids_current, 1u);

    LinuxCgroupOnTaskExit(77001u); // idempotent, and back on the fast path
    EXPECT_EQ(stats().exit_scans, 2u);

    u32 slot2 = kLinuxCgroupNoThreadCharge;
    EXPECT_EQ(LinuxCgroupReserveThreadCharge(kPid, &slot2), 0);
    LinuxCgroupBindThreadCharge(slot2, 77003u);
    EXPECT_EQ(stats().bound_rows, 1u);
    LinuxCgroupCancelThreadCharge(slot2); // creation failed after Bind
    EXPECT_EQ(stats().bound_rows, 0u);
    EXPECT_TRUE(CgroupGetNodeSnapshot(cg_id, &snap));
    EXPECT_EQ(snap.pids_current, 1u);

    // Process exit drops any lingering Bound rows and keeps bound_rows in sync.
    u32 slot_exit = kLinuxCgroupNoThreadCharge;
    EXPECT_EQ(LinuxCgroupReserveThreadCharge(kPid, &slot_exit), 0);
    LinuxCgroupBindThreadCharge(slot_exit, 77005u);
    EXPECT_EQ(stats().bound_rows, 1u);
    LinuxCgroupOnProcessExit(kPid);
    EXPECT_EQ(stats().bound_rows, 0u);
    LinuxCgroupOnTaskExit(77005u); // stale tid takes fast path
    EXPECT_EQ(stats().exit_scans, 2u);

    // Re-attach and verify ResetExtendedStateForTest clears bound_rows & scans.
    EXPECT_EQ(CgroupAttachPid(cg_id, kPid), CgroupStatus::Ok);
    u32 slot3 = kLinuxCgroupNoThreadCharge;
    EXPECT_EQ(LinuxCgroupReserveThreadCharge(kPid, &slot3), 0);
    LinuxCgroupBindThreadCharge(slot3, 77004u);
    EXPECT_EQ(stats().bound_rows, 1u);
    LinuxCgroupResetExtendedStateForTest();
    EXPECT_EQ(stats().bound_rows, 0u);
    EXPECT_EQ(stats().exit_scans, 0u);

    EXPECT_EQ(CgroupDetachPid(kPid), CgroupStatus::Ok);
    EXPECT_EQ(CgroupDestroy(cg_id), CgroupStatus::Ok);
}

// ===========================================================================
// 4d. memory.max / memory.high & io.max enforcement (L11 Commit 3, Owner #9)
// ===========================================================================
void TestCgroupMemoryMaxEnforcementAndReconcile()
{
    g_env.Reset();
    CgroupInit();
    CgroupFsResetMetadata(nullptr);
    CgroupFsInit();
    LinuxCgroupResetExtendedStateForTest();

    u32 parent_id = kCgroupInvalidId;
    u32 child_id = kCgroupInvalidId;
    EXPECT_EQ(CgroupCreate(kCgroupRootId, "mem-parent", &parent_id), CgroupStatus::Ok);
    EXPECT_EQ(CgroupCreate(parent_id, "mem-child", &child_id), CgroupStatus::Ok);
    EXPECT_EQ(CgroupSetMemoryLimits(parent_id, 16384ULL, 32768ULL), CgroupStatus::Ok);
    EXPECT_EQ(CgroupSetMemoryLimits(child_id, 8192ULL, 16384ULL), CgroupStatus::Ok);

    constexpr u32 kPidA = 9401u;
    constexpr u32 kPidB = 9402u;
    constexpr u32 kUnattachedPid = 9499u;
    EXPECT_EQ(CgroupAttachPid(child_id, kPidA), CgroupStatus::Ok);
    EXPECT_EQ(CgroupAttachPid(parent_id, kPidB), CgroupStatus::Ok);

    // Unattached pid is unconstrained.
    EXPECT_EQ(LinuxCgroupChargePidMemoryChecked(kUnattachedPid, 1024ULL * 1024ULL, nullptr), 0);

    // Grow within memory.high (8 KiB): ok, no high event yet.
    bool high = false;
    EXPECT_EQ(LinuxCgroupChargePidMemoryChecked(kPidA, 8192ULL, &high), 0);
    EXPECT_FALSE(high);
    LinuxCgroupReconcilePidMemory(kPidA, 8192ULL, 10ULL, 12ULL, 4096ULL);

    CgroupNodeSnapshot csnap{};
    EXPECT_TRUE(CgroupGetNodeSnapshot(child_id, &csnap));
    EXPECT_EQ(csnap.memory_current, 8192ULL);

    // munmap over a 1 GiB unmapped hole (pages_before == pages_after) MUST uncharge 0 bytes!
    LinuxCgroupReconcilePidMemory(kPidA, 0ULL, 12ULL, 12ULL, 4096ULL);
    EXPECT_TRUE(CgroupGetNodeSnapshot(child_id, &csnap));
    EXPECT_EQ(csnap.memory_current, 8192ULL);

    // Grow across memory.high (8 KiB -> 12 KiB): admitted + high event recorded up chain.
    EXPECT_EQ(LinuxCgroupChargePidMemoryChecked(kPidA, 4096ULL, &high), 0);
    EXPECT_TRUE(high);
    LinuxCgroupReconcilePidMemory(kPidA, 4096ULL, 12ULL, 13ULL, 4096ULL);
    LinuxCgroupMemoryEvents cev{};
    LinuxCgroupMemoryEvents pev{};
    EXPECT_TRUE(LinuxCgroupGetMemoryEvents(child_id, &cev));
    EXPECT_TRUE(LinuxCgroupGetMemoryEvents(parent_id, &pev));
    EXPECT_EQ(cev.high, 1ULL);
    EXPECT_EQ(pev.high, 1ULL);

    // Simulated OOM rollback: pre-charged 4 KiB, 0 pages mapped -> full 4 KiB refunded!
    EXPECT_EQ(LinuxCgroupChargePidMemoryChecked(kPidA, 4096ULL, &high), 0);
    LinuxCgroupReconcilePidMemory(kPidA, 4096ULL, /*freed_pages=*/0ULL, /*mapped_pages=*/0ULL, 4096ULL);
    EXPECT_TRUE(CgroupGetNodeSnapshot(child_id, &csnap));
    EXPECT_EQ(csnap.memory_current, 12288ULL);

    // Partial grow (B8 per-op accounting): pre-charged 4 KiB (within 16 KiB max),
    // 1 page freed (MAP_FIXED) + 1 page mapped -> net 0 growth, full 4 KiB precharge refunded!
    EXPECT_EQ(LinuxCgroupChargePidMemoryChecked(kPidA, 4096ULL, &high), 0);
    LinuxCgroupReconcilePidMemory(kPidA, 4096ULL, /*freed_pages=*/1ULL, /*mapped_pages=*/1ULL, 4096ULL);
    EXPECT_TRUE(CgroupGetNodeSnapshot(child_id, &csnap));
    EXPECT_EQ(csnap.memory_current, 12288ULL);

    // Exceed memory.max (12 KiB + 8 KiB > 16 KiB): refused with -ENOMEM, max+oom bumped.
    EXPECT_EQ(LinuxCgroupChargePidMemoryChecked(kPidA, 8192ULL, &high), kENOMEM);
    EXPECT_TRUE(CgroupGetNodeSnapshot(child_id, &csnap));
    EXPECT_EQ(csnap.memory_current, 12288ULL);
    EXPECT_TRUE(LinuxCgroupGetMemoryEvents(child_id, &cev));
    EXPECT_TRUE(LinuxCgroupGetMemoryEvents(parent_id, &pev));
    EXPECT_EQ(cev.max, 1ULL);
    EXPECT_EQ(cev.oom, 1ULL);
    EXPECT_EQ(pev.max, 1ULL);
    EXPECT_EQ(pev.oom, 1ULL);

    // Clamped uncharge on pidA never underflows pidB's sibling charge in parent!
    EXPECT_EQ(LinuxCgroupChargePidMemoryChecked(kPidB, 8192ULL, &high), 0);
    u64 released = 0u;
    EXPECT_EQ(CgroupUnchargePidMemoryClamped(kPidA, 1024ULL * 1024ULL, &released), CgroupStatus::Ok);
    EXPECT_EQ(released, 12288ULL);
    EXPECT_TRUE(CgroupGetNodeSnapshot(child_id, &csnap));
    EXPECT_EQ(csnap.memory_current, 0ULL);
    CgroupNodeSnapshot psnap{};
    EXPECT_TRUE(CgroupGetNodeSnapshot(parent_id, &psnap));
    EXPECT_EQ(psnap.memory_current, 8192ULL); // pidB intact

    EXPECT_EQ(CgroupDetachPid(kPidA), CgroupStatus::Ok);
    EXPECT_EQ(CgroupDetachPid(kPidB), CgroupStatus::Ok);
    EXPECT_EQ(CgroupDestroy(child_id), CgroupStatus::Ok);
    EXPECT_EQ(CgroupDestroy(parent_id), CgroupStatus::Ok);
}

void TestCgroupIoMaxWindowEnforcement()
{
    g_env.Reset();
    CgroupInit();
    CgroupFsResetMetadata(nullptr);
    CgroupFsInit();
    LinuxCgroupResetExtendedStateForTest();

    // Backing-to-device mapping matches stat().st_dev and never collides across
    // multi-volume FAT32 (vol 0->1, vol 1->2, vol >= 2 -> 16+vol) vs RamVol..exFAT (3..8).
    u32 maj = 99u;
    u32 min = 99u;
    EXPECT_TRUE(LinuxCgroupBackingToDev(core::Process::kLinuxFdBackingFat32, 0u, &maj, &min));
    EXPECT_EQ(maj, 0u);
    EXPECT_EQ(min, 1u);
    EXPECT_TRUE(LinuxCgroupBackingToDev(core::Process::kLinuxFdBackingFat32, 1u, &maj, &min));
    EXPECT_EQ(maj, 0u);
    EXPECT_EQ(min, 2u);
    EXPECT_TRUE(LinuxCgroupBackingToDev(core::Process::kLinuxFdBackingFat32, 2u, &maj, &min));
    EXPECT_EQ(maj, 0u);
    EXPECT_EQ(min, 18u); // must NOT collide with RamVol (3)
    EXPECT_TRUE(LinuxCgroupBackingToDev(core::Process::kLinuxFdBackingFat32, 3u, &maj, &min));
    EXPECT_EQ(maj, 0u);
    EXPECT_EQ(min, 19u); // must NOT collide with Ramfs (4)
    EXPECT_TRUE(LinuxCgroupBackingToDev(core::Process::kLinuxFdBackingRamVol, 0u, &maj, &min));
    EXPECT_EQ(maj, 0u);
    EXPECT_EQ(min, 3u);
    EXPECT_TRUE(LinuxCgroupBackingToDev(core::Process::kLinuxFdBackingDuetFs, 0u, &maj, &min));
    EXPECT_EQ(maj, 0u);
    EXPECT_EQ(min, 5u);
    EXPECT_FALSE(LinuxCgroupBackingToDev(core::Process::kLinuxFdBackingVirtualDev, 0u, &maj, &min));
    EXPECT_FALSE(LinuxCgroupBackingToDev(core::Process::kLinuxFdBackingCgroup, 0u, &maj, &min));

    auto admin = MakeHostProcess(20ULL, CapSetTrusted());
    EXPECT_EQ(LinuxCgroupMkdir(admin.get(), "/sys/fs/cgroup/io-parent"), 0);
    EXPECT_EQ(LinuxCgroupMkdir(admin.get(), "/sys/fs/cgroup/io-parent/leaf"), 0);

    CgroupFsResolvedPath res{};
    EXPECT_EQ(CgroupFsResolvePath(nullptr, "/io-parent", &res), 0);
    const u32 parent_id = res.cgroup_id;
    EXPECT_EQ(CgroupFsResolvePath(nullptr, "/io-parent/leaf", &res), 0);
    const u32 leaf_id = res.cgroup_id;
    constexpr u32 kPid = 9450u;
    EXPECT_EQ(CgroupAttachPid(leaf_id, kPid), CgroupStatus::Ok);

    // No active rules: fast-skip returns 0.
    EXPECT_FALSE(LinuxCgroupHasActiveIoRules());
    EXPECT_EQ(LinuxCgroupChargePidIo(kPid, 0u, 3u, true, 65536ULL, 1000000ULL), 0ULL);

    // B7: zero limits are rejected with -EINVAL (Linux cgroup v2 semantics).
    EXPECT_EQ(WriteFile(admin.get(), "/sys/fs/cgroup/io-parent/io.max", "0:3 rbps=0\n"), kEINVAL);
    EXPECT_EQ(WriteFile(admin.get(), "/sys/fs/cgroup/io-parent/io.max", "0:3 wbps=0\n"), kEINVAL);
    EXPECT_EQ(WriteFile(admin.get(), "/sys/fs/cgroup/io-parent/io.max", "0:3 riops=0\n"), kEINVAL);
    EXPECT_EQ(WriteFile(admin.get(), "/sys/fs/cgroup/io-parent/io.max", "0:3 wiops=0\n"), kEINVAL);

    // Parent caps RamVol (0:3) at wbps=4096 wiops=2.
    EXPECT_EQ(WriteFile(admin.get(), "/sys/fs/cgroup/io-parent/io.max", "0:3 wbps=4096 wiops=2\n"), 22);
    EXPECT_TRUE(LinuxCgroupHasActiveIoRules());

    // Unrelated device (0:1) is unconstrained.
    EXPECT_EQ(LinuxCgroupChargePidIo(kPid, 0u, 1u, true, 1048576ULL, 1000000ULL), 0ULL);

    // Two 2048-byte writes fit within 4096 wbps and 2 wiops.
    EXPECT_EQ(LinuxCgroupChargePidIo(kPid, 0u, 3u, true, 2048ULL, 1000000ULL), 0ULL);
    EXPECT_EQ(LinuxCgroupChargePidIo(kPid, 0u, 3u, true, 2048ULL, 1100000ULL), 0ULL);

    // I2: Out-of-order earlier timestamp (900000 < window_start_us 1000000) MUST NOT
    // wipe accumulated charges — write is still throttled for the full remaining window.
    const u64 wait_ooo = LinuxCgroupChargePidIo(kPid, 0u, 3u, true, 512ULL, 900000ULL);
    EXPECT_EQ(wait_ooo, 1000000ULL);

    // Third write within the same 1s window is throttled until rollover (2000000 us).
    const u64 wait1 = LinuxCgroupChargePidIo(kPid, 0u, 3u, true, 512ULL, 1200000ULL);
    EXPECT_EQ(wait1, 800000ULL);
    LinuxCgroupIoRule rule{};
    EXPECT_TRUE(LinuxCgroupGetIoRule(parent_id, 0u, 3u, &rule));
    EXPECT_EQ(rule.throttled_ops, 2ULL);

    // Once the 1s window rolls over, writes are admitted again.
    // An oversized single write (> wbps) on an empty window is admitted once (no livelock),
    // and the follow-up write in that same window throttles.
    EXPECT_EQ(LinuxCgroupChargePidIo(kPid, 0u, 3u, true, 8192ULL, 2000000ULL), 0ULL);
    const u64 wait2 = LinuxCgroupChargePidIo(kPid, 0u, 3u, true, 1ULL, 2100000ULL);
    EXPECT_EQ(wait2, 900000ULL);
    EXPECT_TRUE(LinuxCgroupGetIoRule(parent_id, 0u, 3u, &rule));
    EXPECT_EQ(rule.throttled_ops, 3ULL);

    // I3 + B4 (r3): Receipt-based byte refund restores window byte allowance
    // strictly within the exact (cg_id, rule_idx, window_gen) that was charged.
    LinuxCgroupIoChargeReceipt rcpt_same{};
    EXPECT_EQ(LinuxCgroupChargePidIo(kPid, 0u, 3u, true, 4096ULL, 3000000ULL, &rcpt_same), 0ULL);
    EXPECT_EQ(rcpt_same.count, 1u);
    LinuxCgroupRefundPidIoBytes(rcpt_same, 3072ULL); // only 1024 B transferred
    EXPECT_EQ(LinuxCgroupChargePidIo(kPid, 0u, 3u, true, 3072ULL, 3100000ULL), 0ULL);

    // B4 (r3): Stale refund from Window N (t = 3.0s) MUST NOT erase sibling
    // charges in rolled-over Window N+1 (t = 4.0s).
    LinuxCgroupIoChargeReceipt rcpt_win_n1{};
    EXPECT_EQ(LinuxCgroupChargePidIo(kPid, 0u, 3u, true, 4096ULL, 4000000ULL, &rcpt_win_n1), 0ULL);
    EXPECT_EQ(rcpt_win_n1.count, 1u);
    EXPECT_NE(rcpt_win_n1.entries[0].window_gen, rcpt_same.entries[0].window_gen);
    LinuxCgroupRefundPidIoBytes(rcpt_same, 4096ULL); // stale receipt from Window N -> no-op!
    const u64 wait_after_stale_refund = LinuxCgroupChargePidIo(kPid, 0u, 3u, true, 512ULL, 4100000ULL);
    EXPECT_EQ(wait_after_stale_refund, 900000ULL);

    // B4 (r3): Refund after cgroup migration MUST NOT erase charges in the new
    // cgroup's window.
    EXPECT_EQ(LinuxCgroupMkdir(admin.get(), "/sys/fs/cgroup/io-other"), 0);
    CgroupFsResolvedPath other_res{};
    EXPECT_EQ(CgroupFsResolvePath(nullptr, "/io-other", &other_res), 0);
    EXPECT_EQ(WriteFile(admin.get(), "/sys/fs/cgroup/io-other/io.max", "0:3 wbps=4096 wiops=2\n"), 22);
    LinuxCgroupIoChargeReceipt rcpt_orig{};
    EXPECT_EQ(LinuxCgroupChargePidIo(kPid, 0u, 3u, true, 4096ULL, 5000000ULL, &rcpt_orig), 0ULL);
    EXPECT_EQ(CgroupMigratePid(kPid, other_res.cgroup_id), CgroupStatus::Ok);
    EXPECT_EQ(LinuxCgroupChargePidIo(kPid, 0u, 3u, true, 4096ULL, 5050000ULL), 0ULL);
    LinuxCgroupRefundPidIoBytes(rcpt_orig, 4096ULL); // refunds io-parent ONLY, never io-other
    const u64 wait_other = LinuxCgroupChargePidIo(kPid, 0u, 3u, true, 512ULL, 5100000ULL);
    EXPECT_EQ(wait_other, 950000ULL);
    EXPECT_EQ(CgroupMigratePid(kPid, leaf_id), CgroupStatus::Ok);
    EXPECT_EQ(WriteFile(admin.get(), "/sys/fs/cgroup/io-other/io.max", "0:3 wbps=max wiops=max\n"), 23);
    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/io-other"), 0);

    // Removing the rule restores fast-skip.
    EXPECT_EQ(WriteFile(admin.get(), "/sys/fs/cgroup/io-parent/io.max", "0:3 wbps=max wiops=max\n"), 23);
    EXPECT_FALSE(LinuxCgroupHasActiveIoRules());
    EXPECT_FALSE(LinuxCgroupGetIoRule(parent_id, 0u, 3u, &rule));
    EXPECT_EQ(LinuxCgroupChargePidIo(kPid, 0u, 3u, true, 65536ULL, 5200000ULL), 0ULL);

    EXPECT_EQ(CgroupDetachPid(kPid), CgroupStatus::Ok);
    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/io-parent/leaf"), 0);
    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/io-parent"), 0);
}

// ===========================================================================
// cgroup.procs: a process that exits while it is being attached leaves no row
// ===========================================================================
void TestCgroupProcsAttachRacesProcessExit()
{
    g_env.Reset();
    CgroupInit();
    CgroupFsResetMetadata(nullptr);
    CgroupFsInit();
    LinuxCgroupResetExtendedStateForTest();

    auto admin = MakeHostProcess(20ULL, CapSetTrusted());
    g_env.current_proc = admin.get();
    EXPECT_EQ(LinuxCgroupMkdir(admin.get(), "/sys/fs/cgroup/race"), 0);
    EXPECT_EQ(LinuxCgroupMkdir(admin.get(), "/sys/fs/cgroup/race2"), 0);
    CgroupFsResolvedPath res{};
    EXPECT_EQ(CgroupFsResolvePath(nullptr, "/race", &res), 0);
    const u32 race = res.cgroup_id;
    EXPECT_EQ(CgroupFsResolvePath(nullptr, "/race2", &res), 0);
    const u32 race2 = res.cgroup_id;

    // A live process is attached as before.
    auto steady = MakeHostProcess(500ULL, CapSetEmpty());
    EXPECT_EQ(WriteFile(admin.get(), "/sys/fs/cgroup/race/cgroup.procs", "500\n"), 4);
    EXPECT_EQ(CgroupLookupPid(500u), race);

    // More racing attaches than the table has pid slots, in both states the
    // reaper leaves behind: none may keep a row.
    for (u32 i = 0u; i < kCgroupMaxPids + 2u; ++i)
    {
        const u64 pid = 1000ULL + i;
        auto doomed = MakeHostProcess(pid, CapSetEmpty());
        g_env.exits_during_lookup_pid = pid;
        g_env.exit_state_during_lookup =
            (i & 1u) != 0u ? ProcessLifecycleState::Exited : ProcessLifecycleState::Exiting;
        const std::string text = std::to_string(pid) + "\n";
        EXPECT_EQ(WriteFile(admin.get(), "/sys/fs/cgroup/race/cgroup.procs", text.c_str()), kESRCH);
        EXPECT_EQ(CgroupLookupPid(static_cast<u32>(pid)), kCgroupInvalidId);
        // The fixture keys its maps by address, and the next process may get this one.
        g_env.pid_to_proc.erase(pid);
        g_env.lifecycle.erase(doomed.get());
        g_env.proc_caps.erase(doomed.get());
    }
    EXPECT_EQ(PidsCurrentOf(race), 1u);
    EXPECT_EQ(CgroupGetStats().active_pids, 1u);

    // The same during a move between cgroups: the exit hook already removed
    // the old row, and the move must not put a new one in.
    auto mover = MakeHostProcess(600ULL, CapSetEmpty());
    EXPECT_EQ(WriteFile(admin.get(), "/sys/fs/cgroup/race/cgroup.procs", "600\n"), 4);
    EXPECT_EQ(CgroupLookupPid(600u), race);
    g_env.exits_during_lookup_pid = 600ULL;
    EXPECT_EQ(WriteFile(admin.get(), "/sys/fs/cgroup/race2/cgroup.procs", "600\n"), kESRCH);
    EXPECT_EQ(CgroupLookupPid(600u), kCgroupInvalidId);
    EXPECT_EQ(PidsCurrentOf(race2), 0u);
    EXPECT_EQ(PidsCurrentOf(race), 1u);

    // Nothing is stuck: the survivor leaves and both cgroups can be removed.
    EXPECT_EQ(g_env.process_ref_balance, 0);
    LinuxCgroupOnProcessExit(500u);
    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/race2"), 0);
    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/race"), 0);
}

// ===========================================================================
// rmdir and its sidecar reset are one step for mkdir and io.max writers
// ===========================================================================
struct RmdirRaceState
{
    duetos::core::Process* other_cpu = nullptr;
    std::atomic<bool> go{false};
    std::atomic<bool> done{false};
    duetos::i64 mkdir_rc = -1;
    duetos::i64 write_rc = -1;
    bool inherited_old_rule = false;
};
RmdirRaceState g_rmdir_race;

// CPU 0 is between "directory removed" and "sidecar cleared". Let CPU 1 run
// there for a while; with the two steps serialized it cannot finish before
// this returns, and without them it finishes at once.
void RmdirMidpointLetsOtherCpuRun()
{
    g_rmdir_race.go.store(true);
    for (int i = 0; i < 300 && !g_rmdir_race.done.load(); ++i)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

void TestCgroupRmdirDoesNotClearSuccessorIoLimits()
{
    g_env.Reset();
    CgroupInit();
    CgroupFsResetMetadata(nullptr);
    CgroupFsInit();
    LinuxCgroupResetExtendedStateForTest();

    auto admin = MakeHostProcess(20ULL, CapSetTrusted());
    auto admin2 = MakeHostProcess(21ULL, CapSetTrusted());
    EXPECT_EQ(LinuxCgroupMkdir(admin.get(), "/sys/fs/cgroup/x"), 0);
    CgroupFsResolvedPath res{};
    EXPECT_EQ(CgroupFsResolvePath(nullptr, "/x", &res), 0);
    const u32 x_id = res.cgroup_id;
    EXPECT_EQ(WriteFile(admin.get(), "/sys/fs/cgroup/x/io.max", "0:1 rbps=5\n"), 11);
    LinuxCgroupIoRule rule{};
    EXPECT_TRUE(LinuxCgroupGetIoRule(x_id, 0u, 1u, &rule));

    g_rmdir_race.other_cpu = admin2.get();
    g_rmdir_race.go.store(false);
    g_rmdir_race.done.store(false);
    std::thread cpu1(
        []
        {
            while (!g_rmdir_race.go.load())
            {
                std::this_thread::yield();
            }
            Process* p = g_rmdir_race.other_cpu;
            g_rmdir_race.mkdir_rc = LinuxCgroupMkdir(p, "/sys/fs/cgroup/y");
            CgroupFsResolvedPath y{};
            LinuxCgroupIoRule seen{};
            g_rmdir_race.inherited_old_rule =
                CgroupFsResolvePath(nullptr, "/y", &y) == 0 && LinuxCgroupGetIoRule(y.cgroup_id, 0u, 1u, &seen);
            g_rmdir_race.write_rc = WriteFile(p, "/sys/fs/cgroup/y/io.max", "0:1 rbps=1000\n");
            g_rmdir_race.done.store(true);
        });
    LinuxCgroupSetRmdirMidpointHookForTest(&RmdirMidpointLetsOtherCpuRun);
    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/x"), 0);
    LinuxCgroupSetRmdirMidpointHookForTest(nullptr);
    cpu1.join();

    EXPECT_EQ(g_rmdir_race.mkdir_rc, 0);
    EXPECT_EQ(g_rmdir_race.write_rc, 14);
    EXPECT_FALSE(g_rmdir_race.inherited_old_rule);
    EXPECT_EQ(CgroupFsResolvePath(nullptr, "/y", &res), 0);
    EXPECT_EQ(res.cgroup_id, x_id); // the freed slot is reused at once: that is the hazard
    rule = LinuxCgroupIoRule{};
    EXPECT_TRUE(LinuxCgroupGetIoRule(res.cgroup_id, 0u, 1u, &rule));
    EXPECT_EQ(rule.rbps, 1000ULL);

    // A failed rmdir (a child exists) keeps the cgroup's own rules.
    EXPECT_EQ(LinuxCgroupMkdir(admin.get(), "/sys/fs/cgroup/y/child"), 0);
    EXPECT_NE(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/y"), 0);
    EXPECT_TRUE(LinuxCgroupGetIoRule(res.cgroup_id, 0u, 1u, &rule));
    EXPECT_EQ(rule.rbps, 1000ULL);

    // And an ordinary rmdir still clears them for the next owner of the slot.
    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/y/child"), 0);
    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/y"), 0);
    EXPECT_EQ(LinuxCgroupMkdir(admin.get(), "/sys/fs/cgroup/z"), 0);
    EXPECT_EQ(CgroupFsResolvePath(nullptr, "/z", &res), 0);
    EXPECT_EQ(res.cgroup_id, x_id);
    EXPECT_FALSE(LinuxCgroupGetIoRule(res.cgroup_id, 0u, 1u, &rule));
    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/z"), 0);
}

// An io.max write is allowed for the cgroup the caller was checked against.
// While the check looks the members up (no lock is held then), that cgroup is
// removed and another one takes its name and its table slot.
void TestCgroupIoMaxNeverReachesASuccessor()
{
    g_env.Reset();
    CgroupInit();
    CgroupFsResetMetadata(nullptr);
    CgroupFsInit();
    LinuxCgroupResetExtendedStateForTest();

    auto admin = MakeHostProcess(20ULL, CapSetTrusted());
    auto dev = MakeHostProcess(30ULL, CapSet{1ULL << static_cast<u32>(kCapDebug)});
    auto weak = MakeHostProcess(31ULL, CapSetEmpty());
    auto service = MakeHostProcess(32ULL, CapSetTrusted());

    EXPECT_EQ(LinuxCgroupMkdir(admin.get(), "/sys/fs/cgroup/job"), 0);
    CgroupFsResolvedPath res{};
    EXPECT_EQ(CgroupFsResolvePath(nullptr, "/job", &res), 0);
    const u32 slot = res.cgroup_id;
    EXPECT_EQ(CgroupAttachPid(slot, 31u), CgroupStatus::Ok);

    // Nothing changes underneath: the rule lands.
    LinuxCgroupIoRule rule{};
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/job/io.max", "0:1 rbps=7\n"), 11);
    EXPECT_TRUE(LinuxCgroupGetIoRule(slot, 0u, 1u, &rule));

    bool swapped = false;
    g_env.during_lookup = [&]
    {
        LinuxCgroupOnProcessExit(31u);
        const bool removed = LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/job") == 0;
        const bool made = LinuxCgroupMkdir(admin.get(), "/sys/fs/cgroup/job") == 0;
        CgroupFsResolvedPath again{};
        swapped = removed && made && CgroupFsResolvePath(nullptr, "/job", &again) == 0 && again.cgroup_id == slot &&
                  CgroupAttachPid(slot, 32u) == CgroupStatus::Ok;
    };
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/job/io.max", "0:1 rbps=5\n"), kENOENT);
    EXPECT_TRUE(swapped); // same name, same slot, and a service in it
    EXPECT_FALSE(LinuxCgroupGetIoRule(slot, 0u, 1u, &rule));

    // Asked again, the caller is refused for the service's sake.
    EXPECT_EQ(WriteFile(dev.get(), "/sys/fs/cgroup/job/io.max", "0:1 rbps=5\n"), kEACCES);
    LinuxCgroupOnProcessExit(32u);
    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/job"), 0);
}

// ===========================================================================
// Native / Win32 spawn: the child stays in its creator's cgroup
// ===========================================================================
void TestNativeSpawnStaysInCreatorCgroup()
{
    g_env.Reset();
    CgroupInit();
    CgroupFsResetMetadata(nullptr);
    CgroupFsInit();
    LinuxCgroupResetExtendedStateForTest();

    auto admin = MakeHostProcess(20ULL, CapSetTrusted());
    EXPECT_EQ(LinuxCgroupMkdir(admin.get(), "/sys/fs/cgroup/box"), 0);
    CgroupFsResolvedPath res{};
    EXPECT_EQ(CgroupFsResolvePath(nullptr, "/box", &res), 0);
    const u32 box = res.cgroup_id;

    auto parent = MakeHostProcess(10ULL, CapSetEmpty());
    EXPECT_EQ(CgroupAttachPid(box, 10u), CgroupStatus::Ok);
    g_env.current_proc = parent.get();

    // pids.max = 1 is full with the parent: refused before any image is
    // loaded, and refused again at the publishing step.
    EXPECT_EQ(CgroupSetPidsMax(box, 1u), CgroupStatus::Ok);
    EXPECT_FALSE(HostSpawnAdmitted());
    auto refused = MakeHostProcess(11ULL, CapSetEmpty());
    const u64 rejects_before = CgroupGetStats().pids_limit_rejects;
    EXPECT_FALSE(HostSpawnTail(refused.get()).created);
    EXPECT_EQ(CgroupGetStats().pids_limit_rejects, rejects_before + 1ULL);
    EXPECT_EQ(g_env.tasks_published, 0u);
    EXPECT_EQ(g_env.process_ref_balance, -1); // the creator's reference is consumed, as on any failed spawn
    EXPECT_EQ(PidsCurrentOf(box), 1u);
    EXPECT_EQ(CgroupLookupPid(11u), kCgroupInvalidId);

    // One past: pids.max = 2 takes exactly one child, not two.
    g_env.process_ref_balance = 0;
    EXPECT_EQ(CgroupSetPidsMax(box, 2u), CgroupStatus::Ok);
    EXPECT_TRUE(HostSpawnAdmitted());
    auto child = MakeHostProcess(12ULL, CapSetEmpty());
    EXPECT_TRUE(HostSpawnTail(child.get()).created);
    EXPECT_EQ(g_env.tasks_published, 1u);
    EXPECT_EQ(g_env.process_ref_balance, 0);
    EXPECT_EQ(CgroupLookupPid(12u), box);
    EXPECT_EQ(PidsCurrentOf(box), 2u);
    EXPECT_FALSE(HostSpawnAdmitted());
    auto second = MakeHostProcess(13ULL, CapSetEmpty());
    EXPECT_FALSE(HostSpawnTail(second.get()).created);
    EXPECT_EQ(CgroupLookupPid(13u), kCgroupInvalidId);
    EXPECT_EQ(PidsCurrentOf(box), 2u);

    // The grandchild is inside too: the child is the creator now.
    EXPECT_EQ(CgroupSetPidsMax(box, kCgroupUnlimitedPids), CgroupStatus::Ok);
    g_env.current_proc = child.get();
    auto grandchild = MakeHostProcess(14ULL, CapSetEmpty());
    EXPECT_TRUE(HostSpawnTail(grandchild.get()).created);
    EXPECT_EQ(CgroupLookupPid(14u), box);
    EXPECT_EQ(PidsCurrentOf(box), 3u);

    // A task that cannot be created leaves no row and no count behind.
    g_env.fail_task_create = true;
    auto unlucky = MakeHostProcess(15ULL, CapSetEmpty());
    EXPECT_FALSE(HostSpawnTail(unlucky.get()).created);
    EXPECT_EQ(CgroupLookupPid(15u), kCgroupInvalidId);
    EXPECT_EQ(PidsCurrentOf(box), 3u);
    g_env.fail_task_create = false;

    // A creator outside every cgroup, and a kernel thread (no process), place
    // nothing and are never refused.
    auto loose = MakeHostProcess(30ULL, CapSetEmpty());
    g_env.current_proc = loose.get();
    EXPECT_TRUE(HostSpawnAdmitted());
    auto loose_child = MakeHostProcess(31ULL, CapSetEmpty());
    EXPECT_TRUE(HostSpawnTail(loose_child.get()).created);
    EXPECT_EQ(CgroupLookupPid(31u), kCgroupInvalidId);
    g_env.current_proc = nullptr;
    EXPECT_TRUE(HostSpawnAdmitted());
    auto boot_child = MakeHostProcess(32ULL, CapSetEmpty());
    EXPECT_TRUE(HostSpawnTail(boot_child.get()).created);
    EXPECT_EQ(CgroupLookupPid(32u), kCgroupInvalidId);
    EXPECT_EQ(PidsCurrentOf(box), 3u);

    // Exit of the spawned processes empties the cgroup again.
    LinuxCgroupOnProcessExit(14u);
    LinuxCgroupOnProcessExit(12u);
    LinuxCgroupOnProcessExit(10u);
    EXPECT_EQ(PidsCurrentOf(box), 0u);
    EXPECT_EQ(LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/box"), 0);
}

// ===========================================================================
// 5. Boot & Host Self-Test Hook (`CgroupLinuxSelfTest`)
// ===========================================================================
void TestCgroupLinuxSelfTest()
{
    g_crypto_serial.clear();
    CgroupLinuxSelfTest();
    EXPECT_NE(g_crypto_serial.find("[cgroup-linux-selftest] PASS"), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("[cgroup-linux-selftest] FAIL"), std::string::npos);
    LinuxCgroupThreadChargeStats s{};
    LinuxCgroupGetThreadChargeStats(&s);
    EXPECT_EQ(s.bound_rows, s.bound_rows_recount);
}

} // namespace

int main()
{
    TestCgroupPathTranslation();
    TestCgroupCapabilityGatesAndErrors();
    TestCgroupDebugHolderNarrowedByMayDebug();
    TestCgroupProcsDestinationGate();
    TestCgroupUnifiedTableLifecycleAndRoundTrips();
    TestLinuxSchedRtSyscalls();
    TestCgroupCloneThreadPidsMax();
    TestThreadChargeExitFastPath();
    TestCgroupMemoryMaxEnforcementAndReconcile();
    TestCgroupIoMaxWindowEnforcement();
    TestCgroupProcsAttachRacesProcessExit();
    TestCgroupRmdirDoesNotClearSuccessorIoLimits();
    TestCgroupIoMaxNeverReachesASuccessor();
    TestNativeSpawnStaysInCreatorCgroup();
    TestCgroupLinuxSelfTest();
    return duetos_host_test::finish_main("test_linux_cgroup_rt_wave22");
}
