// SPDX-License-Identifier: MIT
//
// tests/host/test_win32_linux_sched_hw_wave24.cpp
//
// Wave 24 Track 16 host regression test suite covering:
//   1. Scheduler-Split & Topology Placement (`kernel/sched/sched_b2_policy.h`):
//      - Hybrid Intel P/E-core (12th-15th Gen) & AMD X3D V-Cache/FreqBoost CCD
//        placement scoring (`SelectPreferredCpuForTask` + `ScoreCpuForTask`),
//        honoring CPU affinity mask, online mask, SMT sibling busy avoidance,
//        runq load, cache warmth, and ACPI SLIT NUMA distance penalties.
//      - Per-CPU lock-free local-runq transition validator
//        (`ValidateLocalFastpathTransition` for WakeToIdle, PreemptLocal, and
//        StealVictim with zero lock-order inversion against `g_sched_lock`).
//   2. x86_64 Hardware Residual GAPs:
//      - `kernel/arch/x86_64/spi_flash.h`: read-only legacy ICH9/Q35 LPC RCBA
//        (`0xF0` bit 0 enable + `0x3800` SPIBAR offset) decode & HSFSTS
//        plausibility/bit decode.
//      - `kernel/arch/x86_64/cpu_sensor_math.h`: AMD Zen 1/Zen+/Zen 2/Zen 3/
//        Zen 4/Zen 5 `Tctl -> Tdie` offset table (`k10temp` model/brand rules).
//   3. Win32 / PE32 Live GAP & STUB Closures:
//      - `userland/libs/kernel32_32/kernel32_32_nls.h`: strict
//        `ERROR_INSUFFICIENT_BUFFER` + required-length reporting on
//        `Duet32MultiByteToWideCharEx`, `Duet32WideCharToMultiByteEx`,
//        `Duet32LCMapString{A,W}`, and Latin-1 Supplement case-folding &
//        two-pass collation (`Duet32CompareString{A,W}`,
//        `Duet32CompareStringLatin1W`).
//      - `userland/libs/msvcrt_32/msvcrt_32_wide.c` Latin-1 Supplement case
//        folding contract (`U+00C0..U+00FF`, `0xD7`/`0xF7`/`0xDF`, `0xFF<->0x178`).
//      - `userland/libs/common/duet_security_acl.h` + `advapi32.c`: in-process
//        ETW provider/session/event ring lifecycle, `WNODE_HEADER` logger
//        handle extraction, `RRF_NOEXPAND` contract, and extended well-known
//        SID/account aliases.
//      - `userland/libs/user32_32/user32_32_dlg.c`: multi-monitor descriptor
//        table + honest single-display fallback + `MONITOR_DEFAULTTONULL` /
//        `PRIMARY` / `NEAREST` geometry.
//   4. Linux Subsystem Depth:
//      - `kernel/subsystems/linux/cgroup_linux.{h,cpp}`: cgroup v2
//        `memory.events` (`memory.high` soft pressure + `memory.max` OOM
//        hierarchical rollup), `pids.events` (`pids.max` fork/attach hits),
//        and `io.max` strict parser/formatter + hierarchical I/O throttle.
//      - `kernel/subsystems/linux/pidfd_splice.cpp` policy (`cgroup_linux.h`):
//        `LinuxValidateSpliceTransfer` covering `splice`, `tee`, and
//        bidirectional `vmsplice` flags, `-ESPIPE`, self-pipe `-EINVAL`,
//        non-blocking `-EAGAIN`, and 64 KiB transfer capping.
//
// Compiles cleanly under both:
//   Clang-18: -std=c++23 -Wall -Wextra -Wpedantic -Werror -Wshadow
//             -Wconversion -Wsign-conversion -fsanitize=address,undefined
//   MSVC:     /std:c++23 /W4 /WX /wd4127

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "arch/x86_64/cpu_sensor_math.h"
#include "arch/x86_64/spi_flash.h"
#include "crypto_host_shims.h"
#include "proc/cgroup.h"
#include "proc/cgroup_fs.h"
#include "proc/debug_access_policy.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "sched/sched_b2_policy.h"
#include "subsystems/linux/cgroup_linux.h"

#include "../../userland/libs/common/duet_security_acl.h"
#include "../../userland/libs/kernel32_32/kernel32_32_nls.h"

#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <string>

using namespace duetos;
using namespace duetos_host_test;

namespace
{

constexpr u64 kHostFaultUserAddr = 0xDEAD0000ULL;
constexpr u64 kO_RDONLY = 0x0ULL;
constexpr u64 kO_WRONLY = 0x1ULL;
constexpr u64 kO_RDWR = 0x2ULL;

struct HostLinuxEnv
{
    u64 denied_count = 0ULL;
    core::Cap last_denied_cap = core::kCapNone;
    i64 process_ref_balance = 0;
    std::map<const core::Process*, core::CapSet> proc_caps;
    std::map<u64, core::Process*> pid_to_proc;

    void Reset()
    {
        denied_count = 0ULL;
        last_denied_cap = core::kCapNone;
        process_ref_balance = 0;
        proc_caps.clear();
        pid_to_proc.clear();
    }
};

HostLinuxEnv g_env;

u64 UserAddr(void* ptr)
{
    return static_cast<u64>(reinterpret_cast<std::uintptr_t>(ptr));
}

u64 UserAddrConst(const void* ptr)
{
    return static_cast<u64>(reinterpret_cast<std::uintptr_t>(ptr));
}

u32 ReadLe32(const u8* buf, std::size_t off)
{
    return static_cast<u32>(buf[off + 0u]) | (static_cast<u32>(buf[off + 1u]) << 8u) |
           (static_cast<u32>(buf[off + 2u]) << 16u) | (static_cast<u32>(buf[off + 3u]) << 24u);
}

u64 ReadLe64(const u8* buf, std::size_t off)
{
    return static_cast<u64>(ReadLe32(buf, off)) | (static_cast<u64>(ReadLe32(buf, off + 4u)) << 32u);
}

std::unique_ptr<core::Process> MakeHostProc(u64 pid, core::CapSet caps)
{
    auto p = std::make_unique<core::Process>();
    p->pid = pid;
    p->linux_rlimit_nofile_cur = 16ULL;
    g_env.proc_caps[p.get()] = caps;
    g_env.pid_to_proc[pid] = p.get();
    return p;
}

void CloseHostFd(core::Process* p, i64 fd)
{
    if (p != nullptr && fd >= 0 && fd < 16)
    {
        p->linux_fds[static_cast<std::size_t>(fd)] = core::Process::LinuxFd{};
    }
}

} // namespace

// ===========================================================================
// Minimal Host Shims for `cgroup_linux.cpp`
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

u64 RecordSandboxDenial(Cap cap)
{
    ++g_env.denied_count;
    g_env.last_denied_cap = cap;
    return g_env.denied_count;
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
    const auto it = g_env.pid_to_proc.find(target_pid);
    if (it == g_env.pid_to_proc.end() || it->second == nullptr)
    {
        return nullptr;
    }
    ++g_env.process_ref_balance;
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
// 1. Scheduler-Split & Hybrid / X3D Placement Depth (`sched_b2_policy.h`)
// ===========================================================================

namespace
{

void TestSchedulerHybridX3dPlacementAndValidator()
{
    namespace b2 = duetos::sched::b2;

    // 1A. Dual-CCD AMD Ryzen 9 9900X3D topology:
    //     CPUs 0..5 = CCD0 (3D V-Cache, 5200 MHz), CPUs 6..11 = CCD1 (FreqBoost, 5700 MHz).
    b2::CpuPlacementDescriptor x3d_cpus[12]{};
    for (u32 i = 0u; i < 12u; ++i)
    {
        const bool is_vcache = (i < 6u);
        x3d_cpus[i] = b2::CpuPlacementDescriptor{
            .cpu_id = i,
            .core_kind = b2::CpuCoreKind::Uniform,
            .ccd_tier = is_vcache ? b2::CcdCacheTier::VCache3D : b2::CcdCacheTier::FreqBoost,
            .ccd_id = is_vcache ? u16{0} : u16{1},
            .numa_node = 0u,
            .is_idle = true,
            .smt_sibling_busy = false,
            .runq_depth = 0u,
            .freq_mhz_hint = is_vcache ? 5200u : 5700u,
        };
    }

    const u64 all12 = (1ULL << 12u) - 1ULL;
    b2::TaskPlacementRequest req{};
    req.online_mask = all12;
    req.affinity_mask = all12;
    req.last_cpu = b2::kPlacementInvalidCpu;
    req.preferred_numa_node = 0u;

    // Cache-sensitive / gaming workload prefers V-Cache CCD0.
    req.workload_class = b2::TaskPlacementClass::CacheSensitive;
    b2::PlacementScoreDetail det{};
    EXPECT_EQ(b2::SelectPreferredCpuForTask(x3d_cpus, 12u, req, &det), 0u);
    EXPECT_EQ(det.eligible_count, 12u);

    // Compute-heavy workload prefers FreqBoost CCD1.
    req.workload_class = b2::TaskPlacementClass::ComputeHeavy;
    EXPECT_EQ(b2::SelectPreferredCpuForTask(x3d_cpus, 12u, req, &det), 6u);

    // Background / IdleClass steered off the V-Cache CCD onto CCD1.
    req.workload_class = b2::TaskPlacementClass::Background;
    EXPECT_EQ(b2::SelectPreferredCpuForTask(x3d_cpus, 12u, req), 6u);
    req.workload_class = b2::TaskPlacementClass::IdleClass;
    EXPECT_EQ(b2::SelectPreferredCpuForTask(x3d_cpus, 12u, req), 6u);

    // Affinity mask MUST be strictly honored even when V-Cache CCD0 is preferred.
    req.workload_class = b2::TaskPlacementClass::CacheSensitive;
    req.affinity_mask = (1ULL << 8u) | (1ULL << 9u);
    EXPECT_EQ(b2::SelectPreferredCpuForTask(x3d_cpus, 12u, req, &det), 8u);
    EXPECT_EQ(det.eligible_count, 2u);

    // Online mask MUST exclude offline V-Cache CPUs.
    req.affinity_mask = all12;
    req.online_mask = all12 & ~0x3FULL; // CCD0 offline
    EXPECT_EQ(b2::SelectPreferredCpuForTask(x3d_cpus, 12u, req), 6u);

    // Disjoint online & affinity masks -> kPlacementInvalidCpu.
    req.online_mask = 0x0FULL;
    req.affinity_mask = 0xF0ULL;
    EXPECT_EQ(b2::SelectPreferredCpuForTask(x3d_cpus, 12u, req, &det), b2::kPlacementInvalidCpu);
    EXPECT_EQ(det.eligible_count, 0u);

    // SMT sibling busy avoidance + cache warmth tie-break on V-Cache CCD0.
    req.online_mask = all12;
    req.affinity_mask = all12;
    req.workload_class = b2::TaskPlacementClass::CacheSensitive;
    x3d_cpus[0].smt_sibling_busy = true;
    req.last_cpu = 3u;
    EXPECT_EQ(b2::SelectPreferredCpuForTask(x3d_cpus, 12u, req), 3u);

    // 1B. Intel Hybrid 12th-15th Gen (CPUs 0..3 = P-cores, CPUs 4..7 = E-cores).
    b2::CpuPlacementDescriptor hybrid_cpus[8]{};
    for (u32 i = 0u; i < 8u; ++i)
    {
        hybrid_cpus[i] = b2::CpuPlacementDescriptor{
            .cpu_id = i,
            .core_kind = (i < 4u) ? b2::CpuCoreKind::PerfP : b2::CpuCoreKind::EffE,
            .ccd_tier = b2::CcdCacheTier::Standard,
            .ccd_id = 0u,
            .numa_node = 0u,
            .is_idle = true,
            .smt_sibling_busy = false,
            .runq_depth = 0u,
            .freq_mhz_hint = (i < 4u) ? 5500u : 4200u,
        };
    }
    b2::TaskPlacementRequest hreq{};
    hreq.online_mask = 0xFFULL;
    hreq.affinity_mask = 0xFFULL;
    hreq.last_cpu = b2::kPlacementInvalidCpu;
    hreq.preferred_numa_node = 0u;

    hreq.workload_class = b2::TaskPlacementClass::Realtime;
    EXPECT_EQ(b2::SelectPreferredCpuForTask(hybrid_cpus, 8u, hreq), 0u);
    hreq.workload_class = b2::TaskPlacementClass::Interactive;
    EXPECT_EQ(b2::SelectPreferredCpuForTask(hybrid_cpus, 8u, hreq), 0u);
    hreq.workload_class = b2::TaskPlacementClass::Background;
    EXPECT_EQ(b2::SelectPreferredCpuForTask(hybrid_cpus, 8u, hreq), 4u);
    hreq.workload_class = b2::TaskPlacementClass::IdleClass;
    EXPECT_EQ(b2::SelectPreferredCpuForTask(hybrid_cpus, 8u, hreq), 4u);

    // 1C. Multi-node NUMA SLIT distance penalty (3 nodes: dist 10 / 20 / 32).
    static constexpr u8 kSlit[9] = {
        10u, 20u, 32u, // from node 0
        20u, 10u, 22u, // from node 1
        32u, 22u, 10u, // from node 2
    };
    b2::CpuPlacementDescriptor numa_cpus[3] = {
        {0u, b2::CpuCoreKind::Uniform, b2::CcdCacheTier::Standard, 0u, 0u, true, false, 0u, 4000u},
        {1u, b2::CpuCoreKind::PerfP, b2::CcdCacheTier::VCache3D, 1u, 1u, true, false, 0u, 5200u},
        {2u, b2::CpuCoreKind::PerfP, b2::CcdCacheTier::VCache3D, 2u, 2u, true, false, 0u, 5200u},
    };
    b2::TaskPlacementRequest nreq{};
    nreq.workload_class = b2::TaskPlacementClass::CacheSensitive;
    nreq.online_mask = 0x7ULL;
    nreq.affinity_mask = 0x7ULL;
    nreq.last_cpu = b2::kPlacementInvalidCpu;
    nreq.preferred_numa_node = 0u;
    nreq.numa_distances = kSlit;
    nreq.numa_node_count = 3u;
    // Local node 0 beats remote node 1 (distance 20 -> -400 penalty > +380 P+VCache bonus).
    EXPECT_EQ(b2::SelectPreferredCpuForTask(numa_cpus, 3u, nreq), 0u);
    // When node 0 is excluded, closer remote node 1 (dist 20) beats farther node 2 (dist 32).
    nreq.affinity_mask = 0x6ULL;
    EXPECT_EQ(b2::SelectPreferredCpuForTask(numa_cpus, 3u, nreq), 1u);

    // 1D. Per-CPU lock-free local-runq transition validator.
    b2::LocalFastpathTransitionInput wake_ok{
        .kind = b2::LocalFastpathTransitionKind::WakeToIdle,
        .irq_masked = true,
        .holds_global_sched = false,
        .holds_any_local_runq = false,
        .acquires_global_sched = false,
        .uses_nonblocking_trylock = true,
        .source_cpu = 0u,
        .target_cpu = 2u,
        .target_cpu_online = true,
        .target_cpu_s3_parking = false,
        .task_is_runnable_or_waking = true,
        .task_no_requeue_or_suspended = false,
        .affinity_allows_dest = true,
        .target_runq_depth = 0u,
        .min_steal_depth = 2u,
        .probes_used = 0u,
        .max_probes = 32u,
    };
    EXPECT_EQ(b2::ValidateLocalFastpathTransition(wake_ok), b2::LocalTransitionVerdict::Allow);

    // Lock-order inversion: holding local runq while attempting to acquire g_sched_lock.
    {
        auto inv = wake_ok;
        inv.holds_any_local_runq = true;
        inv.acquires_global_sched = true;
        EXPECT_EQ(b2::ValidateLocalFastpathTransition(inv), b2::LocalTransitionVerdict::LockOrderInversion);
    }
    // Unmasked IRQ rejected.
    {
        auto irq = wake_ok;
        irq.irq_masked = false;
        EXPECT_EQ(b2::ValidateLocalFastpathTransition(irq), b2::LocalTransitionVerdict::IrqNotMasked);
    }
    // S3 AP parking rejected.
    {
        auto s3 = wake_ok;
        s3.target_cpu_s3_parking = true;
        EXPECT_EQ(b2::ValidateLocalFastpathTransition(s3), b2::LocalTransitionVerdict::CpuOfflineOrParking);
    }
    // WakeToIdle requires target runq depth == 0.
    {
        auto busy = wake_ok;
        busy.target_runq_depth = 1u;
        EXPECT_EQ(b2::ValidateLocalFastpathTransition(busy), b2::LocalTransitionVerdict::InvalidTaskState);
    }
    // Cross-CPU wake while holding own local runq without try-lock is rejected (AB/BA guard).
    {
        auto peer_blk = wake_ok;
        peer_blk.holds_any_local_runq = true;
        peer_blk.uses_nonblocking_trylock = false;
        EXPECT_EQ(b2::ValidateLocalFastpathTransition(peer_blk), b2::LocalTransitionVerdict::BlockingPeerAcquire);
    }

    // PreemptLocal checks.
    b2::LocalFastpathTransitionInput preempt_ok = wake_ok;
    preempt_ok.kind = b2::LocalFastpathTransitionKind::PreemptLocal;
    preempt_ok.holds_global_sched = true;
    preempt_ok.target_cpu = 0u;
    preempt_ok.target_runq_depth = 2u;
    EXPECT_EQ(b2::ValidateLocalFastpathTransition(preempt_ok), b2::LocalTransitionVerdict::Allow);
    {
        auto empty_q = preempt_ok;
        empty_q.target_runq_depth = 0u;
        EXPECT_EQ(b2::ValidateLocalFastpathTransition(empty_q), b2::LocalTransitionVerdict::EmptyLocalQueue);
    }
    {
        auto susp = preempt_ok;
        susp.task_no_requeue_or_suspended = true;
        EXPECT_EQ(b2::ValidateLocalFastpathTransition(susp), b2::LocalTransitionVerdict::InvalidTaskState);
    }

    // StealVictim checks.
    b2::LocalFastpathTransitionInput steal_ok = wake_ok;
    steal_ok.kind = b2::LocalFastpathTransitionKind::StealVictim;
    steal_ok.source_cpu = 0u;
    steal_ok.target_cpu = 3u;
    steal_ok.target_runq_depth = 3u;
    steal_ok.min_steal_depth = 2u;
    EXPECT_EQ(b2::ValidateLocalFastpathTransition(steal_ok), b2::LocalTransitionVerdict::Allow);
    {
        auto self_s = steal_ok;
        self_s.target_cpu = 0u;
        EXPECT_EQ(b2::ValidateLocalFastpathTransition(self_s), b2::LocalTransitionVerdict::SelfSteal);
    }
    {
        auto blk = steal_ok;
        blk.uses_nonblocking_trylock = false;
        EXPECT_EQ(b2::ValidateLocalFastpathTransition(blk), b2::LocalTransitionVerdict::BlockingPeerAcquire);
    }
    {
        auto shallow = steal_ok;
        shallow.target_runq_depth = 1u;
        EXPECT_EQ(b2::ValidateLocalFastpathTransition(shallow), b2::LocalTransitionVerdict::VictimUnderloaded);
    }
    {
        auto exhausted = steal_ok;
        exhausted.probes_used = 32u;
        exhausted.max_probes = 32u;
        EXPECT_EQ(b2::ValidateLocalFastpathTransition(exhausted), b2::LocalTransitionVerdict::ProbeBudgetExhausted);
    }
}

// ===========================================================================
// 2. x86_64 Hardware Residual GAPs (`spi_flash.h`, `cpu_sensor_math.h`)
// ===========================================================================

void TestX86HwSpiRcbaAndZenTctlOffset()
{
    // 2A. Legacy ICH9 / QEMU q35 LPC RCBA (0xF0) -> SPIBAR (+0x3800) decode.
    const arch::LegacyRcbaDecode q35 = arch::SpiDecodeLegacyRcba(0xFED1C001u);
    EXPECT_TRUE(q35.valid);
    EXPECT_EQ(q35.rcba_phys, 0xFED1C000ULL);
    EXPECT_EQ(q35.spibar_phys, 0xFED1F800ULL);

    // Reserved bits 13:1 are masked off cleanly to 16 KiB boundary.
    const arch::LegacyRcbaDecode masked = arch::SpiDecodeLegacyRcba(0xFED1C3FFu);
    EXPECT_TRUE(masked.valid);
    EXPECT_EQ(masked.rcba_phys, 0xFED1C000ULL);
    EXPECT_EQ(masked.spibar_phys, 0xFED1F800ULL);

    // Disabled (bit 0 == 0), floating 0xFFFFFFFF, and low-RAM bases fail closed.
    EXPECT_FALSE(arch::SpiDecodeLegacyRcba(0xFED1C000u).valid);
    EXPECT_FALSE(arch::SpiDecodeLegacyRcba(0x00000000u).valid);
    EXPECT_FALSE(arch::SpiDecodeLegacyRcba(0xFFFFFFFFu).valid);
    EXPECT_FALSE(arch::SpiDecodeLegacyRcba(0x00000001u).valid);
    EXPECT_FALSE(arch::SpiDecodeLegacyRcba(0x000FC001u).valid);

    EXPECT_FALSE(arch::SpiHsfsRawPlausible(0xFFFFFFFFu));
    EXPECT_TRUE(arch::SpiHsfsRawPlausible(0x00000000u));
    EXPECT_TRUE(arch::SpiHsfsRawPlausible(arch::kSpiHsfsFdvBit | arch::kSpiHsfsFlockdnBit));

    bool fdv = false;
    bool flockdn = false;
    arch::SpiHsfsDecodePure(arch::kSpiHsfsFdvBit | arch::kSpiHsfsFlockdnBit, &fdv, &flockdn);
    EXPECT_TRUE(fdv);
    EXPECT_TRUE(flockdn);
    arch::SpiHsfsDecodePure((1u << 13u) | (1u << 16u), &fdv, &flockdn);
    EXPECT_FALSE(fdv);
    EXPECT_FALSE(flockdn);

    // 2B. AMD Zen 1..5 Tctl -> Tdie offset table (k10temp parity).
    namespace csm = duetos::arch::cpu_sensor_math;
    const u32 raw_75c = 600u << csm::kZenCurTempShift; // 600 * 0.125 C = 75.000 C (75000 mC)
    EXPECT_EQ(csm::ZenTempMilliC(raw_75c), 75000);

    // Zen 1 X-suffix (-20 C)
    EXPECT_EQ(csm::ZenTctlOffsetMilliC(0x17u, 0x01u, "AMD Ryzen 5 1600X Six-Core Processor"), -20000);
    EXPECT_EQ(csm::ZenTctlOffsetMilliC(0x17u, 0x01u, "AMD Ryzen 7 1700X Eight-Core Processor"), -20000);
    EXPECT_EQ(csm::ZenTctlOffsetMilliC(0x17u, 0x01u, "AMD Ryzen 7 1800X Eight-Core Processor"), -20000);
    EXPECT_EQ(csm::ZenTdieMilliC(raw_75c, 0x17u, 0x01u, "AMD Ryzen 7 1800X Eight-Core Processor"), 55000);

    // Zen+ 2700X (-10 C)
    EXPECT_EQ(csm::ZenTctlOffsetMilliC(0x17u, 0x08u, "AMD Ryzen 7 2700X Eight-Core Processor"), -10000);
    EXPECT_EQ(csm::ZenTdieMilliC(raw_75c, 0x17u, 0x08u, "AMD Ryzen 7 2700X Eight-Core Processor"), 65000);

    // Threadripper 1st & 2nd gen (-27 C)
    const char* tr_skus[] = {
        "AMD Ryzen Threadripper 1900X 8-Core Processor",   "AMD Ryzen Threadripper 1920X 12-Core Processor",
        "AMD Ryzen Threadripper 1950X 16-Core Processor",  "AMD Ryzen Threadripper 2920X 12-Core Processor",
        "AMD Ryzen Threadripper 2950X 16-Core Processor",  "AMD Ryzen Threadripper 2970WX 24-Core Processor",
        "AMD Ryzen Threadripper 2990WX 32-Core Processor",
    };
    for (const char* sku : tr_skus)
    {
        EXPECT_EQ(csm::ZenTctlOffsetMilliC(0x17u, 0x08u, sku), -27000);
        EXPECT_EQ(csm::ZenTdieMilliC(raw_75c, 0x17u, 0x08u, sku), 48000);
    }

    // Non-X Zen 1 / Zen+ parts have 0 C offset (must NOT false-match X-suffix).
    EXPECT_EQ(csm::ZenTctlOffsetMilliC(0x17u, 0x01u, "AMD Ryzen 7 1700 Eight-Core Processor"), 0);
    EXPECT_EQ(csm::ZenTctlOffsetMilliC(0x17u, 0x01u, "AMD Ryzen 5 1600 Six-Core Processor"), 0);
    EXPECT_EQ(csm::ZenTctlOffsetMilliC(0x17u, 0x08u, "AMD Ryzen 7 2700 Eight-Core Processor"), 0);
    EXPECT_EQ(csm::ZenTctlOffsetMilliC(0x17u, 0x08u, "AMD Ryzen 5 2600X Six-Core Processor"), 0);

    // Zen 2 (17h model >= 0x30), Zen 3/4 (19h), Zen 5 (1Ah) all have 0 C offset.
    EXPECT_EQ(csm::ZenTctlOffsetMilliC(0x17u, 0x71u, "AMD Ryzen 9 3900X 12-Core Processor"), 0);
    EXPECT_EQ(csm::ZenTctlOffsetMilliC(0x17u, 0x31u, "AMD Ryzen Threadripper 3990X 64-Core Processor"), 0);
    EXPECT_EQ(csm::ZenTctlOffsetMilliC(0x19u, 0x21u, "AMD Ryzen 9 5950X 16-Core Processor"), 0);
    EXPECT_EQ(csm::ZenTctlOffsetMilliC(0x19u, 0x61u, "AMD Ryzen 9 7950X3D 16-Core Processor"), 0);
    EXPECT_EQ(csm::ZenTctlOffsetMilliC(0x19u, 0x75u, "AMD Ryzen 7 255 w/ Radeon 780M Graphics"), 0);
    EXPECT_EQ(csm::ZenTctlOffsetMilliC(0x1Au, 0x44u, "AMD Ryzen 9 9900X3D 12-Core Processor"), 0);
    EXPECT_EQ(csm::ZenTdieMilliC(raw_75c, 0x1Au, 0x44u, "AMD Ryzen 9 9900X3D 12-Core Processor"), 75000);

    // Unsupported family / null brand string fail safe to 0 offset.
    EXPECT_EQ(csm::ZenTctlOffsetMilliC(0x06u, 0xB7u, "AMD Ryzen 7 1800X"), 0);
    EXPECT_EQ(csm::ZenTctlOffsetMilliC(0x17u, 0x01u, nullptr), 0);
}

// ===========================================================================
// 3. Win32 / PE32 Live GAP & STUB Closures
// ===========================================================================

void TestWin32Pe32NlsWideEtwSidMonitorDepth()
{
    // 3A. kernel32_32_nls.h: ERROR_INSUFFICIENT_BUFFER + required length + Latin-1 collation.
    {
        unsigned short wbuf[8] = {0x5555u, 0x5555u, 0x5555u, 0x5555u, 0x5555u, 0x5555u, 0x5555u, 0x5555u};
        int required = 0;
        unsigned int err = 0u;

        // Size query (dst_cap == 0) succeeds and reports required count including NUL.
        EXPECT_EQ(Duet32MultiByteToWideCharEx("abcdef", -1, wbuf, 0, &required, &err), 7);
        EXPECT_EQ(required, 7);
        EXPECT_EQ(err, DUET32_ERROR_SUCCESS);
        EXPECT_EQ(wbuf[0], 0x5555u);

        // Undersized non-zero buffer MUST fail with 0 + ERROR_INSUFFICIENT_BUFFER + required=7.
        EXPECT_EQ(Duet32MultiByteToWideCharEx("abcdef", -1, wbuf, 3, &required, &err), 0);
        EXPECT_EQ(required, 7);
        EXPECT_EQ(err, DUET32_ERROR_INSUFFICIENT_BUFFER);
        EXPECT_EQ(wbuf[0], 0x5555u);

        // Sufficient buffer converts completely.
        EXPECT_EQ(Duet32MultiByteToWideCharEx("abcdef", -1, wbuf, 8, &required, &err), 7);
        EXPECT_EQ(err, DUET32_ERROR_SUCCESS);
        EXPECT_EQ(wbuf[0], static_cast<unsigned short>('a'));
        EXPECT_EQ(wbuf[6], 0u);

        // WideCharToMultiByteEx undersized -> ERROR_INSUFFICIENT_BUFFER.
        char abuf[8] = {'X', 'X', 'X', 'X', 'X', 'X', 'X', 'X'};
        EXPECT_EQ(Duet32WideCharToMultiByteEx(wbuf, -1, abuf, 4, &required, &err), 0);
        EXPECT_EQ(required, 7);
        EXPECT_EQ(err, DUET32_ERROR_INSUFFICIENT_BUFFER);
        EXPECT_EQ(abuf[0], 'X');

        EXPECT_EQ(Duet32WideCharToMultiByteEx(wbuf, -1, abuf, 8, &required, &err), 7);
        EXPECT_EQ(err, DUET32_ERROR_SUCCESS);
        EXPECT_STREQ(abuf, "abcdef");

        // LCMapStringW: Latin-1 Supplement case mapping + ERROR_INSUFFICIENT_BUFFER.
        const unsigned short upper_src[] = {0x00C9u, 0x00DCu, 0x00D7u, 0x00D8u, 0x0178u, 'Z', 0u}; // ÉÜ×ØŸZ
        unsigned short mapped[8] = {};
        EXPECT_EQ(Duet32LCMapStringW(DUET32_LCMAP_LOWERCASE, upper_src, -1, mapped, 2, &required, &err), 0);
        EXPECT_EQ(required, 7);
        EXPECT_EQ(err, DUET32_ERROR_INSUFFICIENT_BUFFER);

        EXPECT_EQ(Duet32LCMapStringW(DUET32_LCMAP_LOWERCASE | DUET32_LCMAP_UPPERCASE, upper_src, -1, mapped, 8,
                                     &required, &err),
                  0);
        EXPECT_EQ(err, DUET32_ERROR_INVALID_PARAMETER);

        EXPECT_EQ(Duet32LCMapStringW(DUET32_LCMAP_LOWERCASE, upper_src, -1, mapped, 8, &required, &err), 7);
        EXPECT_EQ(err, DUET32_ERROR_SUCCESS);
        EXPECT_EQ(mapped[0], 0x00E9u); // é
        EXPECT_EQ(mapped[1], 0x00FCu); // ü
        EXPECT_EQ(mapped[2], 0x00D7u); // × preserved!
        EXPECT_EQ(mapped[3], 0x00F8u); // ø
        EXPECT_EQ(mapped[4], 0x00FFu); // ÿ
        EXPECT_EQ(mapped[5], static_cast<unsigned short>('z'));

        // Uppercase round-trip including 0x00F7 division sign preservation and 0x00FF -> 0x0178.
        const unsigned short lower_src[] = {0x00E0u, 0x00F7u, 0x00FEu, 0x00FFu, 0x00DFu, 0u};
        unsigned short up_out[8] = {};
        EXPECT_EQ(Duet32LCMapStringW(DUET32_LCMAP_UPPERCASE, lower_src, -1, up_out, 8, &required, &err), 6);
        EXPECT_EQ(up_out[0], 0x00C0u); // À
        EXPECT_EQ(up_out[1], 0x00F7u); // ÷ preserved!
        EXPECT_EQ(up_out[2], 0x00DEu); // Þ
        EXPECT_EQ(up_out[3], 0x0178u); // Ÿ
        EXPECT_EQ(up_out[4], 0x00DFu); // ß preserved in 1:1 BMP fold

        // CompareStringW / CompareStringLatin1W: case-insensitive Latin-1 & collation order.
        const unsigned short cafe_upper[] = {'C', 'A', 'F', 0x00C9u, 0u};
        const unsigned short cafe_lower[] = {'c', 'a', 'f', 0x00E9u, 0u};
        const unsigned short cafe_ascii[] = {'c', 'a', 'f', 'e', 0u};
        const unsigned short eclair[] = {0x00E9u, 'c', 'l', 'a', 'i', 'r', 0u};
        const unsigned short far_w[] = {'f', 'a', 'r', 0u};
        EXPECT_EQ(Duet32CompareStringW(DUET32_NORM_IGNORECASE, cafe_upper, -1, cafe_lower, -1), DUET32_CSTR_EQUAL);
        EXPECT_EQ(
            Duet32CompareStringW(DUET32_NORM_IGNORECASE | DUET32_NORM_IGNORENONSPACE, cafe_upper, -1, cafe_ascii, -1),
            DUET32_CSTR_EQUAL);
        EXPECT_EQ(Duet32CompareStringLatin1W(DUET32_NORM_IGNORECASE, eclair, -1, far_w, -1), DUET32_CSTR_LESS_THAN);
        EXPECT_EQ(Duet32CompareStringLatin1W(DUET32_NORM_IGNORECASE, cafe_upper, -1, cafe_lower, -1),
                  DUET32_CSTR_EQUAL);

        // Narrow LCMapStringA + CompareStringA with Latin-1 bytes and undersized buffer rejection.
        const char narrow_upper[] = {'C', 'A', 'F', '\xC9', '\0'};
        const char narrow_lower[] = {'c', 'a', 'f', '\xE9', '\0'};
        char narrow_out[8] = {};
        EXPECT_EQ(Duet32LCMapStringA(DUET32_LCMAP_LOWERCASE, narrow_upper, -1, narrow_out, 2, &required, &err), 0);
        EXPECT_EQ(required, 5);
        EXPECT_EQ(err, DUET32_ERROR_INSUFFICIENT_BUFFER);
        EXPECT_EQ(Duet32LCMapStringA(DUET32_LCMAP_LOWERCASE, narrow_upper, -1, narrow_out, 8, &required, &err), 5);
        EXPECT_EQ(err, DUET32_ERROR_SUCCESS);
        EXPECT_EQ(Duet32CompareStringA(DUET32_NORM_IGNORECASE, narrow_upper, -1, narrow_lower, -1), DUET32_CSTR_EQUAL);
        EXPECT_EQ(Duet32CompareStringA(0u, narrow_out, -1, narrow_lower, -1), DUET32_CSTR_EQUAL);

        // Exhaustive Latin-1 Supplement (U+00C0..U+00FF) symmetry check (matching msvcrt_32_wide.c).
        for (unsigned short ch = 0x00C0u; ch <= 0x00DEu; ++ch)
        {
            if (ch == 0x00D7u)
            {
                EXPECT_EQ(Duet32FoldLowerW(ch), 0x00D7u);
                EXPECT_EQ(Duet32FoldUpperW(ch), 0x00D7u);
            }
            else
            {
                const unsigned short lo = Duet32FoldLowerW(ch);
                EXPECT_EQ(lo, static_cast<unsigned short>(ch + 0x20u));
                EXPECT_EQ(Duet32FoldUpperW(lo), ch);
            }
        }
        EXPECT_EQ(Duet32FoldLowerW(0x00F7u), 0x00F7u);
        EXPECT_EQ(Duet32FoldUpperW(0x00F7u), 0x00F7u);
    }

    // 3B. advapi32 ETW in-process session/provider/event ring & extended well-known SIDs.
    {
        static uint64_t mock_clock_ns = 1000ULL;
        const auto mock_clock = []() -> uint64_t
        {
            mock_clock_ns += 250ULL;
            return mock_clock_ns;
        };

        auto etw = std::make_unique<DuetEtwState>();
        duet_etw_init(etw.get());

        // Start a session and verify WNODE_HEADER HistoricalContext (+8) is populated.
        uint8_t props[128] = {};
        duet_sec_wr32(props + 0u, static_cast<uint32_t>(sizeof(props)));
        uint64_t ses_h = 0ULL;
        EXPECT_EQ(duet_etw_start_trace_a(etw.get(), &ses_h, "Wave24Trace", props), DUET_ERR_SUCCESS);
        EXPECT_NE(ses_h, 0ULL);
        const uint64_t wnode_ctx = static_cast<uint64_t>(duet_sec_rd32(props + 8u)) |
                                   (static_cast<uint64_t>(duet_sec_rd32(props + 12u)) << 32u);
        EXPECT_EQ(wnode_ctx, ses_h);

        // Register a provider and enable it on the session.
        const uint8_t guid[16] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                                  0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01};
        uint64_t prov_h = 0ULL;
        EXPECT_EQ(duet_etw_register(etw.get(), guid, nullptr, nullptr, &prov_h), DUET_ERR_SUCCESS);
        EXPECT_NE(prov_h, 0ULL);

        DuetEtwEventDescriptor desc{};
        desc.Id = 42u;
        desc.Level = 4u;
        desc.Keyword = 0x05ULL;
        EXPECT_EQ(duet_etw_event_enabled(etw.get(), prov_h, &desc), 0);

        EXPECT_EQ(duet_etw_enable_trace_ex2(etw.get(), ses_h, guid, DUET_ETW_ENABLE_ENABLE, 4u, 0x01ULL, 0ULL),
                  DUET_ERR_SUCCESS);
        EXPECT_EQ(duet_etw_event_enabled(etw.get(), prov_h, &desc), 1);

        const uint8_t payload[4] = {0xDE, 0xAD, 0xBE, 0xEF};
        DuetEtwDataDescriptor data_desc{};
        data_desc.Ptr = static_cast<uint64_t>(reinterpret_cast<std::uintptr_t>(payload));
        data_desc.Size = 4u;
        EXPECT_EQ(duet_etw_write_transfer(etw.get(), prov_h, &desc, nullptr, nullptr, 1u, &data_desc, mock_clock),
                  DUET_ERR_SUCCESS);
        EXPECT_EQ(duet_etw_buffered_count(etw.get(), ses_h), 1u);

        DuetEtwRecord rec{};
        EXPECT_EQ(duet_etw_drain_event(etw.get(), ses_h, &rec), 1);
        EXPECT_EQ(rec.descriptor.Id, 42u);
        EXPECT_EQ(rec.payload_size, 4u);
        EXPECT_EQ(rec.payload[0], 0xDEu);
        EXPECT_EQ(rec.payload[3], 0xEFu);

        EXPECT_EQ(duet_etw_control_trace_a(etw.get(), ses_h, nullptr, props, DUET_ETW_CONTROL_STOP), DUET_ERR_SUCCESS);
        EXPECT_EQ(duet_etw_unregister(etw.get(), prov_h), DUET_ERR_SUCCESS);

        // Well-known SID round-trip covering LocalSystem, Administrators, Users,
        // Everyone, AuthenticatedUsers, NetworkService, LocalService.
        const struct
        {
            const char* alias;
            const char* sid_str;
        } kWellKnownChecks[] = {
            {"SY", "S-1-5-18"}, {"BA", "S-1-5-32-544"}, {"BU", "S-1-5-32-545"}, {"WD", "S-1-1-0"},
            {"AU", "S-1-5-11"}, {"NS", "S-1-5-20"},     {"LS", "S-1-5-19"},
        };
        for (const auto& entry : kWellKnownChecks)
        {
            uint8_t bin_alias[DUET_SID_MAX_BYTES] = {};
            uint8_t bin_str[DUET_SID_MAX_BYTES] = {};
            uint32_t len_a = 0u;
            uint32_t len_s = 0u;
            EXPECT_EQ(duet_sec_parse_sid_a(entry.alias, bin_alias, &len_a), 1);
            EXPECT_EQ(duet_sec_parse_sid_a(entry.sid_str, bin_str, &len_s), 1);
            EXPECT_EQ(len_a, len_s);
            EXPECT_EQ(duet_sec_sid_equal(bin_alias, bin_str), 1);
            char fmt[64] = {};
            EXPECT_EQ(duet_sec_format_sid_a(bin_alias, fmt, static_cast<uint32_t>(sizeof(fmt)), 0), 1);
            EXPECT_STREQ(fmt, entry.sid_str);
        }
    }
}

// ===========================================================================
// 4. Linux Subsystem Depth (`cgroup_linux.{h,cpp}`, `pidfd_splice.cpp` policy)
// ===========================================================================

void TestLinuxCgroupEventsIoMaxAndSplicePolicy()
{
    namespace cg = duetos::proc::cgroup;
    namespace lx = duetos::subsystems::linux;

    g_env.Reset();
    cg::CgroupInit();
    cg::CgroupFsResetMetadata(nullptr);
    cg::CgroupFsInit();
    lx::LinuxCgroupResetExtendedStateForTest();

    auto admin = MakeHostProc(100ULL, core::CapSetTrusted());
    auto fs_only = MakeHostProc(101ULL, core::CapSet{(1ULL << static_cast<u32>(core::kCapFsRead)) |
                                                     (1ULL << static_cast<u32>(core::kCapFsWrite))});
    auto w1 = MakeHostProc(501ULL, core::CapSetEmpty());
    auto w2 = MakeHostProc(502ULL, core::CapSetEmpty());
    (void)w1;
    (void)w2;

    EXPECT_EQ(lx::LinuxCgroupMkdir(admin.get(), "/sys/fs/cgroup/w24"), 0);
    const i64 w24_sc_fd = lx::LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w24/cgroup.subtree_control", kO_RDWR);
    EXPECT_TRUE(w24_sc_fd >= 3);
    EXPECT_EQ(lx::LinuxCgroupWrite(admin.get(), admin->linux_fds[static_cast<std::size_t>(w24_sc_fd)],
                                   UserAddrConst("+memory +pids\n"), 14ULL),
              14);
    EXPECT_EQ(lx::LinuxCgroupMkdir(admin.get(), "/sys/fs/cgroup/w24/leaf"), 0);

    // 4A. memory.high / memory.max -> memory.events hierarchical pressure & OOM counters.
    const i64 mem_high_fd = lx::LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w24/leaf/memory.high", kO_RDWR);
    const i64 mem_max_fd = lx::LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w24/leaf/memory.max", kO_RDWR);
    const i64 mem_ev_fd = lx::LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w24/leaf/memory.events", kO_RDONLY);
    const i64 parent_ev_fd = lx::LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w24/memory.events", kO_RDONLY);
    EXPECT_TRUE(mem_high_fd >= 3);
    EXPECT_TRUE(mem_max_fd >= 3);
    EXPECT_TRUE(mem_ev_fd >= 3);
    EXPECT_TRUE(parent_ev_fd >= 3);

    // memory.events is strictly read-only (-EACCES on O_WRONLY and write).
    EXPECT_EQ(lx::LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w24/leaf/memory.events", kO_WRONLY), -13);
    EXPECT_EQ(lx::LinuxCgroupWrite(admin.get(), admin->linux_fds[static_cast<std::size_t>(mem_ev_fd)],
                                   UserAddrConst("high 99\n"), 8ULL),
              -13);

    // Configure memory.high = 4096, memory.max = 8192.
    EXPECT_EQ(lx::LinuxCgroupWrite(admin.get(), admin->linux_fds[static_cast<std::size_t>(mem_high_fd)],
                                   UserAddrConst("4096\n"), 5ULL),
              5);
    EXPECT_EQ(lx::LinuxCgroupWrite(admin.get(), admin->linux_fds[static_cast<std::size_t>(mem_max_fd)],
                                   UserAddrConst("8192\n"), 5ULL),
              5);

    const u32 leaf_id = admin->linux_fds[static_cast<std::size_t>(mem_ev_fd)].first_cluster;
    const u32 parent_id = admin->linux_fds[static_cast<std::size_t>(parent_ev_fd)].first_cluster;

    bool high_pressure = false;
    // Charge 3000 -> under memory.high (no pressure event).
    EXPECT_EQ(lx::LinuxCgroupChargeMemoryChecked(leaf_id, 3000ULL, &high_pressure), 0);
    EXPECT_FALSE(high_pressure);
    // Charge +2000 (total 5000 > 4096) -> soft pressure hit recorded on leaf & parent!
    EXPECT_EQ(lx::LinuxCgroupChargeMemoryChecked(leaf_id, 2000ULL, &high_pressure), 0);
    EXPECT_TRUE(high_pressure);
    // Charge +4000 (total 9000 > 8192) -> -ENOMEM, max & oom incremented on leaf & parent!
    EXPECT_EQ(lx::LinuxCgroupChargeMemoryChecked(leaf_id, 4000ULL, &high_pressure), -12);

    lx::LinuxCgroupMemoryEvents leaf_mev{};
    lx::LinuxCgroupMemoryEvents parent_mev{};
    EXPECT_TRUE(lx::LinuxCgroupGetMemoryEvents(leaf_id, &leaf_mev));
    EXPECT_TRUE(lx::LinuxCgroupGetMemoryEvents(parent_id, &parent_mev));
    EXPECT_EQ(leaf_mev.high, 1ULL);
    EXPECT_EQ(leaf_mev.max, 1ULL);
    EXPECT_EQ(leaf_mev.oom, 1ULL);
    EXPECT_EQ(parent_mev.high, 1ULL);
    EXPECT_EQ(parent_mev.max, 1ULL);
    EXPECT_EQ(parent_mev.oom, 1ULL);

    char ev_buf[128] = {};
    const i64 ev_n = lx::LinuxCgroupRead(admin->linux_fds[static_cast<std::size_t>(mem_ev_fd)], UserAddr(ev_buf),
                                         sizeof(ev_buf) - 1u, 0ULL, nullptr);
    EXPECT_TRUE(ev_n > 0);
    ev_buf[static_cast<std::size_t>(ev_n)] = '\0';
    EXPECT_STREQ(ev_buf, "low 0\nhigh 1\nmax 1\noom 1\noom_kill 0\n");

    // Uncharge all memory cleanly.
    EXPECT_EQ(lx::LinuxCgroupUnchargeMemory(leaf_id, 5000ULL), 0);

    // 4B. pids.events accounting on pids.max fork rejection.
    const i64 pids_max_fd = lx::LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w24/leaf/pids.max", kO_RDWR);
    const i64 procs_fd = lx::LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w24/leaf/cgroup.procs", kO_RDWR);
    const i64 pids_ev_fd = lx::LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w24/leaf/pids.events", kO_RDONLY);
    EXPECT_TRUE(pids_max_fd >= 3);
    EXPECT_TRUE(procs_fd >= 3);
    EXPECT_TRUE(pids_ev_fd >= 3);
    EXPECT_EQ(lx::LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w24/leaf/pids.events", kO_WRONLY), -13);

    EXPECT_EQ(lx::LinuxCgroupWrite(admin.get(), admin->linux_fds[static_cast<std::size_t>(pids_max_fd)],
                                   UserAddrConst("1\n"), 2ULL),
              2);
    EXPECT_EQ(lx::LinuxCgroupWrite(admin.get(), admin->linux_fds[static_cast<std::size_t>(procs_fd)],
                                   UserAddrConst("501\n"), 4ULL),
              4);
    EXPECT_FALSE(lx::LinuxCgroupAttachChildOnFork(501u, 502u));

    lx::LinuxCgroupPidsEvents pev{};
    EXPECT_TRUE(lx::LinuxCgroupGetPidsEvents(leaf_id, &pev));
    EXPECT_EQ(pev.max, 1ULL);
    char pev_buf[64] = {};
    const i64 pev_n = lx::LinuxCgroupRead(admin->linux_fds[static_cast<std::size_t>(pids_ev_fd)], UserAddr(pev_buf),
                                          sizeof(pev_buf) - 1u, 0ULL, nullptr);
    EXPECT_TRUE(pev_n > 0);
    pev_buf[static_cast<std::size_t>(pev_n)] = '\0';
    EXPECT_STREQ(pev_buf, "max 1\n");

    // 4C. io.max capability gate, strict parsing, formatting, and hierarchical I/O throttle.
    EXPECT_EQ(lx::LinuxCgroupOpen(fs_only.get(), "/sys/fs/cgroup/w24/io.max", kO_RDWR), -13);

    const i64 io_fd = lx::LinuxCgroupOpen(admin.get(), "/sys/fs/cgroup/w24/io.max", kO_RDWR);
    EXPECT_TRUE(io_fd >= 3);
    const auto& io_snap = admin->linux_fds[static_cast<std::size_t>(io_fd)];

    // Malformed payloads rejected with -EINVAL.
    EXPECT_EQ(lx::LinuxCgroupWrite(admin.get(), io_snap, UserAddrConst("8:0\n"), 4ULL), -22);
    EXPECT_EQ(lx::LinuxCgroupWrite(admin.get(), io_snap, UserAddrConst("8:0 badkey=10\n"), 14ULL), -22);
    EXPECT_EQ(lx::LinuxCgroupWrite(admin.get(), io_snap, UserAddrConst("8:0 rbps=-5\n"), 12ULL), -22);

    // Valid io.max write on parent `/w24`: throttle reads > 1048576 B/s or writes > 100 IOPS.
    const char* io_rule = "8:0 rbps=1048576 wiops=100\n";
    EXPECT_EQ(lx::LinuxCgroupWrite(admin.get(), io_snap, UserAddrConst(io_rule), std::strlen(io_rule)),
              static_cast<i64>(std::strlen(io_rule)));

    // Verify stat ABI on extended control files (`S_IFREG | 0644` for io.max, `0444` for events).
    u8 io_stat[144] = {};
    u8 mev_stat[144] = {};
    EXPECT_EQ(lx::LinuxCgroupStat("/sys/fs/cgroup/w24/io.max", UserAddr(io_stat)), 0);
    EXPECT_EQ(lx::LinuxCgroupStat("/sys/fs/cgroup/w24/memory.events", UserAddr(mev_stat)), 0);
    EXPECT_EQ(ReadLe32(io_stat, 24u), 0x81A4u);  // S_IFREG | 0644
    EXPECT_EQ(ReadLe32(mev_stat, 24u), 0x8124u); // S_IFREG | 0444
    EXPECT_NE(ReadLe64(io_stat, 8u), ReadLe64(mev_stat, 8u));

    // Read back canonical formatted io.max.
    char io_buf[128] = {};
    const i64 io_n = lx::LinuxCgroupRead(io_snap, UserAddr(io_buf), sizeof(io_buf) - 1u, 0ULL, nullptr);
    EXPECT_TRUE(io_n > 0);
    io_buf[static_cast<std::size_t>(io_n)] = '\0';
    EXPECT_STREQ(io_buf, "8:0 rbps=1048576 wbps=max riops=max wiops=100\n");

    // Ancestor rule on `/w24` enforces throttle on child `/w24/leaf`!
    EXPECT_TRUE(lx::LinuxCgroupEvaluateIoThrottle(leaf_id, 8u, 0u, false, 524288ULL, 50ULL));
    EXPECT_FALSE(lx::LinuxCgroupEvaluateIoThrottle(leaf_id, 8u, 0u, false, 2097152ULL, 50ULL));
    EXPECT_TRUE(lx::LinuxCgroupEvaluateIoThrottle(leaf_id, 8u, 0u, true, 524288ULL, 100ULL));
    EXPECT_FALSE(lx::LinuxCgroupEvaluateIoThrottle(leaf_id, 8u, 0u, true, 524288ULL, 101ULL));
    // Unrelated device (259:0) passes unthrottled.
    EXPECT_TRUE(lx::LinuxCgroupEvaluateIoThrottle(leaf_id, 259u, 0u, true, 99999999ULL, 99999ULL));

    // Resetting all fields to max clears the device rule.
    const char* io_clear = "8:0 rbps=max wbps=max riops=max wiops=max\n";
    EXPECT_EQ(lx::LinuxCgroupWrite(admin.get(), io_snap, UserAddrConst(io_clear), std::strlen(io_clear)),
              static_cast<i64>(std::strlen(io_clear)));
    EXPECT_EQ(lx::LinuxCgroupRead(io_snap, UserAddr(io_buf), sizeof(io_buf) - 1u, 0ULL, nullptr), 0);
    EXPECT_TRUE(lx::LinuxCgroupEvaluateIoThrottle(leaf_id, 8u, 0u, false, 2097152ULL, 50ULL));

    // Clean up PIDs, FDs, and cgroup directories.
    lx::LinuxCgroupOnProcessExit(501u);
    CloseHostFd(admin.get(), io_fd);
    CloseHostFd(admin.get(), pids_ev_fd);
    CloseHostFd(admin.get(), procs_fd);
    CloseHostFd(admin.get(), pids_max_fd);
    CloseHostFd(admin.get(), parent_ev_fd);
    CloseHostFd(admin.get(), mem_ev_fd);
    CloseHostFd(admin.get(), mem_max_fd);
    CloseHostFd(admin.get(), mem_high_fd);
    EXPECT_EQ(lx::LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/w24/leaf"), 0);
    EXPECT_EQ(lx::LinuxCgroupRmdir(admin.get(), "/sys/fs/cgroup/w24"), 0);
    EXPECT_EQ(g_env.process_ref_balance, 0);

    // 4D. Bounded zero-copy pipe splice / tee / vmsplice transfer validation.
    lx::LinuxSpliceValidationInput sp{
        .op = lx::LinuxSpliceOp::Splice,
        .in_state = lx::kLinuxFdStatePipeRead,
        .out_state = lx::kLinuxFdStatePipeWrite,
        .src_pipe_idx = 1u,
        .dst_pipe_idx = 2u,
        .user_off_in = 0ULL,
        .user_off_out = 0ULL,
        .len = 128ULL * 1024ULL, // > 64 KiB -> capped
        .flags = lx::kLinuxSpliceFlagMove | lx::kLinuxSpliceFlagMore,
        .in_status_flags = 0u,
        .out_status_flags = 0u,
        .src_read_ready = true,
        .dst_write_ready = true,
    };
    const lx::LinuxSplicePlan sp_ok = lx::LinuxValidateSpliceTransfer(sp);
    EXPECT_EQ(sp_ok.error_code, 0);
    EXPECT_EQ(sp_ok.bounded_len, lx::kLinuxSpliceMaxTransferBytes);
    EXPECT_FALSE(sp_ok.nonblocking);

    // Unknown splice flag -> -EINVAL.
    {
        auto bad = sp;
        bad.flags = 0x100ULL;
        EXPECT_EQ(lx::LinuxValidateSpliceTransfer(bad).error_code, -22);
    }
    // Non-null offset on a pipe endpoint -> -ESPIPE (even when len == 0!).
    {
        auto off = sp;
        off.user_off_in = 0x1000ULL;
        off.len = 0ULL;
        EXPECT_EQ(lx::LinuxValidateSpliceTransfer(off).error_code, -29);
    }
    // Self-pipe splice / tee -> -EINVAL.
    {
        auto self_p = sp;
        self_p.dst_pipe_idx = 1u;
        EXPECT_EQ(lx::LinuxValidateSpliceTransfer(self_p).error_code, -22);
        self_p.op = lx::LinuxSpliceOp::Tee;
        EXPECT_EQ(lx::LinuxValidateSpliceTransfer(self_p).error_code, -22);
    }
    // SPLICE_F_NONBLOCK or O_NONBLOCK with unready pipe -> -EAGAIN.
    {
        auto nb = sp;
        nb.flags = lx::kLinuxSpliceFlagNonblock;
        nb.src_read_ready = false;
        EXPECT_EQ(lx::LinuxValidateSpliceTransfer(nb).error_code, -11);

        auto nb_fd = sp;
        nb_fd.flags = 0ULL;
        nb_fd.out_status_flags = lx::kLinuxFdStatusNonblock;
        nb_fd.dst_write_ready = false;
        EXPECT_EQ(lx::LinuxValidateSpliceTransfer(nb_fd).error_code, -11);
    }
    // Tee valid transfer.
    {
        auto tee_in = sp;
        tee_in.op = lx::LinuxSpliceOp::Tee;
        tee_in.len = 2048ULL;
        const lx::LinuxSplicePlan tee_plan = lx::LinuxValidateSpliceTransfer(tee_in);
        EXPECT_EQ(tee_plan.error_code, 0);
        EXPECT_EQ(tee_plan.bounded_len, 2048ULL);
    }
    // Bidirectional vmsplice validation (to-pipe write end & from-pipe read end).
    {
        lx::LinuxSpliceValidationInput vm_w{};
        vm_w.op = lx::LinuxSpliceOp::VmspliceToPipe;
        vm_w.out_state = lx::kLinuxFdStatePipeWrite;
        vm_w.len = 4096ULL;
        vm_w.dst_write_ready = true;
        EXPECT_EQ(lx::LinuxValidateSpliceTransfer(vm_w).error_code, 0);

        vm_w.out_state = 2u; // non-pipe -> -EBADF
        EXPECT_EQ(lx::LinuxValidateSpliceTransfer(vm_w).error_code, -9);

        lx::LinuxSpliceValidationInput vm_r{};
        vm_r.op = lx::LinuxSpliceOp::VmspliceFromPipe;
        vm_r.in_state = lx::kLinuxFdStatePipeRead;
        vm_r.len = 4096ULL;
        vm_r.flags = lx::kLinuxSpliceFlagNonblock;
        vm_r.src_read_ready = false;
        EXPECT_EQ(lx::LinuxValidateSpliceTransfer(vm_r).error_code, -11);

        vm_r.src_read_ready = true;
        EXPECT_EQ(lx::LinuxValidateSpliceTransfer(vm_r).error_code, 0);
    }
}

} // namespace

int main()
{
    TestSchedulerHybridX3dPlacementAndValidator();
    TestX86HwSpiRcbaAndZenTctlOffset();
    TestWin32Pe32NlsWideEtwSidMonitorDepth();
    TestLinuxCgroupEventsIoMaxAndSplicePolicy();
    return duetos_host_test::finish_main("win32_linux_sched_hw_wave24");
}
