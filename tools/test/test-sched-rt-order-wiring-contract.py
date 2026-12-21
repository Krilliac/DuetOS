#!/usr/bin/env python3
"""Contract test for L11 Commit 6 (SCHED_FIFO/RR priority ordering, PI RT key,
kernel-100 precedence, per-CPU RT runtime budget, and boot self-test)."""

import pathlib
import sys

ROOT = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[2]


def read_text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def main() -> int:
    rt_h = read_text("kernel/sched/rt_policy.h")
    rt_cpp = read_text("kernel/sched/rt_policy.cpp")
    sched_h = read_text("kernel/sched/sched.h")
    sched_cpp = read_text("kernel/sched/sched.cpp")

    failures: list[str] = []

    def require(text: str, needle: str, label: str) -> None:
        if needle not in text:
            failures.append(f"MISSING {label}: {needle!r}")

    def forbid(text: str, needle: str, label: str) -> None:
        if needle in text:
            failures.append(f"FORBIDDEN {label}: {needle!r}")

    # 1. Pure helpers in rt_policy.{h,cpp} (behavioral assertions catch RED mutations)
    require(rt_h, "inline constexpr u8 kRtKernelOrderKey = 100u;", "rt_policy.h kernel key 100")
    require(rt_h, "constexpr u8 RtOrderKey(", "rt_policy.h RtOrderKey")
    require(rt_h, "return rt_budget_exhausted ? 0u : key;", "rt_policy.h RtOrderKey returns real key (not forced 0)")
    require(rt_h, "constexpr bool RtPreempts(", "rt_policy.h RtPreempts")
    require(rt_h, "return waking_key > running_key;", "rt_policy.h RtPreempts compares keys")
    require(rt_h, "RtOrderedInsertAfter(", "rt_policy.h RtOrderedInsertAfter")
    require(rt_h, "RtOrderedInsertHeadAfter(", "rt_policy.h RtOrderedInsertHeadAfter")
    require(rt_cpp, "return RtPreempts(top_prio, current_priority);", "rt_policy.cpp RtShouldPreempt uses RtPreempts")

    # 2. Task fields + RT runtime budget + PI RT-key + SMP policy_gen helpers in sched.cpp
    require(sched_cpp, '#include "sched/rt_policy.h"', "sched.cpp includes rt_policy.h")
    require(sched_cpp, "u8 linux_rt_prio;", "Task::linux_rt_prio")
    require(sched_cpp, "u8 linux_rt_prio_inherited;", "Task::linux_rt_prio_inherited")
    require(sched_cpp, "u8 linux_rt_class;", "Task::linux_rt_class")
    require(sched_cpp, "u32 linux_rt_rr_remaining;", "Task::linux_rt_rr_remaining")
    require(sched_cpp, "u32 linux_rt_policy_gen;", "Task::linux_rt_policy_gen (B4 SMP RR sync)")
    require(sched_cpp, "constinit CpuRtBudget g_cpu_rt_budget[acpi::kMaxCpus]", "per-CPU RT budget array")
    require(sched_cpp, "inline bool TaskIsExhaustedUserRt(", "TaskIsExhaustedUserRt helper (B5)")
    require(sched_cpp, "inline u8 TaskHighBandSortRank(", "TaskHighBandSortRank helper (B5)")
    require(sched_cpp, "bool SyncHighBandOrderForBudgetLocked(", "SyncHighBandOrderForBudgetLocked rebuild (B5)")
    require(sched_cpp, "inline void SyncTaskRrQuantumOnCpu(", "SyncTaskRrQuantumOnCpu (B4)")
    require(sched_cpp, "inline u8 TaskRtOrderKey(", "TaskRtOrderKey helper")
    require(sched_cpp, "inline bool TaskPreemptsRunning(", "TaskPreemptsRunning helper")
    require(sched_cpp, "u8 ComputeTaskPiRtKeyLocked(", "ComputeTaskPiRtKeyLocked helper")
    require(sched_cpp, "RtBudgetTickOnCpu(cur);", "MlfqChargeRunningTick charges/replenishes RT budget")

    # 3. Single ordered band-list insert helper + exhausted-RT deferral across pop/steal
    require(sched_cpp, "void RunqInsertBandLocked(", "RunqInsertBandLocked definition")
    require(sched_cpp, "rt::RtOrderedInsertHeadAfter(", "head-of-group ordered insert")
    require(sched_cpp, "rt::RtOrderedInsertAfter(", "tail-of-group ordered insert")
    require(sched_cpp, "defer_exhausted_high", "RunqSelectPopBand defers exhausted user-RT behind lower bands")
    if sched_cpp.count("RunqInsertBandLocked(") < 5:
        failures.append(
            f"RunqInsertBandLocked expected at RunqueuePushOn, MoveReadyTaskBandUnlocked, "
            f"AgeRunqueueBandsOn, and SchedRtOrderSelfTest (found {sched_cpp.count('RunqInsertBandLocked(')})"
        )

    # 4. Wake preemption, same-band reposition, ScheduleLockedHandoff affinity/valve/expiry, and lock order (I8)
    require(sched_cpp, "TaskPreemptsRunning(t, cur, self)", "RunqueuePush uses TaskPreemptsRunning")
    require(sched_cpp, "bool allow_same_band = false", "RepositionReadyTaskOnRunqueueLocked allows same-band sort")
    require(sched_cpp, "TaskPreemptsRunning(target, home_cur, home)", "SchedSetTaskLinuxRtPolicy uses TaskPreemptsRunning")
    require(sched_cpp, "TaskPreemptsRunning(prev, next, park_self)", "ScheduleLockedHandoff protects higher-key RT")
    require(sched_cpp, "TaskAllowedOn(prev, park_self->cpu_id)", "ScheduleLockedHandoff rechecks prev affinity (I7)")
    require(sched_cpp, "--park_self->runq_pop_counter;", "ScheduleLockedHandoff preserves escape-valve slot (I7)")
    require(sched_cpp, "bool allow_escape_valve = true", "RunqSelectPopBand/RunqueuePop support allow_escape_valve (B2 r3)")
    require(sched_cpp, "RunqueuePopRunnable(/*allow_escape_valve=*/false)", "ScheduleLockedHandoff re-pops without escape valve on rejection (B2a r3)")
    require(sched_cpp, "!TaskIsExhaustedUserRt(prev, true) && TaskIsExhaustedUserRt(next, true)", "ScheduleLockedHandoff protects running non-RT against exhausted user-RT (B2b r3)")
    require(sched_cpp, "old_exhausted_rank", "SchedSetTaskLinuxRtPolicy checks TaskHighBandSortRank on same-band reposition (I3 r3)")
    require(sched_cpp, "ScheduleLockedHandoff(lock_flags, /*is_yield=*/true);", "SchedYield passes is_yield=true")
    forbid(sched_cpp, "GAP: rt_priority is validated and recorded", "stale U14 rt_priority GAP removed")

    sched_sys = read_text("kernel/subsystems/linux/syscall_sched.cpp")
    require(
        sched_sys,
        "Hold g_linux_rt_lock across SchedSetTaskLinuxRtPolicy",
        "syscall_sched.cpp serializes policy table and live Task under g_linux_rt_lock (I8)",
    )

    # 5. Boot self-test wired from MlfqPreemptSelfTest with fail probe
    require(sched_h, "void SchedRtOrderSelfTest();", "sched.h declares SchedRtOrderSelfTest")
    require(sched_cpp, "SchedRtOrderSelfTest();", "MlfqPreemptSelfTest invokes SchedRtOrderSelfTest")
    require(sched_cpp, "[sched-rt-order-selftest] PASS (", "boot selftest PASS banner")
    require(sched_cpp, "ProbeId::kBootSelftestFail, fail_code", "boot selftest failure probe")

    if failures:
        for item in failures:
            print(f"FAIL: {item}", file=sys.stderr)
        return 1

    print("PASS: sched RT priority ordering + PI + kernel-100 + budget wiring contract")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
