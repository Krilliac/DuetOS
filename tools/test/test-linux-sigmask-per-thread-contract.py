#!/usr/bin/env python3
"""Contract (L11 Commit 5, U16): Linux blocked signal mask and sigsuspend saved
mask live per-thread on Task, never on Process. Verifies deleted Process fields
never return in kernel/ and all per-thread signal wiring points remain intact.

Usage: tools/test/test-linux-sigmask-per-thread-contract.py [repo_root]
"""
import pathlib
import sys

ROOT = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[2]


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def body_of(src: str, signature: str):
    pos = 0
    while True:
        start = src.find(signature, pos)
        if start < 0:
            return None
        semi = src.find(";", start)
        brace = src.find("{", start)
        if brace < 0:
            return None
        if semi >= 0 and semi < brace:
            pos = semi + 1
            continue
        depth = 0
        for i in range(brace, len(src)):
            if src[i] == "{":
                depth += 1
            elif src[i] == "}":
                depth -= 1
                if depth == 0:
                    return src[brace : i + 1]
        return None


fails = []
forbidden = ("linux_signal_mask", "linux_sigsuspend_saved_mask", "linux_sigsuspend_tid", "ProcessLinuxSignalWakeWaiters")
for path in (ROOT / "kernel").rglob("*"):
    if path.suffix not in (".h", ".hpp", ".cpp", ".c"):
        continue
    text = path.read_text(encoding="utf-8", errors="replace")
    for tok in forbidden:
        if tok in text:
            fails.append(f"{path.relative_to(ROOT)}: forbidden token '{tok}'")

sched_h = read("kernel/sched/sched.h")
sched_cpp = read("kernel/sched/sched.cpp")
sigq_h = read("kernel/proc/linux_sigqueue.h")
for tok in (
    "SchedLinuxSigBlocked(",
    "SchedLinuxSigBlockedStore(",
    "SchedLinuxSigSavedBlocked(",
    "SchedLinuxSigSavedActive(",
    "SchedLinuxSignalTarget(",
):
    if tok not in sched_h:
        fails.append(f"sched.h: missing {tok}")

if "kLinuxThreadSigPendingCap = 32" not in sigq_h:
    fails.append("linux_sigqueue.h: kLinuxThreadSigPendingCap must be 32 (matching kMaxTasksPerProcess)")

target_fn = body_of(sched_cpp, "u64 SchedLinuxSignalTarget(")
if target_fn is None:
    fails.append("sched.cpp: SchedLinuxSignalTarget missing")
elif "(SchedLinuxSigBlocked(task) & sig_bit) == 0" not in target_fn or "task->state == TaskState::Dead" not in target_fn:
    fails.append("sched.cpp: SchedLinuxSignalTarget must skip Dead tasks and check per-thread SchedLinuxSigBlocked")

exit_term = body_of(sched_cpp, "[[noreturn]] void SchedExitTerminal(")
if exit_term is None or "sync::SpinLockGuard dead_guard(g_sched_lock);" not in exit_term:
    fails.append("sched.cpp: SchedExitTerminal must synchronize TaskState::Dead under g_sched_lock")

sig_deliver = read("kernel/subsystems/linux/signal_deliver.cpp")
for tok in (
    "LinuxCloneInitThreadSignalState(",
    "LinuxSignalRetargetOnThreadExit(",
    "SchedLinuxSigBlocked(",
    "SchedLinuxSigBlockedStore(",
    "ProcessLinuxSignalNotifyWaiters(",
):
    if tok not in sig_deliver:
        fails.append(f"signal_deliver.cpp: missing {tok}")

procmask_fn = body_of(sig_deliver, "bool LinuxSignalUpdateMask(")
if procmask_fn is None or "SchedLinuxSigBlockedStore(self, next);" not in procmask_fn:
    fails.append("signal_deliver.cpp: LinuxSignalUpdateMask must store updated mask on CurrentTask via SchedLinuxSigBlockedStore")

sig_sys = read("kernel/subsystems/linux/syscall_sig.cpp")
deliver_fn = body_of(sig_sys, "i64 LinuxSignalDeliverInfo(")
if deliver_fn is None:
    fails.append("syscall_sig.cpp: LinuxSignalDeliverInfo missing")
elif (
    "SchedLinuxSignalTarget(" not in deliver_fn
    or "ProcessLinuxSignalClaimPending(" not in deliver_fn
    or "&thread_directed" not in deliver_fn
    or "LinuxSignalGetHandlerVa(target, signum) != kSigDfl" not in deliver_fn
):
    fails.append(
        "syscall_sig.cpp: LinuxSignalDeliverInfo must verify SchedLinuxSignalTarget, re-check SIG_DFL, "
        "and claim strictly from the destination queue (thread_directed vs shared) before group exit"
    )

clone_cpp = read("kernel/subsystems/linux/syscall_clone.cpp")
if clone_cpp.count("LinuxCloneInitThreadSignalState(") < 2:
    fails.append("syscall_clone.cpp: both fork and CLONE_THREAD must call LinuxCloneInitThreadSignalState")

sched_sys = read("kernel/subsystems/linux/syscall_sched.cpp")
if "LinuxSignalRetargetOnThreadExit(" not in sched_sys:
    fails.append("syscall_sched.cpp: LinuxSchedOnTaskExit does not call LinuxSignalRetargetOnThreadExit")

for f in fails:
    print("FAIL:", f)
if not fails:
    print("PASS: per-thread Linux signal mask contract")
sys.exit(1 if fails else 0)
