#!/usr/bin/env python3
"""Contract (U10): cgroup cpu.max is charged by the scheduler tick and enforced
at return to ring 3. Fails if any wiring point is removed.

Usage: tools/test/test-cgroup-cpu-max-wiring-contract.py [repo_root]
"""
import pathlib
import sys

ROOT = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[2]


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def body_of(src: str, signature: str):
    start = src.find(signature)
    if start < 0:
        return None
    brace = src.find("{", start)
    if brace < 0:
        return None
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
sched = read("kernel/sched/sched.cpp")
cg = read("kernel/proc/cgroup.cpp")
traps = read("kernel/arch/x86_64/traps.cpp")
lx_sysc = read("kernel/subsystems/linux/syscall.cpp")

charge = body_of(sched, "void ChargeCgroupCpuTick(")
if charge is None:
    fails.append("sched.cpp: ChargeCgroupCpuTick missing")
else:
    for tok in (
        "CgroupCpuAccountingArmed()",
        "CgroupChargePidCpu(",
        "CgroupStatus::CpuThrottled",
        "cgroup_cpu_throttle_epoch",
        "((cur & ~1u) + 2u) | 1u",
        "SetNeedResched()",
    ):
        if tok not in charge:
            fails.append("ChargeCgroupCpuTick lacks " + tok)
if sched.count("ChargeCgroupCpuTick(") < 2:
    fails.append("sched.cpp: ChargeCgroupCpuTick is never called")

ckpt = body_of(sched, "void SchedCgroupCpuThrottleCheckpoint()")
if ckpt is None:
    fails.append("sched.cpp: checkpoint definition missing")
else:
    # B6 + B1(r3): bit-0 active flag + never-zeroed bits 1..31 monotonic generation.
    # Must fast-skip on `(epoch & 1u) == 0u` and CAS-clear strictly bit 0 (`epoch & ~1u`)
    # AFTER CgroupPidCpuResumeUs returns 0 (never resetting to 0u, preventing 1->0->1 ABA).
    pos_query = ckpt.find("CgroupPidCpuResumeUs(")
    pos_cas = ckpt.find("__atomic_compare_exchange_n(&p->cgroup_cpu_throttle_epoch")
    if pos_query < 0 or pos_cas < 0 or pos_cas < pos_query:
        fails.append("SchedCgroupCpuThrottleCheckpoint must CAS-clear epoch strictly AFTER CgroupPidCpuResumeUs")
    if "(epoch & 1u) == 0u" not in ckpt or "epoch & ~1u" not in ckpt:
        fails.append("SchedCgroupCpuThrottleCheckpoint must preserve generation bits via bit-0 flag (epoch & ~1u)")
    if "__atomic_store_n(&p->cgroup_cpu_throttle_epoch, 0" in ckpt or "&expected, 0u," in ckpt:
        fails.append("SchedCgroupCpuThrottleCheckpoint must not reset throttle epoch to 0u (ABA hazard)")

# I6: trap exit wraps SchedCgroupCpuThrottleCheckpoint in a cancellation boundary.
if "throttle_cancel_guard" not in traps or "SchedCgroupCpuThrottleCheckpoint();" not in traps:
    fails.append("traps.cpp: ExitToUserWorkScope must wrap SchedCgroupCpuThrottleCheckpoint in cancellation guard")

# I5: committed execve still enforces cpu.max checkpoint before ring-3 return.
exec_block_pos = lx_sysc.find("if (exec_committed)")
if exec_block_pos < 0 or "SchedCgroupCpuThrottleCheckpoint();" not in lx_sysc[exec_block_pos : exec_block_pos + 500]:
    fails.append("linux/syscall.cpp: exec_committed path skips SchedCgroupCpuThrottleCheckpoint")

call_sites = []
for path in (ROOT / "kernel").rglob("*.cpp"):
    if "SchedCgroupCpuThrottleCheckpoint();" in path.read_text(encoding="utf-8", errors="replace"):
        call_sites.append(str(path.relative_to(ROOT)))
if len(call_sites) < 3:
    fails.append("expected return-to-user SchedCgroupCpuThrottleCheckpoint in traps + linux + native dispatchers")

visitor = body_of(cg, "i64 CgroupWithDefaultTableLocked(")
if visitor is None or "ArmCpuAccountingIfAttachedLocked();" not in visitor:
    fails.append("CgroupWithDefaultTableLocked does not arm cpu accounting")
if cg.count("ArmCpuAccountingIfAttachedLocked();") < 4:
    fails.append("attach/fork/migrate/visitor paths must all arm cpu accounting")
if "cpu.weight is stored and reported" not in cg:
    fails.append("cgroup.cpp: narrowed cpu.weight GAP missing")
if "(now_us < ~u64{0}) ? (now_us + 1u) : ~u64{0}" not in cg:
    fails.append("cgroup.cpp: CgroupTablePidCpuResumeUs must saturate now_us + 1u at u64::max")

for f in fails:
    print("FAIL:", f)
if not fails:
    print("PASS: cgroup cpu.max wiring contract (checkpoint at: " + ", ".join(call_sites) + ")")
sys.exit(1 if fails else 0)
